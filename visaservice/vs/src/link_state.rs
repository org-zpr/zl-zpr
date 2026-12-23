//! Link-state reports from nodes, and the rule that turns them into usable edges
//! (zl-zipline#224; R14 of `docs/ZODE_LINKS.md`).
//!
//! A node (Zode) tells the visa service which of its links are up with
//! `VSHandle.reportLinkStates`. Each call is a **snapshot**: it lists every link the
//! node has, by the peer's link-certificate CN, and replaces whatever the node
//! reported before. A link the node leaves out is not up.
//!
//! The router uses a link only while **both** of its ends report it up, so one node
//! cannot claim a link its peer denies. A link with no report counts as **down**
//! (R14): a node that has not reported, or whose reports were forgotten, agrees to
//! none of its links. This module holds the latest snapshot of every reporting node
//! and answers that question for one edge; `TopologyMgr` applies the answer to the
//! router (`Router::set_link_up`).
//!
//! Reports are stored by CN, exactly as sent, and resolved to addresses only when an
//! edge is evaluated. A Zode reports its link to the relay before the endpoint at the
//! other end has authenticated; resolving at receipt would drop that entry, and the
//! snapshot is not re-sent while nothing changes.
//!
//! The table lives in memory only. After a visa-service restart, or once a node's
//! reports are forgotten ([LinkStateTable::remove_node]), that node's links are down
//! until it reports again, which nodes do after every (re)connect.
//!
//! The table also counts each pair's **failed attempts** (R13a, org-zpr/zl-zipline#382):
//! the `failed` reports of the end that dials it. The first one flips which end dials, so
//! the visa service proposes the link once more the other way round. The second makes it a
//! **failed pair**: the visa service leaves the link out of both ends' topology until
//! something about the pair changes ([LinkStateTable::clear_failed_for]) or the link comes
//! up after all, so a link that cannot come up is not proposed, and retried, over and
//! over. Like the reports, this is in memory only: a visa-service restart forgets it, and
//! every link is proposed again, the lower address dialing.
//!
//! Finally it remembers which pairs have a **re-proposal pending** (zl-zipline#268): when
//! an end newly reports a direct link `down` ([LinkStateTable::newly_down]), the visa
//! service proposes the link to both ends again after a short delay, once. Further `down`
//! reports for the pair are coalesced into that one re-proposal until it is sent.
//!
//! And which node has a **departure check pending** (zl-zipline#284): when a node is left
//! with no up link, the visa service checks after a grace whether it is gone. A link of the
//! node coming up drops the pending check, so a link that came back and went down again
//! starts a new grace.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

use zpr::vsapi_types::{LinkState, LinkStateReport};

/// How many attempts a pair gets before it is failed: one with each end dialing.
const ATTEMPTS_PER_PAIR: u8 = 2;

/// Who dials a node pair's direct link, and how many attempts have failed (R13a).
///
/// Every writer keeps this rule: `reversed` changes only with the first failure, and
/// `failures` returns to 0 only when the pair changes or its link comes up. Written only
/// on the journal's applier.
#[derive(Debug, Default)]
struct PairAttempts {
    /// The higher ZPR address dials, not the lower (vs.capnp `Link.reverseDial`).
    reversed: bool,
    /// Attempts failed since the pair last changed or its link last came up, at most
    /// [ATTEMPTS_PER_PAIR]: with that many the pair is failed.
    failures: u8,
}

impl PairAttempts {
    /// The dialer's attempt failed: count it, and after the first failure let the other
    /// end dial.
    fn count_failure(&mut self) {
        if self.failures == 0 {
            self.reversed = !self.reversed;
        }
        self.failures = (self.failures + 1).min(ATTEMPTS_PER_PAIR);
    }

    /// Both directions were tried and failed.
    fn is_failed(&self) -> bool {
        self.failures == ATTEMPTS_PER_PAIR
    }
}

/// Latest link-state snapshot of every node that has reported.
#[derive(Debug, Default)]
pub struct LinkStateTable {
    /// Reporting node's ZPR address -> (peer CN -> reported state, and the
    /// reporter's loss epoch at its last loss of the link: `LinkStateReport.lost`).
    snapshots: HashMap<IpAddr, HashMap<String, (LinkState, u64)>>,
    /// Node's ZPR address -> the highest VS-API session generation a report from it
    /// has carried (see [session_epoch]). A report from a lower generation is from
    /// a session the node has since replaced, and is dropped.
    latest_session: HashMap<IpAddr, u64>,
    /// Node's ZPR address -> the session epoch and sequence number of the last
    /// report from it that was applied ([Self::is_new_report]).
    latest_seq: HashMap<IpAddr, (u64, u64)>,
    /// The dial direction and failed attempts of each unordered node pair (R13a), by
    /// [pair_key]. A pair with no entry has not failed since the visa service started.
    attempts: HashMap<(IpAddr, IpAddr), PairAttempts>,
    /// (reporter, peer, attempt) for every peer the reporter's latest accepted snapshot
    /// lists as `failed`, with the attempt it names, so a repeated `failed` does not count
    /// as a new failure ([Self::record_failures]). Kept across [Self::remove_node]: the
    /// first report after a reconnect may still list the failure the reconnect has just
    /// cleared.
    listed_failed: HashSet<(IpAddr, IpAddr, u64)>,
    /// Node -> the token and VS-API session of its pending departure check
    /// (zl-zipline#284). A further loss in the same session is covered by the pending
    /// check and does not extend its grace; a link coming up drops the entry
    /// ([Self::link_is_up]), so the check finds it gone and does nothing, and the
    /// next loss starts a new grace.
    pending_departure: HashMap<IpAddr, (u64, Option<String>)>,
    /// The last departure-check token handed out ([Self::mark_departure]).
    last_departure_token: u64,
}

/// The key of the unordered pair {a, b} in [LinkStateTable::attempts] and the
/// ZBOLT pair-key map
/// (`TopologyMgr::zbolt_key`).
pub(crate) fn pair_key(a: IpAddr, b: IpAddr) -> (IpAddr, IpAddr) {
    if a <= b { (a, b) } else { (b, a) }
}

/// The epoch of a VS-API session (`zpr.session`): the log position of the
/// control operation that started it (docs/VS_CONTROL_JOURNAL.md, "Epochs are
/// log positions"), so a later session has a larger epoch, across restarts too.
/// Anything else, or no session, counts as 0.
pub fn session_epoch(session: Option<&str>) -> u64 {
    session.and_then(|s| s.parse().ok()).unwrap_or(0)
}

impl LinkStateTable {
    pub fn new() -> Self {
        Self::default()
    }

    /// Replace `reporter`'s snapshot with `entries`. The entries must already have
    /// passed [validate_snapshot].
    pub fn set_snapshot(&mut self, reporter: IpAddr, entries: Vec<LinkStateReport>) {
        let snapshot = entries
            .into_iter()
            .map(|e| (e.peer_cn, (e.state, e.lost)))
            .collect();
        self.snapshots.insert(reporter, snapshot);
    }

    /// Apply the `failed` entries of `reporter`'s latest accepted snapshot (resolved to
    /// `(peer address, attempt)`) and return the peers whose failure this counted
    /// (R13a; [PairAttempts::count_failure]). The caller has dropped the entries that are
    /// not about the reporter's own current attempt (`journal::link_state`).
    ///
    /// Only a **new** failure counts: one the reporter's previous snapshot did not
    /// already list as failed for the same attempt. A snapshot sends every link again, so
    /// a repeated `failed` is the failure already accounted for; if the pair has been
    /// cleared since (the peer reconnected and the link is being proposed again),
    /// counting it again would spend an attempt the pair has not made.
    ///
    /// The attempt (the topology version that opened the link's window, ZODE_LINKS.md
    /// R6) tells the failures apart: a retry runs under a newer version, so its failure
    /// is new even when no snapshot without the `failed` came in between (a Zode replaces
    /// an unacked snapshot with a newer one).
    pub fn record_failures(&mut self, reporter: IpAddr, failed: &[(IpAddr, u64)]) -> Vec<IpAddr> {
        let mut counted = Vec::new();
        for (peer, attempt) in failed {
            if self.listed_failed.insert((reporter, *peer, *attempt)) {
                self.attempts
                    .entry(pair_key(reporter, *peer))
                    .or_default()
                    .count_failure();
                counted.push(*peer);
            }
        }
        self.listed_failed
            .retain(|(r, p, a)| *r != reporter || failed.contains(&(*p, *a)));
        counted
    }

    /// The peer CNs that `entries` (a snapshot from `reporter`, not yet stored) lists as
    /// `down` as a new loss (zl-zipline#268): `reporter`'s stored snapshot did not list
    /// it `down`, or names an older loss of it ([Self::lost_since]). Call it before
    /// [Self::set_snapshot] replaces the stored one.
    ///
    /// A snapshot sent for some other change repeats the `down` it listed before, and a
    /// link the owner retries from `down` stays listed `down` during its window, so
    /// neither counts again: a new `down` needs the link to have been up in between
    /// (ZODE_LINKS.md "Reporting summary"), which the raised `lost` of a `down` that
    /// follows a `down` tells. A reporter with no stored snapshot (it never reported, or
    /// [Self::remove_node] forgot it) has nothing to compare against, so each `down` it
    /// lists counts.
    pub fn newly_down(&self, reporter: &IpAddr, entries: &[LinkStateReport]) -> Vec<String> {
        let previous = self.snapshots.get(reporter);
        entries
            .iter()
            .filter(|e| e.state == LinkState::Down)
            .filter(|e| match previous.and_then(|p| p.get(&e.peer_cn)) {
                Some((LinkState::Down, lost)) => e.lost > *lost,
                _ => true,
            })
            .map(|e| e.peer_cn.clone())
            .collect()
    }

    /// The peer CNs whose entry in `entries` (a snapshot from `reporter`, not yet stored)
    /// names a loss newer than the one `reporter`'s stored snapshot names for that peer:
    /// the link went down since, whatever its state now (vs.capnp
    /// `LinkStateReport.lost`). A Zode may replace a `down` it could not send yet with a
    /// newer snapshot, so this, not two states in a row, is how the visa service learns
    /// of every loss. A peer with no stored entry (the reporter's first report, or one
    /// after [Self::remove_node], or a peer it did not list) has nothing to compare
    /// against: its state alone counts.
    pub fn lost_since(&self, reporter: &IpAddr, entries: &[LinkStateReport]) -> Vec<String> {
        let Some(previous) = self.snapshots.get(reporter) else {
            return Vec::new();
        };
        entries
            .iter()
            .filter(|e| {
                previous
                    .get(&e.peer_cn)
                    .is_some_and(|(_, lost)| e.lost > *lost)
            })
            .map(|e| e.peer_cn.clone())
            .collect()
    }

    /// Record that `node`, in VS-API session `session`, has no up link left
    /// (zl-zipline#284). Returns the token its departure check must present to
    /// [Self::take_departure], or None if a check for the same session is already
    /// pending: that one covers this loss too, and its grace is not extended.
    pub fn mark_departure(&mut self, node: IpAddr, session: Option<&str>) -> Option<u64> {
        if let Some((_, pending)) = self.pending_departure.get(&node)
            && pending.as_deref() == session
        {
            return None;
        }
        self.last_departure_token += 1;
        let token = self.last_departure_token;
        self.pending_departure
            .insert(node, (token, session.map(str::to_string)));
        Some(token)
    }

    /// Whether `token` is still `node`'s pending departure check
    /// ([Self::mark_departure]): no link of the node came up since, no check for a
    /// newer session replaced it, and it was not taken.
    pub fn departure_pending(&self, node: IpAddr, token: u64) -> bool {
        self.pending_departure.get(&node).map(|(t, _)| *t) == Some(token)
    }

    /// Take `node`'s pending departure check if `token` is still the pending one
    /// ([Self::mark_departure]). Returns false if a link of the node came up meanwhile,
    /// a check for a newer session replaced it, or it was taken already.
    pub fn take_departure(&mut self, node: IpAddr, token: u64) -> bool {
        if !self.departure_pending(node, token) {
            return false;
        }
        self.pending_departure.remove(&node);
        true
    }

    /// The link between `a` and `b` is up: drop both ends' pending departure checks,
    /// if any, and forget the pair's failed attempts, so a later loss gets both
    /// directions again, starting with the one that worked. Called wherever a router
    /// link is set up: a report's refresh, a link install, and a policy install.
    pub fn link_is_up(&mut self, a: &IpAddr, b: &IpAddr) {
        self.pending_departure.remove(a);
        self.pending_departure.remove(b);
        if let Some(pair) = self.attempts.get_mut(&pair_key(*a, *b)) {
            pair.failures = 0;
        }
    }

    /// True if the pair of `a` and `b` (in either order) is failed: an attempt in each
    /// direction failed since the pair last changed or its link last came up.
    pub fn is_failed(&self, a: &IpAddr, b: &IpAddr) -> bool {
        self.attempts
            .get(&pair_key(*a, *b))
            .is_some_and(PairAttempts::is_failed)
    }

    /// True if the higher address of `a` and `b` (in either order) dials their direct
    /// link, not the lower (vs.capnp `Link.reverseDial`).
    pub fn is_reversed(&self, a: &IpAddr, b: &IpAddr) -> bool {
        self.attempts
            .get(&pair_key(*a, *b))
            .is_some_and(|pair| pair.reversed)
    }

    /// Forget the failed attempts of every pair `node` is part of, because something
    /// about those pairs changed (R13a). Which end dials is kept. Returns the other end
    /// of each pair that had any.
    pub fn clear_failed_for(&mut self, node: &IpAddr) -> Vec<IpAddr> {
        let mut others = Vec::new();
        for (&(x, y), pair) in &mut self.attempts {
            if pair.failures == 0 || (x != *node && y != *node) {
                continue;
            }
            pair.failures = 0;
            others.push(if x == *node { y } else { x });
        }
        others
    }

    /// Forget a node's reports (it disconnected or was reset). Afterwards it counts as a
    /// non-reporter again, so its links are down until it reports again (R14). Its
    /// pairs' attempts, and which failures it last listed, are kept: only a pair change
    /// or the link coming up clears them (R13a).
    pub fn remove_node(&mut self, node: &IpAddr) {
        self.snapshots.remove(node);
        self.latest_session.remove(node);
        self.latest_seq.remove(node);
    }

    /// True if a report numbered `seq` in the session of epoch `epoch` is newer
    /// than the last one applied for `node`: from a later session, or later in
    /// the same one. A report at or below it was applied already, or was
    /// overtaken by a newer snapshot.
    pub fn is_new_report(&self, node: &IpAddr, epoch: u64, seq: u64) -> bool {
        self.latest_seq
            .get(node)
            .is_none_or(|&(last_epoch, last_seq)| (epoch, seq) > (last_epoch, last_seq))
    }

    /// Record that the report numbered `seq` in the session of epoch `epoch`
    /// was applied for `node`.
    pub fn record_report(&mut self, node: IpAddr, epoch: u64, seq: u64) {
        self.latest_seq.insert(node, (epoch, seq));
    }

    /// [Self::edge_usable] between a reporter and `peer` as it would be once
    /// the reporter's snapshot is `snapshot`, without storing it.
    pub fn edge_usable_with(
        &self,
        snapshot: &HashMap<String, LinkState>,
        peer: &IpAddr,
        reporter_cn: Option<&str>,
        peer_cn: Option<&str>,
    ) -> bool {
        let reporter_agrees = peer_cn.is_some_and(|cn| snapshot.get(cn) == Some(&LinkState::Up));
        reporter_agrees && self.end_agrees(peer, reporter_cn)
    }

    /// True if a report from `session` may be stored for `node`: its generation is at
    /// least the highest seen from the node, which it then becomes. A late report from
    /// a session the node has replaced (lower generation) is refused, whichever handle
    /// happened to be minted last.
    pub fn accept_session(&mut self, node: IpAddr, session: Option<&str>) -> bool {
        let generation = session_epoch(session);
        let latest = self.latest_session.entry(node).or_insert(0);
        if generation < *latest {
            return false;
        }
        *latest = generation;
        true
    }

    /// Does the `reporter` end of a link agree that the link to the peer whose CN is
    /// `peer_cn` is up? Only if its latest snapshot lists `peer_cn` as `up`.
    ///
    /// A node that has never reported (or whose reports were forgotten) agrees to
    /// nothing: a link with no report counts as down (R14). A peer whose CN is unknown
    /// (`None`) can never match, so the link is not up.
    fn end_agrees(&self, reporter: &IpAddr, peer_cn: Option<&str>) -> bool {
        let Some(snapshot) = self.snapshots.get(reporter) else {
            return false;
        };
        peer_cn.is_some_and(|cn| snapshot.get(cn).map(|(state, _)| state) == Some(&LinkState::Up))
    }

    /// True if the link between `a` and `b` may carry routes: each end has reported the
    /// link to the other as up (R14). A link either end has not reported is not
    /// usable. `a_cn` and `b_cn` are the nodes' CNs as policy declares them (`None` if
    /// policy names no CN for the address).
    pub fn edge_usable(
        &self,
        a: &IpAddr,
        a_cn: Option<&str>,
        b: &IpAddr,
        b_cn: Option<&str>,
    ) -> bool {
        self.end_agrees(a, b_cn) && self.end_agrees(b, a_cn)
    }
}

/// Check a `reportLinkStates` snapshot before it is stored. This is a trust boundary:
/// the entries come from the node.
///
/// `declared_links` is the number of links policy declares for the reporting node; a
/// snapshot cannot honestly list more links than that. Every entry must name a peer
/// CN, and no CN may appear twice. An empty snapshot is valid: the node has no link up.
///
/// Returns the entries unchanged, or a description of the first problem (the caller
/// answers `paramError`).
pub fn validate_snapshot(
    entries: Vec<LinkStateReport>,
    declared_links: usize,
) -> Result<Vec<LinkStateReport>, String> {
    if entries.len() > declared_links {
        return Err(format!(
            "report lists {} links but policy declares {} for this node",
            entries.len(),
            declared_links
        ));
    }
    let mut seen: HashSet<&str> = HashSet::new();
    for e in &entries {
        if e.peer_cn.is_empty() {
            return Err("report entry has an empty peerCn".to_string());
        }
        if !seen.insert(e.peer_cn.as_str()) {
            return Err(format!("report lists peerCn '{}' twice", e.peer_cn));
        }
    }
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn entry(cn: &str, state: LinkState) -> LinkStateReport {
        LinkStateReport {
            peer_cn: cn.to_string(),
            state,
            attempt: 0,
            lost: 0,
        }
    }

    const A: &str = "fd5a:5052::1";
    const B: &str = "fd5a:5052::2";

    fn usable(t: &LinkStateTable) -> bool {
        t.edge_usable(&ip(A), Some("a.zpr"), &ip(B), Some("b.zpr"))
    }

    #[test]
    fn both_ends_up_is_usable() {
        let mut t = LinkStateTable::new();
        t.set_snapshot(ip(A), vec![entry("b.zpr", LinkState::Up)]);
        t.set_snapshot(ip(B), vec![entry("a.zpr", LinkState::Up)]);
        assert!(usable(&t));
    }

    #[test]
    fn one_end_down_or_failed_is_not_usable() {
        for bad in [LinkState::Down, LinkState::Failed] {
            let mut t = LinkStateTable::new();
            t.set_snapshot(ip(A), vec![entry("b.zpr", LinkState::Up)]);
            t.set_snapshot(ip(B), vec![entry("a.zpr", bad)]);
            assert!(
                !usable(&t),
                "{bad:?} on one end must make the edge unusable"
            );
        }
    }

    #[test]
    fn peer_missing_from_snapshot_is_not_up() {
        // B reports, but lists only some other peer: under snapshot semantics its link
        // to A is not up, whatever A says.
        let mut t = LinkStateTable::new();
        t.set_snapshot(ip(A), vec![entry("b.zpr", LinkState::Up)]);
        t.set_snapshot(ip(B), vec![entry("relay.zpr", LinkState::Up)]);
        assert!(!usable(&t));
    }

    #[test]
    fn neither_end_reported_is_not_usable() {
        // R14 (ZODE_LINKS.md): a link with no report counts as down.
        let t = LinkStateTable::new();
        assert!(!usable(&t));
    }

    #[test]
    fn one_end_up_and_the_other_never_reported_is_not_usable() {
        // R14: both ends must report up. B never reported, so B does not agree, in
        // either argument order.
        let mut t = LinkStateTable::new();
        t.set_snapshot(ip(A), vec![entry("b.zpr", LinkState::Up)]);
        assert!(!usable(&t));
        assert!(!t.edge_usable(&ip(B), Some("b.zpr"), &ip(A), Some("a.zpr")));
    }

    #[test]
    fn unknown_peer_cn_never_matches_for_a_reporter() {
        let mut t = LinkStateTable::new();
        t.set_snapshot(ip(A), vec![entry("b.zpr", LinkState::Up)]);
        t.set_snapshot(ip(B), vec![entry("a.zpr", LinkState::Up)]);
        // Policy names no CN for B: A's entry cannot be matched to B.
        assert!(!t.edge_usable(&ip(A), Some("a.zpr"), &ip(B), None));
    }

    #[test]
    fn new_snapshot_replaces_the_old_one() {
        let mut t = LinkStateTable::new();
        t.set_snapshot(ip(A), vec![entry("b.zpr", LinkState::Up)]);
        t.set_snapshot(ip(B), vec![entry("a.zpr", LinkState::Up)]);
        assert!(usable(&t));
        // B's next snapshot no longer lists A at all.
        t.set_snapshot(ip(B), vec![]);
        assert!(!usable(&t));
    }

    #[test]
    fn removing_a_node_makes_its_links_down() {
        // R14: once B's reports are forgotten (disconnect or reset), B is a
        // non-reporter, and a non-reporter's links are down until it reports again.
        let mut t = LinkStateTable::new();
        t.set_snapshot(ip(A), vec![entry("b.zpr", LinkState::Up)]);
        t.set_snapshot(ip(B), vec![entry("a.zpr", LinkState::Up)]);
        assert!(usable(&t));
        t.remove_node(&ip(B));
        assert!(!usable(&t), "B's reports went with it; the link is down");
        t.set_snapshot(ip(B), vec![entry("a.zpr", LinkState::Up)]);
        assert!(usable(&t), "B reported up again");
    }

    // --- zl-zipline#268: entries newly listed `down`, and pending re-proposals ---

    #[test]
    fn down_after_up_is_newly_down() {
        let mut t = LinkStateTable::new();
        t.set_snapshot(ip(A), vec![entry("b.zpr", LinkState::Up)]);
        assert_eq!(
            t.newly_down(&ip(A), &[entry("b.zpr", LinkState::Down)]),
            vec!["b.zpr".to_string()]
        );
    }

    #[test]
    fn repeated_down_is_not_newly_down() {
        // A snapshot sent for some other change repeats the `down` it listed before
        // (and a link retried from `down` stays listed `down` during its window).
        let mut t = LinkStateTable::new();
        t.set_snapshot(ip(A), vec![entry("b.zpr", LinkState::Down)]);
        let again = [
            entry("b.zpr", LinkState::Down),
            entry("c.zpr", LinkState::Up),
        ];
        assert!(t.newly_down(&ip(A), &again).is_empty());
    }

    #[test]
    fn up_and_failed_are_never_newly_down() {
        let mut t = LinkStateTable::new();
        t.set_snapshot(ip(A), vec![entry("b.zpr", LinkState::Up)]);
        let entries = [
            entry("b.zpr", LinkState::Failed),
            entry("c.zpr", LinkState::Up),
        ];
        assert!(t.newly_down(&ip(A), &entries).is_empty());
    }

    #[test]
    fn down_after_remove_node_is_newly_down() {
        // Documented: a forgotten reporter has no previous snapshot, so a `down` in its
        // first report after a reconnect counts as new. The re-proposal it schedules is
        // coalesced with, or rechecked after, the session start's own re-proposal.
        let mut t = LinkStateTable::new();
        t.set_snapshot(ip(A), vec![entry("b.zpr", LinkState::Down)]);
        t.remove_node(&ip(A));
        assert_eq!(
            t.newly_down(&ip(A), &[entry("b.zpr", LinkState::Down)]),
            vec!["b.zpr".to_string()]
        );
    }

    /// `entry`, naming the reporter's loss epoch `lost`.
    fn lost_at(cn: &str, state: LinkState, lost: u64) -> LinkStateReport {
        LinkStateReport {
            lost,
            ..entry(cn, state)
        }
    }

    #[test]
    fn a_raised_loss_on_a_repeated_down_is_newly_down() {
        // The link came up and went down again between two snapshots: a new loss.
        let mut t = LinkStateTable::new();
        t.set_snapshot(ip(A), vec![lost_at("b.zpr", LinkState::Down, 3)]);
        let again = [lost_at("b.zpr", LinkState::Down, 4)];
        assert_eq!(t.newly_down(&ip(A), &again), vec!["b.zpr".to_string()]);
        assert_eq!(t.lost_since(&ip(A), &again), vec!["b.zpr".to_string()]);
        let same = [lost_at("b.zpr", LinkState::Down, 3)];
        assert!(t.newly_down(&ip(A), &same).is_empty());
    }

    #[test]
    fn a_raised_loss_on_an_up_went_down_but_is_not_newly_down() {
        // A `down` the Zode replaced with an `up` before sending it.
        let mut t = LinkStateTable::new();
        t.set_snapshot(ip(A), vec![lost_at("b.zpr", LinkState::Up, 0)]);
        let up = [lost_at("b.zpr", LinkState::Up, 5)];
        assert_eq!(t.lost_since(&ip(A), &up), vec!["b.zpr".to_string()]);
        assert!(t.newly_down(&ip(A), &up).is_empty(), "the link is up");
        t.set_snapshot(ip(A), up.to_vec());
        assert!(t.lost_since(&ip(A), &up).is_empty(), "counted once");
    }

    #[test]
    fn with_no_stored_entry_a_loss_alone_counts_for_nothing() {
        // The first report of a session, or after `remove_node`: the state alone
        // counts, as the `lost` has nothing to be compared with.
        let mut t = LinkStateTable::new();
        let up = [lost_at("b.zpr", LinkState::Up, 5)];
        assert!(t.lost_since(&ip(A), &up).is_empty());
        t.set_snapshot(ip(A), vec![lost_at("c.zpr", LinkState::Up, 0)]);
        assert!(t.lost_since(&ip(A), &up).is_empty(), "b was not listed");
    }

    #[test]
    fn a_departure_check_is_coalesced_per_session_and_dropped_on_recovery() {
        let mut t = LinkStateTable::new();
        let first = t.mark_departure(ip(A), Some("s1")).expect("first loss");
        assert_eq!(
            t.mark_departure(ip(A), Some("s1")),
            None,
            "same session: covered"
        );
        let other = t.mark_departure(ip(B), Some("s1")).expect("per node");
        let newer = t.mark_departure(ip(A), Some("s2")).expect("a new session");
        assert!(
            !t.take_departure(ip(A), first),
            "replaced by the newer session's"
        );
        assert!(t.take_departure(ip(A), newer), "the pending one is taken");
        assert!(!t.take_departure(ip(A), newer), "taken only once");
        t.link_is_up(&ip(B), &ip(C));
        assert!(!t.take_departure(ip(B), other), "dropped by a recovery");
        assert!(
            t.mark_departure(ip(B), Some("s1")).is_some(),
            "a new loss after it"
        );
    }

    // --- R13a: failed pairs ---

    const C: &str = "fd5a:5052::3";

    /// Both directions of the pair `a`, `b` are tried and fail, `a` dialing first,
    /// the attempts numbered `attempt` and the one after it.
    fn fail_both_ways(t: &mut LinkStateTable, a: &str, b: &str, attempt: u64) {
        assert_eq!(t.record_failures(ip(a), &[(ip(b), attempt)]), vec![ip(b)]);
        assert_eq!(
            t.record_failures(ip(b), &[(ip(a), attempt + 1)]),
            vec![ip(a)]
        );
    }

    /// The table of org-zpr/zl-zipline#382: the first failure flips the dialer, the
    /// second makes the pair failed and flips nothing. A pair change or the link coming
    /// up forgets the failures, from any count, and keeps the direction.
    #[test]
    fn a_first_failure_flips_the_dialer_and_a_second_fails_the_pair() {
        let change = |t: &mut LinkStateTable| {
            t.clear_failed_for(&ip(B));
        };
        let up = |t: &mut LinkStateTable| t.link_is_up(&ip(B), &ip(A));
        let resets: [fn(&mut LinkStateTable); 2] = [change, up];
        for reset in resets {
            for failures in 0..=2 {
                let mut t = LinkStateTable::new();
                assert!(!t.is_reversed(&ip(A), &ip(B)), "the lower address first");
                if failures >= 1 {
                    t.record_failures(ip(A), &[(ip(B), 1)]);
                    assert!(t.is_reversed(&ip(A), &ip(B)));
                    assert!(t.is_reversed(&ip(B), &ip(A)), "the pair is unordered");
                    assert!(!t.is_failed(&ip(A), &ip(B)));
                }
                if failures == 2 {
                    t.record_failures(ip(B), &[(ip(A), 2)]);
                    assert!(t.is_reversed(&ip(A), &ip(B)), "the second flips nothing");
                    assert!(t.is_failed(&ip(A), &ip(B)));
                }

                reset(&mut t);
                let reversed = failures >= 1;
                assert_eq!(t.is_reversed(&ip(A), &ip(B)), reversed, "kept");
                assert!(!t.is_failed(&ip(A), &ip(B)));
                // Two attempts again, the first in the direction the pair had.
                t.record_failures(ip(A), &[(ip(B), 3)]);
                assert_eq!(t.is_reversed(&ip(A), &ip(B)), !reversed);
                assert!(!t.is_failed(&ip(A), &ip(B)), "after {failures} failures");
                t.record_failures(ip(B), &[(ip(A), 4)]);
                assert!(t.is_failed(&ip(A), &ip(B)));
            }
        }
    }

    #[test]
    fn a_failed_pair_is_unordered() {
        let mut t = LinkStateTable::new();
        assert!(!t.is_failed(&ip(A), &ip(B)));
        fail_both_ways(&mut t, B, A, 1);
        assert!(t.is_failed(&ip(A), &ip(B)));
        assert!(t.is_failed(&ip(B), &ip(A)));
        assert!(!t.is_failed(&ip(A), &ip(C)));
    }

    #[test]
    fn clearing_a_node_clears_only_its_pairs_and_returns_the_other_ends() {
        let mut t = LinkStateTable::new();
        fail_both_ways(&mut t, A, B, 1);
        fail_both_ways(&mut t, C, A, 3);
        fail_both_ways(&mut t, B, C, 5);
        let mut others = t.clear_failed_for(&ip(A));
        others.sort();
        assert_eq!(others, vec![ip(B), ip(C)]);
        assert!(!t.is_failed(&ip(A), &ip(B)));
        assert!(!t.is_failed(&ip(A), &ip(C)));
        assert!(t.is_failed(&ip(B), &ip(C)), "a pair without A stays marked");
        assert!(
            t.clear_failed_for(&ip(A)).is_empty(),
            "nothing left to clear"
        );
    }

    #[test]
    fn a_repeated_failure_does_not_re_mark_a_cleared_pair() {
        // Review (Copilot, #66): after B reconnects and the pair is cleared, A may send
        // a snapshot that still lists B as failed (it has not received the re-proposed
        // topology yet). That is the failure already accounted for, not a new one.
        let mut t = LinkStateTable::new();
        assert_eq!(
            t.record_failures(ip(A), &[(ip(B), 1)]),
            vec![ip(B)],
            "new failure"
        );
        assert!(t.is_reversed(&ip(A), &ip(B)));
        t.clear_failed_for(&ip(B));
        assert!(
            t.record_failures(ip(A), &[(ip(B), 1)]).is_empty(),
            "stale repeat"
        );
        assert!(!t.is_failed(&ip(A), &ip(B)));
        // A retries under newer topology versions, and those attempts fail too: new
        // failures, counted, with no snapshot without the `failed` in between.
        for attempt in [2, 3] {
            assert_eq!(t.record_failures(ip(A), &[(ip(B), attempt)]), vec![ip(B)]);
        }
        assert!(t.is_failed(&ip(A), &ip(B)));
    }

    #[test]
    fn a_stale_failure_after_a_reconnect_does_not_re_mark() {
        // A disconnects (its reports are forgotten) and reconnects, which clears its
        // pairs; its first report still lists the old failure. Not a new one.
        let mut t = LinkStateTable::new();
        t.record_failures(ip(A), &[(ip(B), 1)]);
        t.remove_node(&ip(A));
        assert_eq!(t.clear_failed_for(&ip(A)), vec![ip(B)]);
        assert!(t.record_failures(ip(A), &[(ip(B), 1)]).is_empty());
        assert!(!t.is_failed(&ip(A), &ip(B)));
    }

    #[test]
    fn forgetting_a_nodes_reports_keeps_its_failed_pairs() {
        // Only a pair change or an up clears a mark (R13a); a disconnect forgets the reports
        // but the visa service still must not propose the link again.
        let mut t = LinkStateTable::new();
        fail_both_ways(&mut t, A, B, 1);
        t.remove_node(&ip(A));
        assert!(t.is_failed(&ip(A), &ip(B)));
    }

    #[test]
    fn session_epoch_is_the_position() {
        assert_eq!(session_epoch(Some("57")), 57);
        // Nothing stamps a session off the journal any more.
        assert_eq!(session_epoch(Some("42-6f1c")), 0);
        assert_eq!(session_epoch(Some("6f1c-no-number")), 0);
        assert_eq!(session_epoch(Some("plain")), 0);
        assert_eq!(session_epoch(None), 0);
    }

    #[test]
    fn validate_accepts_a_good_snapshot_and_an_empty_one() {
        let good = vec![
            entry("b.zpr", LinkState::Up),
            entry("c.zpr", LinkState::Failed),
        ];
        assert_eq!(validate_snapshot(good.clone(), 2).unwrap(), good);
        assert!(validate_snapshot(vec![], 0).unwrap().is_empty());
    }

    #[test]
    fn validate_rejects_more_entries_than_declared_links() {
        let entries = vec![entry("b.zpr", LinkState::Up), entry("c.zpr", LinkState::Up)];
        assert!(validate_snapshot(entries, 1).is_err());
        assert!(validate_snapshot(vec![entry("b.zpr", LinkState::Up)], 0).is_err());
    }

    #[test]
    fn validate_rejects_empty_and_duplicate_cns() {
        assert!(validate_snapshot(vec![entry("", LinkState::Up)], 3).is_err());
        let dup = vec![
            entry("b.zpr", LinkState::Up),
            entry("b.zpr", LinkState::Down),
        ];
        assert!(validate_snapshot(dup, 3).is_err());
    }
}
