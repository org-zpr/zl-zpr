//! Zode links: who owns a link, and which keyed peers a Zode accepts
//! (docs/ZODE_LINKS.md rules 1-5, zl-zipline#250).
//!
//! A link between two Zodes has exactly one **owner**, the only end that
//! ever dials it (rules 1 and 2). That is what keeps a pair of Zodes at one
//! link without races or tie-breaks:
//!
//! - this Zode's configured initial link is always owned by this Zode, even
//!   when the relay also appears in the topology ("Kinds of link");
//! - a relay owns nothing and never dials (rule 4);
//! - otherwise the end with the lower ZPR address owns a topology link, or
//!   the other end if the link's `reverseDial` is set.
//!
//! A topology can move the ownership to the other end
//! (org-zpr/zl-zipline#382). A link that is up is left alone until it is
//! lost; any other link's record changes owner in place.
//!
//! Keyed peers are checked once their certificate CN is known, at
//! `KeyingDone` (rules 3 and 4): a dialer accepts only the CN it dialed for,
//! and an answerer accepts only a peer in its current topology that owns the
//! link. A relay's ownership rule makes every topology peer the owner, so the
//! same check covers it.
//!
//! The lifecycle of each link lives in a per-peer record
//! ([crate::zode_link_record]); this module keeps the records in a
//! [ZodeLinkTable] and drives them: it feeds them the connection events from
//! `link_state` and `setTopology`, and performs the dials, closes and timers
//! they ask for (rules 6-13).
//!
//! ZBOLT v1.1 (docs/ZBOLT.md, "LAN candidates") adds whether and when a
//! link's LAN candidate is probed (L1-L3), what a verified candidate
//! changes (L4, L5: the owner dials it), and the answering windows that
//! let the peer's probes be answered. The probe mechanics (wire, tags,
//! budget, verification) are [crate::zbolt]'s.
//!
//! Contract for #251 and #252: everything tied to one connection (stream
//! bindings, bootstrap visas) hangs off that connection's peer-table entry,
//! so dropping the entry on loss clears it (rule 9). Records hold only the
//! connection's id.

use crate::assembly::Assembly;
use crate::config::Config;
use crate::link_state::{LinkEvent, LinkType, ZodeEnd};
use crate::prelude::*;
use crate::zbolt::probe::{PROBES_PER_RUN, PairKey, ProbeRun};
use crate::zbolt::runs::RunSet;
use crate::zdp::TerminateReason;
use crate::zode_link_record::{
    Action, Event, Kind, LAN_PROBE_GRACE, LinkRecord, RecordState, Timer, WINDOW_ENDED,
    system_jitter,
};
use libnode::error::VSApiError;
use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt::{Display, Formatter};
use std::net::IpAddr;
use std::net::SocketAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use thiserror::Error;

/// How often a probe run sends a probe (docs/ZBOLT.md, rule L2).
pub const PROBE_INTERVAL: Duration = Duration::from_millis(500);

// A run's last probe goes out by the end of the owner's grace (L5), so a
// reply to any of them can still pick the owner's first dial.
const _: () = assert!(
    (PROBES_PER_RUN as u128 - 1) * PROBE_INTERVAL.as_millis() <= LAN_PROBE_GRACE.as_millis()
);

/// The end of a Zode link that owns it: the only end that dials it.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Owner {
    ThisZode,
    Peer,
}

/// Why the owner of a Zode link cannot be decided. Such a link is invalid:
/// it is refused and logged, never guessed at.
#[derive(Copy, Clone, Debug, Error, PartialEq, Eq)]
pub enum OwnerError {
    /// Both ends claim the same ZPR address, so neither is the lower.
    #[error("both ends have ZPR address {0}")]
    EqualAddresses(IpAddr),
    /// This Zode has no ZPR address configured (a node always has one).
    #[error("this Zode has no ZPR address")]
    NoSelfAddress,
}

/// Which end owns a link between ZPR addresses `self_addr` and `peer_addr`
/// by address order and `reverse_dial` alone: the end that dials it
/// ([zpr::addrs::dials]).
pub fn owner_of(
    self_addr: IpAddr,
    peer_addr: IpAddr,
    reverse_dial: bool,
) -> Result<Owner, OwnerError> {
    match zpr::addrs::dials(self_addr, peer_addr, reverse_dial) {
        Some(true) => Ok(Owner::ThisZode),
        Some(false) => Ok(Owner::Peer),
        None => Err(OwnerError::EqualAddresses(self_addr)),
    }
}

/// Who owns this Zode's link to the peer whose certificate CN is `peer_cn`
/// and whose ZPR address is `peer_addr`, where the topology link says
/// `reverse_dial`. The one ownership rule used everywhere; see the module
/// comment. The initial link and a relay's links ignore `reverse_dial`. This
/// Zode's own address is `zpr_addr[0]`, the address it authenticates with.
pub fn link_owner(
    config: &Config,
    peer_cn: &str,
    peer_addr: IpAddr,
    reverse_dial: bool,
) -> Result<Owner, OwnerError> {
    if config
        .initial_link
        .as_ref()
        .is_some_and(|link| link.cn == peer_cn)
    {
        return Ok(Owner::ThisZode);
    }
    if config.relay {
        return Ok(Owner::Peer);
    }
    let self_addr = *config.zpr_addr.first().ok_or(OwnerError::NoSelfAddress)?;
    owner_of(self_addr, peer_addr, reverse_dial)
}

/// Where this Zode punches for the link `record` (P1, docs/ZBOLT.md
/// "Punching", zl-zipline#331): the peer's `Link.peer` address when the link
/// is a topology link the peer owns, this Zode is not a relay, and the link
/// is not up; otherwise `None`.
///
/// The owner never punches: its dial opens its own NAT. A relay never
/// punches: it is publicly reachable, and every link of a relay is owned by
/// its peer ([link_owner]), so the ownership test alone would not exclude
/// it. The initial link is never a topology record ([apply_topology]).
pub fn punch_target(config: &Config, record: &LinkRecord) -> Option<SocketAddr> {
    let eligible = record.kind == Kind::Topology
        && record.owner == Owner::Peer
        && !config.relay
        && record.state != RecordState::Up;
    if eligible { record.dial_addr } else { None }
}

/// Where this Zode probes for the link `record` (L1, docs/ZBOLT.md "LAN
/// candidates"): the peer's LAN candidate when the link is a topology link,
/// this Zode is not a relay, and the link is not up; otherwise `None`.
///
/// Both ends probe: the owner to find a path to dial, the non-owner to open
/// stateful firewalls in its direction. An owner still waiting for
/// `Link.peer` ([Event::Held]) dials nothing, so it does not probe yet. A relay
/// never gets LAN fields; it is refused here too, as [punch_target] refuses
/// it on its own.
pub fn probe_target(config: &Config, record: &LinkRecord) -> Option<SocketAddr> {
    let held = record.owner == Owner::ThisZode && record.dial_addr.is_none();
    let eligible =
        record.kind == Kind::Topology && !config.relay && !held && record.state != RecordState::Up;
    if eligible { record.lan_peer } else { None }
}

/// The `window_ends` of the owner window `record` is in, if it is in one
/// (`Dialing` with a link-up window).
fn window_of(record: &LinkRecord) -> Option<Instant> {
    match record.state {
        RecordState::Dialing { window_ends } => window_ends,
        _ => None,
    }
}

/// The LAN candidate of the link `record` that a probe reply verified in
/// the record's current owner window (L4), if it is still the link's LAN
/// candidate. A verification never outlives its window or its candidate.
fn current_verification(record: &LinkRecord, lan: &LanPath) -> Option<SocketAddr> {
    let (addr, verified_in) = lan.verified?;
    let current = window_of(record) == Some(verified_in) && record.lan_peer == Some(addr);
    current.then_some(addr)
}

/// Where the owner dials the link `record` (L5): its current verified LAN
/// candidate ([current_verification]), else `record.dial_addr`
/// (`Link.peer`).
fn dial_target(record: &LinkRecord, lan: Option<&LanPath>) -> Option<SocketAddr> {
    lan.and_then(|lan| current_verification(record, lan))
        .or(record.dial_addr)
}

/// A2 (L3a, docs/ZBOLT.md "LAN candidates"), an ICE-style triggered check
/// (RFC 8445 section 7.3.1.4): whether an authenticated probe from `src`,
/// which this Zode answered, starts one more probe run for the link
/// `record`. True only for the owner in its window, with nothing verified
/// in that window, no run triggered in it yet, and `src` exactly its LAN
/// candidate. Pure.
///
/// This covers the owner that learns a link before the non-owner: its own
/// probes may all have gone out before the non-owner held the pair key,
/// and the non-owner's late probe tells it the path may now answer. A run
/// still in progress (in its reply wait, say) does not hold the check
/// back: the new run replaces it (planner ruling, 2026-12-09), since its probes will be
/// answered and the old run's may never be. [probe_received] keeps a run
/// that a reply has already verified.
fn triggered_check(record: &LinkRecord, lan: &LanPath, src: SocketAddr) -> bool {
    let Some(window) = window_of(record) else {
        return false;
    };
    let from_lan_peer = record.lan_peer.is_some_and(|lan_peer| {
        lan_peer.ip().to_canonical() == src.ip().to_canonical() && lan_peer.port() == src.port()
    });
    record.owner == Owner::ThisZode
        && current_verification(record, lan).is_none()
        && record.lan_triggered != Some(window)
        && from_lan_peer
}

/// Why a keyed Zode link is refused. Each is logged with the link.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// Keying produced no verified certificate CN.
    NoVerifiedCn,
    /// This Zode dialed for one CN and the peer presented another.
    WrongCn { dialed: String },
    /// The peer's CN is not in this Zode's current topology (rule 3).
    UnknownCn,
    /// The peer is in the topology, but this Zode owns the link, so the
    /// peer should not have dialed it (rule 3).
    PeerIsNotOwner,
    /// The link's owner cannot be decided.
    Owner(OwnerError),
}

impl Display for Refusal {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Refusal::NoVerifiedCn => write!(f, "no verified certificate CN"),
            Refusal::WrongCn { dialed } => write!(f, "dialed for CN {dialed:?}, got another"),
            Refusal::UnknownCn => write!(f, "unknown CN"),
            Refusal::PeerIsNotOwner => write!(f, "peer is not the owner"),
            Refusal::Owner(e) => write!(f, "invalid link: {e}"),
        }
    }
}

/// Decide whether to keep a keyed Zode link whose peer presented the
/// verified certificate CN `peer_cn`, with this Zode at `end` of the link
/// (rules 3 and 4). Runs at `KeyingDone`, when the CN is first known.
pub fn check_keyed_peer(
    asm: &Assembly,
    end: &ZodeEnd,
    peer_cn: Option<&str>,
) -> Result<(), Refusal> {
    let peer_cn = peer_cn
        .filter(|cn| !cn.is_empty())
        .ok_or(Refusal::NoVerifiedCn)?;
    match end {
        ZodeEnd::Dialer { peer_cn: dialed } if dialed == peer_cn => Ok(()),
        ZodeEnd::Dialer { peer_cn: dialed } => Err(Refusal::WrongCn {
            dialed: dialed.clone(),
        }),
        ZodeEnd::Answerer => {
            let (peer_addr, reverse_dial) = asm
                .topology
                .read()
                .unwrap()
                .iter()
                .find(|link| link.peer_cn == peer_cn)
                .map(|link| (link.zpr_addr, link.reverse_dial))
                .ok_or(Refusal::UnknownCn)?;
            match link_owner(&asm.config.get(), peer_cn, peer_addr, reverse_dial) {
                Ok(Owner::Peer) => Ok(()),
                Ok(Owner::ThisZode) => Err(Refusal::PeerIsNotOwner),
                Err(e) => Err(Refusal::Owner(e)),
            }
        }
    }
}

/// Rule 5: the inbound link `link_id`, just accepted from the peer with
/// certificate CN `peer_cn`, replaces every other link to that peer. Each old
/// link is dropped with all its state, and `link_id` takes over the peer's
/// substrate address if an old link held it (a same-address redial,
/// operator decision, 2026-11-12). Leaves exactly one link to the peer.
pub fn replace_established_links(asm: &Arc<Assembly>, link_id: LinkId, peer_cn: &str) {
    let mut replaced = Vec::new();
    asm.peer_table.for_each(|(id, peer)| {
        if id.get() != link_id
            && peer.link_state_machine.get_link_type() == LinkType::NodeToNode
            && peer.verified_peer_cn().as_deref() == Some(peer_cn)
        {
            replaced.push(id.get());
        }
    });
    // A same-address handshake accepted for another peer displaces the link
    // that held the address: it goes too, rather than staying Active while
    // its packets reach this link.
    let displaced = asm
        .peer_table
        .inspect(link_id, |p| (p.substrate_addr, p.interface_addr))
        .and_then(|(sa, iface)| asm.peer_table.lookup_peer(&sa, &iface))
        .map(|id| id.get())
        .filter(|id| *id != link_id && !replaced.contains(id));
    replaced.extend(displaced);
    for old in replaced {
        info!(target: LINK_STATE, "{} replaces {} to peer CN {peer_cn:?}; dropping the old link",
            asm.formatted_link_id(link_id), asm.formatted_link_id(old));
        if let Some(peer) = asm.peer_table.get(old) {
            // A replaced link is a Zode link, so never refused; a refusal
            // is logged by the state machine.
            let _ = peer.link_state_machine.drop_replaced(asm);
        }
    }
    asm.peer_table.map_substrate_addr(link_id);
}

/// How many refused Zode links [ZodeLinkTable] keeps for `ph-cli link show`.
///
/// ponytail: a fixed count of the newest; anything older is only in the
/// log. A peer that redials about once a second (rule 6) fills it in 16 s,
/// so raise it, or keep one entry per address, if operators need longer.
pub const REFUSALS_KEPT: usize = 16;

/// A Zode link refused at `KeyingDone` (rules 3 and 4), as `ph-cli link
/// show` lists it (zl-zipline#321).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RefusedLink {
    /// When it was refused, on this Zode's wall clock (display only).
    pub at: std::time::SystemTime,
    /// The peer's substrate address.
    pub substrate_addr: SocketAddr,
    /// The peer's verified certificate CN, if keying produced one.
    pub peer_cn: Option<String>,
    /// Which end of the link this Zode was.
    pub end: ZodeEnd,
    /// Why: the [Refusal] text.
    pub reason: String,
}

/// This Zode's link records, one per peer certificate CN: its initial link
/// and every link in its current topology. Beside them, the newest
/// [REFUSALS_KEPT] refused links.
#[derive(Default)]
pub struct ZodeLinkTable {
    inner: Mutex<TableInner>,
    /// The newest refused links, oldest first. A lock of its own, taken
    /// with no other lock held inside it.
    refusals: Mutex<VecDeque<RefusedLink>>,
    /// Set when the link-state report must be sent again; see
    /// [run_link_state_reporter].
    report_pending: std::sync::atomic::AtomicBool,
    /// Wakes the reporter after [ZodeLinkTable::request_report].
    report_wakeup: tokio::sync::Notify,
    /// Set with a report request that must skip the coalescing window: a
    /// `down` or `failed` outcome (F6, zl-zipline#251).
    report_urgent: std::sync::atomic::AtomicBool,
    /// The loss epoch: how many Zode link losses (and moves to `failed`)
    /// this Zode has registered (F6). See [ZodeLinkTable::register_loss].
    loss_epoch: std::sync::atomic::AtomicU64,
    /// The highest loss epoch the reporter has sent a snapshot for: one
    /// taken at or after that epoch, whose send has returned (Ok or error).
    reported_epoch: tokio::sync::watch::Sender<u64>,
    /// The probe task of each peer CN (L2): at most one, each driving one
    /// probe run.
    probe_tasks: RunSet,
    /// The version of the last topology applied in this VS-API session
    /// ([receive_topology]); 0 before the first. A topology at or below it
    /// is acknowledged and not applied, so one the visa service sends again
    /// opens no new link-up window.
    applied_version: std::sync::atomic::AtomicU64,
    /// The sequence number of the last snapshot taken for
    /// `reportLinkStates`. It only grows, so it increases within every
    /// VS-API session.
    report_seq: std::sync::atomic::AtomicU64,
}

/// What the link layer keeps about a link's LAN candidate, beside its
/// record (L5): the record stays as v1 left it, apart from its
/// `lan_peer` input.
struct LanPath {
    /// The pair key from the visa service.
    key: PairKey,
    /// The LAN candidate a probe reply verified (L4), with the
    /// `window_ends` of the owner window it was verified in.
    verified: Option<(SocketAddr, Instant)>,
}

/// A link as `apply_topology` reads it from the topology.
struct WantedLink {
    /// Which end dials it.
    owner: Owner,
    /// `Link.peer`: where the owner dials, and the non-owner punches.
    dial_addr: Option<SocketAddr>,
    /// `Link.lanPeer`, where both ends probe; only with a key.
    lan_peer: Option<SocketAddr>,
    /// `Link.zboltKey`, the pair key.
    zbolt_key: Option<PairKey>,
}

#[derive(Default)]
struct TableInner {
    /// Records by peer CN, each with the serial it was inserted under.
    records: HashMap<String, (u64, LinkRecord)>,
    /// The LAN path of every record whose link has a pair key (L5), by
    /// peer CN. Kept in step with `records`: written in the same locked
    /// section of `apply_topology` that rewrites the record's inputs, and
    /// removed when the link leaves the topology or loses its key.
    lan: HashMap<String, LanPath>,
    /// The next record serial. A timer carries its record's serial, so a
    /// timer armed for a record that was since removed and re-added is
    /// ignored.
    next_serial: u64,
}

impl ZodeLinkTable {
    /// A copy of the record for `peer_cn`, if there is one.
    pub fn record(&self, peer_cn: &str) -> Option<LinkRecord> {
        let inner = self.inner.lock().unwrap();
        inner.records.get(peer_cn).map(|(_, r)| r.clone())
    }

    /// A copy of every record with its peer CN, sorted by CN.
    pub fn records(&self) -> Vec<(String, LinkRecord)> {
        let inner = self.inner.lock().unwrap();
        let mut records: Vec<(String, LinkRecord)> = inner
            .records
            .iter()
            .map(|(cn, (_, record))| (cn.clone(), record.clone()))
            .collect();
        drop(inner);
        records.sort_by(|a, b| a.0.cmp(&b.0));
        records
    }

    /// Keep a Zode link refused now, from `substrate_addr`, whose peer
    /// presented `peer_cn`, with this Zode at `end`, for `reason`. Only the
    /// newest [REFUSALS_KEPT] are kept.
    pub fn record_refusal(
        &self,
        substrate_addr: SocketAddr,
        peer_cn: Option<String>,
        end: ZodeEnd,
        reason: String,
    ) {
        let mut refusals = self.refusals.lock().unwrap();
        if refusals.len() == REFUSALS_KEPT {
            refusals.pop_front();
        }
        refusals.push_back(RefusedLink {
            at: std::time::SystemTime::now(),
            substrate_addr,
            peer_cn,
            end,
            reason,
        });
    }

    /// A copy of the kept refused links, oldest first.
    pub fn refusals(&self) -> Vec<RefusedLink> {
        self.refusals.lock().unwrap().iter().cloned().collect()
    }

    /// Ask for a fresh link-state report: a reported state changed, or the
    /// VS-API session (re)connected. Bursts of requests coalesce into one
    /// send.
    pub fn request_report(&self) {
        self.report_pending
            .store(true, std::sync::atomic::Ordering::Release);
        self.report_wakeup.notify_one();
    }

    /// F6 (zl-zipline#251): register a Zode link loss, or a link moving to
    /// `failed`, and ask for a report that skips the coalescing window.
    /// Bumps the loss epoch, so visa requests made from now on wait for
    /// that report ([ZodeLinkTable::wait_for_loss_reports]).
    ///
    /// `Assembly::drop_peer` calls this first, before it revokes anything,
    /// and the record's `down` follows in the same call
    /// (`zode_links::link_dropped`). `drop_peer`, the reporter and the visa
    /// requests all run on the node's LocalSet, so no snapshot can be taken
    /// between the two.
    ///
    /// Returns the new loss epoch, which a record that moved to `down`
    /// keeps as its `lost`.
    pub fn register_loss(&self) -> u64 {
        let epoch = self
            .loss_epoch
            .fetch_add(1, std::sync::atomic::Ordering::AcqRel)
            + 1;
        self.report_urgent
            .store(true, std::sync::atomic::Ordering::Release);
        self.request_report();
        epoch
    }

    /// F6 (zl-zipline#251): wait until the reporter has sent a snapshot
    /// covering every loss registered so far, including any loss registered
    /// while waiting: the current loss epoch is read again each time the
    /// reported epoch moves, so a request never overtakes the report of a
    /// second loss that happened before it was released (core#110 review).
    /// Returns at once when none is pending. Each send is bounded by the
    /// VS-API RPC timeout, and fails at once with no VS-API session, so this
    /// never hangs on a live reporter.
    pub async fn wait_for_loss_reports(&self) {
        let mut reported = self.reported_epoch.subscribe();
        // The sender lives in this table, which outlives the borrow, so
        // wait_for cannot fail.
        let _ = reported
            .wait_for(|epoch| *epoch >= self.loss_epoch.load(std::sync::atomic::Ordering::Acquire))
            .await;
    }

    /// The VS-API session has ended: topology versions start afresh
    /// (vs.capnp `setTopology`), so the next session's first topology is
    /// applied whatever the last session's was.
    pub fn end_session(&self) {
        self.applied_version
            .store(0, std::sync::atomic::Ordering::Release);
    }

    /// Take `version` as the next topology to apply if it is above the last
    /// one applied in this VS-API session, and return whether it is.
    fn take_version(&self, version: u64) -> bool {
        self.applied_version
            .fetch_max(version, std::sync::atomic::Ordering::AcqRel)
            < version
    }

    /// Name the attempt of the link to `peer_cn`: the topology `version`
    /// that opened its owner window, or was applied while it was open.
    fn set_attempt(&self, peer_cn: &str, version: u64) {
        let mut inner = self.inner.lock().unwrap();
        if let Some((_, record)) = inner.records.get_mut(peer_cn) {
            record.attempt = version;
        }
    }

    /// Whether a report has been asked for and not yet sent.
    #[cfg(test)]
    pub fn report_pending(&self) -> bool {
        self.report_pending
            .load(std::sync::atomic::Ordering::Acquire)
    }

    /// This Zode's link-state snapshot for `reportLinkStates`, by peer CN:
    /// every link that has an outcome ("Reporting summary"). A link still
    /// in its first window, a non-owner's link that was never up, and an
    /// initial link that was never up have none and are not listed; a link
    /// removed from the topology has no record. `failed` is listed only
    /// while the owner's record is Failed ("Reporting contract").
    pub fn snapshot(&self) -> Vec<zpr::vsapi_types::LinkStateReport> {
        use crate::zode_link_record::Outcome;
        use zpr::vsapi_types::{LinkState, LinkStateReport};
        let inner = self.inner.lock().unwrap();
        let mut reports: Vec<LinkStateReport> = inner
            .records
            .iter()
            .filter_map(|(cn, (_, record))| {
                let state = match record.outcome? {
                    Outcome::Up => LinkState::Up,
                    Outcome::Down => LinkState::Down,
                    Outcome::Failed => LinkState::Failed,
                };
                Some(LinkStateReport {
                    peer_cn: cn.clone(),
                    state,
                    attempt: record.attempt,
                    lost: record.lost,
                })
            })
            .collect();
        reports.sort_by(|a, b| a.peer_cn.cmp(&b.peer_cn));
        reports
    }

    /// Insert `record` for `peer_cn`, replacing any older one.
    fn insert(&self, peer_cn: &str, record: LinkRecord) {
        let mut inner = self.inner.lock().unwrap();
        inner.next_serial += 1;
        let serial = inner.next_serial;
        inner.records.insert(peer_cn.to_owned(), (serial, record));
    }

    /// Test-only: put a topology record for `peer_cn` in `state`, served by
    /// connection `link_id`, without walking the lifecycle.
    #[cfg(test)]
    pub fn test_put(
        &self,
        peer_cn: &str,
        state: crate::zode_link_record::RecordState,
        link_id: Option<LinkId>,
    ) {
        let dial_addr = SocketAddr::from(([127, 0, 0, 9], 5000));
        let mut record = LinkRecord::new(
            Kind::Topology,
            Owner::Peer,
            Some(dial_addr),
            system_jitter,
            now(),
        );
        record.state = state;
        record.link_id = link_id;
        self.insert(peer_cn, record);
    }

    /// The pair key of the link to `peer_cn`, if it has one.
    fn lan_key(&self, peer_cn: &str) -> Option<PairKey> {
        let inner = self.inner.lock().unwrap();
        inner.lan.get(peer_cn).map(|lan| lan.key.clone())
    }

    /// Mark the LAN candidate `from` of the link to `peer_cn` verified
    /// (L4), for the owner window the record is in. Returns whether it was
    /// stored: only an owner whose record is in a window (`Dialing` with a
    /// link-up window) keeps one; a non-owner's verification changes
    /// nothing.
    pub fn set_verified(&self, peer_cn: &str, from: SocketAddr) -> bool {
        let mut inner = self.inner.lock().unwrap();
        let Some(window) = inner.records.get(peer_cn).and_then(|(_, r)| window_of(r)) else {
            return false;
        };
        let Some(lan) = inner.lan.get_mut(peer_cn) else {
            return false;
        };
        lan.verified = Some((from, window));
        true
    }

    /// A2: claim the triggered check for a probe from `src` that this Zode
    /// answered for the link to `peer_cn` ([triggered_check]). On success
    /// the window is marked triggered, and
    /// the pair key to run under and the LAN candidate to probe are
    /// returned.
    fn claim_triggered_check(
        &self,
        peer_cn: &str,
        src: SocketAddr,
    ) -> Option<(PairKey, SocketAddr)> {
        let mut guard = self.inner.lock().unwrap();
        let inner = &mut *guard;
        let (_, record) = inner.records.get_mut(peer_cn)?;
        let lan = inner.lan.get(peer_cn)?;
        if !triggered_check(record, lan, src) {
            return None;
        }
        record.lan_triggered = window_of(record);
        Some((lan.key.clone(), record.lan_peer?))
    }

    /// Whether `link_id` is the current connection of a record that is up:
    /// losing it is a link loss (F6). A dial attempt that never came up, or
    /// a connection a newer one replaced (rule 5), is not.
    pub fn is_up_on(&self, link_id: LinkId) -> bool {
        let inner = self.inner.lock().unwrap();
        inner.records.values().any(|(_, r)| {
            r.link_id == Some(link_id) && r.state == crate::zode_link_record::RecordState::Up
        })
    }

    /// The CN of the record that tracks the connection `link_id`
    /// ([LinkRecord::tracks]).
    fn peer_cn_of_link(&self, link_id: LinkId) -> Option<String> {
        let inner = self.inner.lock().unwrap();
        inner
            .records
            .iter()
            .find(|(_, (_, r))| r.tracks(link_id))
            .map(|(cn, _)| cn.clone())
    }

    /// Feed `event` to the record for `peer_cn`. `serial`, if given, must be
    /// the record's (a timer's check). Returns the record's actions, its
    /// serial and the address a dial goes to ([dial_target]); `None` if
    /// there is no such record.
    fn feed(
        &self,
        peer_cn: &str,
        serial: Option<u64>,
        event: Event,
    ) -> Option<(Vec<Action>, u64, Option<SocketAddr>)> {
        let mut guard = self.inner.lock().unwrap();
        let inner = &mut *guard;
        let (record_serial, record) = inner.records.get_mut(peer_cn)?;
        if serial.is_some_and(|s| s != *record_serial) {
            return None;
        }
        let before = record.outcome;
        let actions = record.handle(event, now());
        let (serial, dial_addr, changed) = (
            *record_serial,
            dial_target(record, inner.lan.get(peer_cn)),
            record.outcome != before,
        );
        let loss = changed
            && matches!(
                record.outcome,
                Some(
                    crate::zode_link_record::Outcome::Down
                        | crate::zode_link_record::Outcome::Failed
                )
            );
        if loss {
            // F6: `down` and `failed` go out at once, and visa requests
            // wait for them. A `down` keeps its loss epoch, under the lock
            // so no snapshot lists the `down` without it: a later snapshot
            // that replaces this one before it is sent (the link up again)
            // still tells the visa service the link went down.
            let epoch = self.register_loss();
            if record.outcome == Some(crate::zode_link_record::Outcome::Down) {
                record.lost = epoch;
            }
        } else if changed {
            self.request_report();
        }
        drop(guard);
        Some((actions, serial, dial_addr))
    }
}

/// The time the link records are kept in: the tokio clock, so tests with
/// paused time move it.
pub fn now() -> std::time::Instant {
    tokio::time::Instant::now().into_std()
}

/// Feed `event` to the record for `peer_cn` and perform what it asks, until
/// nothing is left. The table lock is never held while acting, because a
/// dial or close re-enters this module (a failed start drops a peer).
fn drive(asm: &Arc<Assembly>, peer_cn: &str, serial: Option<u64>, event: Event) {
    let mut pending = VecDeque::from([event]);
    let mut serial = serial;
    while let Some(event) = pending.pop_front() {
        let Some((actions, record_serial, dial_addr)) = asm.zode_links.feed(peer_cn, serial, event)
        else {
            return;
        };
        serial = Some(record_serial);
        for action in actions {
            match action {
                Action::Dial => {
                    // Only the owner dials, and apply_topology never gives
                    // an owner without an address a window; should one slip
                    // through, the dial fails rather than guess.
                    let dialed = match dial_addr {
                        Some(dial_addr) => dial(asm, peer_cn, dial_addr),
                        None => Err("no substrate address".to_owned()),
                    };
                    pending.push_back(match dialed {
                        Ok(link_id) => Event::Dialed(link_id),
                        Err(why) => {
                            warn!(target: LINK_STATE, "cannot dial Zode {peer_cn:?}: {why}");
                            Event::DialFailed(format!("cannot dial: {why}"))
                        }
                    });
                }
                Action::Close(link_id) => {
                    // An attempt already closing keeps its own reason, which
                    // then names the window's last attempt (zl-zipline#321).
                    if let Some(peer) = asm.peer_table.get(link_id) {
                        peer.link_state_machine
                            .set_close_reason_if_unset(WINDOW_ENDED);
                    }
                    close_link(asm, link_id, WINDOW_ENDED)
                }
                Action::Arm {
                    timer,
                    after,
                    clock,
                } => arm(asm, peer_cn, record_serial, timer, after, clock),
            }
        }
    }
}

/// Dial the peer `peer_cn` at `dial_addr` as the owner. Returns the new
/// connection, or why no attempt could start.
fn dial(asm: &Arc<Assembly>, peer_cn: &str, dial_addr: SocketAddr) -> Result<LinkId, String> {
    let interface_addr = crate::assembly::dial_interface(asm.config.get().self_addr, dial_addr)
        .map_err(|e| format!("no route to {dial_addr}: {e}"))?;
    // One connection per substrate address: an older connection there (one
    // still closing) must go first. The record retries.
    if let Some(other) = asm.peer_table.lookup_peer(&dial_addr, &interface_addr) {
        return Err(format!(
            "{} still holds {dial_addr}",
            asm.formatted_link_id(other.get())
        ));
    }
    let end = ZodeEnd::Dialer {
        peer_cn: peer_cn.to_owned(),
    };
    asm.start_zode_link(&dial_addr, &interface_addr, end)
        .map(|link_id| link_id.get())
        .map_err(|e| format!("start at {dial_addr} failed: {e}"))
}

/// Close the connection `link_id`, logging `why`.
pub(crate) fn close_link(asm: &Arc<Assembly>, link_id: LinkId, why: &str) {
    info!(target: LINK_STATE, "closing {}: {why}", asm.formatted_link_id(link_id));
    if let Err(e) = asm.process_link_state_event(link_id, LinkEvent::Close(TerminateReason::Reset))
    {
        debug!(target: LINK_STATE, "close of {} not needed: {e}", asm.formatted_link_id(link_id));
    }
}

/// Fire `timer` for the record `peer_cn` (serial `serial`) after `after`.
fn arm(
    asm: &Arc<Assembly>,
    peer_cn: &str,
    serial: u64,
    timer: Timer,
    after: std::time::Duration,
    clock: u64,
) {
    let asm = asm.clone();
    let peer_cn = peer_cn.to_owned();
    tokio::task::spawn_local(async move {
        tokio::time::sleep(after).await;
        drive(&asm, &peer_cn, Some(serial), Event::Timer { timer, clock });
    });
}

/// Start this Zode's initial link, if it has one (rule 11): create its
/// record and dial. Called once at startup; the record redials from then on.
pub fn start_initial_link(asm: &Arc<Assembly>) {
    let Some(link) = asm.config.get().initial_link.clone() else {
        return;
    };
    info!(target: LINK_STATE, "dialing initial link {:?} at {}", link.cn, link.addr);
    asm.zode_links.insert(
        &link.cn,
        LinkRecord::new(
            Kind::Initial,
            Owner::ThisZode,
            Some(link.addr),
            system_jitter,
            now(),
        ),
    );
    drive(asm, &link.cn, None, Event::Start(Owner::ThisZode));
}

/// Apply the topology `links` the visa service sent at `version`, unless
/// this VS-API session has already applied one at or above it: store it in
/// `asm.topology` and apply it ([apply_topology]). Returns whether it was
/// applied. A topology sent again (its acknowledgement was lost, say) is
/// acknowledged without being applied, so it opens no second link-up window
/// (org-zpr/zl-zipline#323, "lost ack gives two retries").
pub fn receive_topology(
    asm: &Arc<Assembly>,
    links: Vec<zpr::vsapi_types::Link>,
    version: u64,
) -> bool {
    if !asm.zode_links.take_version(version) {
        return false;
    }
    *asm.topology.write().unwrap() = links;
    apply_topology(asm, version);
    true
}

/// Apply the topology just stored in `asm.topology`, at `version` (rules 12
/// and 13):
///
/// - a link that left it is closed, its record forgotten, its punch and
///   probe runs stopped, and its pair key retired;
/// - every link in it is started: the owner dials a new, failed or down
///   link once more (rule 6), an up link is left alone, and the non-owner
///   waits, punching toward the owner while it does (P1-P4, docs/ZBOLT.md
///   "Punching");
/// - a link whose owner changed (`Link.reverseDial`) keeps its record, which
///   takes the new owner unless it is up ([Event::Start]);
/// - an owned link whose record is in a link-up window once started
///   reports `version` as its attempt: the window answers this topology
///   (a `failed` from an older window can then be told apart, rule 13a);
/// - a link with a pair key gets its answering window (re)opened, and a
///   probe run when a trigger says so (L1-L3, docs/ZBOLT.md "LAN
///   candidates", [probe_if_triggered]);
/// - a link this Zode owns that has no `peer` to dial (rule 13b) is not
///   dialed. It keeps its record, if it has one, since it is still in the
///   topology: an up link stays up, and any other waits, its last loss still
///   reported ([Event::Held]). With no record it is logged and skipped;
/// - a link whose owner cannot be decided (equal addresses) is logged and
///   skipped, and the rest is applied;
/// - the initial link's record is never touched: when the relay is also in
///   the topology, the initial-link rule wins.
///
/// Connections this Zode answered that the acceptance rules now refuse are
/// closed too ([close_refused_zode_links]).
fn apply_topology(asm: &Arc<Assembly>, version: u64) {
    let config = asm.config.get();
    let initial_cn = config.initial_link.as_ref().map(|link| link.cn.clone());
    let mut wanted: HashMap<String, WantedLink> = HashMap::new();
    for link in asm.topology.read().unwrap().iter() {
        if Some(&link.peer_cn) == initial_cn.as_ref() {
            continue;
        }
        match link_owner(&config, &link.peer_cn, link.zpr_addr, link.reverse_dial) {
            Ok(owner) => {
                let dial_addr = link
                    .peer
                    .as_ref()
                    .map(|peer| SocketAddr::new(peer.addr, peer.port));
                // Rule 13b: the visa service leaves `peer` unset when it does
                // not know the peer's address. The non-owner never dials, so
                // that is fine there; a link this Zode owns cannot be dialed.
                // One with a record keeps it: the visa service can hold an
                // address back until the peer has the link too, or, after a
                // restart, until both ends have reported it up.
                if owner == Owner::ThisZode
                    && dial_addr.is_none()
                    && asm.zode_links.record(&link.peer_cn).is_none()
                {
                    warn!(target: LINK_STATE, "skipping topology link {} to {:?}: this Zode owns it, but it has no peer address to dial", link.link_id, link.peer_cn);
                    continue;
                }
                let (lan_peer, zbolt_key) = lan_fields(&config, link);
                wanted.insert(
                    link.peer_cn.clone(),
                    WantedLink {
                        owner,
                        dial_addr,
                        lan_peer,
                        zbolt_key,
                    },
                );
            }
            Err(e) => {
                warn!(target: LINK_STATE, "skipping topology link {} to {:?}: {e}", link.link_id, link.peer_cn);
            }
        }
    }

    let mut closes = Vec::new();
    // The peer CNs whose records were forgotten (rule 12).
    let mut forgotten = Vec::new();
    // Whether a forgotten record was listed in the report: if so, the next
    // snapshot leaves it out (rule 12) and must be sent.
    let mut unlisted = false;
    // The peer CNs whose link is new, or whose LAN candidate, pair key or
    // owner changed: an L2 trigger for a probe run.
    let mut changed = HashSet::new();
    {
        let mut inner = asm.zode_links.inner.lock().unwrap();
        // Rule 12: forget topology links that left the topology.
        inner.records.retain(|cn, (_, record)| {
            let keep = record.kind == Kind::Initial || wanted.contains_key(cn);
            if !keep {
                info!(target: LINK_STATE, "Zode link to {cn:?} left the topology; forgetting it");
                forgotten.push(cn.clone());
                closes.extend(record.link_id);
                unlisted |= record.outcome.is_some();
            }
            keep
        });
        // A LAN path goes with its key: when the link leaves the topology
        // or loses its key.
        inner
            .lan
            .retain(|cn, _| wanted.get(cn).is_some_and(|link| link.zbolt_key.is_some()));
        for (cn, link) in &wanted {
            let (lan_peer_changed, owner_changed) = match inner.records.get_mut(cn) {
                Some((_, record)) => {
                    record.dial_addr = link.dial_addr;
                    let lan_peer_changed = record.lan_peer != link.lan_peer;
                    record.lan_peer = link.lan_peer;
                    (lan_peer_changed, record.owner != link.owner)
                }
                // A new record (inserted below) is a trigger of its own.
                None => (true, false),
            };
            // A new or different key starts a new LAN path: nothing is
            // verified under it yet. The triggered check is marked on the
            // record, so it stays with the owner window it was used in (A2:
            // once per window, whatever the key).
            let key_changed = link.zbolt_key.as_ref().is_some_and(|key| {
                inner
                    .lan
                    .get(cn)
                    .is_none_or(|lan| lan.key.key_id() != key.key_id())
            });
            if let (true, Some(key)) = (key_changed, &link.zbolt_key) {
                let lan = LanPath {
                    key: key.clone(),
                    verified: None,
                };
                inner.lan.insert(cn.clone(), lan);
            } else if lan_peer_changed {
                // L4: a verification holds only for the candidate it was
                // made for, so a new candidate starts unverified, even if
                // it is one that was verified before.
                if let Some(lan) = inner.lan.get_mut(cn) {
                    lan.verified = None;
                }
            }
            if lan_peer_changed || key_changed || owner_changed {
                changed.insert(cn.clone());
            }
        }
    }
    if unlisted {
        asm.zode_links.request_report();
    }
    for cn in &forgotten {
        // P4, L2: a forgotten link is no longer punched or probed.
        asm.puncher.cancel(cn);
        stop_probing(asm, cn);
        // L3: a peer that left the topology takes its pair key with it,
        // and a retired key never returns, so its window and replay cache
        // go (planner ruling, 2026-12-08).
        asm.probes.answering.retire(cn);
    }
    for link_id in closes {
        close_link(asm, link_id, "its peer left the topology");
    }
    for (cn, link) in wanted {
        if asm.zode_links.record(&cn).is_none() {
            let mut record = LinkRecord::new(
                Kind::Topology,
                link.owner,
                link.dial_addr,
                system_jitter,
                now(),
            );
            record.lan_peer = link.lan_peer;
            asm.zode_links.insert(&cn, record);
        }
        let window_before = asm.zode_links.record(&cn).as_ref().and_then(window_of);
        let held = link.owner == Owner::ThisZode && link.dial_addr.is_none();
        let event = if held {
            Event::Held
        } else {
            Event::Start(link.owner)
        };
        drive(asm, &cn, None, event);
        let window_after = asm.zode_links.record(&cn).as_ref().and_then(window_of);
        // L2: the owner's record opened a new link-up window (a rule 13
        // retry, or the first window).
        let new_window = window_after.is_some() && window_after != window_before;
        // The window, new or still open, now answers this topology: its
        // outcome names this version as its attempt.
        if window_after.is_some() {
            asm.zode_links.set_attempt(&cn, version);
        }
        punch_if_eligible(asm, &config, &cn);
        probe_if_triggered(asm, &config, &cn, new_window || changed.contains(&cn));
    }
    close_refused_zode_links(asm);

    // The joiner's egress before topology (zl-zipline#252): once the
    // topology names the relay, F1 alone decides.
    let relay_entry = initial_cn.as_ref().and_then(|cn| {
        asm.topology
            .read()
            .unwrap()
            .iter()
            .find(|link| &link.peer_cn == cn)
            .map(|link| link.zpr_addr)
    });
    if let (Some(cn), Some(zpr_addr)) = (&initial_cn, relay_entry) {
        crate::bootstrap_handoff::topology_names_relay(asm, cn, zpr_addr);
    }

    if let Some(cn) = initial_link_missing_from_topology(&config, &asm.topology.read().unwrap()) {
        warn!(target: LINK_STATE,
            "the topology has no entry for the initial link's CN {cn:?}: F1 cannot reach the relay through it; the policy must peer this Zode with its relay");
    }
}

/// P2 and P4 (docs/ZBOLT.md "Punching"): (re)start the punch run for the
/// link to `peer_cn` if this Zode should punch it ([punch_target]), and stop
/// it otherwise. Every `setTopology` that keeps an eligible link restarts its
/// run, and a link no longer eligible (for example one that lost its `peer`
/// address) stops being punched.
fn punch_if_eligible(asm: &Arc<Assembly>, config: &Config, peer_cn: &str) {
    match asm
        .zode_links
        .record(peer_cn)
        .and_then(|record| punch_target(config, &record))
    {
        Some(dst) => asm.puncher.open_path(peer_cn, dst),
        None => asm.puncher.cancel(peer_cn),
    }
}

/// The LAN fields of the topology link `link` this Zode uses (L1): the pair
/// key, and the peer's LAN candidate only with a key. A relay uses neither
/// (it never gets them). A LAN candidate outside the private ranges is
/// refused and logged, as defence in depth: the decoder and the visa
/// service already refuse one (H4). The key is never logged.
fn lan_fields(
    config: &Config,
    link: &zpr::vsapi_types::Link,
) -> (Option<SocketAddr>, Option<PairKey>) {
    if config.relay {
        return (None, None);
    }
    let Some(key) = link.zbolt_key.as_ref() else {
        return (None, None);
    };
    let lan_peer = link
        .lan_peer
        .as_ref()
        .map(|lan| SocketAddr::new(lan.addr, lan.port))
        .filter(|lan| {
            let private = zpr::addrs::is_lan_candidate(lan);
            if !private {
                warn!(target: LINK_STATE, "ignoring LAN candidate {lan} of {:?}: not a private address", link.peer_cn);
            }
            private
        });
    (lan_peer, Some(PairKey::from_bytes(key.as_bytes())))
}

/// L1-L3 (docs/ZBOLT.md "LAN candidates"): answer and probe for the link to
/// `peer_cn`, after `apply_topology` started it. `triggered` says an L2
/// trigger fired: the link is new, its LAN candidate, pair key or owner
/// changed, or the owner's record opened a new window.
///
/// - With no pair key, or with the link up, its answering window closes
///   (keeping its replay cache: the key may come back) and its probe run
///   stops.
/// - Otherwise its answering window (re)opens on every call (L3, A1):
///   this end answers the peer's probes, also with no LAN candidate of its
///   own to probe, and also for a non-owner whose record is down, which
///   is what answers the owner's rule 13a retry. Opening sends nothing;
///   replies stay metered (H1) and are sent once per nonce (H3).
/// - Only when `triggered`, a probe run starts toward the peer's LAN
///   candidate ([probe_target]), replacing any earlier one. With no target
///   the run stops, `triggered` or not. Not every `setTopology` restarts a run: every peer's
///   session start re-pushes topology, which would spend the
///   per-destination budget on a busy site.
fn probe_if_triggered(asm: &Arc<Assembly>, config: &Config, peer_cn: &str, triggered: bool) {
    let record = asm.zode_links.record(peer_cn);
    let key = asm.zode_links.lan_key(peer_cn);
    let (Some(record), Some(key)) = (record, key) else {
        asm.probes.answering.close(peer_cn);
        stop_probing(asm, peer_cn);
        return;
    };
    if record.state == RecordState::Up {
        asm.probes.answering.close(peer_cn);
        stop_probing(asm, peer_cn);
        return;
    }
    asm.probes.answering.open(peer_cn, key.clone());
    match probe_target(config, &record) {
        Some(dst) if triggered => start_probing(asm, peer_cn, key, dst),
        Some(_) => {}
        None => stop_probing(asm, peer_cn),
    }
}

/// Start a probe run toward `dst` under `key` for the link to `peer_cn`
/// (L2), replacing any earlier run and its task: the earlier run's nonces
/// stop verifying. Must be called on the node's `LocalSet`.
fn start_probing(asm: &Arc<Assembly>, peer_cn: &str, key: PairKey, dst: SocketAddr) {
    let run = asm.probes.runs.start(peer_cn, key, dst);
    spawn_probe_task(asm, peer_cn, run, dst);
}

/// Run `run` toward `dst` for the link to `peer_cn` in its own task
/// ([probe_task]), replacing the CN's earlier task. Must be called on the
/// node's `LocalSet`.
fn spawn_probe_task(asm: &Arc<Assembly>, peer_cn: &str, run: ProbeRun, dst: SocketAddr) {
    let task = probe_task(asm.clone(), peer_cn.to_owned(), run, dst);
    asm.zode_links.probe_tasks.start(peer_cn, task);
}

/// Stop the probe run for the link to `peer_cn`, if there is one (L2): its
/// task is aborted, which drops its run.
fn stop_probing(asm: &Arc<Assembly>, peer_cn: &str) {
    asm.zode_links.probe_tasks.cancel(peer_cn);
}

/// One probe run toward `dst` for the link to `peer_cn` (L2, L4): a probe at
/// once, then one every [PROBE_INTERVAL], [PROBES_PER_RUN] in all; then it
/// waits up to [LAN_PROBE_GRACE] for a reply and ends. A reply that
/// verifies (checked by [crate::zbolt::receive]: tag, one of this run's
/// nonces, from exactly `dst`) ends it at once, through
/// [lan_path_verified]. A run replaced by a newer one ends too.
///
/// Ending drops `run`, so a later reply no longer verifies. The task holds
/// the `Assembly` for those two seconds or so only. It meters and counts
/// nothing: the fastpath's egress guard does (H1).
async fn probe_task(asm: Arc<Assembly>, peer_cn: String, mut run: ProbeRun, dst: SocketAddr) {
    let self_addr = asm.config.get().self_addr;
    let mut ticks = tokio::time::interval(PROBE_INTERVAL);
    // A late tick (a busy runtime) is not made up with a burst of probes.
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut sent = 0;
    // When the run stops waiting for a reply: set with its last probe.
    let mut gives_up = tokio::time::Instant::now();
    loop {
        tokio::select! {
            verified = run.verified() => {
                if verified {
                    lan_path_verified(&asm, &peer_cn, dst);
                }
                return;
            }
            _ = ticks.tick(), if sent < PROBES_PER_RUN => {
                sent += 1;
                // `None` once the run is replaced or verified: the other
                // branch then ends the task.
                if let Some(probe) = run.next_probe() {
                    crate::zbolt::send(&asm.mgmt_substrate_egress, self_addr, dst, probe);
                }
                if sent == PROBES_PER_RUN {
                    gives_up = tokio::time::Instant::now() + LAN_PROBE_GRACE;
                }
            }
            _ = tokio::time::sleep_until(gives_up), if sent == PROBES_PER_RUN => return,
        }
    }
}

/// A2: this Zode answered an authenticated probe for the link to `peer_cn`
/// from `src` ([crate::zbolt::IncomingProbe]). If the triggered check holds
/// ([triggered_check]), the owner starts one more probe run toward its LAN
/// candidate (which `src` is), replacing any run in progress that no reply
/// has verified, at most once per window and metered like every probe
/// (H1). An
/// authenticated packet starts only probes, never a dial: a verification
/// dials at once if the first dial is still held, and otherwise picks the
/// next rule 6 redial's target (L5).
pub fn probe_received(asm: &Arc<Assembly>, peer_cn: &str, src: SocketAddr) {
    let Some((key, lan_peer)) = asm.zode_links.claim_triggered_check(peer_cn, src) else {
        debug!(target: LINK_STATE, "probe from {src} for Zode {peer_cn:?}: no triggered check");
        return;
    };
    // A run in progress is replaced, unless the fastpath has already
    // verified a reply to it that its task has yet to publish.
    match asm
        .probes
        .runs
        .start_unless_verified(peer_cn, key, lan_peer)
    {
        Some(run) => {
            info!(target: LINK_STATE, "probe from {src} for Zode {peer_cn:?}: probing its LAN candidate once more");
            spawn_probe_task(asm, peer_cn, run, lan_peer);
        }
        None => {
            debug!(target: LINK_STATE, "probe from {src} for Zode {peer_cn:?}: the run in progress has verified");
        }
    }
}

/// A2: hand every probe this Zode answers ([crate::zbolt::Probes::incoming])
/// to [probe_received], for the life of the node. Runs on the node's
/// `LocalSet`, where probe runs start.
pub async fn run_incoming_probes(
    asm: Arc<Assembly>,
    mut incoming: tokio::sync::mpsc::Receiver<crate::zbolt::IncomingProbe>,
) {
    while let Some(probe) = incoming.recv().await {
        probe_received(&asm, &probe.peer_cn, probe.src);
    }
}

/// A probe reply verified `dst` as the LAN candidate of the link to
/// `peer_cn` (L4; [crate::zbolt::receive] has checked the nonce, tag and
/// source, and counted it). An owner in its window keeps it for that
/// window, and its held first dial goes at once (L5); on a non-owner it
/// changes nothing.
fn lan_path_verified(asm: &Arc<Assembly>, peer_cn: &str, dst: SocketAddr) {
    info!(target: LINK_STATE, "LAN candidate {dst} of Zode {peer_cn:?} verified");
    if asm.zode_links.set_verified(peer_cn, dst) {
        drive(asm, peer_cn, None, Event::PathVerified);
    }
}

/// The CN of this Zode's initial link if `topology` has no entry for it,
/// else `None` (also when there is no initial link). F1 (zl-zipline#251)
/// finds the relay as an egress only through its topology entry, so a
/// missing one means nothing can be forwarded to the relay. That is a
/// policy error, which `apply_topology` only logs: there is no fallback.
fn initial_link_missing_from_topology<'c>(
    config: &'c Config,
    topology: &[zpr::vsapi_types::Link],
) -> Option<&'c str> {
    let cn = config.initial_link.as_ref()?.cn.as_str();
    (!topology.iter().any(|link| link.peer_cn == cn)).then_some(cn)
}

/// How long the reporter waits after the first report request before it
/// sends, so a burst of link changes goes out as one snapshot.
pub const REPORT_COALESCE: std::time::Duration = std::time::Duration::from_millis(100);

/// The first pause before a report whose send failed is sent again; each
/// further failure doubles it, up to [REPORT_RETRY_MAX].
pub const REPORT_RETRY_MIN: std::time::Duration = std::time::Duration::from_millis(500);

/// The longest pause between two sends of an unacknowledged report.
pub const REPORT_RETRY_MAX: std::time::Duration = std::time::Duration::from_secs(8);

/// What became of one send of a link-state report.
#[derive(Debug, PartialEq, Eq)]
enum SendResult {
    /// The visa service acknowledged it: the report is committed.
    Acked,
    /// The VS-API session is over (none, or the visa service asks for
    /// re-authentication): the next session sends a fresh snapshot.
    SessionOver,
    /// It may not have arrived (a timeout, a lost connection): send it, or a
    /// newer one, again.
    Retry,
    /// The visa service refused it; sending it again would be refused too.
    Refused,
}

/// Sort the result of one `reportLinkStates` send.
fn send_result(result: &Result<(), VSApiError>) -> SendResult {
    use zpr::vsapi_types::ErrorCode;
    match result {
        Ok(()) => SendResult::Acked,
        // No VS-API session (a joiner before its hand-off, or any Zode
        // between sessions): VSConn refuses the call locally, so nothing
        // goes on the wire.
        Err(VSApiError::ConnClosed | VSApiError::CommandFailed(_)) => SendResult::SessionOver,
        Err(VSApiError::CodedError(e)) if e.code == ErrorCode::AuthRequired => {
            SendResult::SessionOver
        }
        // The visa service could not record it: the report is not committed,
        // so it is sent again and the loss barrier stays closed (F6).
        Err(VSApiError::CodedError(e))
            if matches!(
                e.code,
                ErrorCode::Internal | ErrorCode::TemporarilyUnavailable
            ) =>
        {
            SendResult::Retry
        }
        Err(VSApiError::CodedError(_)) => SendResult::Refused,
        Err(_) => SendResult::Retry,
    }
}

/// Send this Zode's link-state snapshot whenever one is asked for
/// ([ZodeLinkTable::request_report]), with `send` (in production,
/// `VSConnHandle::report_link_states`), until the visa service acknowledges
/// it. Requests within [REPORT_COALESCE] of each other coalesce into one
/// snapshot, except that an urgent request ([ZodeLinkTable::register_loss]:
/// a `down` or `failed`) is snapshotted at once (F6, zl-zipline#251). Runs
/// for the life of the node.
///
/// Each snapshot carries the next sequence number, which `send` puts on the
/// wire: the visa service applies a snapshot only if its number is above the
/// last one it applied in the session, and acknowledges it either way, so an
/// older snapshot that arrives late never replaces a newer one.
///
/// One loop: wait for a request, coalesce, then take a snapshot and send
/// it. The snapshot is taken at each send, so it lists the links as they
/// are when it goes out, in whatever VS-API session carries it. Changes
/// made while a send is in flight (up to the RPC timeout) share the next
/// snapshot. Nothing is lost by that: a snapshot lists every link, names
/// the attempt of each `failed` and, by its `lost`, the last loss of each
/// link, so any snapshot may replace any older one (docs/ZODE_LINKS.md,
/// "Reporting contract").
///
/// A report is never sent once and forgotten (docs/VS_CONTROL_JOURNAL.md,
/// "Messages from nodes"; org-zpr/zl-zipline#323, "report not retried"). A
/// send that times out or loses its connection is sent again after a pause
/// that grows from [REPORT_RETRY_MIN] to [REPORT_RETRY_MAX], as a fresh
/// snapshot under a new sequence number.
/// A send the visa service answers `internal` or `temporarilyUnavailable`
/// (it could not record it) is sent again the same way.
/// It ends when the visa service acknowledges it, when the VS-API session is
/// over (no session, or `authRequired`: the next session asks for a fresh
/// snapshot), or when the visa service refuses it (the next change sends a
/// fresh one).
///
/// Each snapshot carries the loss epoch read just before it was taken. Once
/// sending ends, the reporter publishes the epoch of the last snapshot sent,
/// which releases the visa requests waiting in
/// [ZodeLinkTable::wait_for_loss_reports] (F6): the
/// loss barrier opens on the acknowledgement, when the session is over, or on
/// a refusal, which waiting would never turn into an acknowledgement
/// (docs/ZODE_LINKS.md, "The F6 barrier releases when ...").
pub async fn run_link_state_reporter<F, Fut>(asm: Arc<Assembly>, send: F)
where
    F: Fn(Vec<zpr::vsapi_types::LinkStateReport>, u64) -> Fut,
    Fut: std::future::Future<Output = Result<(), VSApiError>>,
{
    use std::sync::atomic::Ordering;

    let links = &asm.zode_links;
    loop {
        links.report_wakeup.notified().await;
        // Coalesce for REPORT_COALESCE, unless a request is urgent: then
        // snapshot at once, even if the window already started.
        let deadline = tokio::time::Instant::now() + REPORT_COALESCE;
        while !links.report_urgent.load(Ordering::Acquire) {
            if tokio::time::timeout_at(deadline, links.report_wakeup.notified())
                .await
                .is_err()
            {
                break;
            }
        }
        // A wake-up whose request an earlier send already covered.
        if !links.report_pending.load(Ordering::Acquire) {
            continue;
        }

        let mut pause = REPORT_RETRY_MIN;
        let sent_epoch = loop {
            // The snapshot is taken here, for this send alone, so it covers
            // every request made so far. No await separates these lines, so
            // no link changes between them. The epoch is read before the
            // snapshot, so the snapshot reflects every loss up to it.
            links.report_urgent.store(false, Ordering::Release);
            links.report_pending.store(false, Ordering::Release);
            let epoch = links.loss_epoch.load(Ordering::Acquire);
            let seq = links.report_seq.fetch_add(1, Ordering::AcqRel) + 1;
            let snapshot = links.snapshot();
            let summary: Vec<String> = snapshot
                .iter()
                .map(|r| format!("{}={:?}", r.peer_cn, r.state))
                .collect();
            let result = send(snapshot, seq).await;
            match send_result(&result) {
                // The netns tests match this line
                // (integration-test/lib/zode_funcs.sh).
                SendResult::Acked => {
                    info!(target: LINK_STATE, "reported Zode link states to the visa service: [{}] (seq {seq})", summary.join(", "));
                    break epoch;
                }
                SendResult::SessionOver => {
                    debug!(target: LINK_STATE, "link-state report seq {seq} not sent, the VS-API session is over: {result:?}");
                    break epoch;
                }
                SendResult::Refused => {
                    warn!(target: LINK_STATE, "link-state report seq {seq} refused: {result:?}; the next change sends a fresh one");
                    break epoch;
                }
                SendResult::Retry => {
                    warn!(target: LINK_STATE, "link-state report seq {seq} failed: {result:?}; sending again in {pause:?}");
                    tokio::time::sleep(pause).await;
                    pause = (pause * 2).min(REPORT_RETRY_MAX);
                }
            }
        };
        // F6: sending has ended, so visa requests waiting on this epoch
        // may go.
        links
            .reported_epoch
            .send_modify(|reported| *reported = (*reported).max(sent_epoch));
    }
}

/// The Zode connection `link_id` went Active with its peer's CN verified
/// (rules 7 and 8).
pub fn link_up(asm: &Arc<Assembly>, link_id: LinkId) {
    let Some(peer_cn) = asm
        .peer_table
        .get(link_id)
        .and_then(|p| p.verified_peer_cn())
    else {
        return;
    };
    drive(asm, &peer_cn, None, Event::Up(link_id));
    // P4 (docs/ZBOLT.md "Punching"): an up link needs no more punching,
    // and (L2, L3) no more probing or answering. Its window closes but
    // keeps its replay cache: the same key may come back after a loss.
    asm.puncher.cancel(&peer_cn);
    stop_probing(asm, &peer_cn);
    asm.probes.answering.close(&peer_cn);
    // J2: a relay asks for the joiner's bootstrap visas, after Hello.
    crate::bootstrap_handoff::start_relay_hand_off(asm, link_id, &peer_cn);
}

/// The Zode connection `link_id` closed at the stage `reason` names and its
/// peer entry was dropped (rules 9-11). Its record, if it still tracks it,
/// goes down, fails or redials, and keeps `reason` as its last failure.
pub fn link_dropped(asm: &Arc<Assembly>, link_id: LinkId, reason: String) {
    if let Some(peer_cn) = asm.zode_links.peer_cn_of_link(link_id) {
        drive(asm, &peer_cn, None, Event::Closed(link_id, reason));
    }
}

/// Close every Zode connection this Zode answered that the acceptance rules
/// would now refuse (rule 3), for example because its peer left the
/// topology. An Active one whose peer is merely no longer the owner stays:
/// who dials takes effect at the next attempt, and an up link outlives the
/// change. Connections this Zode dialed are closed through their records.
pub fn close_refused_zode_links(asm: &Arc<Assembly>) {
    let mut to_close = Vec::new();
    asm.peer_table.for_each(|(link_id, peer)| {
        let fsm = &peer.link_state_machine;
        let state = fsm.get_state();
        let keyed = fsm.get_link_type() == LinkType::NodeToNode
            && matches!(
                state,
                crate::link_state::LinkState::Helloing | crate::link_state::LinkState::Active
            );
        if !keyed || fsm.zode_end() != Some(&ZodeEnd::Answerer) {
            return;
        }
        let refused =
            match check_keyed_peer(asm, &ZodeEnd::Answerer, peer.verified_peer_cn().as_deref()) {
                Ok(()) => false,
                Err(Refusal::PeerIsNotOwner) => state != crate::link_state::LinkState::Active,
                Err(_) => true,
            };
        if refused {
            to_close.push(link_id.get());
        }
    });
    for link_id in to_close {
        close_link(asm, link_id, "the acceptance rules now refuse its peer");
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::assembly::test::{TestAssemblyBuilder, create_assembly};
    use crate::config::InitialLink;
    use crate::peer_table::test::topology_link_at;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    /// A report the visa service could not record (`internal`, or
    /// `temporarilyUnavailable`) is sent again, holding the loss barrier;
    /// one it refuses for what it says (`paramError`) is not.
    #[test]
    fn a_report_the_visa_service_could_not_record_is_sent_again() {
        use zpr::vsapi_types::{ApiResponseError, ErrorCode};
        let coded = |code| {
            Err(VSApiError::CodedError(ApiResponseError::new_code_msg(
                code, "x",
            )))
        };
        assert!(matches!(
            send_result(&coded(ErrorCode::Internal)),
            SendResult::Retry
        ));
        assert!(matches!(
            send_result(&coded(ErrorCode::TemporarilyUnavailable)),
            SendResult::Retry
        ));
        assert!(matches!(
            send_result(&coded(ErrorCode::ParamError)),
            SendResult::Refused
        ));
        assert!(matches!(
            send_result(&coded(ErrorCode::AuthRequired)),
            SendResult::SessionOver
        ));
    }

    /// The lower address owns: IPv6 against IPv6, IPv4 against IPv4, and
    /// IPv4 (as IPv4-mapped IPv6, `::ffff:a.b.c.d`) against IPv6. Equal
    /// addresses decide nothing.
    #[test]
    fn test_owner_of() {
        assert_eq!(
            owner_of(ip("fd5a::1"), ip("fd5a::2"), false),
            Ok(Owner::ThisZode)
        );
        assert_eq!(
            owner_of(ip("fd5a::2"), ip("fd5a::1"), false),
            Ok(Owner::Peer)
        );
        assert_eq!(
            owner_of(ip("10.0.0.1"), ip("10.0.0.2"), false),
            Ok(Owner::ThisZode)
        );
        assert_eq!(
            owner_of(ip("10.0.0.2"), ip("10.0.0.1"), false),
            Ok(Owner::Peer)
        );
        // ::ffff:10.0.0.1 is below fd5a::1 and above ::1.
        assert_eq!(
            owner_of(ip("10.0.0.1"), ip("fd5a::1"), false),
            Ok(Owner::ThisZode)
        );
        assert_eq!(owner_of(ip("10.0.0.1"), ip("::1"), false), Ok(Owner::Peer));
        assert_eq!(
            owner_of(ip("10.0.0.1"), ip("::ffff:10.0.0.1"), false),
            Err(OwnerError::EqualAddresses(ip("10.0.0.1")))
        );
        assert_eq!(
            owner_of(ip("fd5a::1"), ip("fd5a::1"), false),
            Err(OwnerError::EqualAddresses(ip("fd5a::1")))
        );
    }

    /// A Zode config with ZPR address `self_addr`.
    fn zode_config(self_addr: &str) -> Config {
        Config {
            zpr_addr: vec![ip(self_addr)],
            ..Config::default()
        }
    }

    /// F1 (zl-zipline#251): an endpoint whose topology lacks its initial
    /// link's CN cannot reach its relay, so `apply_topology` warns. The check
    /// names the missing CN; with the CN present, or with no initial link,
    /// there is nothing to warn about.
    #[test]
    fn test_initial_link_missing_from_topology() {
        let mut config = zode_config("fd5a::5");
        let relay_entry = [topology_link_at("relay", ip("fd5a::1"))];
        let other_entry = [topology_link_at("b", ip("fd5a::9"))];
        assert_eq!(
            initial_link_missing_from_topology(&config, &other_entry),
            None
        );

        config.initial_link = Some(InitialLink::parse_cli("relay@10.0.0.9:5000").unwrap());
        assert_eq!(
            initial_link_missing_from_topology(&config, &other_entry),
            Some("relay")
        );
        assert_eq!(
            initial_link_missing_from_topology(&config, &[]),
            Some("relay")
        );
        assert_eq!(
            initial_link_missing_from_topology(&config, &relay_entry),
            None
        );
    }

    /// The ownership matrix: the initial link wins over address order, a
    /// relay owns nothing, and otherwise the lower address owns, or the higher
    /// one with `reverse_dial`, which the first two rules ignore.
    #[test]
    fn test_link_owner() {
        let config = zode_config("fd5a::5");
        assert_eq!(
            link_owner(&config, "b", ip("fd5a::9"), false),
            Ok(Owner::ThisZode)
        );
        assert_eq!(
            link_owner(&config, "b", ip("fd5a::1"), false),
            Ok(Owner::Peer)
        );
        assert_eq!(
            link_owner(&config, "b", ip("fd5a::5"), false),
            Err(OwnerError::EqualAddresses(ip("fd5a::5")))
        );

        assert_eq!(
            link_owner(&config, "b", ip("fd5a::9"), true),
            Ok(Owner::Peer)
        );
        assert_eq!(
            link_owner(&config, "b", ip("fd5a::1"), true),
            Ok(Owner::ThisZode)
        );

        // The initial link's relay sits at a lower address, and is in the
        // topology too: this Zode still owns the link to it.
        let mut config = zode_config("fd5a::5");
        config.initial_link = Some(InitialLink::parse_cli("relay@10.0.0.9:5000").unwrap());
        assert_eq!(
            link_owner(&config, "relay", ip("fd5a::1"), false),
            Ok(Owner::ThisZode)
        );
        assert_eq!(
            link_owner(&config, "b", ip("fd5a::1"), false),
            Ok(Owner::Peer)
        );

        for reverse_dial in [false, true] {
            assert_eq!(
                link_owner(&config, "relay", ip("fd5a::9"), reverse_dial),
                Ok(Owner::ThisZode)
            );
        }

        // A relay owns nothing, whatever the address order.
        let mut config = zode_config("fd5a::1");
        config.relay = true;
        assert_eq!(
            link_owner(&config, "b", ip("fd5a::9"), false),
            Ok(Owner::Peer)
        );
        assert_eq!(
            link_owner(&config, "b", ip("fd5a::1"), true),
            Ok(Owner::Peer)
        );

        assert_eq!(
            link_owner(&Config::default(), "b", ip("fd5a::9"), false),
            Err(OwnerError::NoSelfAddress)
        );
    }

    /// P1 (docs/ZBOLT.md, zl-zipline#331): a link is punched only when it
    /// is a topology link the peer owns, with a `peer` address, on a Zode
    /// that is not a relay, and is not up. Its target is that address.
    #[test]
    fn test_punch_target() {
        let dst: SocketAddr = "192.0.2.7:5000".parse().unwrap();
        let endpoint = zode_config("fd5a::10");
        let mut relay = zode_config("fd5a::10");
        relay.relay = true;
        let record = |kind, owner, dial_addr, state| {
            let mut record = LinkRecord::new(
                kind,
                owner,
                dial_addr,
                system_jitter,
                std::time::Instant::now(),
            );
            record.state = state;
            record
        };

        // Eligible: waiting for the owner, or down again after it was up.
        for state in [RecordState::Idle, RecordState::Down] {
            let eligible = record(Kind::Topology, Owner::Peer, Some(dst), state);
            assert_eq!(punch_target(&endpoint, &eligible), Some(dst), "{state:?}");
        }

        let not_eligible = [
            (
                "an owned link",
                record(
                    Kind::Topology,
                    Owner::ThisZode,
                    Some(dst),
                    RecordState::Idle,
                ),
            ),
            (
                "the initial link",
                record(Kind::Initial, Owner::Peer, Some(dst), RecordState::Idle),
            ),
            (
                "an up link",
                record(Kind::Topology, Owner::Peer, Some(dst), RecordState::Up),
            ),
            (
                "no peer address",
                record(Kind::Topology, Owner::Peer, None, RecordState::Idle),
            ),
        ];
        for (what, record) in &not_eligible {
            assert_eq!(punch_target(&endpoint, record), None, "{what}");
        }

        // A relay punches nothing, although every link of a relay is owned
        // by its peer.
        let relay_link = record(Kind::Topology, Owner::Peer, Some(dst), RecordState::Idle);
        assert_eq!(punch_target(&relay, &relay_link), None);
    }

    /// L1 (docs/ZBOLT.md "LAN candidates"): a link is probed when it is a
    /// topology link with a LAN candidate, on a Zode that is not a relay,
    /// and is not up, whoever owns it. Its target is the LAN candidate.
    #[test]
    fn test_probe_target() {
        let dst: SocketAddr = "192.0.2.7:5000".parse().unwrap();
        let lan_peer: SocketAddr = "10.1.0.7:5000".parse().unwrap();
        let endpoint = zode_config("fd5a::10");
        let mut relay = zode_config("fd5a::10");
        relay.relay = true;
        let record = |kind, owner, lan_peer, state| {
            let mut record = LinkRecord::new(
                kind,
                owner,
                Some(dst),
                system_jitter,
                std::time::Instant::now(),
            );
            record.lan_peer = lan_peer;
            record.state = state;
            record
        };

        let dialing = RecordState::Dialing {
            window_ends: Some(std::time::Instant::now()),
        };
        for owner in [Owner::ThisZode, Owner::Peer] {
            for state in [
                RecordState::Idle,
                dialing,
                RecordState::Failed,
                RecordState::Down,
            ] {
                let eligible = record(Kind::Topology, owner, Some(lan_peer), state);
                assert_eq!(
                    probe_target(&endpoint, &eligible),
                    Some(lan_peer),
                    "{owner:?} {state:?}"
                );
            }
        }

        let not_eligible = [
            (
                "an up link",
                record(Kind::Topology, Owner::Peer, Some(lan_peer), RecordState::Up),
            ),
            (
                "the initial link",
                record(
                    Kind::Initial,
                    Owner::ThisZode,
                    Some(lan_peer),
                    RecordState::Idle,
                ),
            ),
            (
                "no LAN candidate",
                record(Kind::Topology, Owner::Peer, None, RecordState::Idle),
            ),
        ];
        for (what, record) in &not_eligible {
            assert_eq!(probe_target(&endpoint, record), None, "{what}");
        }
        let relay_link = record(
            Kind::Topology,
            Owner::Peer,
            Some(lan_peer),
            RecordState::Idle,
        );
        assert_eq!(probe_target(&relay, &relay_link), None, "a relay");
    }

    /// L5: the owner dials the LAN candidate verified in its current
    /// window, and `Link.peer` in every other case.
    #[test]
    fn test_dial_target() {
        let link_peer: SocketAddr = "192.0.2.7:5000".parse().unwrap();
        let lan_peer: SocketAddr = "10.1.0.7:5000".parse().unwrap();
        let window = std::time::Instant::now();
        let mut record = LinkRecord::new(
            Kind::Topology,
            Owner::ThisZode,
            Some(link_peer),
            system_jitter,
            window,
        );
        record.lan_peer = Some(lan_peer);
        record.state = RecordState::Dialing {
            window_ends: Some(window),
        };
        let path = |verified| LanPath {
            key: crate::zbolt::probe::PairKey::from_bytes(&[1; 32]),
            verified,
        };

        assert_eq!(dial_target(&record, None), Some(link_peer), "no LAN path");
        assert_eq!(
            dial_target(&record, Some(&path(None))),
            Some(link_peer),
            "nothing verified"
        );
        let this_window = path(Some((lan_peer, window)));
        assert_eq!(
            dial_target(&record, Some(&this_window)),
            Some(lan_peer),
            "verified in the current window"
        );
        let earlier = path(Some((lan_peer, window - Duration::from_secs(20))));
        assert_eq!(
            dial_target(&record, Some(&earlier)),
            Some(link_peer),
            "verified in an earlier window"
        );
        let mut moved = record.clone();
        moved.lan_peer = Some("10.1.0.8:5000".parse().unwrap());
        assert_eq!(
            dial_target(&moved, Some(&this_window)),
            Some(link_peer),
            "verified for a LAN candidate the link no longer has"
        );
        moved.lan_peer = None;
        assert_eq!(
            dial_target(&moved, Some(&this_window)),
            Some(link_peer),
            "verified, then the LAN candidate went away"
        );
        record.state = RecordState::Failed;
        assert_eq!(
            dial_target(&record, Some(&this_window)),
            Some(link_peer),
            "not dialing"
        );
    }

    /// A2 (L3a): the owner starts one more run when, in its window, with
    /// nothing verified there, it answers an authenticated probe from
    /// exactly its LAN candidate; once per window. A run in progress does
    /// not matter (planner ruling, 2026-12-09): the owner's run in its reply wait is the
    /// first case below, and
    /// [test_a_peer_probe_during_the_owner_s_reply_wait_triggers_a_run]
    /// drives it end to end.
    #[test]
    fn test_triggered_check() {
        let lan_peer: SocketAddr = "10.1.0.7:5000".parse().unwrap();
        let window = std::time::Instant::now();
        let earlier = window - Duration::from_secs(20);
        let dialing = RecordState::Dialing {
            window_ends: Some(window),
        };
        let record = |owner, state| {
            let mut record = LinkRecord::new(
                Kind::Topology,
                owner,
                Some("192.0.2.7:5000".parse().unwrap()),
                system_jitter,
                window,
            );
            record.lan_peer = Some(lan_peer);
            record.state = state;
            record
        };
        let path = |verified| LanPath {
            key: crate::zbolt::probe::PairKey::from_bytes(&[1; 32]),
            verified,
        };
        let owner = record(Owner::ThisZode, dialing);
        let fresh = path(None);

        assert!(triggered_check(&owner, &fresh, lan_peer));
        assert!(
            triggered_check(&owner, &path(Some((lan_peer, earlier))), lan_peer),
            "verified and triggered only in an earlier window"
        );
        let other: SocketAddr = "10.1.0.9:5000".parse().unwrap();
        assert!(
            triggered_check(&owner, &path(Some((other, window))), lan_peer),
            "verified only a LAN candidate the link no longer has"
        );

        let refused = [
            (
                "a non-owner",
                record(Owner::Peer, dialing),
                &fresh,
                lan_peer,
            ),
            (
                "Idle",
                record(Owner::ThisZode, RecordState::Idle),
                &fresh,
                lan_peer,
            ),
            (
                "Failed",
                record(Owner::ThisZode, RecordState::Failed),
                &fresh,
                lan_peer,
            ),
            (
                "Up",
                record(Owner::ThisZode, RecordState::Up),
                &fresh,
                lan_peer,
            ),
            (
                "another port",
                owner.clone(),
                &fresh,
                "10.1.0.7:5001".parse().unwrap(),
            ),
            (
                "another IP",
                owner.clone(),
                &fresh,
                "10.1.0.8:5000".parse().unwrap(),
            ),
        ];
        for (what, record, lan, src) in refused {
            assert!(!triggered_check(&record, lan, src), "{what}");
        }
        let verified = path(Some((lan_peer, window)));
        assert!(!triggered_check(&owner, &verified, lan_peer), "verified");
        let mut triggered = owner.clone();
        triggered.lan_triggered = Some(window);
        assert!(!triggered_check(&triggered, &fresh, lan_peer), "triggered");
        let mut triggered_earlier = owner.clone();
        triggered_earlier.lan_triggered = Some(earlier);
        assert!(
            triggered_check(&triggered_earlier, &fresh, lan_peer),
            "triggered only in an earlier window"
        );
    }

    /// A Zode assembly with `config` and a topology of (CN, ZPR address)
    /// links.
    fn zode(config: Config, topology: &[(&str, &str)]) -> Assembly {
        let asm = create_assembly(TestAssemblyBuilder {
            config: Some(rcu::RcuBox::new(config)),
            ..TestAssemblyBuilder::new()
        });
        *asm.topology.write().unwrap() = topology
            .iter()
            .map(|(cn, addr)| topology_link_at(cn, ip(addr)))
            .collect();
        asm
    }

    /// The KeyingDone matrix for an answering Zode at fd5a::5 (rule 3).
    #[test]
    fn test_check_keyed_peer_answerer() {
        let asm = zode(
            zode_config("fd5a::5"),
            &[
                ("lower", "fd5a::1"),
                ("higher", "fd5a::9"),
                ("same", "fd5a::5"),
            ],
        );
        let answer = |cn| check_keyed_peer(&asm, &ZodeEnd::Answerer, cn);
        assert_eq!(answer(Some("lower")), Ok(()), "the peer owns the link");
        assert_eq!(answer(Some("higher")), Err(Refusal::PeerIsNotOwner));
        assert_eq!(answer(Some("stranger")), Err(Refusal::UnknownCn));
        assert_eq!(
            answer(Some("same")),
            Err(Refusal::Owner(OwnerError::EqualAddresses(ip("fd5a::5"))))
        );
        assert_eq!(answer(None), Err(Refusal::NoVerifiedCn));
        assert_eq!(answer(Some("")), Err(Refusal::NoVerifiedCn));
    }

    /// With `reverse_dial` the higher address owns the link, so an answering
    /// Zode accepts the peers it otherwise refuses, and the reverse (rule 3).
    #[test]
    fn test_check_keyed_peer_follows_reverse_dial() {
        let asm = zode(
            zode_config("fd5a::5"),
            &[("lower", "fd5a::1"), ("higher", "fd5a::9")],
        );
        for link in asm.topology.write().unwrap().iter_mut() {
            link.reverse_dial = true;
        }
        let answer = |cn| check_keyed_peer(&asm, &ZodeEnd::Answerer, Some(cn));
        assert_eq!(answer("lower"), Err(Refusal::PeerIsNotOwner));
        assert_eq!(answer("higher"), Ok(()));
    }

    /// A relay accepts any peer in its topology, whatever the address
    /// order, and nothing else (rule 4).
    #[test]
    fn test_check_keyed_peer_relay() {
        let mut config = zode_config("fd5a::1");
        config.relay = true;
        let asm = zode(config, &[("b", "fd5a::9")]);
        assert_eq!(
            check_keyed_peer(&asm, &ZodeEnd::Answerer, Some("b")),
            Ok(())
        );
        assert_eq!(
            check_keyed_peer(&asm, &ZodeEnd::Answerer, Some("c")),
            Err(Refusal::UnknownCn)
        );
    }

    /// An endpoint owns its initial link, so a dial from its relay is
    /// refused, whether or not the relay is also in its topology.
    #[test]
    fn test_check_keyed_peer_endpoint_refuses_its_relay() {
        let mut config = zode_config("fd5a::9");
        config.initial_link = Some(InitialLink::parse_cli("relay@10.0.0.9:5000").unwrap());
        let asm = zode(config.clone(), &[("relay", "fd5a::1")]);
        assert_eq!(
            check_keyed_peer(&asm, &ZodeEnd::Answerer, Some("relay")),
            Err(Refusal::PeerIsNotOwner)
        );
        let asm = zode(config, &[]);
        assert_eq!(
            check_keyed_peer(&asm, &ZodeEnd::Answerer, Some("relay")),
            Err(Refusal::UnknownCn)
        );
    }

    /// A dialer accepts exactly the CN it dialed for, topology or not.
    #[test]
    fn test_check_keyed_peer_dialer() {
        let asm = zode(zode_config("fd5a::5"), &[]);
        let dialer = ZodeEnd::Dialer {
            peer_cn: "relay".to_owned(),
        };
        assert_eq!(check_keyed_peer(&asm, &dialer, Some("relay")), Ok(()));
        assert_eq!(
            check_keyed_peer(&asm, &dialer, Some("other")),
            Err(Refusal::WrongCn {
                dialed: "relay".to_owned()
            })
        );
        assert_eq!(
            check_keyed_peer(&asm, &dialer, None),
            Err(Refusal::NoVerifiedCn)
        );
    }

    // ---- the driver: records, connections and setTopology (rules 6-13) ----

    use crate::link_state::LinkState;
    use crate::zode_link_record::Outcome;
    use std::time::Duration;
    use tokio::task::LocalSet;

    /// Long enough for an owner's link-up window (rule 6) to have ended.
    const PAST_THE_WINDOW: Duration =
        Duration::from_secs(crate::zode_link_record::LINK_UP_WINDOW.as_secs() + 1);

    /// Long enough for the window to have ended and the attempt it aborted
    /// to have finished closing, so the peer's address is free to redial.
    const PAST_THE_WINDOW_AND_CLOSE: Duration =
        Duration::from_secs(crate::zode_link_record::LINK_UP_WINDOW.as_secs() + 5);

    /// The substrate egress queue a driver test keeps open.
    pub(crate) type EgressRx = crate::packet_queue::Receiver<{ crate::config::PACKET_BUFFER_SIZE }>;

    /// A Zode named `self_cn` at ZPR address `self_addr`, bound to
    /// 127.0.0.1, with CA-signed link keys. `initial_link`, if given, is
    /// its initial link.
    pub(crate) fn driven_zode(
        self_addr: &str,
        self_cn: &str,
        initial_link: Option<&str>,
    ) -> (Arc<Assembly>, EgressRx) {
        let mut config = zode_config(self_addr);
        config.initial_link = initial_link.map(|spec| InitialLink::parse_cli(spec).unwrap());
        config.self_addr = "127.0.0.1:0".parse().unwrap();
        driven_zode_with(config, self_cn)
    }

    /// The relay Zode `self_cn` at ZPR address `self_addr`, otherwise as
    /// [driven_zode].
    fn driven_relay(self_addr: &str, self_cn: &str) -> (Arc<Assembly>, EgressRx) {
        let mut config = zode_config(self_addr);
        config.relay = true;
        config.self_addr = "127.0.0.1:0".parse().unwrap();
        driven_zode_with(config, self_cn)
    }

    /// The Zode `self_cn` with `config` (whose `self_addr` the caller has
    /// set), with CA-signed link keys.
    fn driven_zode_with(config: Config, self_cn: &str) -> (Arc<Assembly>, EgressRx) {
        let (egress_tx, egress_rx) = crate::packet_queue::packet_queue(256);
        let ca = crate::pki::TestCa::new("zode-ca");
        let (keypair, certx) = crate::assembly::test::zode_link_keys(&ca, self_cn);
        let asm = Arc::new(create_assembly(TestAssemblyBuilder {
            self_noise_keypair: Some(keypair),
            certx: Some(certx),
            config: Some(rcu::RcuBox::new(config)),
            mgmt_substrate_egress: Some(crate::queues::MgmtSubstrateEgress::new(egress_tx)),
            ..TestAssemblyBuilder::new()
        }));
        (asm, egress_rx)
    }

    /// A topology link to `cn` at ZPR address `addr`, dialed at
    /// 127.0.0.1:`port`.
    pub(crate) fn peer(cn: &str, addr: &str, port: u16) -> zpr::vsapi_types::Link {
        let mut link = topology_link_at(cn, ip(addr));
        link.peer = Some(zpr::vsapi_types::SockAddr {
            addr: ip("127.0.0.1"),
            port,
        });
        link
    }

    /// A topology link to `cn` at ZPR address `addr` with no `peer`: the
    /// visa service does not know `cn`'s substrate address (rule 13b).
    fn unaddressed(cn: &str, addr: &str) -> zpr::vsapi_types::Link {
        let mut link = topology_link_at(cn, ip(addr));
        link.peer = None;
        link
    }

    /// Store `links` as the topology and apply it, as `setTopology` does,
    /// at the version after the last one applied.
    pub(crate) fn set_topology(asm: &Arc<Assembly>, links: Vec<zpr::vsapi_types::Link>) {
        let next = asm
            .zode_links
            .applied_version
            .load(std::sync::atomic::Ordering::Acquire)
            + 1;
        assert!(set_topology_at(asm, links, next));
    }

    /// Hand `links` to the Zode as `setTopology` at `version` does; returns
    /// whether it was applied.
    fn set_topology_at(
        asm: &Arc<Assembly>,
        links: Vec<zpr::vsapi_types::Link>,
        version: u64,
    ) -> bool {
        receive_topology(asm, links, version)
    }

    /// The Zode connections in the peer table.
    fn zode_connections(asm: &Arc<Assembly>) -> Vec<LinkId> {
        let mut ids = Vec::new();
        asm.peer_table.for_each(|(id, p)| {
            if p.link_state_machine.get_link_type() == LinkType::NodeToNode {
                ids.push(id.get());
            }
        });
        ids
    }

    /// Bring the Zode connection `link_id` up as if keying verified `cn`
    /// and Hello completed.
    /// Sleep for `duration` while the peer of `link_id` answers each
    /// keep-alive, as a live peer would, so an up link outlasts a wait
    /// longer than the keep-alive miss tolerance.
    async fn sleep_answering_keep_alives(asm: &Arc<Assembly>, link_id: LinkId, duration: Duration) {
        let step = Duration::from_millis(500);
        let mut slept = Duration::ZERO;
        while slept < duration {
            tokio::time::sleep(step).await;
            slept += step;
            if let Some(peer) = asm.peer_table.get(link_id) {
                // Err when no keep-alive is outstanding: nothing to answer.
                let _ = peer.link_state_machine.process_keep_alive_response(asm);
            }
        }
    }

    pub(crate) fn bring_up(asm: &Arc<Assembly>, link_id: LinkId, cn: &str) {
        crate::peer_table::test::set_verified_peer_cn(asm, link_id, cn);
        asm.process_link_state_event(link_id, LinkEvent::KeyingDone)
            .unwrap();
        let dialer = asm
            .peer_table
            .get(link_id)
            .unwrap()
            .link_state_machine
            .is_zode_dialer();
        let hello = if dialer {
            LinkEvent::ReceivedHelloResponse {
                status: crate::zdp::ResponseCode::Success,
                aaa_address: None,
                oidc_idps: None,
                vs_bootstrap: false,
            }
        } else {
            LinkEvent::ReceivedHelloRequest
        };
        asm.process_link_state_event(link_id, hello).unwrap();
        assert_eq!(
            asm.peer_table
                .get(link_id)
                .unwrap()
                .link_state_machine
                .get_state(),
            LinkState::Active
        );
    }

    /// An inbound connection from `cn`, keyed and up, on a fresh port.
    pub(crate) fn answered_up(asm: &Arc<Assembly>, cn: &str, port: u16) -> LinkId {
        let iface = zpr_utils::net_defs::ScopedIpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 1));
        let id = asm
            .start_zode_link(
                &SubstrateAddr::from(([127, 0, 0, 1], port)),
                &iface,
                ZodeEnd::Answerer,
            )
            .unwrap()
            .get();
        bring_up(asm, id, cn);
        id
    }

    /// Let spawned work (cleanup, timers due now) run.
    async fn settle() {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    /// The record for `cn`.
    pub(crate) fn record_of(asm: &Arc<Assembly>, cn: &str) -> LinkRecord {
        asm.zode_links.record(cn).expect("a record")
    }

    /// Why `record`'s link last failed, if it has.
    fn last_failure_of(record: &LinkRecord) -> Option<&str> {
        record.last_failure.as_ref().map(|(_, why)| why.as_str())
    }

    /// Rules 1 and 6: a new topology link this Zode owns is dialed once,
    /// as the dialer for the peer's CN.
    #[tokio::test(start_paused = true)]
    async fn test_owner_dials_a_new_topology_link() {
        LocalSet::new()
            .run_until(async {
                let (asm, _egress) = driven_zode("fd5a::10", "a", None);
                set_topology(&asm, vec![peer("b", "fd5a::20", 7101)]);
                let record = record_of(&asm, "b");
                assert_eq!(record.owner, Owner::ThisZode);
                assert!(matches!(record.state, RecordState::Dialing { .. }));
                let link_id = record.link_id.unwrap();
                assert_eq!(zode_connections(&asm), vec![link_id]);
                let peer = asm.peer_table.get(link_id).unwrap();
                assert_eq!(
                    peer.substrate_addr,
                    SubstrateAddr::from(([127, 0, 0, 1], 7101))
                );
                assert_eq!(
                    peer.link_state_machine.zode_end(),
                    Some(&ZodeEnd::Dialer {
                        peer_cn: "b".to_owned()
                    })
                );
            })
            .await
    }

    /// Rules 2 and 8: the non-owner never dials; it goes up when the
    /// owner's connection is accepted, and is never failed.
    #[tokio::test(start_paused = true)]
    async fn test_non_owner_waits_and_goes_up_on_accept() {
        LocalSet::new()
            .run_until(async {
                let (asm, _egress) = driven_zode("fd5a::10", "a", None);
                set_topology(&asm, vec![peer("b", "fd5a::9", 7102)]);
                assert_eq!(record_of(&asm, "b").state, RecordState::Idle);
                assert!(zode_connections(&asm).is_empty());
                tokio::time::sleep(Duration::from_secs(30)).await;
                assert!(
                    zode_connections(&asm).is_empty(),
                    "the non-owner never dials"
                );
                assert_eq!(record_of(&asm, "b").outcome, None);

                let link_id = answered_up(&asm, "b", 7202);
                let record = record_of(&asm, "b");
                assert_eq!(record.state, RecordState::Up);
                assert_eq!(record.link_id, Some(link_id));
            })
            .await
    }

    /// Rules 6 and 7: the owner's connection goes Active, so the link is up.
    #[tokio::test(start_paused = true)]
    async fn test_owner_link_goes_up() {
        LocalSet::new()
            .run_until(async {
                let (asm, _egress) = driven_zode("fd5a::10", "a", None);
                set_topology(&asm, vec![peer("b", "fd5a::20", 7103)]);
                let link_id = record_of(&asm, "b").link_id.unwrap();
                bring_up(&asm, link_id, "b");
                assert_eq!(record_of(&asm, "b").state, RecordState::Up);
                assert_eq!(record_of(&asm, "b").outcome, Some(Outcome::Up));
            })
            .await
    }

    /// Rule 6: a link that never comes up is redialed about once a second
    /// inside the window, then reported failed with nothing left behind,
    /// and nothing dials it again.
    #[tokio::test(start_paused = true)]
    async fn test_owner_link_fails_after_the_window() {
        LocalSet::new()
            .run_until(async {
                let (asm, _egress) = driven_zode("fd5a::10", "a", None);
                set_topology(&asm, vec![peer("b", "fd5a::20", 7104)]);
                let first = record_of(&asm, "b").link_id.unwrap();
                // The first attempt times out keying (2 s) and closes; the
                // owner redials inside the window.
                tokio::time::sleep(Duration::from_millis(4200)).await;
                let record = record_of(&asm, "b");
                assert!(
                    record.link_id.is_some_and(|id| id != first),
                    "redialed inside the window"
                );
                // zl-zipline#321: the stage the attempt closed at, from its
                // connection.
                assert_eq!(
                    last_failure_of(&record),
                    Some("closed before keying finished")
                );
                tokio::time::sleep(PAST_THE_WINDOW - Duration::from_millis(4200)).await;
                let record = record_of(&asm, "b");
                assert_eq!(record.state, RecordState::Failed);
                assert_eq!(record.outcome, Some(Outcome::Failed));
                assert_eq!(record.link_id, None);
                assert_eq!(
                    last_failure_of(&record),
                    Some("the link-up window ended; last attempt: closed before keying finished")
                );
                tokio::time::sleep(Duration::from_secs(5)).await;
                assert!(
                    zode_connections(&asm).is_empty(),
                    "the aborted attempt is gone"
                );
                tokio::time::sleep(Duration::from_secs(60)).await;
                assert!(
                    zode_connections(&asm).is_empty(),
                    "nothing redials a failed link"
                );
            })
            .await
    }

    /// zl-zipline#321: an owner's attempt refused at `KeyingDone` (the
    /// peer presented another CN) is the record's last failure, with the
    /// refusal's text, once its connection is dropped.
    #[tokio::test(start_paused = true)]
    async fn test_refused_attempt_is_the_last_failure() {
        LocalSet::new()
            .run_until(async {
                let (asm, _egress) = driven_zode("fd5a::10", "a", None);
                set_topology(&asm, vec![peer("b", "fd5a::20", 7106)]);
                let link_id = record_of(&asm, "b").link_id.unwrap();
                crate::peer_table::test::set_verified_peer_cn(&asm, link_id, "impostor");
                asm.process_link_state_event(link_id, LinkEvent::KeyingDone)
                    .unwrap();
                // The refused link closes within the terminate timeout; the
                // redial comes a second after that.
                tokio::time::sleep(Duration::from_millis(1500)).await;
                assert!(asm.peer_table.get(link_id).is_none());
                assert_eq!(
                    last_failure_of(&record_of(&asm, "b")),
                    Some("refused: dialed for CN \"b\", got another")
                );
            })
            .await
    }

    /// zl-zipline#321: an attempt refused just before the link-up window
    /// ends is still closing when the window aborts it; its close reason
    /// reaches the record through `drop_peer` and names the last attempt.
    #[tokio::test(start_paused = true)]
    async fn test_refusal_closing_past_the_window_names_the_last_attempt() {
        LocalSet::new()
            .run_until(async {
                let (asm, _egress) = driven_zode("fd5a::10", "a", None);
                set_topology(&asm, vec![peer("b", "fd5a::20", 7107)]);
                // Attempts fail keying (2 s), close (1 s) and redial (1 s):
                // at 9.6 s the third is still keying.
                tokio::time::sleep(Duration::from_millis(9600)).await;
                let link_id = record_of(&asm, "b").link_id.expect("an attempt keying");
                crate::peer_table::test::set_verified_peer_cn(&asm, link_id, "impostor");
                asm.process_link_state_event(link_id, LinkEvent::KeyingDone)
                    .unwrap();
                // The window ends at 10 s and closes the link again, which
                // restarts its terminate timeout: it drops at 11 s.
                tokio::time::sleep(Duration::from_millis(2000)).await;
                assert!(asm.peer_table.get(link_id).is_none());
                let record = record_of(&asm, "b");
                assert_eq!(record.state, RecordState::Failed);
                assert_eq!(
                    last_failure_of(&record),
                    Some(
                        "the link-up window ended; last attempt: refused: dialed for CN \"b\", got another"
                    )
                );
            })
            .await
    }

    /// Rules 9 and 10: losing an up topology link takes it down on the
    /// owner and on the non-owner. Nothing redials, and nothing references
    /// the lost connection: not the peer table, not key management, not the
    /// record.
    #[tokio::test(start_paused = true)]
    async fn test_lost_topology_link_goes_down_on_both_ends() {
        LocalSet::new()
            .run_until(async {
                let (owner, _e1) = driven_zode("fd5a::10", "a", None);
                set_topology(&owner, vec![peer("b", "fd5a::20", 7105)]);
                let dialed = record_of(&owner, "b").link_id.unwrap();
                bring_up(&owner, dialed, "b");

                let (non_owner, _e2) = driven_zode("fd5a::20", "b", None);
                set_topology(&non_owner, vec![peer("a", "fd5a::10", 7205)]);
                let answered = answered_up(&non_owner, "a", 7305);

                let ends = [(&owner, "b", dialed), (&non_owner, "a", answered)];
                for (asm, _, link_id) in ends {
                    asm.process_link_state_event(link_id, LinkEvent::Close(TerminateReason::Reset))
                        .unwrap();
                }
                tokio::time::sleep(Duration::from_secs(2)).await;
                for (asm, cn, link_id) in ends {
                    let record = record_of(asm, cn);
                    assert_eq!(record.state, RecordState::Down);
                    assert_eq!(record.outcome, Some(Outcome::Down));
                    // zl-zipline#321: through drop_peer, from its connection.
                    assert_eq!(last_failure_of(&record), Some("lost"));
                    assert_eq!(record.link_id, None);
                    assert!(asm.peer_table.get(link_id).is_none());
                    assert!(asm.peer_table.clone_km_manager(link_id).is_none());
                }
                tokio::time::sleep(Duration::from_secs(60)).await;
                for (asm, _, _) in ends {
                    assert!(zode_connections(asm).is_empty(), "nobody redials (rule 10)");
                }
            })
            .await
    }

    /// Rule 12: a link that leaves the topology is closed and forgotten,
    /// whatever its state: up, dialing, failed or down.
    #[tokio::test(start_paused = true)]
    async fn test_removed_link_is_closed_and_forgotten() {
        LocalSet::new()
            .run_until(async {
                let (asm, _egress) = driven_zode("fd5a::10", "a", None);
                set_topology(
                    &asm,
                    vec![
                        peer("up", "fd5a::21", 7106),
                        peer("dialing", "fd5a::22", 7107),
                    ],
                );
                let up = record_of(&asm, "up").link_id.unwrap();
                bring_up(&asm, up, "up");
                let dialing = record_of(&asm, "dialing").link_id.unwrap();
                set_topology(&asm, vec![]);
                assert!(asm.zode_links.record("up").is_none());
                assert!(asm.zode_links.record("dialing").is_none());
                tokio::time::sleep(Duration::from_secs(2)).await;
                assert!(asm.peer_table.get(up).is_none());
                assert!(asm.peer_table.get(dialing).is_none());

                // Failed and down records are forgotten too.
                set_topology(&asm, vec![peer("f", "fd5a::23", 7108)]);
                tokio::time::sleep(PAST_THE_WINDOW_AND_CLOSE).await;
                assert_eq!(record_of(&asm, "f").state, RecordState::Failed);
                set_topology(&asm, vec![]);
                assert!(asm.zode_links.record("f").is_none());
                tokio::time::sleep(Duration::from_secs(10)).await;
                assert!(zode_connections(&asm).is_empty());
            })
            .await
    }

    /// Rule 12 and the reporting summary: forgetting a link that was listed
    /// in the report (it has an outcome) asks for a report, so the next
    /// snapshot leaves it out; forgetting one that was never listed does
    /// not. This is what heals a report the visa service refused because it
    /// still listed a peer a new policy dropped: the topology push that drops
    /// the peer sends a fresh snapshot without it.
    #[tokio::test(start_paused = true)]
    async fn test_forgetting_a_listed_link_asks_for_a_report() {
        LocalSet::new()
            .run_until(async {
                let (asm, _egress) = driven_zode("fd5a::10", "a", None);
                let up = peer("up", "fd5a::21", 7109);
                set_topology(&asm, vec![up.clone(), peer("dialing", "fd5a::22", 7110)]);
                let link = record_of(&asm, "up").link_id.unwrap();
                bring_up(&asm, link, "up");
                let clear = || {
                    asm.zode_links
                        .report_pending
                        .store(false, std::sync::atomic::Ordering::Release)
                };
                clear();

                set_topology(&asm, vec![up]);
                assert!(asm.zode_links.record("dialing").is_none());
                assert!(
                    !asm.zode_links.report_pending(),
                    "a link never listed leaves the report as it is"
                );

                set_topology(&asm, vec![]);
                assert!(asm.zode_links.record("up").is_none());
                assert!(
                    asm.zode_links.report_pending(),
                    "a listed link leaving the topology is a change"
                );
            })
            .await
    }

    /// Rule 13: every setTopology retries the failed and down links it
    /// still contains, once, and leaves an up link alone; the non-owner
    /// does nothing.
    #[tokio::test(start_paused = true)]
    async fn test_repeat_topology_retries_failed_and_down_once() {
        LocalSet::new()
            .run_until(async {
                let (asm, _egress) = driven_zode("fd5a::10", "a", None);
                let links = vec![
                    peer("failed", "fd5a::21", 7109),
                    peer("down", "fd5a::22", 7110),
                    peer("up", "fd5a::23", 7111),
                    peer("waits", "fd5a::9", 7112),
                ];
                set_topology(&asm, links.clone());
                let down = record_of(&asm, "down").link_id.unwrap();
                bring_up(&asm, down, "down");
                let up = record_of(&asm, "up").link_id.unwrap();
                bring_up(&asm, up, "up");
                asm.process_link_state_event(down, LinkEvent::Close(TerminateReason::Reset))
                    .unwrap();
                sleep_answering_keep_alives(&asm, up, PAST_THE_WINDOW_AND_CLOSE).await;
                assert_eq!(record_of(&asm, "failed").state, RecordState::Failed);
                assert_eq!(record_of(&asm, "down").state, RecordState::Down);

                set_topology(&asm, links);
                for cn in ["failed", "down"] {
                    let record = record_of(&asm, cn);
                    assert!(
                        matches!(record.state, RecordState::Dialing { .. }),
                        "{cn} retried"
                    );
                    assert!(record.link_id.is_some());
                }
                assert_eq!(
                    record_of(&asm, "up").link_id,
                    Some(up),
                    "the up link is untouched"
                );
                assert_eq!(record_of(&asm, "up").state, RecordState::Up);
                assert_eq!(record_of(&asm, "waits").state, RecordState::Idle);
                assert_eq!(
                    zode_connections(&asm).len(),
                    3,
                    "two retries plus the up link"
                );
            })
            .await
    }

    /// The issue's "topology removal and re-add": a link removed and then
    /// proposed again is dialed again, and exactly one connection remains.
    #[tokio::test(start_paused = true)]
    async fn test_removed_then_readded_link_is_dialed_again() {
        LocalSet::new()
            .run_until(async {
                let (asm, _egress) = driven_zode("fd5a::10", "a", None);
                set_topology(&asm, vec![peer("b", "fd5a::20", 7113)]);
                let first = record_of(&asm, "b").link_id.unwrap();
                bring_up(&asm, first, "b");
                set_topology(&asm, vec![]);
                tokio::time::sleep(Duration::from_secs(2)).await;
                set_topology(&asm, vec![peer("b", "fd5a::20", 7113)]);
                let second = record_of(&asm, "b").link_id.unwrap();
                assert_ne!(second, first);
                bring_up(&asm, second, "b");
                assert_eq!(zode_connections(&asm), vec![second]);
            })
            .await
    }

    /// One link per pair: when both Zodes receive the topology naming each
    /// other, only the owner (the lower address) dials.
    #[tokio::test(start_paused = true)]
    async fn test_simultaneous_topology_dials_from_the_owner_only() {
        LocalSet::new()
            .run_until(async {
                let (a, _e1) = driven_zode("fd5a::10", "a", None);
                let (b, _e2) = driven_zode("fd5a::20", "b", None);
                set_topology(&a, vec![peer("b", "fd5a::20", 7114)]);
                set_topology(&b, vec![peer("a", "fd5a::10", 7214)]);
                assert_eq!(zode_connections(&a).len(), 1);
                assert!(zode_connections(&b).is_empty());
            })
            .await
    }

    /// The walkthrough "the owner restarts": its new connection replaces
    /// the non-owner's old one (rule 5), the record follows it, and one
    /// link remains, up.
    #[tokio::test(start_paused = true)]
    async fn test_owner_restart_leaves_one_link() {
        LocalSet::new()
            .run_until(async {
                let (asm, _egress) = driven_zode("fd5a::20", "b", None);
                set_topology(&asm, vec![peer("a", "fd5a::10", 7115)]);
                let old = answered_up(&asm, "a", 7215);
                let new = answered_up(&asm, "a", 7216);
                settle().await;
                assert_eq!(zode_connections(&asm), vec![new]);
                let record = record_of(&asm, "a");
                assert_eq!(record.state, RecordState::Up);
                assert_eq!(record.link_id, Some(new));
                assert!(asm.peer_table.get(old).is_none());
            })
            .await
    }

    /// A topology entry whose owner cannot be decided (both ends claim the
    /// same ZPR address) is skipped, and the rest is applied.
    #[tokio::test(start_paused = true)]
    async fn test_equal_address_entry_is_skipped() {
        LocalSet::new()
            .run_until(async {
                let (asm, _egress) = driven_zode("fd5a::10", "a", None);
                set_topology(
                    &asm,
                    vec![peer("twin", "fd5a::10", 7116), peer("b", "fd5a::20", 7117)],
                );
                assert!(asm.zode_links.record("twin").is_none());
                assert!(asm.zode_links.record("b").is_some());
            })
            .await
    }

    /// Rule 13b: a link this Zode owns with no `peer` cannot be dialed, so
    /// it is skipped (and logged) and the rest of the topology is applied.
    /// No dial address is invented.
    #[tokio::test(start_paused = true)]
    async fn test_owned_link_without_peer_is_skipped() {
        LocalSet::new()
            .run_until(async {
                let (asm, _egress) = driven_zode("fd5a::10", "a", None);
                set_topology(
                    &asm,
                    vec![unaddressed("c", "fd5a::30"), peer("b", "fd5a::20", 7121)],
                );
                assert!(asm.zode_links.record("c").is_none());
                let dialed = record_of(&asm, "b").link_id.expect("b is dialed");
                assert_eq!(zode_connections(&asm), vec![dialed]);
            })
            .await
    }

    /// Rule 13b: the relay never dials, so its link to a joiner whose
    /// address the visa service does not know yet (no `peer`) still gets a
    /// record, which waits for the joiner to dial in.
    #[tokio::test(start_paused = true)]
    async fn test_relay_link_without_peer_waits_for_the_joiner() {
        LocalSet::new()
            .run_until(async {
                let (asm, _egress) = driven_relay("fd5a::1", "relay");
                set_topology(&asm, vec![unaddressed("zb", "fd5a::20")]);
                let record = record_of(&asm, "zb");
                assert_eq!(record.owner, Owner::Peer);
                assert_eq!(record.state, RecordState::Idle);
                assert_eq!(record.dial_addr, None);
                assert!(zode_connections(&asm).is_empty());

                let link_id = answered_up(&asm, "zb", 7222);
                assert_eq!(record_of(&asm, "zb").link_id, Some(link_id));
                assert_eq!(record_of(&asm, "zb").state, RecordState::Up);
            })
            .await
    }

    /// Rule 4, zl-zipline#264 hard requirement: a relay never dials (nor
    /// punches, zl-zipline#331), even
    /// when the topology gives every link a `peer` address, whichever end
    /// the ZPR addresses would make the owner. No message from the visa
    /// service can aim a relay's traffic at a host.
    #[tokio::test(start_paused = true)]
    async fn test_relay_dials_and_punches_nothing_even_with_peer_set() {
        LocalSet::new()
            .run_until(async {
                let (asm, mut egress) = driven_relay("fd5a::10", "relay");
                set_topology(
                    &asm,
                    vec![peer("za", "fd5a::1", 7231), peer("zb", "fd5a::20", 7232)],
                );
                for cn in ["za", "zb"] {
                    let record = record_of(&asm, cn);
                    assert_eq!(record.owner, Owner::Peer, "{cn}");
                    assert_eq!(record.state, RecordState::Idle, "{cn}");
                    assert_eq!(record.link_id, None, "{cn}");
                }
                assert!(zode_connections(&asm).is_empty(), "the relay dialed");

                // A repeated topology retries nothing either (rule 13a).
                set_topology(
                    &asm,
                    vec![peer("za", "fd5a::1", 7231), peer("zb", "fd5a::20", 7232)],
                );
                assert!(zode_connections(&asm).is_empty(), "the relay dialed");

                // Nor does it punch (P1, zl-zipline#331): a relay is
                // publicly reachable and is dialed.
                tokio::time::sleep(PAST_THE_WINDOW_AND_CLOSE).await;
                assert!(
                    punches_sent(&asm, &mut egress).is_empty(),
                    "the relay punched"
                );
            })
            .await
    }

    /// Rule 13b: a link the peer owns needs no `peer`; it is kept and
    /// waits.
    #[tokio::test(start_paused = true)]
    async fn test_non_owner_link_without_peer_is_kept() {
        LocalSet::new()
            .run_until(async {
                let (asm, _egress) = driven_zode("fd5a::10", "a", None);
                set_topology(&asm, vec![unaddressed("b", "fd5a::9")]);
                let record = record_of(&asm, "b");
                assert_eq!(record.owner, Owner::Peer);
                assert_eq!(record.state, RecordState::Idle);
                assert!(zode_connections(&asm).is_empty());
            })
            .await
    }

    /// Every packet waiting in `egress` that goes to a substrate address,
    /// oldest first, with its destination: a ZBOLT datagram as its
    /// message, if the fastpath's egress guard lets it out now
    /// (`check_egress` with `asm`'s probe budget, on the tokio clock), and
    /// any other to-address packet as `None`. Refused datagrams and link
    /// packets (which go to a peer entry's address) are dropped.
    fn to_addr_sent(
        asm: &Arc<Assembly>,
        egress: &mut EgressRx,
    ) -> Vec<(SocketAddr, Option<crate::zbolt::wire::Message>)> {
        let counters = crate::counters::FastpathCounters::default();
        let mut sent = Vec::new();
        while let Ok(mut pkt) =
            egress.try_recv(vec![0u8; crate::config::PACKET_BUFFER_SIZE].into_boxed_slice())
        {
            let Some(dst) = crate::queues::take_egress_addr(&mut pkt) else {
                continue;
            };
            if pkt.metadata().flags & crate::packet::flags::ZBOLT == 0 {
                sent.push((dst, None));
                continue;
            }
            let allowed = crate::zbolt::check_egress_at(
                pkt.body(),
                dst.ip(),
                &asm.probes.budget,
                &counters,
                now(),
            );
            if allowed {
                let message = crate::zbolt::wire::decode(pkt.body()).expect("a ZBOLT message");
                sent.push((dst, Some(message)));
            }
        }
        sent
    }

    /// The ZBOLT datagrams waiting in `egress` that the fastpath would send
    /// ([to_addr_sent]), with their destinations, oldest first.
    fn zbolt_sent(
        asm: &Arc<Assembly>,
        egress: &mut EgressRx,
    ) -> Vec<(SocketAddr, crate::zbolt::wire::Message)> {
        to_addr_sent(asm, egress)
            .into_iter()
            .filter_map(|(dst, message)| Some((dst, message?)))
            .collect()
    }

    /// The destinations of the ZBOLT punches waiting in `egress`, oldest
    /// first ([zbolt_sent]).
    fn punches_sent(asm: &Arc<Assembly>, egress: &mut EgressRx) -> Vec<SocketAddr> {
        zbolt_sent(asm, egress)
            .into_iter()
            .filter(|(_, message)| *message == crate::zbolt::wire::Message::Punch)
            .map(|(dst, _)| dst)
            .collect()
    }

    /// The ZBOLT probes waiting in `egress` ([zbolt_sent]), oldest first.
    fn probes_sent(
        asm: &Arc<Assembly>,
        egress: &mut EgressRx,
    ) -> Vec<(SocketAddr, crate::zbolt::wire::Message)> {
        zbolt_sent(asm, egress)
            .into_iter()
            .filter(|(_, message)| matches!(message, crate::zbolt::wire::Message::Probe(_)))
            .collect()
    }

    /// The address [peer] gives a link at `port`.
    fn peer_addr(port: u16) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], port))
    }

    /// P1-P3 (zl-zipline#331): the non-owner of a topology link with a
    /// `peer` punches that address once a second for the link-up window;
    /// the owner of a link punches nothing (its dial opens its NAT).
    #[tokio::test(start_paused = true)]
    async fn test_non_owner_punches_and_owner_does_not() {
        LocalSet::new()
            .run_until(async {
                let (asm, mut egress) = driven_zode("fd5a::10", "a", None);
                set_topology(
                    &asm,
                    vec![peer("b", "fd5a::9", 7301), peer("c", "fd5a::20", 7302)],
                );
                assert_eq!(record_of(&asm, "b").owner, Owner::Peer);
                assert_eq!(record_of(&asm, "c").owner, Owner::ThisZode);
                tokio::time::sleep(PAST_THE_WINDOW_AND_CLOSE).await;
                assert_eq!(punches_sent(&asm, &mut egress), vec![peer_addr(7301); 10]);
            })
            .await
    }

    /// P2: every setTopology that keeps an eligible link restarts its run,
    /// with a fresh window.
    #[tokio::test(start_paused = true)]
    async fn test_repeat_topology_restarts_the_punch_run() {
        LocalSet::new()
            .run_until(async {
                let (asm, mut egress) = driven_zode("fd5a::10", "a", None);
                set_topology(&asm, vec![peer("b", "fd5a::9", 7303)]);
                tokio::time::sleep(Duration::from_millis(5500)).await;
                set_topology(&asm, vec![peer("b", "fd5a::9", 7303)]);
                tokio::time::sleep(PAST_THE_WINDOW_AND_CLOSE).await;
                // 0..5 s from the first run, then a whole new window.
                assert_eq!(
                    punches_sent(&asm, &mut egress),
                    vec![peer_addr(7303); 6 + 10]
                );
            })
            .await
    }

    /// P4: the link coming up stops its run, and a later setTopology does
    /// not punch an up link.
    #[tokio::test(start_paused = true)]
    async fn test_link_up_cancels_the_punch_run() {
        LocalSet::new()
            .run_until(async {
                let (asm, mut egress) = driven_zode("fd5a::10", "a", None);
                set_topology(&asm, vec![peer("b", "fd5a::9", 7304)]);
                tokio::time::sleep(Duration::from_millis(2500)).await;
                let link_id = answered_up(&asm, "b", 7305);
                sleep_answering_keep_alives(&asm, link_id, PAST_THE_WINDOW_AND_CLOSE).await;
                assert_eq!(record_of(&asm, "b").state, RecordState::Up);
                assert_eq!(punches_sent(&asm, &mut egress), vec![peer_addr(7304); 3]);

                set_topology(&asm, vec![peer("b", "fd5a::9", 7304)]);
                sleep_answering_keep_alives(&asm, link_id, PAST_THE_WINDOW_AND_CLOSE).await;
                assert_eq!(record_of(&asm, "b").state, RecordState::Up);
                assert!(punches_sent(&asm, &mut egress).is_empty());
            })
            .await
    }

    /// P4: a link leaving the topology (rule 12) stops its run, and so does
    /// a link that stays but loses its `peer` address.
    #[tokio::test(start_paused = true)]
    async fn test_leaving_the_topology_cancels_the_punch_run() {
        LocalSet::new()
            .run_until(async {
                let (asm, mut egress) = driven_zode("fd5a::10", "a", None);
                set_topology(&asm, vec![peer("b", "fd5a::9", 7306)]);
                tokio::time::sleep(Duration::from_millis(2500)).await;
                set_topology(&asm, vec![]);
                tokio::time::sleep(PAST_THE_WINDOW_AND_CLOSE).await;
                assert_eq!(punches_sent(&asm, &mut egress), vec![peer_addr(7306); 3]);

                set_topology(&asm, vec![peer("b", "fd5a::9", 7306)]);
                tokio::time::sleep(Duration::from_millis(1500)).await;
                set_topology(&asm, vec![unaddressed("b", "fd5a::9")]);
                tokio::time::sleep(PAST_THE_WINDOW_AND_CLOSE).await;
                assert_eq!(punches_sent(&asm, &mut egress), vec![peer_addr(7306); 2]);
            })
            .await
    }

    // ---- ZBOLT v1.1: LAN candidates (docs/ZBOLT.md, L1-L6) ----

    /// The pair key `[n; 32]` as a Zode holds it.
    fn pair_key(n: u8) -> crate::zbolt::probe::PairKey {
        crate::zbolt::probe::PairKey::from_bytes(&[n; 32])
    }

    /// A socket address from text.
    fn sock(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    /// A topology link like [peer], with the LAN candidate `lan_peer` and
    /// the pair key `[key; 32]`, as the visa service sends a same-NAT pair.
    fn lan_link(
        cn: &str,
        addr: &str,
        port: u16,
        lan_peer: SocketAddr,
        key: u8,
    ) -> zpr::vsapi_types::Link {
        let mut link = peer(cn, addr, port);
        link.lan_peer = Some(zpr::vsapi_types::SockAddr {
            addr: lan_peer.ip(),
            port: lan_peer.port(),
        });
        link.zbolt_key = Some(zpr::vsapi_types::ZboltKey::from_bytes([key; 32]));
        link
    }

    /// What the Zode `peer` sends back to `probe` from `src`, received as
    /// its fastpath would: the ProbeReply, if its answering window answers.
    fn answer(
        peer: &Arc<Assembly>,
        probe: crate::zbolt::wire::Message,
        src: SocketAddr,
    ) -> Option<crate::zbolt::wire::Message> {
        let counters = crate::counters::FastpathCounters::default();
        let bytes = crate::zbolt::wire::encode(probe);
        crate::zbolt::receive(&bytes, src, &peer.probes, &counters)
    }

    /// Whether the Zode `peer` answers a fresh probe under the pair key
    /// `[key; 32]` with nonce `[nonce; 16]`.
    fn answers(peer: &Arc<Assembly>, key: u8, nonce: u8) -> bool {
        let probe = crate::zbolt::probe::test_probe(&pair_key(key), [nonce; 16]);
        let src = sock("10.1.0.99:7000");
        answer(peer, crate::zbolt::wire::Message::Probe(probe), src).is_some()
    }

    /// Hand `reply`, from `src`, to the probing Zode `asm`, as its fastpath
    /// would: this is where a reply verifies. Counts into `counters`.
    fn deliver(
        asm: &Arc<Assembly>,
        reply: crate::zbolt::wire::Message,
        src: SocketAddr,
        counters: &crate::counters::FastpathCounters,
    ) {
        let bytes = crate::zbolt::wire::encode(reply);
        assert_eq!(
            crate::zbolt::receive(&bytes, src, &asm.probes, counters),
            None
        );
    }

    /// How many LAN candidates [deliver] verified into `counters`.
    fn verified(counters: &crate::counters::FastpathCounters) -> u64 {
        counters[crate::counters::FastpathCounterType::ZboltLanCandidatesVerified].get_count()
    }

    /// The substrate addresses of the Zode connections in the peer table.
    fn connection_addrs(asm: &Arc<Assembly>) -> Vec<SocketAddr> {
        zode_connections(asm)
            .into_iter()
            .map(|id| asm.peer_table.get(id).unwrap().substrate_addr)
            .collect()
    }

    /// L2: a run sends three probes, 500 ms apart, and nothing after; it
    /// ends by its last probe plus the grace, after which a real reply to
    /// it no longer verifies.
    #[tokio::test(start_paused = true)]
    async fn test_probe_task_sends_three_probes_half_a_second_apart_and_ends() {
        LocalSet::new()
            .run_until(async {
                let (lan_a, lan_b) = (sock("10.1.0.10:7410"), sock("10.1.0.9:7409"));
                let start = tokio::time::Instant::now();
                let (a, mut egress) = driven_zode("fd5a::10", "a", None);
                let (b, _eb) = driven_zode("fd5a::9", "b", None);
                set_topology(&b, vec![lan_link("a", "fd5a::10", 7310, lan_a, 1)]);
                set_topology(&a, vec![lan_link("b", "fd5a::9", 7309, lan_b, 1)]);
                assert_eq!(record_of(&a, "b").owner, Owner::Peer);
                let mut probes = Vec::new();
                for (at, total) in [(10, 1), (510, 2), (1010, 3), (5000, 3)] {
                    tokio::time::sleep_until(start + Duration::from_millis(at)).await;
                    probes.extend(probes_sent(&a, &mut egress));
                    assert_eq!(probes.len(), total, "at {at} ms");
                }
                assert!(probes.iter().all(|(dst, _)| *dst == lan_b));
                let (_, last) = probes.pop().unwrap();
                let reply = answer(&b, last, lan_a).expect("b answers");
                let counters = crate::counters::FastpathCounters::default();
                deliver(&a, reply, lan_b, &counters);
                assert_eq!(verified(&counters), 0, "the run has ended");
            })
            .await
    }

    /// The owner "a" and the peer "b" of a same-NAT link with the pair key
    /// `[key; 32]`, each with the other's LAN candidate: (a, a's egress, b,
    /// b's egress, a's LAN candidate, b's). `port` picks the addresses.
    fn lan_pair(
        port: u16,
        key: u8,
    ) -> (
        Arc<Assembly>,
        EgressRx,
        Arc<Assembly>,
        EgressRx,
        SocketAddr,
        SocketAddr,
    ) {
        let lan_a = SocketAddr::from(([10, 1, 0, 10], port));
        let lan_b = SocketAddr::from(([10, 1, 0, 20], port));
        let (a, egress_a) = driven_zode("fd5a::10", "a", None);
        let (b, egress_b) = driven_zode("fd5a::20", "b", None);
        set_topology(&b, vec![lan_link("a", "fd5a::10", port + 1, lan_a, key)]);
        set_topology(&a, vec![lan_link("b", "fd5a::20", port, lan_b, key)]);
        assert_eq!(record_of(&a, "b").owner, Owner::ThisZode);
        (a, egress_a, b, egress_b, lan_a, lan_b)
    }

    /// L5: an owner whose probes go unanswered holds its first dial for
    /// the grace, then dials `Link.peer`.
    #[tokio::test(start_paused = true)]
    async fn test_owner_without_verification_dials_link_peer_after_the_grace() {
        LocalSet::new()
            .run_until(async {
                let lan_b = sock("10.1.0.20:7411");
                let (a, mut egress) = driven_zode("fd5a::10", "a", None);
                set_topology(&a, vec![lan_link("b", "fd5a::20", 7411, lan_b, 1)]);
                tokio::time::sleep(LAN_PROBE_GRACE - Duration::from_millis(10)).await;
                assert!(zode_connections(&a).is_empty(), "the first dial is held");
                tokio::time::sleep(Duration::from_millis(20)).await;
                assert_eq!(connection_addrs(&a), vec![peer_addr(7411)]);
                let probes = probes_sent(&a, &mut egress);
                assert_eq!(probes.len(), 3);
                assert!(probes.iter().all(|(dst, _)| *dst == lan_b));
            })
            .await
    }

    /// L4, L5, L6: a real reply from the LAN candidate during the grace
    /// dials it at once; the connection's peer entry is at the LAN address
    /// (keep-alives follow it), and the rule 6 redial goes there too, while
    /// `dial_addr` stays `Link.peer`.
    #[tokio::test(start_paused = true)]
    async fn test_verification_during_the_grace_dials_the_lan_address_at_once() {
        LocalSet::new()
            .run_until(async {
                let (a, mut egress, b, _eb, lan_a, lan_b) = lan_pair(7412, 1);
                settle().await;
                let (dst, probe) = probes_sent(&a, &mut egress).remove(0);
                assert_eq!(dst, lan_b);
                let reply = answer(&b, probe, lan_a).expect("b answers");
                tokio::time::sleep(Duration::from_millis(200)).await;
                let counters = crate::counters::FastpathCounters::default();
                deliver(&a, reply, lan_b, &counters);
                settle().await;
                assert_eq!(verified(&counters), 1);
                assert_eq!(connection_addrs(&a), vec![lan_b], "dialed at once");
                let record = record_of(&a, "b");
                assert_eq!(record.dial_addr, Some(peer_addr(7412)));

                let first = record.link_id.unwrap();
                a.process_link_state_event(first, LinkEvent::Close(TerminateReason::Reset))
                    .unwrap();
                // The redial comes once the closed attempt has let go of
                // the address (rule 6 retries about once a second).
                tokio::time::sleep(Duration::from_millis(3500)).await;
                let redial = record_of(&a, "b").link_id.unwrap();
                assert_ne!(redial, first);
                assert_eq!(connection_addrs(&a), vec![lan_b], "the redial too");
            })
            .await
    }

    /// L4: a real reply from another source, or to a run a key change has
    /// since replaced, verifies nothing: the owner dials `Link.peer` after
    /// the grace.
    #[tokio::test(start_paused = true)]
    async fn test_reply_from_another_source_or_to_a_replaced_run_does_not_verify() {
        LocalSet::new()
            .run_until(async {
                let counters = crate::counters::FastpathCounters::default();

                let (a, mut egress, b, _eb, lan_a, lan_b) = lan_pair(7413, 1);
                settle().await;
                let (_, probe) = probes_sent(&a, &mut egress).remove(0);
                let reply = answer(&b, probe, lan_a).expect("b answers");
                let other_port = SocketAddr::new(lan_b.ip(), lan_b.port() + 1);
                deliver(&a, reply, other_port, &counters);
                tokio::time::sleep(LAN_PROBE_GRACE - Duration::from_millis(20)).await;
                assert!(zode_connections(&a).is_empty());
                tokio::time::sleep(Duration::from_millis(30)).await;
                assert_eq!(connection_addrs(&a), vec![peer_addr(7413)]);

                let (a, mut egress, b, _eb, lan_a, lan_b) = lan_pair(7414, 1);
                settle().await;
                let (_, probe) = probes_sent(&a, &mut egress).remove(0);
                let reply = answer(&b, probe, lan_a).expect("b answers");
                // The key changes: a new run replaces the one b answered.
                set_topology(&a, vec![lan_link("b", "fd5a::20", 7414, lan_b, 2)]);
                deliver(&a, reply, lan_b, &counters);
                tokio::time::sleep(LAN_PROBE_GRACE - Duration::from_millis(20)).await;
                assert!(zode_connections(&a).is_empty());
                tokio::time::sleep(Duration::from_millis(30)).await;
                assert_eq!(connection_addrs(&a), vec![peer_addr(7414)]);

                assert_eq!(verified(&counters), 0);
            })
            .await
    }

    /// L1, L2: the non-owner probes too (to open its firewalls), and its
    /// run verifies on a real reply, but it never dials.
    #[tokio::test(start_paused = true)]
    async fn test_non_owner_probes_and_never_dials() {
        LocalSet::new()
            .run_until(async {
                let (owner, _eo, non_owner, mut egress, lan_owner, lan_non_owner) =
                    lan_pair(7415, 1);
                assert_eq!(record_of(&non_owner, "a").owner, Owner::Peer);
                tokio::time::sleep(Duration::from_millis(1100)).await;
                let mut probes = probes_sent(&non_owner, &mut egress);
                assert_eq!(probes.len(), 3);
                assert!(probes.iter().all(|(dst, _)| *dst == lan_owner));
                let (_, last) = probes.pop().unwrap();
                let reply = answer(&owner, last, lan_non_owner).expect("the owner answers");
                let counters = crate::counters::FastpathCounters::default();
                deliver(&non_owner, reply, lan_owner, &counters);
                assert_eq!(verified(&counters), 1);
                tokio::time::sleep(PAST_THE_WINDOW_AND_CLOSE).await;
                assert!(
                    zode_connections(&non_owner).is_empty(),
                    "the non-owner dialed"
                );
            })
            .await
    }

    /// The probes waiting in `egress` to `dst` ([probes_sent]): how many.
    fn probes_to(asm: &Arc<Assembly>, egress: &mut EgressRx, dst: SocketAddr) -> usize {
        probes_sent(asm, egress)
            .iter()
            .filter(|(to, _)| *to == dst)
            .count()
    }

    /// L2: a run starts when a link is new, when its LAN candidate or key
    /// changes, and when the owner opens a new window, and on no other
    /// `setTopology`.
    #[tokio::test(start_paused = true)]
    async fn test_probe_runs_restart_only_on_their_triggers() {
        LocalSet::new()
            .run_until(async {
                let (lan, moved) = (sock("10.1.0.9:7416"), sock("10.1.0.9:7417"));
                let (a, mut egress) = driven_zode("fd5a::10", "a", None);
                let link = |lan_peer, key| vec![lan_link("b", "fd5a::9", 7416, lan_peer, key)];
                for _ in 0..5 {
                    set_topology(&a, link(lan, 1));
                    tokio::time::sleep(Duration::from_millis(700)).await;
                }
                tokio::time::sleep(Duration::from_secs(3)).await;
                assert_eq!(probes_to(&a, &mut egress, lan), 3, "the same topology");
                set_topology(&a, link(lan, 2));
                tokio::time::sleep(Duration::from_secs(3)).await;
                assert_eq!(probes_to(&a, &mut egress, lan), 3, "a new key");
                set_topology(&a, link(moved, 2));
                tokio::time::sleep(Duration::from_secs(3)).await;
                assert_eq!(probes_to(&a, &mut egress, moved), 3, "a new LAN candidate");

                // The owner: a push inside its window starts no run; one
                // after the window failed does (rule 13).
                let lan = sock("10.1.0.20:7418");
                let (a, mut egress) = driven_zode("fd5a::10", "a", None);
                let link = vec![lan_link("c", "fd5a::20", 7418, lan, 1)];
                set_topology(&a, link.clone());
                tokio::time::sleep(Duration::from_secs(3)).await;
                set_topology(&a, link.clone());
                tokio::time::sleep(Duration::from_secs(3)).await;
                assert_eq!(probes_to(&a, &mut egress, lan), 3, "inside the window");
                tokio::time::sleep(PAST_THE_WINDOW).await;
                assert_eq!(record_of(&a, "c").state, RecordState::Failed);
                set_topology(&a, link);
                tokio::time::sleep(Duration::from_secs(3)).await;
                assert_eq!(probes_to(&a, &mut egress, lan), 3, "the retry's window");
            })
            .await
    }

    /// L3, A1: an answering window is open for every keyed link that is
    /// not up, owner or not, with or without a LAN candidate, and for no
    /// unkeyed link. Link up closes it, and so does leaving the topology.
    /// A window that expired is reopened by an unchanged push, which starts
    /// no run.
    #[tokio::test(start_paused = true)]
    async fn test_answering_windows_follow_the_links() {
        LocalSet::new()
            .run_until(async {
                let (a, mut egress) = driven_zode("fd5a::10", "a", None);
                let mut no_lan_peer =
                    lan_link("owns-no-lan", "fd5a::21", 7421, sock("10.1.0.21:7421"), 3);
                no_lan_peer.lan_peer = None;
                let waits_lan = sock("10.1.0.8:7422");
                let links = |with_waits: bool| {
                    let mut links = vec![
                        lan_link("owns", "fd5a::20", 7420, sock("10.1.0.20:7420"), 1),
                        no_lan_peer.clone(),
                        peer("unkeyed", "fd5a::22", 7423),
                        lan_link("waits-2", "fd5a::7", 7424, sock("10.1.0.7:7424"), 5),
                    ];
                    if with_waits {
                        links.push(lan_link("waits", "fd5a::8", 7422, waits_lan, 2));
                    }
                    links
                };
                set_topology(&a, links(true));
                for key in [1, 2, 3, 5] {
                    assert!(answers(&a, key, 1), "key {key}");
                }
                assert!(!answers(&a, 4, 1), "no window for an unkeyed link");

                // Link up closes the owner's window.
                tokio::time::sleep(LAN_PROBE_GRACE + Duration::from_millis(10)).await;
                let link_id = record_of(&a, "owns").link_id.expect("dialed");
                bring_up(&a, link_id, "owns");
                assert!(!answers(&a, 1, 2), "link up closed it");
                // The up link stays up while the test waits below.
                let up = link_id;

                // Leaving the topology closes the non-owner's window.
                set_topology(&a, links(false));
                assert!(!answers(&a, 2, 2), "left the topology");

                // An expired window is reopened by an unchanged push (A1),
                // which starts no probe run. The windows run on the std
                // clock, which paused tokio time does not move, so the test
                // ages the window itself.
                sleep_answering_keep_alives(&a, up, Duration::from_secs(3)).await;
                zbolt_sent(&a, &mut egress);
                let aged = std::time::Instant::now() - crate::zode_link_record::LINK_UP_WINDOW;
                a.probes.answering.open_at("waits-2", pair_key(5), aged);
                assert!(!answers(&a, 5, 3), "expired");
                set_topology(&a, links(false));
                assert!(answers(&a, 5, 4), "reopened");
                sleep_answering_keep_alives(&a, up, Duration::from_secs(3)).await;
                assert!(probes_sent(&a, &mut egress).is_empty(), "no run");
            })
            .await
    }

    /// A1, rule 13a: a LAN link that went down on both ends comes back
    /// over the LAN address on the unchanged re-proposal. The owner's new
    /// window probes; the non-owner, whose record is down, answers, and
    /// starts no run of its own.
    #[tokio::test(start_paused = true)]
    async fn test_down_link_reprobe_is_answered_by_the_non_owner() {
        LocalSet::new()
            .run_until(async {
                let (a, mut egress_a, b, mut egress_b, lan_a, lan_b) = lan_pair(7425, 1);
                let links_a = vec![lan_link("b", "fd5a::20", 7425, lan_b, 1)];
                let links_b = vec![lan_link("a", "fd5a::10", 7426, lan_a, 1)];
                let counters = crate::counters::FastpathCounters::default();
                // `a` dials over the LAN when b answers its first probe.
                let dial_over_the_lan = |egress: &mut EgressRx| {
                    let (_, probe) = probes_sent(&a, egress).remove(0);
                    let reply = answer(&b, probe, lan_a).expect("b answers");
                    deliver(&a, reply, lan_b, &counters);
                };
                settle().await;
                dial_over_the_lan(&mut egress_a);
                settle().await;
                assert_eq!(connection_addrs(&a), vec![lan_b]);
                let dialed = record_of(&a, "b").link_id.unwrap();
                bring_up(&a, dialed, "b");
                let answered = answered_up(&b, "a", 7627);

                for (asm, link_id) in [(&a, dialed), (&b, answered)] {
                    asm.process_link_state_event(link_id, LinkEvent::Close(TerminateReason::Reset))
                        .unwrap();
                }
                tokio::time::sleep(Duration::from_secs(5)).await;
                assert_eq!(record_of(&a, "b").state, RecordState::Down);
                assert_eq!(record_of(&b, "a").state, RecordState::Down);
                zbolt_sent(&a, &mut egress_a);
                zbolt_sent(&b, &mut egress_b);

                set_topology(&b, links_b);
                set_topology(&a, links_a);
                settle().await;
                dial_over_the_lan(&mut egress_a);
                settle().await;
                assert_eq!(verified(&counters), 2);
                assert_eq!(connection_addrs(&a), vec![lan_b], "back over the LAN");
                tokio::time::sleep(Duration::from_secs(3)).await;
                assert!(probes_sent(&b, &mut egress_b).is_empty(), "b started a run");
            })
            .await
    }

    /// H4, defence in depth: a LAN candidate outside the private ranges is
    /// ignored: nothing probes it, and the owner dials `Link.peer` at once.
    #[tokio::test(start_paused = true)]
    async fn test_lan_peer_outside_the_private_ranges_is_ignored() {
        LocalSet::new()
            .run_until(async {
                let (a, mut egress) = driven_zode("fd5a::10", "a", None);
                let public = sock("198.51.100.7:7430");
                set_topology(&a, vec![lan_link("b", "fd5a::20", 7430, public, 1)]);
                assert_eq!(record_of(&a, "b").lan_peer, None);
                assert_eq!(connection_addrs(&a), vec![peer_addr(7430)]);
                tokio::time::sleep(Duration::from_secs(3)).await;
                assert!(probes_sent(&a, &mut egress).is_empty());
            })
            .await
    }

    /// A2 (L3a), the order of the operator decision of 2026-11-14: the owner's first run ends unanswered and
    /// it dials `Link.peer`. When the late non-owner's probe reaches it,
    /// it runs exactly once more in that window; a reply to that run makes
    /// its next redial go to the LAN address. A probe from another source,
    /// or on the non-owner, starts nothing.
    #[tokio::test(start_paused = true)]
    async fn test_owner_reprobes_once_when_the_late_non_owner_probes_it() {
        LocalSet::new()
            .run_until(async {
                let (lan_a, lan_b) = (sock("10.1.0.10:7450"), sock("10.1.0.20:7450"));
                let (a, mut egress_a) = driven_zode("fd5a::10", "a", None);
                let (b, mut egress_b) = driven_zode("fd5a::20", "b", None);
                set_topology(&a, vec![lan_link("b", "fd5a::20", 7450, lan_b, 1)]);
                tokio::time::sleep(LAN_PROBE_GRACE + Duration::from_millis(10)).await;
                assert_eq!(connection_addrs(&a), vec![peer_addr(7450)]);
                tokio::time::sleep(Duration::from_millis(3000)).await;
                assert_eq!(probes_sent(&a, &mut egress_a).len(), 3, "unanswered");

                // At 4 s the non-owner learns the link, and probes.
                set_topology(&b, vec![lan_link("a", "fd5a::10", 7451, lan_a, 1)]);
                settle().await;
                let (_, probe) = probes_sent(&b, &mut egress_b).remove(0);
                assert!(answer(&a, probe, lan_b).is_some(), "the owner answers");
                probe_received(&a, "b", lan_b);
                probe_received(&a, "b", lan_b);
                settle().await;
                let (_, again) = probes_sent(&a, &mut egress_a).remove(0);
                let reply = answer(&b, again, lan_a).expect("b answers");
                let counters = crate::counters::FastpathCounters::default();
                deliver(&a, reply, lan_b, &counters);
                assert_eq!(verified(&counters), 1);
                tokio::time::sleep(Duration::from_secs(2)).await;
                assert!(
                    probes_sent(&a, &mut egress_a).is_empty(),
                    "one triggered run per window, and it verified"
                );

                // Another source, or the non-owner, starts nothing. (b's
                // own run, from its topology, is over by now.)
                assert_eq!(probes_sent(&b, &mut egress_b).len(), 2, "b's run");
                probe_received(&a, "b", sock("10.1.0.21:7450"));
                probe_received(&b, "a", lan_a);
                settle().await;
                assert!(probes_sent(&a, &mut egress_a).is_empty());
                assert!(probes_sent(&b, &mut egress_b).is_empty());

                // The next redial goes to the verified LAN address.
                tokio::time::sleep(Duration::from_secs(3)).await;
                assert!(
                    connection_addrs(&a).contains(&lan_b),
                    "{:?}",
                    connection_addrs(&a)
                );
            })
            .await
    }

    /// The owner "a" of a same-NAT link to "b" (pair key `[1; 32]`, LAN
    /// candidates `lan_a` and `lan_b` at `port`) whose own run went
    /// unanswered, so its first dial went to `Link.peer` at the grace. At
    /// the grace plus 80 ms, while that run still waits for a reply, the
    /// late "b" learns the link and "a" answers b's first probe, as its
    /// fastpath would. Returns (a, a's egress, b, b's egress, lan_a,
    /// lan_b), with a's egress drained of its first run's probes. The
    /// caller keeps b's egress alive: b's run still sends.
    async fn owner_answers_a_probe_in_its_reply_wait(
        port: u16,
    ) -> (
        Arc<Assembly>,
        EgressRx,
        Arc<Assembly>,
        EgressRx,
        SocketAddr,
        SocketAddr,
    ) {
        let lan_a = SocketAddr::from(([10, 1, 0, 10], port));
        let lan_b = SocketAddr::from(([10, 1, 0, 20], port));
        let (a, mut egress_a) = driven_zode("fd5a::10", "a", None);
        let (b, mut egress_b) = driven_zode("fd5a::20", "b", None);
        set_topology(&a, vec![lan_link("b", "fd5a::20", port, lan_b, 1)]);
        tokio::time::sleep(LAN_PROBE_GRACE + Duration::from_millis(80)).await;
        assert_eq!(connection_addrs(&a), vec![peer_addr(port)]);
        assert_eq!(probes_to(&a, &mut egress_a, lan_b), 3, "unanswered");

        set_topology(&b, vec![lan_link("a", "fd5a::10", port + 1, lan_a, 1)]);
        settle().await;
        let (_, probe) = probes_sent(&b, &mut egress_b).remove(0);
        assert!(answer(&a, probe, lan_b).is_some(), "the owner answers");
        probe_received(&a, "b", lan_b);
        (a, egress_a, b, egress_b, lan_a, lan_b)
    }

    /// A2 (L3a, planner ruling, 2026-12-09): a probe from the LAN candidate that reaches
    /// the owner while its own run still waits for a reply starts a new run
    /// toward the candidate, replacing the waiting one, and marks the
    /// window triggered. A second such probe in the window starts nothing.
    #[tokio::test(start_paused = true)]
    async fn test_a_peer_probe_during_the_owner_s_reply_wait_triggers_a_run() {
        LocalSet::new()
            .run_until(async {
                let (a, mut egress, _b, _eb, _lan_a, lan_b) =
                    owner_answers_a_probe_in_its_reply_wait(7453).await;
                settle().await;
                assert_eq!(probes_to(&a, &mut egress, lan_b), 1, "a new run");
                let window = window_of(&record_of(&a, "b"));
                assert!(window.is_some());
                assert_eq!(record_of(&a, "b").lan_triggered, window);

                probe_received(&a, "b", lan_b);
                tokio::time::sleep(Duration::from_secs(3)).await;
                assert_eq!(
                    probes_to(&a, &mut egress, lan_b),
                    2,
                    "the rest of the triggered run, and no other"
                );
            })
            .await
    }

    /// A2, L5 (planner ruling, 2026-12-09): when the run that a probe in the owner's
    /// reply wait triggered verifies while the public attempt is still in
    /// flight, nothing dials at once, but the rule 6 redial after that
    /// attempt fails goes to the LAN candidate, not `Link.peer`.
    #[tokio::test(start_paused = true)]
    async fn test_a_late_verification_moves_the_next_redial_to_the_lan() {
        LocalSet::new()
            .run_until(async {
                let (a, mut egress, b, _eb, lan_a, lan_b) =
                    owner_answers_a_probe_in_its_reply_wait(7455).await;
                settle().await;
                let (_, probe) = probes_sent(&a, &mut egress).remove(0);
                let reply = answer(&b, probe, lan_a).expect("b answers");
                let counters = crate::counters::FastpathCounters::default();
                deliver(&a, reply, lan_b, &counters);
                settle().await;
                assert_eq!(verified(&counters), 1);
                let public = record_of(&a, "b").link_id.unwrap();
                assert_eq!(
                    connection_addrs(&a),
                    vec![peer_addr(7455)],
                    "the public attempt is still in flight"
                );

                // The public attempt fails at the keying timeout; the
                // redial follows about a second later.
                tokio::time::sleep(crate::config::ZODE_KEYING_TIMEOUT + Duration::from_secs(2))
                    .await;
                let redial = record_of(&a, "b").link_id.unwrap();
                assert_ne!(redial, public);
                assert_eq!(a.peer_table.get(redial).unwrap().substrate_addr, lan_b);
            })
            .await
    }

    /// A2 (L3a, L4): a peer probe that arrives after the fastpath verified
    /// a reply to the owner's run, but before the run's task published the
    /// verification, does not replace that run: the verification is kept
    /// and the owner dials the LAN candidate at once.
    #[tokio::test(start_paused = true)]
    async fn test_a_peer_probe_keeps_a_verified_run_it_would_replace() {
        LocalSet::new()
            .run_until(async {
                let (a, mut egress, b, _eb, lan_a, lan_b) = lan_pair(7457, 1);
                settle().await;
                let (_, probe) = probes_sent(&a, &mut egress).remove(0);
                let reply = answer(&b, probe, lan_a).expect("b answers");
                let counters = crate::counters::FastpathCounters::default();
                // Verified by the fastpath; the run's task has not run yet.
                deliver(&a, reply, lan_b, &counters);
                probe_received(&a, "b", lan_b);
                settle().await;
                assert_eq!(verified(&counters), 1);
                assert_eq!(connection_addrs(&a), vec![lan_b], "dialed at once");
            })
            .await
    }

    /// A2: the triggered check is once per owner window, not per pair key:
    /// a key change inside the window starts its own run (L2) but no second
    /// triggered one.
    #[tokio::test(start_paused = true)]
    async fn test_a_key_change_keeps_the_window_s_triggered_check() {
        LocalSet::new()
            .run_until(async {
                let lan_b = sock("10.1.0.20:7452");
                let (a, mut egress) = driven_zode("fd5a::10", "a", None);
                set_topology(&a, vec![lan_link("b", "fd5a::20", 7452, lan_b, 1)]);
                tokio::time::sleep(Duration::from_secs(3)).await;
                probe_received(&a, "b", lan_b);
                tokio::time::sleep(Duration::from_millis(2500)).await;
                assert_eq!(
                    probes_to(&a, &mut egress, lan_b),
                    6,
                    "run and triggered run"
                );

                set_topology(&a, vec![lan_link("b", "fd5a::20", 7452, lan_b, 2)]);
                tokio::time::sleep(Duration::from_millis(2500)).await;
                assert_eq!(probes_to(&a, &mut egress, lan_b), 3, "the new key's run");
                probe_received(&a, "b", lan_b);
                tokio::time::sleep(Duration::from_secs(1)).await;
                assert!(
                    matches!(record_of(&a, "b").state, RecordState::Dialing { .. }),
                    "still the same window"
                );
                assert_eq!(
                    probes_to(&a, &mut egress, lan_b),
                    0,
                    "no second triggered run"
                );
            })
            .await
    }

    /// A2: the once-per-window mark stays with the link record, not with
    /// the pair key: a topology that drops the LAN fields and brings them
    /// back inside the same owner window starts its own run (L2) but no
    /// second triggered one.
    #[tokio::test(start_paused = true)]
    async fn test_losing_the_key_keeps_the_window_s_triggered_check() {
        LocalSet::new()
            .run_until(async {
                let lan_b = sock("10.1.0.20:7452");
                let (a, mut egress) = driven_zode("fd5a::10", "a", None);
                set_topology(&a, vec![lan_link("b", "fd5a::20", 7452, lan_b, 1)]);
                tokio::time::sleep(Duration::from_secs(3)).await;
                probe_received(&a, "b", lan_b);
                tokio::time::sleep(Duration::from_millis(2500)).await;
                assert_eq!(
                    probes_to(&a, &mut egress, lan_b),
                    6,
                    "run and triggered run"
                );

                set_topology(&a, vec![peer("b", "fd5a::20", 7452)]);
                set_topology(&a, vec![lan_link("b", "fd5a::20", 7452, lan_b, 1)]);
                tokio::time::sleep(Duration::from_millis(2500)).await;
                assert_eq!(probes_to(&a, &mut egress, lan_b), 3, "the L2 run");
                probe_received(&a, "b", lan_b);
                tokio::time::sleep(Duration::from_secs(1)).await;
                assert!(
                    matches!(record_of(&a, "b").state, RecordState::Dialing { .. }),
                    "still the same window"
                );
                assert_eq!(
                    probes_to(&a, &mut egress, lan_b),
                    0,
                    "no second triggered run"
                );
            })
            .await
    }

    /// L4: a verification belongs to the LAN candidate it was made for. A
    /// topology that moves the candidate away and back inside the same
    /// owner window and key does not bring the old verification back: the
    /// path must verify again before a dial uses it.
    #[tokio::test(start_paused = true)]
    async fn test_a_candidate_change_forgets_the_verification() {
        LocalSet::new()
            .run_until(async {
                let lan_b = sock("10.1.0.20:7452");
                let lan_c = sock("10.1.0.30:7452");
                let (a, _egress) = driven_zode("fd5a::10", "a", None);
                set_topology(&a, vec![lan_link("b", "fd5a::20", 7452, lan_b, 1)]);
                tokio::time::sleep(Duration::from_millis(100)).await;
                assert!(a.zode_links.set_verified("b", lan_b));
                let target = |a: &Arc<Assembly>| {
                    let inner = a.zode_links.inner.lock().unwrap();
                    let (_, record) = inner.records.get("b").unwrap();
                    dial_target(record, inner.lan.get("b"))
                };
                assert_eq!(target(&a), Some(lan_b), "verified");

                set_topology(&a, vec![lan_link("b", "fd5a::20", 7452, lan_c, 1)]);
                set_topology(&a, vec![lan_link("b", "fd5a::20", 7452, lan_b, 1)]);
                assert!(
                    matches!(record_of(&a, "b").state, RecordState::Dialing { .. }),
                    "still the same window"
                );
                assert_eq!(
                    target(&a),
                    Some(sock("127.0.0.1:7452")),
                    "not verified again yet"
                );
            })
            .await
    }

    /// L1, L3: a relay given LAN fields probes nothing and answers nothing.
    #[tokio::test(start_paused = true)]
    async fn test_relay_probes_and_answers_nothing() {
        LocalSet::new()
            .run_until(async {
                let (relay, mut egress) = driven_relay("fd5a::10", "relay");
                set_topology(
                    &relay,
                    vec![
                        lan_link("za", "fd5a::1", 7431, sock("10.1.0.1:7431"), 1),
                        lan_link("zb", "fd5a::20", 7432, sock("10.1.0.20:7432"), 2),
                    ],
                );
                tokio::time::sleep(Duration::from_secs(3)).await;
                assert!(zbolt_sent(&relay, &mut egress).is_empty());
                assert!(!answers(&relay, 1, 1) && !answers(&relay, 2, 1));
            })
            .await
    }

    /// The V3 acceptance's sink (H1, H3): a LAN candidate that is no Zode,
    /// only a UDP sink, pushed for two minutes on two links with a key
    /// change at every push, and fed forged replies. It gets nothing but
    /// probes the budget lets out, never a ZDP byte or a dial, and nothing
    /// verifies.
    #[tokio::test(start_paused = true)]
    async fn test_lan_peer_sink_gets_only_metered_probes() {
        use crate::zbolt::budget::{PROBE_DEST_MAX, PROBE_DEST_WINDOW};
        use crate::zbolt::wire::{Message, ProbeFields};
        LocalSet::new()
            .run_until(async {
                let sink = sock("10.99.0.7:7400");
                let (a, mut egress) = driven_zode("fd5a::10", "a", None);
                let counters = crate::counters::FastpathCounters::default();
                let start = tokio::time::Instant::now();
                let mut at_sink = Vec::new();
                for step in 0..240u32 {
                    if step % 4 == 0 {
                        let key = if step % 8 == 0 { 11 } else { 12 };
                        let links = vec![
                            lan_link("b", "fd5a::20", 7440, sink, key),
                            lan_link("c", "fd5a::5", 7441, sink, key),
                        ];
                        set_topology(&a, links);
                        assert_eq!(record_of(&a, "b").owner, Owner::ThisZode);
                        assert_eq!(record_of(&a, "c").owner, Owner::Peer);
                        let mut forged = ProbeFields {
                            key_id: pair_key(key).key_id(),
                            nonce: [0; 16],
                            tag: [0; 16],
                        };
                        aws_lc_rs::rand::fill(&mut forged.nonce).unwrap();
                        aws_lc_rs::rand::fill(&mut forged.tag).unwrap();
                        deliver(&a, Message::ProbeReply(forged), sink, &counters);
                        // A2 driven as an attacker would: "probes" from
                        // the sink, for both links.
                        probe_received(&a, "b", sink);
                        probe_received(&a, "c", sink);
                    }
                    for (dst, message) in to_addr_sent(&a, &mut egress) {
                        if dst == sink {
                            assert!(matches!(message, Some(Message::Probe(_))), "{message:?}");
                            at_sink.push(tokio::time::Instant::now() - start);
                        }
                    }
                    for addr in connection_addrs(&a) {
                        assert_eq!(addr, peer_addr(7440), "a dialed only Link.peer");
                    }
                    a.peer_table.for_each(|(_, peer)| {
                        assert_ne!(peer.substrate_addr, sink, "a peer entry at the sink");
                    });
                    tokio::time::sleep(Duration::from_millis(500)).await;
                }
                assert!(!at_sink.is_empty(), "no probe reached the sink");
                for (i, from) in at_sink.iter().enumerate() {
                    let in_window = at_sink[i..]
                        .iter()
                        .take_while(|at| **at < *from + PROBE_DEST_WINDOW)
                        .count();
                    assert!(in_window <= PROBE_DEST_MAX, "{in_window} from {from:?}");
                }
                assert_eq!(verified(&counters), 0);
            })
            .await
    }

    /// The initial link's topology entry without a `peer` leaves the
    /// initial record alone: it keeps dialing the configured address.
    #[tokio::test(start_paused = true)]
    async fn test_initial_link_entry_without_peer_is_untouched() {
        LocalSet::new()
            .run_until(async {
                let (asm, _egress) = driven_zode("fd5a::20", "b", Some("relay@127.0.0.1:7122"));
                start_initial_link(&asm);
                set_topology(&asm, vec![unaddressed("relay", "fd5a::1")]);
                let record = record_of(&asm, "relay");
                assert_eq!(record.kind, Kind::Initial);
                assert_eq!(record.dial_addr, Some("127.0.0.1:7122".parse().unwrap()));
                assert_eq!(zode_connections(&asm).len(), 1);
            })
            .await
    }

    /// Rule 11: the initial link is dialed at startup and redialed with
    /// backoff after each failed attempt; it is never failed.
    #[tokio::test(start_paused = true)]
    async fn test_initial_link_redials_until_it_comes_up() {
        LocalSet::new()
            .run_until(async {
                let (asm, _egress) = driven_zode("fd5a::20", "b", Some("relay@127.0.0.1:7118"));
                start_initial_link(&asm);
                let first = record_of(&asm, "relay").link_id.unwrap();
                // The attempt times out keying, closes, and is redialed.
                tokio::time::sleep(Duration::from_secs(5)).await;
                let record = record_of(&asm, "relay");
                assert_ne!(record.state, RecordState::Failed);
                let again = record.link_id.expect("redialed");
                assert_ne!(again, first);
                bring_up(&asm, again, "relay");
                assert_eq!(record_of(&asm, "relay").state, RecordState::Up);
            })
            .await
    }

    /// The issue's "initial-link close": the relay closes the endpoint's
    /// initial link; the endpoint goes down, redials, and ends with exactly
    /// one link. A topology without the relay never closes it (rule 12
    /// does not apply to the initial link).
    #[tokio::test(start_paused = true)]
    async fn test_initial_link_close_redials_to_one_link() {
        LocalSet::new()
            .run_until(async {
                let (asm, _egress) = driven_zode("fd5a::20", "b", Some("relay@127.0.0.1:7119"));
                start_initial_link(&asm);
                let first = record_of(&asm, "relay").link_id.unwrap();
                bring_up(&asm, first, "relay");
                set_topology(&asm, vec![]);
                assert_eq!(record_of(&asm, "relay").state, RecordState::Up);

                asm.process_link_state_event(
                    first,
                    LinkEvent::ReceivedTerminateLink(TerminateReason::Reset),
                )
                .unwrap();
                settle().await;
                assert_eq!(record_of(&asm, "relay").state, RecordState::Down);
                tokio::time::sleep(crate::zode_link_record::INITIAL_LINK_BACKOFF_MIN).await;
                let second = record_of(&asm, "relay").link_id.expect("redialed");
                bring_up(&asm, second, "relay");
                assert_eq!(zode_connections(&asm), vec![second]);
            })
            .await
    }

    /// The initial-link rule wins when the relay is also in the topology:
    /// the endpoint keeps its initial record and dials the configured
    /// address, not the topology's.
    #[tokio::test(start_paused = true)]
    async fn test_initial_link_in_topology_keeps_the_initial_rule() {
        LocalSet::new()
            .run_until(async {
                let (asm, _egress) = driven_zode("fd5a::20", "b", Some("relay@127.0.0.1:7120"));
                start_initial_link(&asm);
                set_topology(&asm, vec![peer("relay", "fd5a::1", 7999)]);
                let record = record_of(&asm, "relay");
                assert_eq!(record.kind, Kind::Initial);
                assert_eq!(record.dial_addr, Some("127.0.0.1:7120".parse().unwrap()));
                assert_eq!(zode_connections(&asm).len(), 1);
            })
            .await
    }

    // ---- who dials changes: Link.reverseDial (org-zpr/zl-zipline#382) ----

    /// `link` with `reverse_dial` set: the higher ZPR address dials it.
    fn reversed(mut link: zpr::vsapi_types::Link) -> zpr::vsapi_types::Link {
        link.reverse_dial = true;
        link
    }

    /// Close the up connection `link_id`, as when its peer closes it, and let
    /// it finish: its record goes down.
    async fn lose(asm: &Arc<Assembly>, link_id: LinkId) {
        asm.process_link_state_event(
            link_id,
            LinkEvent::ReceivedTerminateLink(TerminateReason::Reset),
        )
        .unwrap();
        settle().await;
    }

    /// After a visa-service restart every link counts as down until both ends
    /// have reported, so the owner of an up link can be sent it with `peer`
    /// unset (the delivery condition holds the address back). The link still
    /// names its peer, so it stays up, on the same connection and reported
    /// `up`. Once it is lost it is not dialed until its address comes (rule
    /// 13b), but the loss stays listed and named ("Reporting contract").
    #[tokio::test(start_paused = true)]
    async fn test_up_owned_link_survives_a_topology_without_its_peer_address() {
        LocalSet::new()
            .run_until(async {
                let (asm, _egress) = driven_zode("fd5a::10", "a", None);
                set_topology(&asm, vec![peer("b", "fd5a::20", 7501)]);
                let link_id = record_of(&asm, "b").link_id.unwrap();
                bring_up(&asm, link_id, "b");

                set_topology(&asm, vec![unaddressed("b", "fd5a::20")]);
                settle().await;
                let record = record_of(&asm, "b");
                assert_eq!(record.state, RecordState::Up);
                assert_eq!(record.link_id, Some(link_id));
                assert_eq!(zode_connections(&asm), vec![link_id]);
                assert_eq!(listed(&asm), vec![("b".to_owned(), Reported::Up)]);

                lose(&asm, link_id).await;
                set_topology(&asm, vec![unaddressed("b", "fd5a::20")]);
                let record = record_of(&asm, "b");
                assert_eq!(record.state, RecordState::Down);
                assert!(record.lost > 0);
                assert!(zode_connections(&asm).is_empty(), "nowhere to dial");
                assert_eq!(listed(&asm), vec![("b".to_owned(), Reported::Down)]);
                set_topology(&asm, vec![peer("b", "fd5a::20", 7501)]);
                assert!(record_of(&asm, "b").link_id.is_some(), "dialed again");
            })
            .await
    }

    /// An up link outlives a topology that names the other dialer, at the end
    /// that dialed it and at the end that answered, with and without `peer`.
    /// It keeps its owner while it is up. After a loss the next topology moves
    /// the dial to the new owner.
    #[tokio::test(start_paused = true)]
    async fn test_up_link_survives_a_flip_and_follows_the_new_owner_after_a_loss() {
        LocalSet::new()
            .run_until(async {
                let (low, _el) = driven_zode("fd5a::10", "low", None);
                let (high, _eh) = driven_zode("fd5a::20", "high", None);
                let to_high = peer("high", "fd5a::20", 7502);
                let to_low = peer("low", "fd5a::10", 7503);
                set_topology(&low, vec![to_high.clone()]);
                set_topology(&high, vec![to_low.clone()]);
                let dialed = record_of(&low, "high").link_id.unwrap();
                bring_up(&low, dialed, "high");
                let answered = answered_up(&high, "low", 7504);

                set_topology(&low, vec![reversed(to_high.clone())]);
                set_topology(&high, vec![reversed(unaddressed("low", "fd5a::10"))]);
                set_topology(&high, vec![reversed(to_low.clone())]);
                settle().await;
                for (asm, cn, link_id, owner) in [
                    (&low, "high", dialed, Owner::ThisZode),
                    (&high, "low", answered, Owner::Peer),
                ] {
                    let record = record_of(asm, cn);
                    assert_eq!(record.state, RecordState::Up, "{cn}");
                    assert_eq!(record.link_id, Some(link_id), "{cn}");
                    assert_eq!(record.owner, owner, "{cn}: the end that dialed it");
                    assert_eq!(zode_connections(asm), vec![link_id], "{cn}");
                    lose(asm, link_id).await;
                    assert_eq!(record_of(asm, cn).state, RecordState::Down, "{cn}");
                }

                set_topology(&low, vec![reversed(to_high)]);
                set_topology(&high, vec![reversed(to_low)]);
                assert_eq!(record_of(&low, "high").owner, Owner::Peer);
                assert_eq!(record_of(&low, "high").state, RecordState::Down);
                assert!(zode_connections(&low).is_empty(), "the old owner waits");
                assert_eq!(record_of(&high, "low").owner, Owner::ThisZode);
                assert_eq!(connection_addrs(&high), vec![peer_addr(7503)]);
            })
            .await
    }

    /// The new owner's connection can replace a link this Zode dialed and has
    /// not yet noticed is dead (rule 5). The record then says the peer dialed.
    #[tokio::test(start_paused = true)]
    async fn test_the_new_owners_dial_replaces_a_link_this_zode_dialed() {
        LocalSet::new()
            .run_until(async {
                let (asm, _egress) = driven_zode("fd5a::10", "a", None);
                set_topology(&asm, vec![peer("b", "fd5a::20", 7505)]);
                let old = record_of(&asm, "b").link_id.unwrap();
                bring_up(&asm, old, "b");
                set_topology(&asm, vec![reversed(peer("b", "fd5a::20", 7505))]);

                let new = answered_up(&asm, "b", 7506);
                settle().await;
                let record = record_of(&asm, "b");
                assert_eq!(record.state, RecordState::Up);
                assert_eq!(record.link_id, Some(new));
                assert_eq!(record.owner, Owner::Peer);
                assert_eq!(zode_connections(&asm), vec![new]);
            })
            .await
    }

    /// The first attempt failed and the dial moves to the peer: this Zode
    /// stops listing `failed`, punches, never dials, and goes up when the peer
    /// dials in.
    #[tokio::test(start_paused = true)]
    async fn test_flip_after_a_failure_leaves_the_dial_to_the_peer() {
        LocalSet::new()
            .run_until(async {
                let (asm, mut egress) = driven_zode("fd5a::10", "a", None);
                set_topology(&asm, vec![peer("b", "fd5a::20", 7507)]);
                tokio::time::sleep(PAST_THE_WINDOW_AND_CLOSE).await;
                assert_eq!(listed(&asm), vec![("b".to_owned(), Reported::Failed)]);
                assert!(punches_sent(&asm, &mut egress).is_empty());

                set_topology(&asm, vec![reversed(peer("b", "fd5a::20", 7507))]);
                let record = record_of(&asm, "b");
                assert_eq!(record.owner, Owner::Peer);
                assert_eq!(record.state, RecordState::Idle);
                assert!(record.last_failure.is_some(), "link show keeps it");
                assert_eq!(listed(&asm), vec![]);
                assert!(asm.zode_links.report_pending(), "`failed` is withdrawn");
                tokio::time::sleep(PAST_THE_WINDOW_AND_CLOSE).await;
                assert!(zode_connections(&asm).is_empty(), "the non-owner dialed");
                assert_eq!(punches_sent(&asm, &mut egress), vec![peer_addr(7507); 10]);
                assert_eq!(listed(&asm), vec![], "a non-owner never lists failed");

                let link_id = answered_up(&asm, "b", 7508);
                assert_eq!(record_of(&asm, "b").link_id, Some(link_id));
                assert_eq!(listed(&asm), vec![("b".to_owned(), Reported::Up)]);
            })
            .await
    }

    /// The dial moves to the peer inside this Zode's window: the attempt in
    /// flight is closed, and neither the old window's redials nor its end does
    /// anything any more.
    #[tokio::test(start_paused = true)]
    async fn test_flip_inside_the_window_closes_the_attempt() {
        LocalSet::new()
            .run_until(async {
                let (asm, _egress) = driven_zode("fd5a::10", "a", None);
                set_topology(&asm, vec![peer("b", "fd5a::20", 7509)]);
                assert_eq!(zode_connections(&asm).len(), 1);
                set_topology(&asm, vec![reversed(peer("b", "fd5a::20", 7509))]);
                assert_eq!(record_of(&asm, "b").link_id, None);
                tokio::time::sleep(PAST_THE_WINDOW_AND_CLOSE).await;
                assert!(zode_connections(&asm).is_empty());
                assert_eq!(record_of(&asm, "b").state, RecordState::Idle);
                assert_eq!(listed(&asm), vec![]);
            })
            .await
    }

    /// The dial moves to this Zode. The visa service first names the link
    /// without `peer`, until the other end has acknowledged its topology: that
    /// only stops the punching. The version that carries `peer` opens a
    /// window, which names that version as its attempt.
    #[tokio::test(start_paused = true)]
    async fn test_flip_gives_the_dial_to_a_waiting_zode() {
        LocalSet::new()
            .run_until(async {
                let (asm, mut egress) = driven_zode("fd5a::20", "b", None);
                assert!(set_topology_at(&asm, vec![peer("a", "fd5a::10", 7510)], 1));
                tokio::time::sleep(PAST_THE_WINDOW_AND_CLOSE).await;
                assert_eq!(punches_sent(&asm, &mut egress).len(), 10);

                let held = reversed(unaddressed("a", "fd5a::10"));
                assert!(set_topology_at(&asm, vec![held], 2));
                let record = record_of(&asm, "a");
                assert_eq!(record.owner, Owner::ThisZode);
                assert_eq!(record.state, RecordState::Idle);
                assert!(zode_connections(&asm).is_empty());

                let ours = reversed(peer("a", "fd5a::10", 7510));
                assert!(set_topology_at(&asm, vec![ours], 3));
                assert_eq!(record_of(&asm, "a").owner, Owner::ThisZode);
                assert_eq!(connection_addrs(&asm), vec![peer_addr(7510)]);
                tokio::time::sleep(PAST_THE_WINDOW_AND_CLOSE).await;
                assert_eq!(listed(&asm), vec![("a".to_owned(), Reported::Failed)]);
                assert_eq!(record_of(&asm, "a").attempt, 3);
                assert!(punches_sent(&asm, &mut egress).is_empty());
            })
            .await
    }

    /// A change of owner keeps the record, so a loss stays listed and named
    /// ("Reporting contract"): `down` with its `lost`, whichever end dials
    /// next. A non-owner's entry names no attempt.
    #[tokio::test(start_paused = true)]
    async fn test_a_loss_survives_a_flip_both_ways() {
        LocalSet::new()
            .run_until(async {
                let (asm, _egress) = driven_zode("fd5a::10", "a", None);
                set_topology(&asm, vec![peer("b", "fd5a::20", 7511)]);
                let link_id = record_of(&asm, "b").link_id.unwrap();
                bring_up(&asm, link_id, "b");
                lose(&asm, link_id).await;
                let lost = record_of(&asm, "b").lost;
                assert!(lost > 0);

                set_topology(&asm, vec![reversed(peer("b", "fd5a::20", 7511))]);
                assert_eq!(
                    asm.zode_links.snapshot(),
                    vec![LinkStateReport {
                        peer_cn: "b".to_owned(),
                        state: Reported::Down,
                        attempt: 0,
                        lost,
                    }]
                );
                set_topology(&asm, vec![peer("b", "fd5a::20", 7511)]);
                assert_eq!(record_of(&asm, "b").lost, lost);
                assert_eq!(listed(&asm), vec![("b".to_owned(), Reported::Down)]);
                assert!(record_of(&asm, "b").link_id.is_some(), "ours to dial");
            })
            .await
    }

    /// The dial moves to this Zode while its peer's address is still held back,
    /// after a loss no report has carried yet. The loss is still reported, and
    /// so is it once the link is up again: the link never left the topology.
    #[tokio::test(start_paused = true)]
    async fn test_a_loss_survives_a_flip_that_holds_the_address_back() {
        LocalSet::new()
            .run_until(async {
                let (asm, _egress) = driven_zode("fd5a::20", "b", None);
                set_topology(&asm, vec![peer("a", "fd5a::10", 7520)]);
                let link_id = answered_up(&asm, "a", 7521);
                lose(&asm, link_id).await;
                let lost = record_of(&asm, "a").lost;
                assert!(lost > 0);

                set_topology(&asm, vec![reversed(unaddressed("a", "fd5a::10"))]);
                assert!(zode_connections(&asm).is_empty(), "nowhere to dial");
                let held = asm.zode_links.snapshot();
                assert_eq!((held[0].state, held[0].lost), (Reported::Down, lost));

                set_topology(&asm, vec![reversed(peer("a", "fd5a::10", 7520))]);
                let link_id = record_of(&asm, "a").link_id.unwrap();
                bring_up(&asm, link_id, "a");
                let up = asm.zode_links.snapshot();
                assert_eq!((up[0].state, up[0].lost), (Reported::Up, lost));
            })
            .await
    }

    /// An owned link whose address is held back inside its window closes the
    /// attempt and lists nothing until the address is back.
    #[tokio::test(start_paused = true)]
    async fn test_holding_the_address_back_ends_the_window() {
        LocalSet::new()
            .run_until(async {
                let (asm, _egress) = driven_zode("fd5a::10", "a", None);
                set_topology(&asm, vec![peer("b", "fd5a::20", 7522)]);
                assert_eq!(zode_connections(&asm).len(), 1);
                set_topology(&asm, vec![unaddressed("b", "fd5a::20")]);
                assert_eq!(record_of(&asm, "b").state, RecordState::Idle);
                tokio::time::sleep(PAST_THE_WINDOW_AND_CLOSE).await;
                assert!(zode_connections(&asm).is_empty());
                assert_eq!(listed(&asm), vec![]);
            })
            .await
    }

    /// An owner whose peer's address is withdrawn stops the probe run of the
    /// window that ends with it (L1).
    #[tokio::test(start_paused = true)]
    async fn test_holding_the_address_back_stops_the_probe_run() {
        LocalSet::new()
            .run_until(async {
                let lan_b = sock("10.1.0.20:7525");
                let (asm, mut egress) = driven_zode("fd5a::10", "a", None);
                let link = lan_link("b", "fd5a::20", 7526, lan_b, 1);
                set_topology(&asm, vec![link.clone()]);
                settle().await;
                assert_eq!(probes_to(&asm, &mut egress, lan_b), 1);
                let mut held = link;
                held.peer = None;
                set_topology(&asm, vec![held]);
                tokio::time::sleep(PAST_THE_WINDOW_AND_CLOSE).await;
                assert_eq!(probes_to(&asm, &mut egress, lan_b), 0);
            })
            .await
    }

    /// While the new owner's address is held back it does not probe, but the
    /// link and its pair key are still in the topology: the replay cache
    /// stays, so a nonce answered before the change is not answered again.
    #[tokio::test(start_paused = true)]
    async fn test_holding_the_address_back_keeps_the_replay_cache() {
        LocalSet::new()
            .run_until(async {
                let lan_a = sock("10.1.0.10:7523");
                let (asm, mut egress) = driven_zode("fd5a::20", "b", None);
                let link = lan_link("a", "fd5a::10", 7524, lan_a, 1);
                set_topology(&asm, vec![link.clone()]);
                settle().await;
                assert_eq!(probes_to(&asm, &mut egress, lan_a), 1);
                let rng = aws_lc_rs::rand::SystemRandom::new();
                let [nonce]: [u8; 1] = aws_lc_rs::rand::generate(&rng).unwrap().expose();
                assert!(answers(&asm, 1, nonce));

                let mut held = reversed(link.clone());
                held.peer = None;
                set_topology(&asm, vec![held]);
                tokio::time::sleep(PAST_THE_WINDOW_AND_CLOSE).await;
                assert_eq!(probes_to(&asm, &mut egress, lan_a), 0);
                set_topology(&asm, vec![reversed(link)]);
                assert!(!answers(&asm, 1, nonce), "a replayed nonce");
                assert!(answers(&asm, 1, !nonce), "another nonce");
            })
            .await
    }

    /// The LAN rules follow the owner: the new owner holds its first dial for
    /// the grace, the old one drops its held dial, and the change itself
    /// starts a probe run at both ends (L2), with the pair key unchanged.
    #[tokio::test(start_paused = true)]
    async fn test_flip_moves_the_lan_hold_and_probes_again() {
        LocalSet::new()
            .run_until(async {
                let (low, mut el, high, mut eh, lan_low, lan_high) = lan_pair(7512, 1);
                settle().await;
                assert_eq!(probes_to(&low, &mut el, lan_high), 1);
                assert_eq!(probes_to(&high, &mut eh, lan_low), 1);
                let to_high = reversed(lan_link("b", "fd5a::20", 7512, lan_high, 1));
                let to_low = reversed(lan_link("a", "fd5a::10", 7513, lan_low, 1));
                set_topology(&low, vec![to_high]);
                set_topology(&high, vec![to_low]);
                tokio::time::sleep(LAN_PROBE_GRACE - Duration::from_millis(20)).await;
                assert_eq!(probes_to(&low, &mut el, lan_high), 2, "a new run");
                assert_eq!(probes_to(&high, &mut eh, lan_low), 2, "a new run");
                assert!(zode_connections(&high).is_empty(), "the first dial is held");
                tokio::time::sleep(Duration::from_millis(40)).await;
                assert_eq!(connection_addrs(&high), vec![peer_addr(7513)]);
                assert!(
                    zode_connections(&low).is_empty(),
                    "the held dial is dropped"
                );
            })
            .await
    }

    /// `reverse_dial` never makes a relay dial, nor takes the initial link
    /// from this Zode.
    #[tokio::test(start_paused = true)]
    async fn test_relay_and_initial_link_ignore_reverse_dial() {
        LocalSet::new()
            .run_until(async {
                let (relay, _er) = driven_relay("fd5a::10", "relay");
                set_topology(
                    &relay,
                    vec![
                        reversed(peer("za", "fd5a::1", 7514)),
                        reversed(peer("zb", "fd5a::20", 7515)),
                    ],
                );
                assert_eq!(record_of(&relay, "za").owner, Owner::Peer);
                assert_eq!(record_of(&relay, "zb").owner, Owner::Peer);
                assert!(zode_connections(&relay).is_empty());

                let (asm, _egress) = driven_zode("fd5a::1", "b", Some("relay@127.0.0.1:7516"));
                start_initial_link(&asm);
                let dialed = record_of(&asm, "relay").link_id;
                set_topology(&asm, vec![reversed(peer("relay", "fd5a::10", 7999))]);
                let record = record_of(&asm, "relay");
                assert_eq!(record.owner, Owner::ThisZode);
                assert_eq!(record.link_id, dialed);
            })
            .await
    }

    /// When the dial moves to this Zode, a connection it answered is kept only
    /// if it is Active. One still in Hello is an attempt of the old owner's,
    /// and is closed.
    #[tokio::test(start_paused = true)]
    async fn test_flip_closes_an_answered_link_only_if_still_in_hello() {
        LocalSet::new()
            .run_until(async {
                let (asm, _egress) = driven_zode("fd5a::20", "b", None);
                set_topology(&asm, vec![peer("a", "fd5a::10", 7517)]);
                let iface =
                    zpr_utils::net_defs::ScopedIpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 1));
                let helloing = asm
                    .start_zode_link(&peer_addr(7518), &iface, ZodeEnd::Answerer)
                    .unwrap()
                    .get();
                crate::peer_table::test::set_verified_peer_cn(&asm, helloing, "a");
                asm.process_link_state_event(helloing, LinkEvent::KeyingDone)
                    .unwrap();
                set_topology(&asm, vec![reversed(unaddressed("a", "fd5a::10"))]);
                tokio::time::sleep(Duration::from_secs(2)).await;
                assert!(zode_connections(&asm).is_empty(), "closed in Hello");

                set_topology(&asm, vec![peer("a", "fd5a::10", 7517)]);
                let active = answered_up(&asm, "a", 7519);
                set_topology(&asm, vec![reversed(unaddressed("a", "fd5a::10"))]);
                settle().await;
                assert_eq!(zode_connections(&asm), vec![active]);
                assert_eq!(record_of(&asm, "a").state, RecordState::Up);
            })
            .await
    }

    // ---- link-state reporting ("Reporting summary", "Reporting contract") ----

    use zpr::vsapi_types::{LinkState as Reported, LinkStateReport};

    /// The snapshot as (CN, state) pairs.
    fn listed(asm: &Arc<Assembly>) -> Vec<(String, Reported)> {
        asm.zode_links
            .snapshot()
            .into_iter()
            .map(|r| (r.peer_cn, r.state))
            .collect()
    }

    /// zl-zipline#321: what `link show` reads beside the outcome (`since`,
    /// `last_failure`) never changes the snapshot. The same outcomes give
    /// the same snapshot whatever those hold, and a failed attempt (no
    /// outcome) stays unlisted.
    #[test]
    fn test_snapshot_ignores_since_and_last_failure() {
        use crate::zode_link_record::Outcome;
        let table = ZodeLinkTable::default();
        let at = now();
        for (cn, state, outcome) in [
            ("dialing", RecordState::Dialing { window_ends: None }, None),
            ("down", RecordState::Down, Some(Outcome::Down)),
            ("failed", RecordState::Failed, Some(Outcome::Failed)),
            ("up", RecordState::Up, Some(Outcome::Up)),
        ] {
            let mut record =
                LinkRecord::new(Kind::Topology, Owner::ThisZode, None, system_jitter, at);
            record.state = state;
            record.outcome = outcome;
            table.insert(cn, record);
        }
        let plain = table.snapshot();
        {
            let mut inner = table.inner.lock().unwrap();
            for (_, record) in inner.records.values_mut() {
                record.since = at + Duration::from_secs(60);
                record.last_failure = Some((at, "lost".to_owned()));
            }
        }
        assert_eq!(table.snapshot(), plain);
        let listed: Vec<(String, Reported)> =
            plain.into_iter().map(|r| (r.peer_cn, r.state)).collect();
        assert_eq!(
            listed,
            vec![
                ("down".to_owned(), Reported::Down),
                ("failed".to_owned(), Reported::Failed),
                ("up".to_owned(), Reported::Up),
            ]
        );
        let cns: Vec<String> = table.records().into_iter().map(|(cn, _)| cn).collect();
        assert_eq!(cns, ["dialing", "down", "failed", "up"], "sorted by CN");
    }

    /// zl-zipline#321: the refusal ring keeps only the newest
    /// [REFUSALS_KEPT], oldest first.
    #[test]
    fn test_refusal_ring_keeps_the_newest() {
        let table = ZodeLinkTable::default();
        for port in 0..(REFUSALS_KEPT as u16 + 5) {
            table.record_refusal(
                SocketAddr::from(([10, 0, 0, 3], port)),
                Some("zc".to_owned()),
                ZodeEnd::Answerer,
                "unknown CN".to_owned(),
            );
        }
        let ports: Vec<u16> = table
            .refusals()
            .iter()
            .map(|r| r.substrate_addr.port())
            .collect();
        let newest: Vec<u16> = (5..REFUSALS_KEPT as u16 + 5).collect();
        assert_eq!(ports, newest);
    }

    /// One case per row of the design's reporting summary: owner up,
    /// failed, down and first window; non-owner never up, up, down; the
    /// initial link never up, up, down; a removed link.
    #[tokio::test(start_paused = true)]
    async fn test_snapshot_follows_the_reporting_summary() {
        LocalSet::new()
            .run_until(async {
                let (asm, _egress) = driven_zode("fd5a::10", "a", Some("relay@127.0.0.1:7130"));
                start_initial_link(&asm);
                set_topology(
                    &asm,
                    vec![
                        peer("o-up", "fd5a::21", 7131),
                        peer("o-failed", "fd5a::22", 7132),
                        peer("o-down", "fd5a::23", 7133),
                        peer("n-never", "fd5a::1", 7134),
                        peer("n-up", "fd5a::2", 7135),
                        peer("n-down", "fd5a::3", 7136),
                        peer("removed", "fd5a::24", 7137),
                    ],
                );
                assert!(
                    listed(&asm).is_empty(),
                    "nothing is listed in the first window"
                );
                assert!(
                    listed(&asm).iter().all(|(cn, _)| cn != "relay"),
                    "an initial link never up is not listed"
                );
                let relay = record_of(&asm, "relay").link_id.expect("dialing the relay");
                bring_up(&asm, relay, "relay");

                for cn in ["o-up", "o-down", "removed"] {
                    let id = record_of(&asm, cn).link_id.unwrap();
                    bring_up(&asm, id, cn);
                }
                answered_up(&asm, "n-up", 7235);
                let n_down = answered_up(&asm, "n-down", 7236);

                // "removed" leaves the topology; the others are already up or
                // dialing, so the repeat leaves them as they are.
                let mut topology = asm.topology.read().unwrap().clone();
                topology.retain(|l| l.peer_cn != "removed");
                set_topology(&asm, topology);

                for id in [record_of(&asm, "o-down").link_id.unwrap(), n_down] {
                    asm.process_link_state_event(id, LinkEvent::Close(TerminateReason::Reset))
                        .unwrap();
                }
                tokio::time::sleep(PAST_THE_WINDOW).await;

                assert_eq!(
                    listed(&asm),
                    vec![
                        ("n-down".to_owned(), Reported::Down),
                        ("n-up".to_owned(), Reported::Up),
                        ("o-down".to_owned(), Reported::Down),
                        ("o-failed".to_owned(), Reported::Failed),
                        ("o-up".to_owned(), Reported::Up),
                        ("relay".to_owned(), Reported::Up),
                    ]
                );
            })
            .await
    }

    /// Reporting contract: a failed link that a new setTopology retries is
    /// not listed while it retries, and is listed failed again when the
    /// retry fails; each change asks for a report.
    #[tokio::test(start_paused = true)]
    async fn test_snapshot_failed_retry_unlisted_then_failed() {
        LocalSet::new()
            .run_until(async {
                let (asm, _egress) = driven_zode("fd5a::10", "a", None);
                let links = vec![peer("b", "fd5a::20", 7138)];
                set_topology(&asm, links.clone());
                tokio::time::sleep(PAST_THE_WINDOW).await;
                assert_eq!(listed(&asm), vec![("b".to_owned(), Reported::Failed)]);
                asm.zode_links
                    .report_pending
                    .store(false, std::sync::atomic::Ordering::Release);

                set_topology(&asm, links);
                assert!(listed(&asm).is_empty(), "a retrying link is not listed");
                assert!(
                    asm.zode_links.report_pending(),
                    "failed -> not listed is a change"
                );
                asm.zode_links
                    .report_pending
                    .store(false, std::sync::atomic::Ordering::Release);

                tokio::time::sleep(PAST_THE_WINDOW).await;
                assert_eq!(listed(&asm), vec![("b".to_owned(), Reported::Failed)]);
                assert!(
                    asm.zode_links.report_pending(),
                    "not listed -> failed is a change"
                );
            })
            .await
    }

    /// A send that blocks (the RPC waits up to its timeout) holds back the
    /// changes made meanwhile, and the next send covers them in one
    /// snapshot: failed -> retry (not listed) -> failed while the first
    /// send is in flight reaches the visa service as `failed(1)` then
    /// `failed(2)`. The skipped "not listed" is not needed: the attempt
    /// tells the visa service the second failure is new ("Reporting
    /// contract"; core#107 review).
    #[tokio::test(start_paused = true)]
    async fn test_a_failure_during_a_blocked_send_is_new_by_its_attempt() {
        LocalSet::new()
            .run_until(async {
                let (asm, _egress) = driven_zode("fd5a::10", "a", None);
                let sent: std::rc::Rc<std::cell::RefCell<Vec<Vec<LinkStateReport>>>> =
                    Default::default();
                let release = std::rc::Rc::new(tokio::sync::Notify::new());
                let (log, gate) = (sent.clone(), release.clone());
                tokio::task::spawn_local(run_link_state_reporter(
                    asm.clone(),
                    move |reports, _seq| {
                        log.borrow_mut().push(reports);
                        // Only the first send blocks, until the test releases it.
                        let wait = (log.borrow().len() == 1).then(|| gate.clone());
                        async move {
                            if let Some(gate) = wait {
                                gate.notified().await;
                            }
                            Ok(())
                        }
                    },
                ));

                let links = vec![peer("b", "fd5a::20", 7142)];
                set_topology(&asm, links.clone());
                tokio::time::sleep(
                    crate::zode_link_record::LINK_UP_WINDOW + Duration::from_secs(1),
                )
                .await;
                // The first send ([b=failed]) is now blocked. Retry and fail
                // again while it is.
                set_topology(&asm, links);
                tokio::time::sleep(REPORT_COALESCE * 3).await;
                tokio::time::sleep(
                    crate::zode_link_record::LINK_UP_WINDOW + Duration::from_secs(1),
                )
                .await;
                release.notify_one();
                tokio::time::sleep(REPORT_COALESCE * 3).await;

                // Each failure names the topology that opened its window.
                let failed = |attempt| {
                    vec![LinkStateReport {
                        peer_cn: "b".to_owned(),
                        state: Reported::Failed,
                        attempt,
                        lost: 0,
                    }]
                };
                assert_eq!(*sent.borrow(), vec![failed(1), failed(2)]);
            })
            .await
    }

    /// The reporter sends one snapshot per burst of changes, and sends again
    /// on the next request (a VS-API reconnect asks for one). A failed send
    /// is only logged.
    #[tokio::test(start_paused = true)]
    async fn test_reporter_coalesces_and_resends() {
        LocalSet::new()
            .run_until(async {
                let (asm, _egress) = driven_zode("fd5a::10", "a", None);
                let sent: std::rc::Rc<std::cell::RefCell<Vec<Vec<LinkStateReport>>>> =
                    Default::default();
                let log = sent.clone();
                tokio::task::spawn_local(run_link_state_reporter(
                    asm.clone(),
                    move |reports, _seq| {
                        log.borrow_mut().push(reports);
                        async { Err(VSApiError::ConnClosed) }
                    },
                ));

                set_topology(&asm, vec![peer("b", "fd5a::9", 7139)]);
                // Three answered links from b in a row (each replaces the
                // last, rule 5): one burst of changes.
                for port in [7239, 7240, 7241] {
                    answered_up(&asm, "b", port);
                }
                tokio::time::sleep(REPORT_COALESCE * 3).await;
                assert_eq!(sent.borrow().len(), 1, "one burst, one send");
                assert_eq!(
                    sent.borrow()[0],
                    vec![LinkStateReport {
                        peer_cn: "b".to_owned(),
                        state: Reported::Up,
                        attempt: 0,
                        lost: 0,
                    }]
                );

                asm.zode_links.request_report();
                tokio::time::sleep(REPORT_COALESCE * 3).await;
                assert_eq!(sent.borrow().len(), 2, "a reconnect sends again");
                assert!(!asm.zode_links.report_pending());
            })
            .await
    }

    // ---- Topology versions, link attempts and the resend (zl-zipline#359) ----

    /// org-zpr/zl-zipline#323, "lost ack gives two retries": a topology at
    /// or below the version last applied in the VS-API session (the visa
    /// service sent it again after losing the acknowledgement) is
    /// acknowledged and not applied, so it opens no second link-up window.
    /// A newer version does, and so does the first topology of a new
    /// session.
    #[tokio::test(start_paused = true)]
    async fn test_a_topology_at_or_below_the_applied_version_opens_no_window() {
        LocalSet::new()
            .run_until(async {
                let (asm, _egress) = driven_zode("fd5a::10", "a", None);
                let links = vec![peer("b", "fd5a::20", 7160)];
                assert!(set_topology_at(&asm, links.clone(), 5));
                tokio::time::sleep(
                    crate::zode_link_record::LINK_UP_WINDOW + Duration::from_secs(1),
                )
                .await;
                assert_eq!(record_of(&asm, "b").state, RecordState::Failed);

                for version in [5, 4] {
                    assert!(!set_topology_at(&asm, links.clone(), version));
                    assert_eq!(
                        record_of(&asm, "b").state,
                        RecordState::Failed,
                        "version {version} opens no window"
                    );
                }
                assert!(set_topology_at(&asm, links.clone(), 6));
                assert!(matches!(
                    record_of(&asm, "b").state,
                    RecordState::Dialing { .. }
                ));

                asm.zode_links.end_session();
                assert!(
                    set_topology_at(&asm, links, 1),
                    "a new session applies its first topology"
                );
            })
            .await
    }

    /// The attempt an owned link reports is the topology version that
    /// opened its link-up window, or the newest one applied while it was
    /// open: so the visa service can tell a `failed` from an older window
    /// (org-zpr/zl-zipline#323, "late failed"). A link the Zode does not own
    /// reports 0.
    #[tokio::test(start_paused = true)]
    async fn test_an_owned_link_reports_the_version_of_its_window() {
        LocalSet::new()
            .run_until(async {
                let (asm, _egress) = driven_zode("fd5a::10", "a", None);
                let window = crate::zode_link_record::LINK_UP_WINDOW;
                let links = vec![peer("b", "fd5a::20", 7161), peer("c", "fd5a::9", 7162)];
                let attempts = |asm: &Arc<Assembly>| -> Vec<(String, Reported, u64)> {
                    asm.zode_links
                        .snapshot()
                        .into_iter()
                        .map(|r| (r.peer_cn, r.state, r.attempt))
                        .collect()
                };

                assert!(set_topology_at(&asm, links.clone(), 7));
                tokio::time::sleep(window + Duration::from_secs(1)).await;
                assert_eq!(
                    attempts(&asm),
                    vec![("b".to_owned(), Reported::Failed, 7)],
                    "c owns its link, and has not reported it up"
                );

                assert!(set_topology_at(&asm, links.clone(), 9));
                tokio::time::sleep(window / 2).await;
                // Applied while the window opened at 9 is still open: the
                // window now answers 11.
                assert!(set_topology_at(&asm, links.clone(), 11));
                tokio::time::sleep(window).await;
                assert_eq!(attempts(&asm), vec![("b".to_owned(), Reported::Failed, 11)]);

                answered_up(&asm, "c", 7262);
                assert!(
                    attempts(&asm).contains(&("c".to_owned(), Reported::Up, 0)),
                    "a link this Zode does not own names no attempt"
                );
            })
            .await
    }

    /// A send log of the snapshots, with their sequence numbers.
    type SeqLog = std::rc::Rc<std::cell::RefCell<Vec<(u64, Vec<LinkStateReport>)>>>;

    /// Run the reporter for `asm` with a send that logs each snapshot and
    /// its sequence number and answers with the next of `answers`, then
    /// `Ok` once they run out.
    fn scripted_reporter(asm: &Arc<Assembly>, answers: Vec<Result<(), VSApiError>>) -> SeqLog {
        let sent: SeqLog = Default::default();
        let log = sent.clone();
        let answers = std::rc::Rc::new(std::cell::RefCell::new(VecDeque::from(answers)));
        tokio::task::spawn_local(run_link_state_reporter(asm.clone(), move |reports, seq| {
            log.borrow_mut().push((seq, reports));
            let answer = answers.borrow_mut().pop_front().unwrap_or(Ok(()));
            async move { answer }
        }));
        sent
    }

    /// A send that timed out.
    fn timed_out() -> Result<(), VSApiError> {
        Err(VSApiError::Timeout("report_link_states".to_owned()))
    }

    /// org-zpr/zl-zipline#323, "report not retried": a report whose send
    /// times out is sent again, each time under a higher sequence number, until
    /// it is acknowledged. The loss barrier opens only on the acknowledgement.
    #[tokio::test(start_paused = true)]
    async fn test_a_report_is_sent_again_until_it_is_acked() {
        LocalSet::new()
            .run_until(async {
                let (asm, _egress) = driven_zode("fd5a::10", "a", None);
                set_topology(&asm, vec![peer("b", "fd5a::9", 7163)]);
                let link = answered_up(&asm, "b", 7263);
                let sent = scripted_reporter(&asm, vec![Ok(()), timed_out(), timed_out()]);
                tokio::time::sleep(REPORT_COALESCE * 3).await;
                assert_eq!(sent.borrow().len(), 1, "the up report");

                asm.drop_peer(link);
                let opened = std::rc::Rc::new(std::cell::Cell::new(false));
                let (flag, waiter) = (opened.clone(), asm.clone());
                tokio::task::spawn_local(async move {
                    waiter.zode_links.wait_for_loss_reports().await;
                    flag.set(true);
                });
                tokio::time::sleep(REPORT_RETRY_MIN / 2).await;
                assert!(!opened.get(), "closed while the down report is unacked");
                tokio::time::sleep(REPORT_RETRY_MIN * 4).await;

                let sent = sent.borrow();
                let seqs: Vec<u64> = sent.iter().map(|(seq, _)| *seq).collect();
                assert_eq!(seqs.len(), 4, "up, then down three times: {seqs:?}");
                assert!(seqs[1] > seqs[0]);
                assert!(
                    seqs.is_sorted_by(|a, b| a < b),
                    "each send has its own number: {seqs:?}"
                );
                assert_eq!(sent[3].1[0].state, Reported::Down);
                assert!(opened.get(), "open once the down report is acked");
            })
            .await
    }

    /// A report sent again lists the links as they are at that send, not as
    /// they were when it was first tried: a link that came up just before
    /// the retry, too late for a coalesced snapshot, is in it.
    #[tokio::test(start_paused = true)]
    async fn test_a_retry_sends_the_links_as_they_are_now() {
        LocalSet::new()
            .run_until(async {
                let (asm, _egress) = driven_zode("fd5a::10", "a", None);
                set_topology(&asm, vec![peer("b", "fd5a::9", 7169)]);
                let sent = scripted_reporter(&asm, vec![timed_out()]);
                asm.zode_links.request_report();
                // The first send goes at REPORT_COALESCE and times out; the
                // retry is due REPORT_RETRY_MIN later.
                tokio::time::sleep(REPORT_COALESCE + REPORT_RETRY_MIN - REPORT_COALESCE / 2).await;
                assert_eq!(sent.borrow().len(), 1);
                answered_up(&asm, "b", 7269);
                tokio::time::sleep(REPORT_COALESCE * 3).await;

                let sent = sent.borrow();
                assert!(sent[0].1.is_empty(), "b was not up yet: {sent:?}");
                assert_eq!(sent[1].1.len(), 1, "the retry lists b: {sent:?}");
                assert_eq!(sent[1].1[0].state, Reported::Up);
                assert!(sent[1].0 > sent[0].0, "under a number of its own");
                assert_eq!(sent.len(), 2, "one send covers the change: {sent:?}");
            })
            .await
    }

    /// While a report waits to be sent again, a newer snapshot replaces it:
    /// the newest snapshot lists every link.
    #[tokio::test(start_paused = true)]
    async fn test_a_newer_snapshot_replaces_an_unacked_one() {
        LocalSet::new()
            .run_until(async {
                let (asm, _egress) = driven_zode("fd5a::10", "a", None);
                set_topology(&asm, vec![peer("b", "fd5a::9", 7164)]);
                let sent = scripted_reporter(&asm, vec![timed_out()]);
                answered_up(&asm, "b", 7264);
                tokio::time::sleep(REPORT_COALESCE * 3).await;
                assert_eq!(sent.borrow().len(), 1);
                // A change while the up report waits to be sent again.
                asm.zode_links.request_report();
                tokio::time::sleep(REPORT_RETRY_MIN * 2).await;

                let sent = sent.borrow();
                assert_eq!(sent.len(), 2, "{sent:?}");
                assert!(sent[1].0 > sent[0].0, "the newer snapshot went instead");
            })
            .await
    }

    /// A `down` whose send fails, and a link that comes up again while it
    /// waits to be sent again: the `up` snapshot replaces it, and carries the
    /// loss epoch of the loss, so the visa service still learns the link
    /// went down (vs.capnp `LinkStateReport.lost`).
    #[tokio::test(start_paused = true)]
    async fn test_an_up_that_replaces_an_unsent_down_names_the_loss() {
        LocalSet::new()
            .run_until(async {
                let (asm, _egress) = driven_zode("fd5a::10", "a", None);
                set_topology(&asm, vec![peer("b", "fd5a::9", 7165)]);
                let link = answered_up(&asm, "b", 7265);
                let sent = scripted_reporter(&asm, vec![Ok(()), timed_out()]);
                tokio::time::sleep(REPORT_COALESCE * 3).await;
                assert_eq!(sent.borrow()[0].1[0].lost, 0, "never lost yet");

                asm.drop_peer(link);
                settle().await;
                answered_up(&asm, "b", 7266);
                tokio::time::sleep(REPORT_RETRY_MIN * 2).await;

                let sent = sent.borrow();
                let (down, up) = (&sent[1].1[0], &sent.last().unwrap().1[0]);
                assert_eq!(down.state, Reported::Down);
                assert!(down.lost > 0, "the down names its loss");
                assert_eq!(up.state, Reported::Up, "{sent:?}");
                assert_eq!(up.lost, down.lost, "the up names the same loss");
            })
            .await
    }

    /// However many losses a stalled send holds back, the one snapshot after
    /// it names the newest `lost` of each link.
    #[tokio::test(start_paused = true)]
    async fn test_the_snapshot_after_a_stalled_send_names_the_newest_loss() {
        LocalSet::new()
            .run_until(async {
                let (asm, _egress) = driven_zode("fd5a::10", "a", None);
                set_topology(&asm, vec![peer("b", "fd5a::9", 7167)]);
                let sent: SeqLog = Default::default();
                let release = std::rc::Rc::new(tokio::sync::Notify::new());
                let (log, gate) = (sent.clone(), release.clone());
                tokio::task::spawn_local(run_link_state_reporter(
                    asm.clone(),
                    move |reports, seq| {
                        log.borrow_mut().push((seq, reports));
                        let wait = (log.borrow().len() == 1).then(|| gate.clone());
                        async move {
                            if let Some(gate) = wait {
                                gate.notified().await;
                            }
                            Ok(())
                        }
                    },
                ));
                asm.zode_links.request_report();
                tokio::time::sleep(REPORT_COALESCE * 2).await;
                // The first send is blocked: lose b several times,
                // ending with b up.
                let mut lost = 0;
                for port in 0..3 {
                    let link = answered_up(&asm, "b", 7300 + port);
                    tokio::time::sleep(REPORT_COALESCE * 2).await;
                    asm.drop_peer(link);
                    settle().await;
                    lost = asm.zode_links.snapshot()[0].lost;
                }
                answered_up(&asm, "b", 7299);
                tokio::time::sleep(REPORT_COALESCE * 2).await;
                release.notify_one();
                tokio::time::sleep(REPORT_COALESCE * 2).await;

                let sent = sent.borrow();
                let last = &sent.last().unwrap().1[0];
                assert_eq!(last.state, Reported::Up);
                assert_eq!(last.lost, lost, "the newest loss");
                assert_eq!(sent.len(), 2, "one snapshot after the stall");
            })
            .await
    }

    /// `authRequired` ends the sending: the session is over, and the next
    /// one asks for a fresh snapshot. So does having no VS-API session.
    #[tokio::test(start_paused = true)]
    async fn test_auth_required_ends_the_resend() {
        LocalSet::new()
            .run_until(async {
                let (asm, _egress) = driven_zode("fd5a::10", "a", None);
                let auth_required = Err(VSApiError::CodedError(
                    zpr::vsapi_types::ApiResponseError::new_code_msg(
                        zpr::vsapi_types::ErrorCode::AuthRequired,
                        "node is no longer connected; re-authenticate",
                    ),
                ));
                let sent =
                    scripted_reporter(&asm, vec![auth_required, Err(VSApiError::ConnClosed)]);
                asm.zode_links.request_report();
                tokio::time::sleep(REPORT_RETRY_MAX * 2).await;
                assert_eq!(sent.borrow().len(), 1, "authRequired is not retried");
                asm.zode_links.request_report();
                tokio::time::sleep(REPORT_RETRY_MAX * 2).await;
                assert_eq!(sent.borrow().len(), 2, "no session is not retried");
            })
            .await
    }

    /// A report the visa service refuses (`paramError`) is sent once and
    /// not again, since a resend would be refused too, and its loss epoch is
    /// published, so the loss barrier opens rather than hang. The next change
    /// sends a fresh snapshot (see
    /// [test_forgetting_a_listed_link_asks_for_a_report]).
    #[tokio::test(start_paused = true)]
    async fn test_a_refused_report_ends_the_resend_and_opens_the_barrier() {
        LocalSet::new()
            .run_until(async {
                let (asm, _egress) = driven_zode("fd5a::10", "a", None);
                set_topology(&asm, vec![peer("b", "fd5a::9", 7168)]);
                let link = answered_up(&asm, "b", 7268);
                let refused = Err(VSApiError::CodedError(
                    zpr::vsapi_types::ApiResponseError::new_code_msg(
                        zpr::vsapi_types::ErrorCode::ParamError,
                        "report lists more links than the policy declares",
                    ),
                ));
                let sent = scripted_reporter(&asm, vec![Ok(()), refused]);
                tokio::time::sleep(REPORT_COALESCE * 3).await;
                assert_eq!(sent.borrow().len(), 1, "the up report");

                asm.drop_peer(link);
                let loss = asm
                    .zode_links
                    .loss_epoch
                    .load(std::sync::atomic::Ordering::Acquire);
                tokio::time::timeout(REPORT_RETRY_MIN, asm.zode_links.wait_for_loss_reports())
                    .await
                    .expect("the barrier opens on the refusal");
                assert_eq!(*asm.zode_links.reported_epoch.borrow(), loss);
                tokio::time::sleep(REPORT_RETRY_MAX * 2).await;

                let sent = sent.borrow();
                assert_eq!(sent.len(), 2, "the refused down is sent once: {sent:?}");
                assert_eq!(sent[1].1[0].state, Reported::Down);
            })
            .await
    }

    // ---- F6: urgent reports and the loss barrier (zl-zipline#251) ----

    /// Snapshots a reporter sent, each with the paused-clock instant its
    /// send started.
    type SentLog =
        std::rc::Rc<std::cell::RefCell<Vec<(tokio::time::Instant, Vec<LinkStateReport>)>>>;

    /// Run the reporter for `asm` with a send that logs each snapshot and
    /// answers `ConnClosed`, as with no VS-API session.
    fn logging_reporter(asm: &Arc<Assembly>) -> SentLog {
        let sent: SentLog = Default::default();
        let log = sent.clone();
        tokio::task::spawn_local(run_link_state_reporter(
            asm.clone(),
            move |reports, _seq| {
                log.borrow_mut()
                    .push((tokio::time::Instant::now(), reports));
                async { Err(VSApiError::ConnClosed) }
            },
        ));
        sent
    }

    /// F6: a link going `down` is reported at once, without the coalescing
    /// window, while an `up` still coalesces.
    #[tokio::test(start_paused = true)]
    async fn test_down_is_reported_without_coalescing_and_up_coalesces() {
        LocalSet::new()
            .run_until(async {
                let (asm, _egress) = driven_zode("fd5a::10", "a", None);
                let sent = logging_reporter(&asm);
                set_topology(&asm, vec![peer("b", "fd5a::9", 7150)]);
                tokio::time::sleep(REPORT_COALESCE * 3).await;
                let before = sent.borrow().len();

                let link = answered_up(&asm, "b", 7250);
                tokio::time::sleep(REPORT_COALESCE / 2).await;
                assert_eq!(sent.borrow().len(), before, "up waits for the window");
                tokio::time::sleep(REPORT_COALESCE).await;
                assert_eq!(sent.borrow().len(), before + 1, "then up is sent");

                let dropped_at = tokio::time::Instant::now();
                asm.drop_peer(link);
                settle().await;
                let sent = sent.borrow();
                let (at, last) = sent.last().unwrap();
                assert_eq!(last[0].state, Reported::Down);
                assert!(*at - dropped_at < REPORT_COALESCE, "down skips the window");
            })
            .await
    }

    /// F6: a link moving to `failed` when its window ends is reported at
    /// once, without the coalescing window.
    #[tokio::test(start_paused = true)]
    async fn test_failed_is_reported_without_coalescing() {
        LocalSet::new()
            .run_until(async {
                let (asm, _egress) = driven_zode("fd5a::10", "a", None);
                let sent = logging_reporter(&asm);
                set_topology(&asm, vec![peer("b", "fd5a::20", 7151)]);
                let window_end =
                    tokio::time::Instant::now() + crate::zode_link_record::LINK_UP_WINDOW;
                tokio::time::sleep(crate::zode_link_record::LINK_UP_WINDOW + REPORT_COALESCE / 2)
                    .await;
                let sent = sent.borrow();
                let (at, last) = sent.last().unwrap();
                assert_eq!(last[0].state, Reported::Failed);
                assert!(
                    *at - window_end < REPORT_COALESCE,
                    "failed skips the window"
                );
            })
            .await
    }

    /// F6: with no loss registered, the loss barrier is open.
    #[tokio::test]
    async fn test_loss_barrier_is_open_with_no_loss() {
        let (asm, _egress) = driven_zode("fd5a::10", "a", None);
        assert!(futures::FutureExt::now_or_never(asm.zode_links.wait_for_loss_reports()).is_some());
    }

    /// F6: after a loss, the barrier opens only once a snapshot taken after
    /// it has been sent and its send returned, and the waiter sees the
    /// snapshot with the link `down` first.
    #[tokio::test(start_paused = true)]
    async fn test_loss_barrier_opens_when_the_down_report_returns() {
        LocalSet::new()
            .run_until(async {
                let (asm, _egress) = driven_zode("fd5a::10", "a", None);
                set_topology(&asm, vec![peer("b", "fd5a::9", 7152)]);
                let link = answered_up(&asm, "b", 7252);

                let sent: std::rc::Rc<std::cell::RefCell<Vec<Vec<LinkStateReport>>>> =
                    Default::default();
                let release = std::rc::Rc::new(tokio::sync::Notify::new());
                let (log, gate) = (sent.clone(), release.clone());
                tokio::task::spawn_local(run_link_state_reporter(
                    asm.clone(),
                    move |reports, _seq| {
                        log.borrow_mut().push(reports);
                        let gate = gate.clone();
                        async move {
                            gate.notified().await;
                            Ok(())
                        }
                    },
                ));
                // Let the `up` report reach the (blocked) send, and release it.
                tokio::time::sleep(REPORT_COALESCE * 3).await;
                release.notify_one();
                settle().await;

                asm.drop_peer(link);
                let opened = std::rc::Rc::new(std::cell::Cell::new(false));
                let (flag, waiter_asm, seen) = (opened.clone(), asm.clone(), sent.clone());
                tokio::task::spawn_local(async move {
                    waiter_asm.zode_links.wait_for_loss_reports().await;
                    let down_sent = seen
                        .borrow()
                        .last()
                        .is_some_and(|r| r.iter().any(|r| r.state == Reported::Down));
                    flag.set(down_sent);
                });

                tokio::time::sleep(Duration::from_secs(5)).await;
                assert!(!opened.get(), "closed while the down report is in flight");
                release.notify_one();
                settle().await;
                assert!(opened.get(), "open once it returned, with down sent first");
            })
            .await
    }

    /// F6: with no VS-API session the report fails locally at once, so the
    /// barrier opens at once too: a visa request never hangs on it.
    #[tokio::test(start_paused = true)]
    async fn test_loss_barrier_opens_at_once_with_no_vs_api_session() {
        LocalSet::new()
            .run_until(async {
                let (asm, _egress) = driven_zode("fd5a::10", "a", None);
                let _sent = logging_reporter(&asm);
                set_topology(&asm, vec![peer("b", "fd5a::9", 7153)]);
                let link = answered_up(&asm, "b", 7253);

                asm.drop_peer(link);
                tokio::time::timeout(REPORT_COALESCE / 2, asm.zode_links.wait_for_loss_reports())
                    .await
                    .expect("the barrier opens without waiting for the window");
            })
            .await
    }

    /// F6 with overlapping losses (core#110 review): a visa request that
    /// waits on the first loss must keep waiting when a second link is lost
    /// meanwhile, until the second loss's report has returned too.
    /// Otherwise it could overtake that report and be planned over the
    /// second dead link.
    #[tokio::test(start_paused = true)]
    async fn test_loss_barrier_waits_for_a_loss_registered_while_waiting() {
        LocalSet::new()
            .run_until(async {
                let (asm, _egress) = driven_zode("fd5a::10", "a", None);
                set_topology(
                    &asm,
                    vec![peer("b", "fd5a::9", 7154), peer("c", "fd5a::8", 7155)],
                );
                let link_b = answered_up(&asm, "b", 7254);
                let link_c = answered_up(&asm, "c", 7255);

                // Every send blocks until the test releases it.
                let release = std::rc::Rc::new(tokio::sync::Notify::new());
                let gate = release.clone();
                tokio::task::spawn_local(run_link_state_reporter(asm.clone(), move |_, _| {
                    let gate = gate.clone();
                    async move {
                        gate.notified().await;
                        Ok(())
                    }
                }));
                tokio::time::sleep(REPORT_COALESCE * 3).await;
                release.notify_one(); // the `up` report
                settle().await;

                asm.drop_peer(link_b);
                let opened = std::rc::Rc::new(std::cell::Cell::new(false));
                let (flag, waiter_asm) = (opened.clone(), asm.clone());
                tokio::task::spawn_local(async move {
                    waiter_asm.zode_links.wait_for_loss_reports().await;
                    flag.set(true);
                });
                settle().await;
                asm.drop_peer(link_c);

                release.notify_one(); // b's report returns
                settle().await;
                assert!(!opened.get(), "still closed: c's report has not returned");
                release.notify_one(); // c's report returns
                settle().await;
                assert!(opened.get(), "open once every registered loss is reported");
            })
            .await
    }
}
