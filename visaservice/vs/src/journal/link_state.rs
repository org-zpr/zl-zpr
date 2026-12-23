//! The link-state report operation: a node's `reportLinkStates`
//! (`docs/VS_CONTROL_JOURNAL.md`, "Messages to nodes"; org-zpr/zl-zipline#359).
//!
//! The plan checks the report against the reporter's session and its last
//! applied report, and works out which links the report takes down. Their
//! visas are revoked in the report's own commit, under the mark over those
//! links ([Scope::Links]), so no visa routed over one of them is stored
//! between the plan and the commit and survives it. The apply stores the
//! snapshot, which updates the router, and schedules the re-proposals and
//! departure checks the report calls for.

use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::Arc;

use tracing::{debug, warn};
use zpr::vsapi_types::{LinkState, LinkStateReport};

use super::mark::Scope;
use super::{About, Committed, Invalidated, OpKind, Operation, Outcome, Requester};
use crate::assembly::Assembly;
use crate::connection_control::actor_session;
use crate::db::{HeldVisaWrites, VisaRevocation};
use crate::error::{ServiceError, StoreError};
use crate::link_state::{pair_key, session_epoch};
use crate::logging::targets::JOURNAL;
use crate::topology_mgr::TopologyMgr;

/// The refusal of a report from a session that is no longer the node's
/// current one: it re-authenticates (`authRequired`).
pub const STALE_SESSION: &str = "the node's session has ended";
/// A report numbered at or below the last applied one from the session: an
/// older snapshot, overtaken by a newer one. Acked, so the node stops
/// resending it.
pub const OLD_REPORT: &str = "a newer report from the session was applied";

/// A node's link-state snapshot `entries`, numbered `seq` within its VS-API
/// session `session`. The entries have passed
/// [crate::link_state::validate_snapshot].
#[derive(Debug, Clone)]
pub struct LinkStates {
    pub reporter: IpAddr,
    pub session: Option<String>,
    pub seq: u64,
    pub entries: Vec<LinkStateReport>,
}

/// Queue `report`, sent by its node, and wait for its outcome. Carried out
/// once queued, whether or not the caller still waits. The caller must hold
/// none of the locks the applier takes.
///
/// ## Errors
/// See [super::Journal::submit].
pub async fn report_link_states(
    asm: &Arc<Assembly>,
    report: LinkStates,
) -> Result<Outcome, ServiceError> {
    let by = Requester::Node(report.reporter);
    let op = Operation::new(OpKind::LinkStates(report), by);
    Ok(asm.journal.submit(asm, op).await?.outcome)
}

/// What a report's plan decided: the entries to store, the links they take
/// down, and the revocation of the visas crossing those links.
struct Plan {
    entries: Vec<LinkStateReport>,
    went_down: HashSet<(IpAddr, IpAddr)>,
    revocation: VisaRevocation,
}

/// Carry out the report `op` asks for (`report`) on the applier: plan,
/// commit, apply.
///
/// On the applier, so no join, disconnect or install changes the router
/// between the plan's preview of the links the report takes down and
/// the apply that takes them down. The mark over those links goes up before
/// the visa set is read, and the visa store's writes are held from then
/// through the apply.
///
/// ## Errors
/// A store error the commit cannot wait out ([super::Journal::commit]).
pub(super) async fn run(
    asm: &Arc<Assembly>,
    op: &Operation,
    report: &LinkStates,
) -> Result<Committed, StoreError> {
    let epoch = session_epoch(report.session.as_deref());
    let current_policy = || asm.policy_mgr.get_current_snapshot();
    let checked = check(asm, report, epoch);
    // A report the check refuses takes nothing down: an empty report would
    // read as every link of the reporter gone.
    let (entries, went_down) = match &checked {
        Ok(()) => {
            let entries = current_attempts(asm, report);
            let went_down: HashSet<(IpAddr, IpAddr)> = asm
                .topo_mgr
                .links_a_report_takes_down(&report.reporter, &entries, &current_policy)
                .into_iter()
                .map(|(a, b)| pair_key(a, b))
                .collect();
            (entries, went_down)
        }
        Err(_) => (Vec::new(), HashSet::new()),
    };
    // The mark goes up before the visa set is read, over the links the report
    // takes down (docs/VS_CONTROL_JOURNAL.md, "Keeping the two paths
    // consistent").
    let in_progress =
        (!went_down.is_empty()).then(|| asm.journal.mark.begin(Scope::Links(went_down.clone())));
    let visa_writes = asm.visa_mgr.hold_visa_writes().await;
    let (outcome, plan) = match checked.and_then(|()| plan_revocation(&visa_writes, &went_down)) {
        Ok(revocation) => (
            Outcome::Applied,
            Some(Plan {
                entries,
                went_down,
                revocation,
            }),
        ),
        Err(outcome) => (outcome, None),
    };
    #[cfg(test)]
    crate::visareq_worker::race_gate::pause_if_gated(
        &report.reporter,
        crate::visareq_worker::race_gate::Point::AfterPlan,
    )
    .await;

    let about = about(report, epoch, plan.as_ref());
    let ops = plan
        .as_ref()
        .map(|plan| visa_writes.ops(&plan.revocation))
        .unwrap_or_default();
    let committed = match asm.journal.commit(op, outcome, about, ops).await {
        Ok(committed) => committed,
        Err(e) => {
            // The store may hold part of the commit, and memory does not
            // follow it. Until the visa service restarts the mark stays up
            // over the links, and the visas the commit revokes are withheld,
            // as for a disconnect whose commit fails.
            if let Some(in_progress) = in_progress {
                std::mem::forget(in_progress);
            }
            for visa_id in plan.iter().flat_map(|plan| plan.revocation.visa_ids()) {
                asm.visa_mgr.quarantine(visa_id);
            }
            return Err(e);
        }
    };
    #[cfg(test)]
    crate::visareq_worker::race_gate::pause_if_gated(
        &report.reporter,
        crate::visareq_worker::race_gate::Point::AfterCommit,
    )
    .await;

    match plan {
        Some(plan) if committed.outcome == Outcome::Applied => {
            apply(asm, report, epoch, plan, &visa_writes);
        }
        _ => {
            debug!(target: JOURNAL, "link-state report {} of {} at position {}: {:?}", report.seq, report.reporter, committed.position, committed.outcome);
        }
    }
    Ok(committed)
}

/// Check `report` against the reporter's state, with no I/O: superseded if
/// the address holds no node in the report's session ([STALE_SESSION]), or
/// if the session's last applied report is numbered `seq` or later
/// ([OLD_REPORT]).
fn check(asm: &Assembly, report: &LinkStates, epoch: u64) -> Result<(), Outcome> {
    let live = asm
        .actor_mgr
        .actor_reader()
        .get_actor_by_zpr_addr(&report.reporter)
        .is_ok_and(|actor| actor.is_node() && actor_session(&actor) == report.session.as_deref());
    if !live {
        return Err(Outcome::Superseded(STALE_SESSION.into()));
    }
    if !asm
        .topo_mgr
        .is_new_report(&report.reporter, epoch, report.seq)
    {
        return Err(Outcome::Superseded(OLD_REPORT.into()));
    }
    Ok(())
}

/// `report`'s entries without the `failed` ones that are not about the pair's
/// current attempt. Two kinds are dropped:
/// - one from an end that does not dial the link now
///   ([crate::node_topology::owns]): the direction it dialed in has failed
///   already, or it never dialed (org-zpr/zl-zipline#382). That covers both
///   ends of a relay link, which is redialed by its endpoint and never proposed
///   again;
/// - one about an attempt older than the pair's latest proposal to the reporter
///   (org-zpr/zl-zipline#323 race 2): that proposal opened a new attempt, which
///   the old one's failure says nothing about.
///
/// Dropped, the entry leaves the link as not up, as it was, without counting as
/// a failure of the pair.
fn current_attempts(asm: &Assembly, report: &LinkStates) -> Vec<LinkStateReport> {
    let psnap = asm.policy_mgr.get_current_snapshot();
    let cn_of = TopologyMgr::policy_cn_lookup(&psnap);
    let peers = psnap
        .policy()
        .get_peers_for_node(&report.reporter)
        .unwrap_or(&[]);
    let not_current = |entry: &LinkStateReport| {
        peers
            .iter()
            .map(|peer| &peer.remote_zpr_addr)
            .filter(|peer| cn_of(peer).as_deref() == Some(entry.peer_cn.as_str()))
            .any(|peer| {
                let proposed = asm.node_topologies.proposed(&report.reporter, peer);
                !crate::node_topology::owns(asm, &report.reporter, peer)
                    || proposed.is_some_and(|proposed| entry.attempt < proposed)
            })
    };
    report
        .entries
        .iter()
        .filter(|entry| {
            let ignored = entry.state == LinkState::Failed && not_current(entry);
            if ignored {
                debug!(target: JOURNAL, "link-state report {} of {}: failed attempt {} of a link proposed again since, or that it does not dial; ignored", report.seq, report.reporter, entry.attempt);
            }
            !ignored
        })
        .cloned()
        .collect()
}

/// The revocation of every live visa whose recorded path crosses one of the
/// links in `went_down`, as unordered pairs. A visa with no path (both ends
/// on one node) crosses no link. With no link down, the live visas are not
/// read: the 800 ms heartbeat reports seldom take one down.
///
/// ## Errors
/// The revocation cannot be planned from the image: rejected.
fn plan_revocation(
    visa_writes: &HeldVisaWrites<'_>,
    went_down: &HashSet<(IpAddr, IpAddr)>,
) -> Result<VisaRevocation, Outcome> {
    let ids: Vec<u64> = if went_down.is_empty() {
        Vec::new()
    } else {
        visa_writes
            .live_visas()
            .into_iter()
            .filter(|(_, metadata)| {
                metadata.path.as_deref().is_some_and(|path| {
                    path.windows(2)
                        .any(|hop| went_down.contains(&pair_key(hop[0], hop[1])))
                })
            })
            .map(|(id, _)| id)
            .collect()
    };
    visa_writes.plan_revocation_of(&ids).map_err(|e| {
        // The store's error can quote what it holds: to the log only.
        warn!(target: JOURNAL, "cannot plan the revocation of the visas over links taken down: {e}");
        Outcome::Rejected("the visas over the links taken down cannot be read".into())
    })
}

/// The summary of `report`: the reporter, its session epoch, the report's
/// number, and the links it takes down with how many visas that revoked. No
/// peer CN: the summary names nodes by address only.
fn about(report: &LinkStates, epoch: u64, plan: Option<&Plan>) -> About {
    About {
        kind: "linkStates",
        actors: vec![report.reporter],
        epoch: Some(epoch),
        cause: Some(format!("report {}", report.seq)),
        invalidated: plan.filter(|plan| !plan.went_down.is_empty()).map(|plan| {
            let mut links: Vec<_> = plan.went_down.iter().copied().collect();
            links.sort_unstable();
            Invalidated::Links(links, plan.revocation.count())
        }),
    }
}

/// Bring memory in line with a report whose commit has landed: the visa
/// revocations, the snapshot (which takes the links down in the router), the
/// report's number, and the delayed work it calls for -- a re-proposal of
/// each direct link it newly lists `down` (org-zpr/zl-zipline#268), and a
/// departure check of each end of a link that went down and each peer newly
/// reported `down` (org-zpr/zl-zipline#284).
fn apply(
    asm: &Arc<Assembly>,
    report: &LinkStates,
    epoch: u64,
    plan: Plan,
    visa_writes: &HeldVisaWrites<'_>,
) {
    let revoked = plan.revocation.count();
    visa_writes.apply(plan.revocation);
    let current_policy = || asm.policy_mgr.get_current_snapshot();
    let changes = asm.topo_mgr.record_link_states(
        &report.reporter,
        report.session.as_deref(),
        plan.entries,
        &current_policy,
    );
    asm.topo_mgr
        .record_report(report.reporter, epoch, report.seq);
    if !plan.went_down.is_empty() {
        debug!(target: JOURNAL, "link-state report {} of {}: links {:?} down, {revoked} visa(s) revoked", report.seq, report.reporter, plan.went_down);
    }
    for peer in &changes.newly_down {
        crate::vsapi_worker::schedule_link_repropose(asm, report.reporter, *peer);
    }
    let lost = changes.went_down.iter().flat_map(|(a, b)| [*a, *b]);
    for node in lost.chain(changes.newly_down.iter().copied()) {
        crate::vsapi_worker::schedule_departure_check(asm, node);
    }
}

#[cfg(test)]
mod tests {
    //! The link-state report on the applier: a stale `failed` changes nothing
    //! (#323 race 2); an old report is superseded and acked; the links a
    //! report or a node's disconnect takes down are marked from the plan on;
    //! the revocation of their visas is in the report's commit; the summary
    //! names addresses only.
    use super::*;
    use crate::assembly::tests::new_assembly_on_db;
    use crate::journal::mark::VisaReach;
    use crate::journal::topology::tests::{attempt_fails, settled};
    use crate::test_harness::{NodeConn, local, next_report_seq};
    use crate::visareq_worker::race_gate;
    use std::time::Duration;

    /// The report `entries` from `node` in its current session, numbered `seq`,
    /// straight to the journal.
    async fn report(
        asm: &Arc<Assembly>,
        node: IpAddr,
        seq: u64,
        entries: Vec<LinkStateReport>,
    ) -> Outcome {
        let actor = asm
            .actor_mgr
            .actor_reader()
            .get_actor_by_zpr_addr(&node)
            .unwrap();
        let report = LinkStates {
            reporter: node,
            session: actor_session(&actor).map(str::to_string),
            seq,
            entries,
        };
        report_link_states(asm, report).await.unwrap()
    }

    /// A visa from node `a` to node `b` over their direct link, held by `a`.
    async fn visa_over_ab(asm: &Arc<Assembly>, a: IpAddr, b: IpAddr) -> u64 {
        let route = asm.topo_mgr.get_best_route(&a, &b).unwrap();
        let flow = zpr::vsapi_types::PacketDesc::new_tcp(&a.to_string(), &b.to_string(), 1234, 80)
            .unwrap();
        let vinst = asm.policy_mgr.get_current_snapshot().vinst();
        crate::test_helpers::try_create_visa_on_route(asm, &a, &flow, vinst, &route)
            .await
            .unwrap()
    }

    /// `a`'s snapshot: the relay up, and `b` in `state` for `attempt`.
    fn a_sees_b(state: LinkState, attempt: u64) -> Vec<LinkStateReport> {
        vec![
            LinkStateReport {
                peer_cn: "relay".into(),
                state: LinkState::Up,
                attempt: 0,
                lost: 0,
            },
            LinkStateReport {
                peer_cn: "b".into(),
                state,
                attempt,
                lost: 0,
            },
        ]
    }

    /// Park the report of `b` down by `nodes[1]` (`a`), numbered `seq`, to
    /// `asm` at `point`. Returns the
    /// caller's task and the gate's resume handle.
    async fn park_a_down_report(
        asm: &Arc<Assembly>,
        nodes: &[NodeConn],
        seq: u64,
        point: race_gate::Point,
    ) -> (
        tokio::task::JoinHandle<Outcome>,
        std::sync::Arc<tokio::sync::Notify>,
    ) {
        let (asm, a) = (asm.clone(), nodes[1].addr);
        let (parked, resume) = race_gate::arm(a, point);
        let caller = tokio::task::spawn_local(async move {
            report(&asm, a, seq, a_sees_b(LinkState::Down, 0)).await
        });
        tokio::time::timeout(Duration::from_secs(5), parked.notified())
            .await
            .expect("the report must reach the gate");
        race_gate::disarm(&a);
        (caller, resume)
    }

    /// #323 race 2: a `failed` for an attempt older than the pair's latest
    /// proposal changes nothing; one for that proposal counts (the pair fails
    /// with the one of the other end's attempt).
    #[tokio::test]
    async fn test_a_failed_older_than_the_proposal_changes_nothing() {
        local(async {
            let (h, _net, nodes) = settled(11).await;
            let (a, b) = (nodes[1].addr, nodes[2].addr);
            let proposed = h.asm.node_topologies.proposed(&a, &b).unwrap();
            let stale = a_sees_b(LinkState::Failed, proposed - 1);
            let outcome = report(&h.asm, a, next_report_seq(), stale).await;
            assert_eq!(outcome, Outcome::Applied);
            assert!(!h.asm.topo_mgr.is_failed_pair(&a, &b));
            assert!(!h.asm.topo_mgr.is_reversed_pair(&a, &b), "not counted");

            let current = a_sees_b(LinkState::Failed, proposed);
            report(&h.asm, a, next_report_seq(), current).await;
            attempt_fails(&h.asm, &nodes[2], a, "a").await;
            assert!(h.asm.topo_mgr.is_failed_pair(&a, &b));
        })
        .await;
    }

    /// A failure is new by its attempt: after the pair's mark is cleared and
    /// the link proposed again, a snapshot listing `failed` for the new
    /// attempt counts again, though no snapshot without the `failed`
    /// came in between (a Zode replaces an unacked snapshot with a newer one).
    #[tokio::test]
    async fn test_a_second_failure_marks_the_pair_without_a_report_in_between() {
        local(async {
            let (h, _net, nodes) = settled(20).await;
            let (a, b) = (nodes[1].addr, nodes[2].addr);
            attempt_fails(&h.asm, &nodes[1], b, "b").await;
            attempt_fails(&h.asm, &nodes[2], a, "a").await;
            assert!(h.asm.topo_mgr.is_failed_pair(&a, &b));
            let first = h.asm.node_topologies.proposed(&b, &a).unwrap();

            {
                h.asm.topo_mgr.clear_failed_pairs_for(&a);
            }
            h.asm
                .node_topologies
                .refresh(&h.asm, h.asm.journal.position());
            // `b`, which dialed last, dials again. It is given the link's `peer`
            // once `a` acked the restored link; that bump opens the attempt.
            attempt_fails(&h.asm, &nodes[2], a, "a").await;
            let second = h.asm.node_topologies.proposed(&b, &a).unwrap();
            assert!(second > first, "the pair is proposed again");
            assert!(!h.asm.topo_mgr.is_failed_pair(&a, &b), "one failure");

            attempt_fails(&h.asm, &nodes[1], b, "b").await;
            assert!(h.asm.topo_mgr.is_failed_pair(&a, &b));
        })
        .await;
    }

    /// Holding a link back changes the owner's entry for it, and the Zode
    /// ends the link's window when it applies that (ZODE_LINKS.md rule
    /// 13b): once a link is withdrawn and restored, and held back until the
    /// answering end acks it, a `failed` naming an attempt from before is
    /// stale, and the answering end's ack gives the owner the link again at
    /// a newer version, a new attempt.
    #[tokio::test]
    async fn test_a_failed_from_before_a_hold_back_changes_nothing() {
        local(async {
            let (h, net, nodes) = settled(29).await;
            let (a, b) = (nodes[1].addr, nodes[2].addr);
            let link_of = |node: IpAddr, peer: IpAddr| {
                let (version, links) = h.asm.node_topologies.desired(&node).unwrap();
                let link = links.into_iter().find(|link| link.zpr_addr == peer);
                (version, link.expect("the link is in the topology"))
            };
            // Down, so the link's `peer` rests on b's ack alone.
            crate::journal::topology::tests::ab_down(&nodes).await;
            let (before, link) = link_of(a, b);
            assert!(link.peer.is_some(), "b acked the link");

            // b acks nothing more; the link is withdrawn, then restored.
            nodes[2].vss.set_reply(crate::test_harness::Reply::Hang);
            let withdrawn = net.clone().without_link("a", "b");
            assert!(h.install(&withdrawn).await.is_success());
            assert!(h.install(&net).await.is_success());
            let (held_at, held) = link_of(a, b);
            assert!(
                held.peer.is_none(),
                "held back until b acks the restored link"
            );

            let stale = a_sees_b(LinkState::Failed, before);
            report(&h.asm, a, next_report_seq(), stale).await;
            assert!(!h.asm.topo_mgr.is_failed_pair(&a, &b));
            assert!(!h.asm.topo_mgr.is_reversed_pair(&a, &b), "not counted");

            nodes[2].vss.set_reply(crate::test_harness::Reply::Ack);
            crate::test_harness::eventually("b's ack gives a the link's peer", || async {
                let (version, link) = link_of(a, b);
                (version > held_at && link.peer.is_some()).then_some(())
            })
            .await;
        })
        .await;
    }

    /// A report numbered at or below the last applied one from the session is
    /// superseded, so it does not undo the newer snapshot, and the node is
    /// answered `ok`, so it stops resending it.
    #[tokio::test]
    async fn test_an_old_report_is_superseded_and_acked() {
        local(async {
            let (h, _net, nodes) = settled(12).await;
            let (a, b) = (nodes[1].addr, nodes[2].addr);
            let seq = next_report_seq();
            let down = [("relay", LinkState::Up), ("b", LinkState::Down)];
            let up = [("relay", LinkState::Up), ("b", LinkState::Up)];
            nodes[1].report_links_numbered(seq, &down).await.unwrap();
            assert!(!h.asm.topo_mgr.link_up(&a, &b));
            for old in [seq, seq - 1] {
                assert!(nodes[1].report_links_numbered(old, &up).await.is_ok());
                let last = h.asm.journal.page(1, None).operations.remove(0);
                assert_eq!(last.kind, "linkStates");
                assert_eq!(last.outcome, "superseded");
                assert_eq!(last.reason.as_deref(), Some(OLD_REPORT));
            }
            assert!(!h.asm.topo_mgr.link_up(&a, &b), "the newer snapshot stands");
        })
        .await;
    }

    /// From a link-down report's plan on, a visa routed over the link is
    /// overlapped (so refused at its commit), and one elsewhere is not.
    #[tokio::test]
    async fn test_a_down_report_marks_its_links_from_the_plan() {
        local(async {
            let (h, _net, nodes) = settled(13).await;
            let (relay, a, b) = (nodes[0].addr, nodes[1].addr, nodes[2].addr);
            let reading = h.asm.journal.mark.read();
            let (caller, resume) = park_a_down_report(
                &h.asm,
                &nodes,
                next_report_seq(),
                race_gate::Point::AfterPlan,
            )
            .await;
            let over = |path: &[IpAddr]| {
                h.asm.journal.mark.overlapped(
                    reading.start(),
                    VisaReach {
                        endpoints: &[path[0], path[path.len() - 1]],
                        path,
                    },
                )
            };
            assert!(over(&[relay, a, b]), "a visa over a-b");
            assert!(!over(&[relay, b]), "a visa over relay-b");
            resume.notify_one();
            assert_eq!(caller.await.unwrap(), Outcome::Applied);
        })
        .await;
    }

    /// A superseded report (here: an old `seq`) puts up no mark: it takes no
    /// link down, so it refuses no visa routed over the reporter's links.
    #[tokio::test]
    async fn test_a_superseded_report_marks_no_link() {
        local(async {
            let (h, _net, nodes) = settled(18).await;
            let (relay, a, b) = (nodes[0].addr, nodes[1].addr, nodes[2].addr);
            let reading = h.asm.journal.mark.read();
            let (caller, resume) =
                park_a_down_report(&h.asm, &nodes, 0, race_gate::Point::AfterPlan).await;
            for path in [[relay, a], [a, b]] {
                let reach = VisaReach {
                    endpoints: &path,
                    path: &path,
                };
                assert!(
                    !h.asm.journal.mark.overlapped(reading.start(), reach),
                    "{path:?}"
                );
            }
            resume.notify_one();
            assert_eq!(
                caller.await.unwrap(),
                Outcome::Superseded(OLD_REPORT.into())
            );
        })
        .await;
    }

    /// Every new topology version restarts the owner's `failed` and `down`
    /// links (ZODE_LINKS.md rule 13), so a bump for an unrelated change
    /// proposes them again too: a `failed` from the attempt before it is
    /// stale.
    #[tokio::test]
    async fn test_a_failed_from_before_an_unrelated_bump_changes_nothing() {
        local(async {
            let net = crate::test_harness::Net::new()
                .node("relay", "fd5a:5052:b7:19::1")
                .node("a", "fd5a:5052:b7:19::7")
                .node("b", "fd5a:5052:b7:19::8")
                .node("c", "fd5a:5052:b7:19::9")
                .link("relay", "a")
                .link("relay", "b")
                .link("relay", "c")
                .link("a", "b")
                .link("a", "c")
                .transit("relay");
            let h = crate::test_harness::Harness::start(&net).await;
            let nodes = h.join_all(&net, &["relay", "a", "b"]).await;
            let (a, b) = (nodes[1].addr, nodes[2].addr);
            crate::test_harness::eventually("a holds its topology", || async {
                h.asm.node_topologies.settled().then_some(())
            })
            .await;
            let before = h.asm.node_topologies.desired_version(&a).unwrap();

            // c joins: a is given its link to c, an unrelated change.
            let c = h.authenticate(net.n("c"), false).await.unwrap();
            c.report_links(&[("relay", LinkState::Up)]).await.unwrap();
            nodes[0]
                .report_links(&[
                    ("a", LinkState::Up),
                    ("b", LinkState::Up),
                    ("c", LinkState::Up),
                ])
                .await
                .unwrap();
            c.register_vss().await.unwrap();
            crate::test_harness::eventually("a is bumped", || async {
                (h.asm.node_topologies.desired_version(&a).unwrap() > before).then_some(())
            })
            .await;

            let stale = a_sees_b(LinkState::Failed, before);
            report(&h.asm, a, next_report_seq(), stale).await;
            assert!(!h.asm.topo_mgr.is_failed_pair(&a, &b));
            assert!(!h.asm.topo_mgr.is_reversed_pair(&a, &b), "not counted");
        })
        .await;
    }

    /// A node's disconnect declares its links: from its plan on, a visa routed
    /// through the departing node is overlapped, though neither end is it.
    #[tokio::test]
    async fn test_a_disconnect_marks_the_links_of_the_departing_node() {
        local(async {
            let (h, _net, nodes) = settled(14).await;
            let (relay, a, b) = (nodes[0].addr, nodes[1].addr, nodes[2].addr);
            let reading = h.asm.journal.mark.read();
            let (parked, resume) = race_gate::arm(a, race_gate::Point::AfterPlan);
            let disconnect = tokio::task::spawn_local({
                let asm = h.asm.clone();
                async move {
                    crate::journal::disconnect(
                        &asm,
                        a,
                        zpr::vsapi::v1::DisconnectReason::Admin,
                        Requester::Service("test"),
                    )
                    .await
                }
            });
            tokio::time::timeout(Duration::from_secs(5), parked.notified())
                .await
                .expect("the disconnect must reach its plan");
            race_gate::disarm(&a);
            let through_a = VisaReach {
                endpoints: &[relay, b],
                path: &[relay, a, b],
            };
            assert!(h.asm.journal.mark.overlapped(reading.start(), through_a));
            let direct = VisaReach {
                endpoints: &[relay, b],
                path: &[relay, b],
            };
            assert!(!h.asm.journal.mark.overlapped(reading.start(), direct));
            resume.notify_one();
            assert_eq!(disconnect.await.unwrap().unwrap(), Outcome::Applied);
        })
        .await;
    }

    /// The revocation of the visas over a link a report takes down is in the
    /// report's commit: a crash after the plan leaves the visa live, one after
    /// the commit leaves it revoked.
    #[tokio::test]
    async fn test_a_crash_leaves_the_link_down_revocation_whole_or_absent() {
        local(async {
            for (n, point, revoked) in [
                (15, race_gate::Point::AfterPlan, false),
                (16, race_gate::Point::AfterCommit, true),
            ] {
                // A harness each: the restart takes over the instance lock.
                let (h, _net, nodes) = settled(n).await;
                let (a, b) = (nodes[1].addr, nodes[2].addr);
                let visa = visa_over_ab(&h.asm, a, b).await;
                let (caller, resume) =
                    park_a_down_report(&h.asm, &nodes, next_report_seq(), point).await;
                let (restarted, _rx) = new_assembly_on_db(h.db.clone()).await;
                let pending = restarted
                    .visa_mgr
                    .get_pending_revoke_visa_ids_for_node(&a)
                    .await
                    .unwrap();
                assert_eq!(pending.contains(&visa), revoked, "{point:?}");
                resume.notify_one();
                let _ = caller.await;
            }
        })
        .await;
    }

    /// A `down` the Zode could not send before the link came up again is
    /// replaced by an `up` naming the loss (a raised `lost`): the report
    /// revokes the visas crossing the pair in its commit, as for a `down`,
    /// and leaves the link up (it is not newly `down`, so nothing is
    /// proposed again: `LinkStateTable::newly_down`).
    #[tokio::test]
    async fn test_an_up_naming_a_new_loss_revokes_the_visas_over_the_link() {
        local(async {
            let (h, _net, nodes) = settled(26).await;
            let (a, b) = (nodes[1].addr, nodes[2].addr);
            report(&h.asm, a, next_report_seq(), a_sees_b(LinkState::Up, 0)).await;
            let visa = visa_over_ab(&h.asm, a, b).await;

            let mut lost = a_sees_b(LinkState::Up, 0);
            lost[1].lost = 5;
            let seq = next_report_seq();
            assert_eq!(report(&h.asm, a, seq, lost).await, Outcome::Applied);

            let entry = h.asm.journal.page(1, None).operations.remove(0);
            assert_eq!(entry.cause, Some(format!("report {seq}")));
            assert_eq!(entry.invalidated.unwrap().visas, 1, "revoked in the commit");
            // Not read from the pending revokes: `a`'s VSS worker may have sent
            // this one already, and an acked revoke is no longer listed there.
            nodes[1].vss.wait_revoked(visa).await;
            assert!(h.asm.topo_mgr.link_up(&a, &b), "the link is up");
        })
        .await;
    }

    /// A visa over a link, decided before the plan of a report that revokes
    /// the visas over the link and stored across it, is refused by the mark.
    /// The report is an `up` naming a loss: it leaves the link up, so the
    /// visa's route check passes and only the mark ([Scope::Links]) can
    /// refuse it. (Across a `down`, the route check refuses it first.)
    #[tokio::test]
    async fn test_a_visa_stored_across_a_report_revoking_its_link_is_refused() {
        local(async {
            let (h, _net, nodes) = settled(30).await;
            let (a, b) = (nodes[1].addr, nodes[2].addr);
            report(&h.asm, a, next_report_seq(), a_sees_b(LinkState::Up, 0)).await;
            let route = h.asm.topo_mgr.get_best_route(&a, &b).unwrap();
            let flow =
                zpr::vsapi_types::PacketDesc::new_tcp(&a.to_string(), &b.to_string(), 1234, 80)
                    .unwrap();
            let vinst = h.asm.policy_mgr.get_current_snapshot().vinst();
            let reading = h.asm.journal.mark.read();

            let mut lost = a_sees_b(LinkState::Up, 0);
            lost[1].lost = 5;
            let (parked, resume) = race_gate::arm(a, race_gate::Point::AfterPlan);
            let caller = tokio::task::spawn_local({
                let asm = h.asm.clone();
                async move { report(&asm, a, next_report_seq(), lost).await }
            });
            tokio::time::timeout(Duration::from_secs(5), parked.notified())
                .await
                .expect("the report must reach its plan");
            race_gate::disarm(&a);
            let stored = tokio::task::spawn_local({
                let asm = h.asm.clone();
                async move {
                    crate::test_helpers::try_create_visa_on_route_read_at(
                        &asm,
                        &a,
                        &flow,
                        vinst,
                        &route,
                        reading.start(),
                    )
                    .await
                }
            });
            resume.notify_one();
            assert_eq!(caller.await.unwrap(), Outcome::Applied);
            crate::test_helpers::assert_refused_by_the_mark(stored.await.unwrap());
            assert!(h.asm.topo_mgr.link_up(&a, &b), "the link is up");
        })
        .await;
    }

    /// The summary of a link-down report names the reporter, its session
    /// epoch, the report's number and the link by address, with the visas
    /// revoked: no CN.
    #[tokio::test]
    async fn test_a_link_state_report_is_summarized_without_cns() {
        local(async {
            let (h, _net, nodes) = settled(17).await;
            let (a, b) = (nodes[1].addr, nodes[2].addr);
            visa_over_ab(&h.asm, a, b).await;
            let seq = next_report_seq();
            report(&h.asm, a, seq, a_sees_b(LinkState::Down, 0)).await;

            let entry = h.asm.journal.page(1, None).operations.remove(0);
            assert_eq!(entry.kind, "linkStates");
            assert_eq!(entry.actors, vec![a.to_string()]);
            assert_eq!(entry.cause, Some(format!("report {seq}")));
            let invalidated = entry.invalidated.clone().unwrap();
            assert_eq!(invalidated.scope, "links");
            let (x, y) = pair_key(a, b);
            assert_eq!(invalidated.links, vec![format!("{x} <-> {y}")]);
            assert_eq!(invalidated.visas, 1);
            let json = serde_json::to_string(&entry).unwrap();
            for cn in ["\"relay\"", "\"a\"", "\"b\""] {
                assert!(!json.contains(cn), "{json} names {cn}");
            }
        })
        .await;
    }
}
