//! The topology operations: a node's ack of a topology version, and the
//! re-proposal of a link after it went down (`docs/VS_CONTROL_JOURNAL.md`,
//! "Messages to nodes"; org-zpr/zl-zipline#359).
//!
//! Both change memory only ([crate::node_topology]): their commits hold the
//! outcome record and the summary and nothing else. Each is planned against
//! the state it answers and superseded once that state moved on, so a late
//! ack from a replaced VSS worker, or a re-proposal of a link that came up
//! meanwhile, changes nothing (org-zpr/zl-zipline#323).

use std::net::IpAddr;
use std::sync::Arc;

use tracing::{debug, info};

use super::{About, Committed, OpKind, Operation, Outcome, Requester};
use crate::assembly::Assembly;
use crate::error::{ServiceError, StoreError};
use crate::logging::targets::JOURNAL;

/// A node echoed topology `version`, sent by its VSS worker under VSS
/// registration `registration`: it holds its topology at that version.
#[derive(Debug, Clone)]
pub struct TopologyAck {
    pub node: IpAddr,
    pub registration: u64,
    pub version: u64,
}

/// Propose the direct link between `owner`, the end that dialed it when a
/// `down` was reported, and `peer` to `owner` again. The owner's desired
/// topology version was then `after` (0 if it had none). A proposal of the pair
/// at a newer version answers the report already, and so does one with the other
/// end dialing.
#[derive(Debug, Clone)]
pub struct Repropose {
    pub owner: IpAddr,
    pub peer: IpAddr,
    pub after: u64,
}

/// Queue `ack`, asked for by the node's VSS worker, and wait for its outcome.
/// The caller must hold none of the locks the applier takes.
///
/// ## Errors
/// See [super::Journal::submit].
pub async fn topology_acked(
    asm: &Arc<Assembly>,
    ack: TopologyAck,
) -> Result<Outcome, ServiceError> {
    let op = Operation::new(OpKind::TopologyAck(ack), Requester::Service("VSS worker"));
    Ok(asm.journal.submit(asm, op).await?.outcome)
}

/// Queue `request`, asked for by the delayed check after a `down` report, and
/// wait for its outcome. The caller must hold none of the locks the applier
/// takes.
///
/// ## Errors
/// See [super::Journal::submit].
pub async fn repropose(asm: &Arc<Assembly>, request: Repropose) -> Result<Outcome, ServiceError> {
    let op = Operation::new(
        OpKind::Repropose(request),
        Requester::Service("link re-proposal"),
    );
    Ok(asm.journal.submit(asm, op).await?.outcome)
}

/// Carry out the ack `op` asks for on the applier: plan, commit, apply.
///
/// The plan supersedes an ack under a registration that is not the node's
/// current one (a replaced worker's, #323 race 3) and one at or below the
/// acked version. Apply records the version the node holds; the
/// first ack under a registration also clears the node's failed pairs (R13a:
/// the node's topology is new, so its pairs changed), and the refresh that
/// follows every operation bumps whoever that, or the ack, gives a link.
///
/// ## Errors
/// A store error the commit cannot wait out ([super::Journal::commit]).
pub(super) async fn run_ack(
    asm: &Arc<Assembly>,
    op: &Operation,
    ack: &TopologyAck,
) -> Result<Committed, StoreError> {
    let outcome = match asm
        .node_topologies
        .check_ack(&ack.node, ack.registration, ack.version)
    {
        Ok(()) => Outcome::Applied,
        Err(why) => Outcome::Superseded(why.into()),
    };
    #[cfg(test)]
    crate::visareq_worker::race_gate::pause_if_gated(
        &ack.node,
        crate::visareq_worker::race_gate::Point::AfterPlan,
    )
    .await;
    let about = About {
        kind: "topologyAck",
        actors: vec![ack.node],
        epoch: Some(ack.registration),
        cause: Some(format!("version {}", ack.version)),
        invalidated: None,
    };
    let committed = asm.journal.commit(op, outcome, about, Vec::new()).await?;
    #[cfg(test)]
    crate::visareq_worker::race_gate::pause_if_gated(
        &ack.node,
        crate::visareq_worker::race_gate::Point::AfterCommit,
    )
    .await;
    if committed.outcome == Outcome::Applied
        && asm
            .node_topologies
            .record_ack(&ack.node, ack.registration, ack.version)
    {
        let cleared = asm.topo_mgr.clear_failed_pairs_for(&ack.node);
        info!(target: JOURNAL, "node {} holds its first topology (version {}); failed pairs cleared with {cleared:?}", ack.node, ack.version);
    } else {
        debug!(target: JOURNAL, "topology ack of {} version {} at position {}: {:?}", ack.node, ack.version, committed.position, committed.outcome);
    }
    Ok(committed)
}

/// Why a re-proposal changes nothing, for the operation's outcome.
pub const NOT_IN_POLICY: &str = "policy no longer declares the link";
pub const NO_OWNER: &str = "a relay link is not re-proposed";
pub const FAILED_SINCE: &str = "the link was reported failed since";
pub const UP_AGAIN: &str = "the link is up again";
pub const DIALER_CHANGED: &str = "the link was proposed since with its other end dialing";
pub const PROPOSED_SINCE: &str = "the link was proposed again since the down report";
pub const OWNER_UNREGISTERED: &str = "the link's owner has no registered VSS";

/// Carry out the re-proposal `op` asks for on the applier: plan, commit,
/// apply. On the applier, so no link-state report comes between the plan's
/// reads and the bump.
///
/// The plan supersedes it if policy no longer declares the link, an end is
/// the relay, the other end dials the link by now (a failed attempt flipped the
/// pair, which proposed it), the pair failed or is up, the pair was proposed to
/// its owner since the down report (at a version above `after`), or the owner has no registered
/// VSS. Apply moves both ends' desired versions to the operation's position,
/// so the owner's next topology opens one more dial window (rules 6 and 13)
/// and the answering end re-arms its side of the link, records the pair as
/// proposed then, and nudges both ends' workers.
///
/// ## Errors
/// A store error the commit cannot wait out ([super::Journal::commit]).
pub(super) async fn run_repropose(
    asm: &Arc<Assembly>,
    op: &Operation,
    request: &Repropose,
) -> Result<Committed, StoreError> {
    let (owner, peer) = (request.owner, request.peer);
    let planned = plan_repropose(asm, request);
    let outcome = match planned {
        Ok(()) => Outcome::Applied,
        Err(why) => Outcome::Superseded(why.into()),
    };
    #[cfg(test)]
    crate::visareq_worker::race_gate::pause_if_gated(
        &owner,
        crate::visareq_worker::race_gate::Point::AfterPlan,
    )
    .await;
    let about = About {
        kind: "linkRepropose",
        actors: vec![owner, peer],
        epoch: None,
        cause: Some(format!("down reported at owner version {}", request.after)),
        invalidated: None,
    };
    let committed = asm.journal.commit(op, outcome, about, Vec::new()).await?;
    #[cfg(test)]
    crate::visareq_worker::race_gate::pause_if_gated(
        &owner,
        crate::visareq_worker::race_gate::Point::AfterCommit,
    )
    .await;
    let bumped = match planned {
        Ok(()) => asm
            .node_topologies
            .repropose(asm, &owner, &peer, committed.position),
        Err(_) => Vec::new(),
    };
    if !bumped.is_empty() {
        info!(target: JOURNAL, "proposing link {owner} -> {peer} again after a down report (position {})", committed.position);
        for node in &bumped {
            if let Some(handle) = asm.node_topologies.worker(node) {
                handle.nudge();
            }
        }
    } else {
        debug!(target: JOURNAL, "re-proposal of {} <-> {} at position {}: {:?}", owner, peer, committed.position, committed.outcome);
    }
    Ok(committed)
}

/// Decide a re-proposal from memory, with no I/O: `Ok` if the pair is to be
/// proposed, or why it is superseded.
fn plan_repropose(asm: &Assembly, request: &Repropose) -> Result<(), &'static str> {
    let (owner, peer) = (request.owner, request.peer);
    let psnap = asm.policy_mgr.get_current_snapshot();
    let in_policy = psnap
        .policy()
        .get_peers_for_node(&owner)
        .unwrap_or_default()
        .iter()
        .any(|declared| declared.remote_zpr_addr == peer);
    if !in_policy {
        return Err(NOT_IN_POLICY);
    }
    if asm.topo_mgr.is_failed_pair(&owner, &peer) {
        return Err(FAILED_SINCE);
    }
    if crate::node_topology::owns(asm, &peer, &owner) {
        return Err(DIALER_CHANGED);
    }
    if !crate::node_topology::owns(asm, &owner, &peer) {
        return Err(NO_OWNER);
    }
    if asm.topo_mgr.link_up(&owner, &peer) {
        return Err(UP_AGAIN);
    }
    if asm.node_topologies.registration(&owner).is_none() {
        return Err(OWNER_UNREGISTERED);
    }
    if asm
        .node_topologies
        .proposed(&owner, &peer)
        .is_some_and(|proposed| proposed > request.after)
    {
        return Err(PROPOSED_SINCE);
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    //! The topology operations on the applier: an idle network commits none;
    //! a join's cleared pairs reach its peers without its caller; a
    //! re-proposal is superseded once the link is up or proposed since; and
    //! for each kind, whole or absent across a crash at each step, once for a
    //! lost reply, carried out for a cancelled caller, and summarized.
    use super::*;
    use crate::assembly::tests::new_assembly_on_db;
    use crate::db::FaultMode;
    use crate::test_harness::{Harness, Net, NodeMsg, Reply, eventually, local};
    use crate::visareq_worker::race_gate;
    use std::time::Duration;
    use zpr::vsapi_types::LinkState;

    /// A relay and two Zodes `a` and `b` with a direct link, all joined, under
    /// `fd5a:5052:b7:<n>::/64`, which no other test uses (`n` names the test:
    /// 1-10, 21-30 and 41 here, 11-20, 26 and 29 in [crate::journal::link_state],
    /// 31-40 in `dial_direction_tests`); `a` has the lower address, so it owns the a-b link. Waits until every node holds its
    /// topology. Returns the harness and the joined nodes.
    pub(crate) async fn settled(n: u8) -> (Harness, Net, Vec<crate::test_harness::NodeConn>) {
        let net = Net::new()
            .node("relay", &format!("fd5a:5052:b7:{n}::1"))
            .node("a", &format!("fd5a:5052:b7:{n}::7"))
            .node("b", &format!("fd5a:5052:b7:{n}::8"))
            .link("relay", "a")
            .link("relay", "b")
            .link("a", "b")
            .transit("relay");
        let h = Harness::start(&net).await;
        let nodes = h.join_all(&net, &["relay", "a", "b"]).await;
        eventually("every node holds its topology", || async {
            h.asm.node_topologies.settled().then_some(())
        })
        .await;
        (h, net, nodes)
    }

    /// Whether `node`'s desired topology names a link to `peer`.
    fn names(asm: &Assembly, node: IpAddr, peer: IpAddr) -> bool {
        asm.node_topologies
            .desired(&node)
            .is_some_and(|(_, links)| links.iter().any(|link| link.zpr_addr == peer))
    }

    /// The desired topology version of `owner`, as a down report reads it.
    fn owner_version(asm: &Assembly, owner: IpAddr) -> u64 {
        asm.node_topologies.desired(&owner).unwrap().0
    }

    /// `a` and `b` report their link down, so it is neither up nor failed.
    pub(crate) async fn ab_down(nodes: &[crate::test_harness::NodeConn]) {
        nodes[1]
            .report_links(&[("relay", LinkState::Up), ("b", LinkState::Down)])
            .await
            .unwrap();
        nodes[2]
            .report_links(&[("relay", LinkState::Up), ("a", LinkState::Down)])
            .await
            .unwrap();
    }

    /// Wait until `node`, which dials its link to `peer`, was given the address
    /// to dial and every node acked its topology: `node`'s attempt is under way,
    /// and no ack still to come opens a newer one.
    pub(crate) async fn given_to_dial(asm: &Assembly, node: IpAddr, peer: IpAddr) {
        eventually(
            "the dialer was given the link, and every ack is in",
            || async {
                let (_, links) = asm.node_topologies.desired(&node)?;
                let link = links.into_iter().find(|link| link.zpr_addr == peer)?;
                (link.peer.is_some() && asm.node_topologies.settled()).then_some(())
            },
        )
        .await;
    }

    /// `node` reports its attempt to dial `peer`, whose CN is `peer_cn`, failed
    /// ([given_to_dial]).
    pub(crate) async fn attempt_fails(
        asm: &Assembly,
        node: &crate::test_harness::NodeConn,
        peer: IpAddr,
        peer_cn: &str,
    ) {
        given_to_dial(asm, node.addr, peer).await;
        node.report_links(&[("relay", LinkState::Up), (peer_cn, LinkState::Failed)])
            .await
            .unwrap();
    }

    /// An ack of `node`'s desired version under a registration made for the
    /// test at the next position, which the node's own worker does not serve.
    fn fresh_ack(asm: &Assembly, node: IpAddr) -> TopologyAck {
        let registration = asm.journal.position() + 1;
        asm.node_topologies
            .register_for_test(asm, node, registration, None);
        let (version, _) = asm.node_topologies.desired(&node).unwrap();
        TopologyAck {
            node,
            registration,
            version,
        }
    }

    /// The 800 ms heartbeat sends a node nothing it acked, and queues no ack
    /// for it: an idle network commits no topology operation.
    #[tokio::test]
    async fn test_an_idle_network_commits_no_topology_operation() {
        local(async {
            let (h, _net, _nodes) = settled(1).await;
            let position = h.asm.journal.position();
            tokio::time::sleep(crate::config::VSS_HEARTBEAT_INTERVAL * 4).await;
            assert_eq!(h.asm.journal.position(), position);
        })
        .await;
    }

    /// A join clears the joiner's failed pairs, and the refresh after it
    /// gives the peer the link again, though the joiner's caller went away
    /// once the join was queued: no handler step is left to do it.
    #[tokio::test]
    async fn test_a_joins_cleared_pairs_reach_its_peers_without_its_caller() {
        local(async {
            let (h, net, nodes) = settled(2).await;
            let h = std::rc::Rc::new(h);
            let (a, b) = (nodes[1].addr, nodes[2].addr);
            attempt_fails(&h.asm, &nodes[1], b, "b").await;
            attempt_fails(&h.asm, &nodes[2], a, "a").await;
            assert!(h.asm.topo_mgr.is_failed_pair(&a, &b));
            assert!(!names(&h.asm, a, b), "the failed pair leaves a's topology");
            let sent_before = nodes[1].vss.received().len();

            let (parked, resume) = race_gate::arm(b, race_gate::Point::AfterPlan);
            let caller = tokio::task::spawn_local({
                let (h, node) = (h.clone(), net.n("b").clone());
                async move { h.authenticate(&node, false).await.map(|_| ()) }
            });
            tokio::time::timeout(Duration::from_secs(5), parked.notified())
                .await
                .expect("the join must reach its plan");
            race_gate::disarm(&b);
            caller.abort();
            resume.notify_one();

            eventually("a is sent the link to b again", || async {
                nodes[1].vss.received()[sent_before..]
                    .iter()
                    .any(|msg| {
                        matches!(msg, NodeMsg::Topology(links)
                            if links.iter().any(|link| link.zpr_addr == b))
                    })
                    .then_some(())
            })
            .await;
            assert!(!h.asm.topo_mgr.is_failed_pair(&a, &b));
        })
        .await;
    }

    /// A re-proposal whose link came up after the down report is superseded,
    /// and so is one whose pair was proposed since; one that holds bumps the
    /// owner once.
    #[tokio::test]
    async fn test_a_re_proposal_is_superseded_once_the_link_is_up_or_proposed() {
        local(async {
            let (h, _net, nodes) = settled(3).await;
            let (a, b) = (nodes[1].addr, nodes[2].addr);
            let after = owner_version(&h.asm, a);
            let up = repropose(
                &h.asm,
                Repropose {
                    owner: a,
                    peer: b,
                    after,
                },
            )
            .await
            .unwrap();
            assert_eq!(up, Outcome::Superseded(UP_AGAIN.into()));

            ab_down(&nodes).await;
            let after = owner_version(&h.asm, a);
            let desired = after;
            let applied = repropose(
                &h.asm,
                Repropose {
                    owner: a,
                    peer: b,
                    after,
                },
            )
            .await
            .unwrap();
            assert_eq!(applied, Outcome::Applied);
            let bumped = h.asm.node_topologies.desired(&a).unwrap().0;
            assert!(bumped > desired, "the owner a is bumped");
            assert_eq!(h.asm.node_topologies.proposed(&a, &b), Some(bumped));

            let again = repropose(
                &h.asm,
                Repropose {
                    owner: a,
                    peer: b,
                    after,
                },
            )
            .await
            .unwrap();
            assert_eq!(again, Outcome::Superseded(PROPOSED_SINCE.into()));
        })
        .await;
    }

    /// A re-proposal to an end that no longer dials is superseded: the failed
    /// attempt that flipped the pair while the re-proposal was pending has
    /// proposed the link already, the other way round.
    #[tokio::test]
    async fn test_a_re_proposal_is_superseded_once_the_other_end_dials() {
        local(async {
            let (h, _net, nodes) = settled(41).await;
            let (a, b) = (nodes[1].addr, nodes[2].addr);
            ab_down(&nodes).await;
            let request = Repropose {
                owner: a,
                peer: b,
                after: owner_version(&h.asm, a),
            };
            attempt_fails(&h.asm, &nodes[1], b, "b").await;
            given_to_dial(&h.asm, b, a).await;

            let versions = [owner_version(&h.asm, a), owner_version(&h.asm, b)];
            let outcome = repropose(&h.asm, request).await.unwrap();
            assert_eq!(outcome, Outcome::Superseded(DIALER_CHANGED.into()));
            assert_eq!(
                [owner_version(&h.asm, a), owner_version(&h.asm, b)],
                versions,
                "nobody is bumped"
            );
        })
        .await;
    }

    /// A re-proposal bumps both ends: the answering end is sent a new
    /// version too, though its links did not change, so it applies it and
    /// re-arms its side of the link (a ZBOLT punch run and answering window
    /// restart on every topology it applies).
    #[tokio::test]
    async fn test_a_re_proposal_bumps_the_answering_end_too() {
        local(async {
            let (h, _net, nodes) = settled(23).await;
            let (a, b) = (nodes[1].addr, nodes[2].addr);
            ab_down(&nodes).await;
            eventually("every node holds its topology", || async {
                h.asm.node_topologies.settled().then_some(())
            })
            .await;
            let answerer = h.asm.node_topologies.desired(&b).unwrap().0;
            let sent_before = nodes[2].vss.received().len();

            let after = owner_version(&h.asm, a);
            let applied = repropose(
                &h.asm,
                Repropose {
                    owner: a,
                    peer: b,
                    after,
                },
            )
            .await
            .unwrap();
            assert_eq!(applied, Outcome::Applied);
            assert!(
                h.asm.node_topologies.desired(&b).unwrap().0 > answerer,
                "the answering end b is bumped"
            );
            eventually("b is sent its topology again", || async {
                nodes[2].vss.received()[sent_before..]
                    .iter()
                    .any(|msg| {
                        matches!(msg, NodeMsg::Topology(links)
                            if links.iter().any(|link| link.zpr_addr == a))
                    })
                    .then_some(())
            })
            .await;
        })
        .await;
    }

    /// The answering end's ack of a link counts only while the link stays
    /// in its topology: once a refresh takes the link out, a refresh that puts
    /// it back does not give the owner the link's `peer` until the answering
    /// end acks it again (org-zpr/zl-zipline#323, the re-proposal before the
    /// corrected topology), though its ack of the removal was lost.
    #[tokio::test]
    async fn test_an_ack_of_a_removed_link_does_not_release_the_owner() {
        local(async {
            let (h, _net, nodes) = settled(22).await;
            let (a, b) = (nodes[1].addr, nodes[2].addr);
            // After a's failed attempt, b dials and a is the answering end.
            attempt_fails(&h.asm, &nodes[1], b, "b").await;
            given_to_dial(&h.asm, b, a).await;
            let given_peer = |asm: &Assembly| {
                asm.node_topologies
                    .desired(&b)
                    .unwrap()
                    .1
                    .into_iter()
                    .find(|link| link.zpr_addr == a)
                    .map(|link| link.peer.is_some())
            };
            assert_eq!(given_peer(&h.asm), Some(true), "a acked the link");

            nodes[1].vss.set_reply(Reply::Refuse);
            nodes[2]
                .report_links(&[("relay", LinkState::Up), ("a", LinkState::Failed)])
                .await
                .unwrap();
            assert!(!names(&h.asm, a, b), "the failed pair leaves a's topology");

            {
                h.asm.topo_mgr.clear_failed_pairs_for(&a);
            }
            h.asm
                .node_topologies
                .refresh(&h.asm, h.asm.journal.position());
            assert!(names(&h.asm, a, b), "the link is back in a's topology");
            assert_eq!(given_peer(&h.asm), Some(false), "held back until a acks");
        })
        .await;
    }

    /// An ack of a version from before a link was removed does not count for
    /// the link: once the link is put back, its owner is not given the
    /// `peer` until the answering end acks a version from after the removal
    /// (it may hold the removal, its ack lost).
    #[tokio::test]
    async fn test_a_late_ack_from_before_a_removal_does_not_release_the_owner() {
        local(async {
            let (h, _net, nodes) = settled(25).await;
            let (a, b) = (nodes[1].addr, nodes[2].addr);
            let topologies = &h.asm.node_topologies;
            // After a's failed attempt, b dials and a is the answering end.
            attempt_fails(&h.asm, &nodes[1], b, "b").await;
            given_to_dial(&h.asm, b, a).await;
            // A registration of a that a's own worker does not serve: the
            // test acks for it.
            let ack = fresh_ack(&h.asm, a);
            assert!(names(&h.asm, a, b), "the link is in a's topology");

            nodes[2]
                .report_links(&[("relay", LinkState::Up), ("a", LinkState::Failed)])
                .await
                .unwrap();
            assert!(!names(&h.asm, a, b), "the failed pair leaves a's topology");
            assert!(topologies.record_ack(&a, ack.registration, ack.version));

            {
                h.asm.topo_mgr.clear_failed_pairs_for(&a);
            }
            topologies.refresh(&h.asm, h.asm.journal.position());
            assert!(names(&h.asm, a, b), "the link is back in a's topology");
            let (_, links) = topologies.desired(&b).unwrap();
            let link = links.iter().find(|link| link.zpr_addr == a).unwrap();
            assert!(link.peer.is_none(), "held back until a acks the link again");
        })
        .await;
    }

    /// An ack counts for a link only as it was sent: an install that changes
    /// the answering end's entry for the link (here its link id), at the
    /// same peer address, takes the owner's `peer` away until the answering
    /// end acks the changed link, and that ack bumps the owner with it.
    #[tokio::test]
    async fn test_a_changed_link_is_held_back_until_the_answering_end_acks_it() {
        local(async {
            let (h, net, nodes) = settled(28).await;
            let (a, b) = (nodes[1].addr, nodes[2].addr);
            let link_of = |node: IpAddr, peer: IpAddr| {
                let (version, links) = h.asm.node_topologies.desired(&node).unwrap();
                let link = links.into_iter().find(|link| link.zpr_addr == peer);
                (version, link.expect("the link is in the topology"))
            };
            // Down, so the link's `peer` rests on b's ack alone.
            ab_down(&nodes).await;
            assert!(link_of(a, b).1.peer.is_some(), "b acked the link");

            // b holds the changed link unacked; the same pair under a new id.
            nodes[2].vss.set_reply(Reply::Hang);
            let changed = net.clone().without_link("a", "b").link("b", "a");
            assert!(h.install(&changed).await.is_success());
            assert_eq!(link_of(b, a).1.link_id, "b-a", "b is sent the new link");
            let (held_at, held) = link_of(a, b);
            assert!(held.peer.is_none(), "held back until b acks the new link");

            nodes[2].vss.set_reply(Reply::Ack);
            eventually("b's ack gives a the link's peer", || async {
                let (version, link) = link_of(a, b);
                (version > held_at && link.peer.is_some()).then_some(())
            })
            .await;
        })
        .await;
    }

    /// A crash after the plan leaves no record of either kind; one after the
    /// commit leaves its outcome record. Their effect is memory only, which a
    /// restart rebuilds empty: nodes register their VSS again.
    #[tokio::test]
    async fn test_a_crash_leaves_a_topology_operation_whole_or_absent() {
        local(async {
            for (n, point, whole, ack) in [
                (4, race_gate::Point::AfterPlan, false, true),
                (5, race_gate::Point::AfterCommit, true, true),
                (9, race_gate::Point::AfterPlan, false, false),
                (10, race_gate::Point::AfterCommit, true, false),
            ] {
                // A harness each: the restart below takes over the instance lock,
                // which stops this applier at its next commit.
                let (h, _net, nodes) = settled(n).await;
                let (a, b) = (nodes[1].addr, nodes[2].addr);
                ab_down(&nodes).await;
                let kind = if ack {
                    OpKind::TopologyAck(fresh_ack(&h.asm, a))
                } else {
                    let after = owner_version(&h.asm, a);
                    OpKind::Repropose(Repropose {
                        owner: a,
                        peer: b,
                        after,
                    })
                };
                let op = Operation::new(kind, Requester::Service("test"));
                let (parked, resume) = race_gate::arm(a, point);
                let parked_op = tokio::task::spawn_local({
                    let (asm, op) = (h.asm.clone(), op.clone());
                    async move { asm.journal.submit(&asm, op).await }
                });
                tokio::time::timeout(Duration::from_secs(5), parked.notified())
                    .await
                    .expect("the operation must reach the gate");
                race_gate::disarm(&a);
                let (restarted, _rx) = new_assembly_on_db(h.db.clone()).await;
                let recorded = restarted.journal.read_outcome(&op.id).await.unwrap();
                assert_eq!(recorded.is_some(), whole, "{point:?} {:?}", op.kind);
                assert!(restarted.node_topologies.registration(&a).is_none());
                resume.notify_one();
                let _ = parked_op.await;
            }
        })
        .await;
    }

    /// An ack whose commit reply is lost is recorded once.
    #[tokio::test]
    async fn test_a_topology_ack_with_a_lost_reply_lands_once() {
        local(async {
            let (h, _net, nodes) = settled(6).await;
            let a = nodes[1].addr;
            let ack = fresh_ack(&h.asm, a);
            let registration = ack.registration;
            let position = h.asm.journal.position();
            h.db.set_key_fault("journal:", FaultMode::ApplyThenErrorOnce);
            assert_eq!(topology_acked(&h.asm, ack).await.unwrap(), Outcome::Applied);
            assert_eq!(h.asm.journal.position(), position + 1, "one commit");
            assert!(h.asm.node_topologies.to_send(&a, registration).is_none());
        })
        .await;
    }

    /// A caller that goes away once its ack is queued does not stop it.
    #[tokio::test]
    async fn test_a_cancelled_topology_ack_still_lands() {
        local(async {
            let (h, _net, nodes) = settled(7).await;
            let a = nodes[1].addr;
            let ack = fresh_ack(&h.asm, a);
            let registration = ack.registration;
            let (parked, resume) = race_gate::arm(a, race_gate::Point::AfterPlan);
            let caller = tokio::task::spawn_local({
                let asm = h.asm.clone();
                async move { topology_acked(&asm, ack).await }
            });
            tokio::time::timeout(Duration::from_secs(5), parked.notified())
                .await
                .expect("the ack must reach its plan");
            race_gate::disarm(&a);
            caller.abort();
            resume.notify_one();
            eventually("the ack lands", || async {
                h.asm
                    .node_topologies
                    .to_send(&a, registration)
                    .is_none()
                    .then_some(())
            })
            .await;
        })
        .await;
    }

    /// The summaries name the node and its registration and version, or the
    /// pair and the down report's position: addresses only, no CN.
    #[tokio::test]
    async fn test_topology_operations_are_summarized() {
        local(async {
            let (h, _net, nodes) = settled(8).await;
            let (a, b) = (nodes[1].addr, nodes[2].addr);
            ab_down(&nodes).await;
            let ack = fresh_ack(&h.asm, a);
            let (registration, version) = (ack.registration, ack.version);
            topology_acked(&h.asm, ack).await.unwrap();
            let after = owner_version(&h.asm, a);
            repropose(
                &h.asm,
                Repropose {
                    owner: a,
                    peer: b,
                    after,
                },
            )
            .await
            .unwrap();

            // The nodes' own workers go on committing acks and re-proposals, so
            // the newest entry of a kind may be theirs. Find this test's own:
            // the ack by its registration, the re-proposal by its version.
            let page = h.asm.journal.page(10, None);
            let ack_entry = page
                .operations
                .iter()
                .find(|entry| entry.kind == "topologyAck" && entry.epoch == Some(registration))
                .unwrap();
            assert_eq!(ack_entry.actors, vec![a.to_string()]);
            assert_eq!(ack_entry.cause, Some(format!("version {version}")));
            assert_eq!(ack_entry.outcome, "applied");
            let cause = Some(format!("down reported at owner version {after}"));
            let reproposal = page
                .operations
                .iter()
                .find(|entry| entry.kind == "linkRepropose" && entry.cause == cause)
                .unwrap();
            assert_eq!(reproposal.actors, vec![a.to_string(), b.to_string()]);
            assert_eq!(reproposal.outcome, "applied");
        })
        .await;
    }

    /// A reconnect (a Zode's in-place self re-authentication) keeps the node's
    /// state and its running VSS worker, which registers nothing again: the
    /// node keeps its VSS registration, so a later topology change still
    /// reaches it.
    #[tokio::test]
    async fn test_a_reconnect_keeps_the_nodes_topology_flowing() {
        local(async {
            let (h, net, nodes) = settled(21).await;
            let (a, b) = (nodes[1].addr, nodes[2].addr);
            let registration = h.asm.node_topologies.registration(&a);
            let reconnected = h.authenticate(net.n("a"), true).await.unwrap();
            assert_eq!(h.asm.node_topologies.registration(&a), registration);

            let sent_before = nodes[1].vss.received().len();
            attempt_fails(&h.asm, &reconnected, b, "b").await;
            attempt_fails(&h.asm, &nodes[2], a, "a").await;
            eventually("a is sent its topology without b", || async {
                nodes[1].vss.received()[sent_before..]
                    .iter()
                    .any(|msg| {
                        matches!(msg, NodeMsg::Topology(links)
                            if !links.iter().any(|link| link.zpr_addr == b))
                    })
                    .then_some(())
            })
            .await;
        })
        .await;
    }
}
