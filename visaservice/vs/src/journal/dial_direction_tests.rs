//! Which end dials a direct link after a failure (org-zpr/zl-zipline#382):
//! the first `failed` proposes the pair again with the other end dialing, the
//! second leaves it out, and only the current dialer's `failed` about its
//! current attempt counts.
//!
//! Driven through the [crate::test_harness] on the network of
//! [super::topology::tests::settled]: `a` has the lower address, so it dials
//! the a-b link until a failure flips the pair.

use std::net::IpAddr;

use zpr::vsapi_types::{Link, LinkState, LinkStateReport};

use super::Outcome;
use super::link_state::{LinkStates, report_link_states};
use super::topology::tests::{ab_down, attempt_fails, settled};
use crate::assembly::Assembly;
use crate::connection_control::actor_session;
use crate::test_harness::{Harness, NodeConn, Reply, eventually, local, next_report_seq};

/// The desired topology version of `node`, and its link to `peer` in it.
fn link_of(asm: &Assembly, node: IpAddr, peer: IpAddr) -> (u64, Option<Link>) {
    let (version, links) = asm.node_topologies.desired(&node).expect("registered");
    (
        version,
        links.into_iter().find(|link| link.zpr_addr == peer),
    )
}

/// Whether both ends' topologies name the a-b link and say its higher end, `b`,
/// dials. The two ends must agree.
fn b_dials(asm: &Assembly, a: IpAddr, b: IpAddr) -> bool {
    let flag = |node, peer| {
        let (_, link) = link_of(asm, node, peer);
        link.expect("the link is in the topology").reverse_dial
    };
    assert_eq!(flag(a, b), flag(b, a), "both ends are told the same");
    flag(a, b)
}

/// Both ends report the a-b link up.
async fn ab_up(nodes: &[NodeConn]) {
    for (node, peer) in [(&nodes[1], "b"), (&nodes[2], "a")] {
        node.report_links(&[("relay", LinkState::Up), (peer, LinkState::Up)])
            .await
            .unwrap();
    }
}

/// `node` reports its link to `peer_cn` failed, naming `attempt`.
async fn reports_failed_at(h: &Harness, node: IpAddr, peer_cn: &str, attempt: u64) {
    let actor = h
        .asm
        .actor_mgr
        .actor_reader()
        .get_actor_by_zpr_addr(&node)
        .unwrap();
    let report = LinkStates {
        reporter: node,
        session: actor_session(&actor).map(str::to_string),
        seq: next_report_seq(),
        entries: vec![LinkStateReport {
            peer_cn: peer_cn.to_string(),
            state: LinkState::Failed,
            attempt,
            lost: 0,
        }],
    };
    let outcome = report_link_states(&h.asm, report).await.unwrap();
    assert_eq!(outcome, Outcome::Applied);
}

/// The first failure gives both ends a new version that says the other end
/// dials, and leaves the pair in their topologies.
#[tokio::test]
async fn test_the_first_failure_proposes_the_pair_with_the_other_end_dialing() {
    local(async {
        let (h, _net, nodes) = settled(31).await;
        let (a, b) = (nodes[1].addr, nodes[2].addr);
        assert!(!b_dials(&h.asm, a, b), "the lower address dials first");
        let before = [link_of(&h.asm, a, b).0, link_of(&h.asm, b, a).0];

        attempt_fails(&h.asm, &nodes[1], b, "b").await;

        assert!(b_dials(&h.asm, a, b));
        assert!(link_of(&h.asm, a, b).0 > before[0], "a gets a new version");
        assert!(link_of(&h.asm, b, a).0 > before[1], "b gets a new version");
        assert_eq!(
            h.asm.node_topologies.proposed(&b, &a),
            h.asm.node_topologies.desired_version(&b),
            "the pair is proposed to b, the new dialer"
        );
    })
    .await;
}

/// The second failure, of the attempt the other way round, leaves the pair
/// out of both topologies.
#[tokio::test]
async fn test_the_second_failure_leaves_the_pair_out() {
    local(async {
        let (h, _net, nodes) = settled(32).await;
        let (a, b) = (nodes[1].addr, nodes[2].addr);
        attempt_fails(&h.asm, &nodes[1], b, "b").await;
        assert!(!h.asm.topo_mgr.is_failed_pair(&a, &b));

        attempt_fails(&h.asm, &nodes[2], a, "a").await;
        assert!(h.asm.topo_mgr.is_failed_pair(&a, &b));
        assert!(link_of(&h.asm, a, b).1.is_none());
        assert!(link_of(&h.asm, b, a).1.is_none());
    })
    .await;
}

/// A `failed` from the end that does not dial changes nothing, in either
/// direction.
#[tokio::test]
async fn test_a_failed_from_the_end_that_does_not_dial_changes_nothing() {
    local(async {
        let (h, _net, nodes) = settled(33).await;
        let (a, b) = (nodes[1].addr, nodes[2].addr);
        attempt_fails(&h.asm, &nodes[2], a, "a").await;
        assert!(
            !b_dials(&h.asm, a, b),
            "b's failed is not about its attempt"
        );

        attempt_fails(&h.asm, &nodes[1], b, "b").await;
        assert!(b_dials(&h.asm, a, b));
        attempt_fails(&h.asm, &nodes[1], b, "b").await;
        assert!(b_dials(&h.asm, a, b), "nor is a's, once b dials");
        assert!(!h.asm.topo_mgr.is_failed_pair(&a, &b));
    })
    .await;
}

/// A `failed` of the new dialer that names an attempt from before its latest
/// proposal is late, and the old dialer's failure listed again is a repeat:
/// neither counts as the second failure.
#[tokio::test]
async fn test_a_late_or_repeated_failed_is_not_the_second_failure() {
    local(async {
        let (h, _net, nodes) = settled(34).await;
        let (a, b) = (nodes[1].addr, nodes[2].addr);
        let first = h.asm.node_topologies.proposed(&a, &b).unwrap();
        reports_failed_at(&h, a, "b", first).await;
        assert!(b_dials(&h.asm, a, b));

        reports_failed_at(&h, a, "b", first).await;
        let proposed = h.asm.node_topologies.proposed(&b, &a).unwrap();
        reports_failed_at(&h, b, "a", proposed - 1).await;
        assert!(!h.asm.topo_mgr.is_failed_pair(&a, &b));
        assert!(b_dials(&h.asm, a, b));
    })
    .await;
}

/// A `failed` about a relay link counts from neither end: no end is its
/// dialer by the pair's direction, so it is never reversed and never left out.
#[tokio::test]
async fn test_a_failed_about_a_relay_link_changes_nothing() {
    local(async {
        let (h, _net, nodes) = settled(35).await;
        let (relay, a) = (nodes[0].addr, nodes[1].addr);
        for (node, peer_cn) in [(a, "relay"), (relay, "a"), (a, "relay"), (relay, "a")] {
            let attempt = h.asm.node_topologies.desired_version(&node).unwrap();
            reports_failed_at(&h, node, peer_cn, attempt).await;
        }
        for (node, peer) in [(a, relay), (relay, a)] {
            let link = link_of(&h.asm, node, peer).1.expect("still proposed");
            assert!(!link.reverse_dial, "a relay link is never reversed");
        }
    })
    .await;
}

/// The link coming up resets the attempts: the failure after a later loss is
/// a first one again, and flips the pair back.
#[tokio::test]
async fn test_an_up_resets_the_attempts_and_keeps_the_direction() {
    local(async {
        let (h, _net, nodes) = settled(36).await;
        let (a, b) = (nodes[1].addr, nodes[2].addr);
        attempt_fails(&h.asm, &nodes[1], b, "b").await;
        ab_up(&nodes).await;
        assert!(b_dials(&h.asm, a, b), "the direction that worked is kept");
        ab_down(&nodes).await;

        attempt_fails(&h.asm, &nodes[2], a, "a").await;
        assert!(!h.asm.topo_mgr.is_failed_pair(&a, &b), "one failure since");
        assert!(!b_dials(&h.asm, a, b), "a dials again");
        attempt_fails(&h.asm, &nodes[1], b, "b").await;
        assert!(h.asm.topo_mgr.is_failed_pair(&a, &b), "two failures since");
    })
    .await;
}

/// A reconnect of either end between the two failures is a pair change: the
/// pair has two attempts again, starting in the direction it had.
#[tokio::test]
async fn test_a_reconnect_after_one_failure_buys_two_attempts() {
    local(async {
        let (h, net, nodes) = settled(37).await;
        let (a, b) = (nodes[1].addr, nodes[2].addr);
        attempt_fails(&h.asm, &nodes[1], b, "b").await;
        h.authenticate(net.n("a"), true).await.unwrap();
        assert!(b_dials(&h.asm, a, b), "the direction is kept");

        attempt_fails(&h.asm, &nodes[2], a, "a").await;
        assert!(!h.asm.topo_mgr.is_failed_pair(&a, &b));
        assert!(!b_dials(&h.asm, a, b));
    })
    .await;
}

/// A policy install is not a pair change: it keeps the direction and the
/// count, so the next failure is the second one.
#[tokio::test]
async fn test_a_policy_install_keeps_the_attempts_and_the_direction() {
    local(async {
        let (h, net, nodes) = settled(38).await;
        let (a, b) = (nodes[1].addr, nodes[2].addr);
        attempt_fails(&h.asm, &nodes[1], b, "b").await;

        let changed = net.clone().without_link("a", "b").link("b", "a");
        assert!(h.install(&changed).await.is_success());
        assert!(b_dials(&h.asm, a, b));
        attempt_fails(&h.asm, &nodes[2], a, "a").await;
        assert!(h.asm.topo_mgr.is_failed_pair(&a, &b));
    })
    .await;
}

/// The delivery condition follows the direction: the new dialer is given no
/// address to dial until the other end, which now answers, acked the entry
/// that says so.
#[tokio::test]
async fn test_the_new_dialer_is_held_back_until_the_other_end_acks() {
    local(async {
        let (h, _net, nodes) = settled(39).await;
        let (a, b) = (nodes[1].addr, nodes[2].addr);
        nodes[1].vss.set_reply(Reply::Hang);
        let first = h.asm.node_topologies.proposed(&a, &b).unwrap();
        reports_failed_at(&h, a, "b", first).await;
        assert!(b_dials(&h.asm, a, b));
        let (held_at, link) = link_of(&h.asm, b, a);
        assert!(link.unwrap().peer.is_none(), "a has not acked the flip");
        assert!(
            link_of(&h.asm, a, b).1.unwrap().peer.is_some(),
            "the answering end knows the dialer's address"
        );

        nodes[1].vss.set_reply(Reply::Ack);
        eventually("a's ack gives b the address", || async {
            let (version, link) = link_of(&h.asm, b, a);
            (version > held_at && link?.peer.is_some()).then_some(())
        })
        .await;
    })
    .await;
}

/// A restart forgets the direction, not the link: a flipped link that is up
/// stays proposed, now with the lower address dialing, and after a loss one
/// failure flips the pair again.
#[tokio::test]
async fn test_after_a_restart_a_lost_link_flips_again_after_one_failure() {
    local(async {
        let (mut h, net, nodes) = settled(40).await;
        let (a, b) = (nodes[1].addr, nodes[2].addr);
        attempt_fails(&h.asm, &nodes[1], b, "b").await;
        ab_up(&nodes).await;
        assert!(b_dials(&h.asm, a, b));

        h.restart().await;
        crate::synchronize_state(&h.asm.actor_mgr, &h.asm.net_mgr, &Default::default())
            .await
            .expect("the startup cleanup runs");
        let mut resumed = Vec::new();
        for cn in ["relay", "a", "b"] {
            resumed.push(h.open(net.n(cn)).await.expect("the session resumes"));
        }
        resumed[0]
            .report_links(&[("a", LinkState::Up), ("b", LinkState::Up)])
            .await
            .unwrap();
        ab_up(&resumed).await;
        for node in &resumed {
            node.register_vss().await.unwrap();
        }
        assert!(
            h.asm.topo_mgr.link_up(&a, &b),
            "the link outlives the restart"
        );
        assert!(!b_dials(&h.asm, a, b), "the direction does not");

        ab_down(&resumed).await;
        attempt_fails(&h.asm, &resumed[1], b, "b").await;
        assert!(b_dials(&h.asm, a, b));
        assert!(!h.asm.topo_mgr.is_failed_pair(&a, &b));
    })
    .await;
}
