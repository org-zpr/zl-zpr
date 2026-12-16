//! The deliverer (`docs/VS_CONTROL_JOURNAL.md`, "Messages to nodes: desired
//! state and delivery"; org-zpr/zl-zipline#359): what a node's VSS worker
//! sends it, built from current state when sent and sent again until acked.
//!
//! Driven through the [crate::test_harness]: nodes join over the VS-API and
//! their VSS is a stub that records what it is sent. Every node lives under
//! `fd5a:5052:e4::/48`, which no other test uses (race gates are keyed by
//! address), one subnet per test.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use zpr::vsapi_types::ServiceDescriptor;

use crate::node_auth::AuthRequest;

use crate::test_harness::{Harness, Net, NodeConn, NodeMsg, Reply, StubVss, local};

/// A relay and two Zodes, `a` and `b`, each linked to the relay only, in
/// subnet `n` of this module's prefix.
fn net(n: u16) -> Net {
    Net::new()
        .node("relay", &format!("fd5a:5052:e4:{n:x}::1"))
        .node("a", &format!("fd5a:5052:e4:{n:x}::a"))
        .node("b", &format!("fd5a:5052:e4:{n:x}::b"))
        .link("relay", "a")
        .link("relay", "b")
        .transit("relay")
}

/// `net` with the fixture OIDC provider declared as trusted service `id`,
/// so every node's services list names it.
fn with_oidc(net: Net, id: &str) -> Net {
    net.oidc(id, &["sub -> user.sub"], &["sub"])
}

/// The service ids of every `setServices` in `msgs`, in order.
fn services_sent(msgs: &[NodeMsg]) -> Vec<Vec<String>> {
    msgs.iter()
        .filter_map(|m| match m {
            NodeMsg::Services(svcs) => Some(ids(svcs)),
            _ => None,
        })
        .collect()
}

/// The service ids of a services list.
fn ids(svcs: &[ServiceDescriptor]) -> Vec<String> {
    svcs.iter().map(|s| s.service_id.clone()).collect()
}

/// How many `configure` calls `msgs` holds.
fn configures(msgs: &[NodeMsg]) -> usize {
    msgs.iter()
        .filter(|m| matches!(m, NodeMsg::Configure))
        .count()
}

/// Start a visa service for `net` and join the relay, `a` and `b`; wait
/// until `a` and `b` hold their first configuration, services and topology.
async fn joined(net: &Net) -> (Harness, Vec<NodeConn>) {
    let h = Harness::start(net).await;
    let nodes = h.join_all(net, &["relay", "a", "b"]).await;
    for conn in &nodes[1..] {
        wait_delivered(&conn.vss).await;
    }
    (h, nodes)
}

/// Wait until `vss` was configured and sent services and a topology.
async fn wait_delivered(vss: &StubVss) {
    vss.wait_for("first configure, services and topology", |msgs| {
        let has = |f: fn(&NodeMsg) -> bool| msgs.iter().any(f);
        (has(|m| matches!(m, NodeMsg::Configure))
            && has(|m| matches!(m, NodeMsg::Services(_)))
            && has(|m| matches!(m, NodeMsg::Topology(_))))
        .then_some(())
    })
    .await;
}

/// Wait until the last services list `vss` was sent names exactly `want`.
async fn wait_services(vss: &StubVss, want: &[&str]) {
    let want: Vec<String> = want.iter().map(|s| s.to_string()).collect();
    vss.wait_for(&format!("services {want:?}"), |msgs| {
        (services_sent(msgs).last() == Some(&want)).then_some(())
    })
    .await;
}

/// Wait until `vss` was sent a topology with link `link_id`.
async fn wait_topology_with(vss: &StubVss, link_id: &str) {
    vss.wait_for(&format!("a topology with {link_id}"), |msgs| {
        msgs.iter()
            .any(|m| matches!(m, NodeMsg::Topology(links) if links.iter().any(|l| l.link_id == link_id)))
            .then_some(())
    })
    .await;
}

/// Long enough for several heartbeats
/// ([crate::config::VSS_HEARTBEAT_INTERVAL]).
const HEARTBEATS: Duration = Duration::from_secs(3);

/// Two installs close together reach a node in order, and only the state
/// current when the worker sends is ever sent: while `a`'s worker is held
/// in a call, two installs change its services; once the call returns, `a`
/// gets the second install's services and never the first's.
#[tokio::test]
async fn test_only_the_latest_services_are_sent_after_installs_close_together() {
    local(async {
        let base = net(1);
        let (h, nodes) = joined(&base).await;
        let a = &nodes[1];

        // Hold a's worker in the push of an install's services.
        a.vss.set_reply(Reply::Hang);
        assert!(
            h.install(&with_oidc(base.clone(), "held"))
                .await
                .is_success()
        );
        wait_services(&a.vss, &["held"]).await;
        let before = a.vss.received().len();

        assert!(
            h.install(&with_oidc(base.clone(), "first"))
                .await
                .is_success()
        );
        assert!(h.install(&with_oidc(base, "second")).await.is_success());
        a.vss.set_reply(Reply::Ack);
        wait_services(&a.vss, &["second"]).await;

        let after: Vec<NodeMsg> = a.vss.received().split_off(before);
        assert!(
            !services_sent(&after).contains(&vec!["first".to_string()]),
            "a was sent a services list an install had already replaced: {:?}",
            services_sent(&after)
        );
    })
    .await;
}

/// Services and configuration are acked by content: an install that leaves
/// a node's services as they were sends it none, and a node is configured
/// once.
#[tokio::test]
async fn test_unchanged_services_and_configuration_are_not_sent_again() {
    local(async {
        let base = net(2);
        let (h, nodes) = joined(&base).await;
        let (a, b) = (&nodes[1], &nodes[2]);
        tokio::time::sleep(HEARTBEATS).await;
        let services_before = services_sent(&a.vss.received()).len();

        // A new link of b's: an install that changes no node's services.
        let next = base.node("c", "fd5a:5052:e4:2::c").link("b", "c");
        assert!(h.install(&next).await.is_success());
        wait_topology_with(&b.vss, "b-c").await;
        tokio::time::sleep(HEARTBEATS).await;

        let msgs = a.vss.received();
        assert_eq!(
            services_sent(&msgs).len(),
            services_before,
            "a was sent its unchanged services again"
        );
        assert_eq!(configures(&msgs), 1, "a was configured more than once");
    })
    .await;
}

/// A node that missed a push gets it at a later heartbeat: `a` refuses the
/// services an install changed, and is sent them again until it acks them.
#[tokio::test]
async fn test_a_refused_services_push_is_sent_again_until_acked() {
    local(async {
        let base = net(3);
        let (h, nodes) = joined(&base).await;
        let a = &nodes[1];

        a.vss.set_reply(Reply::Refuse);
        assert!(h.install(&with_oidc(base, "idp")).await.is_success());
        wait_services(&a.vss, &["idp"]).await;
        let refused = a.vss.received().len();

        a.vss.set_reply(Reply::Ack);
        a.vss
            .wait_for("the refused services sent again", |msgs| {
                services_sent(&msgs[refused..])
                    .contains(&vec!["idp".to_string()])
                    .then_some(())
            })
            .await;
        // Acked: not sent again.
        tokio::time::sleep(HEARTBEATS).await;
        let acked = services_sent(&a.vss.received()).len();
        tokio::time::sleep(HEARTBEATS).await;
        assert_eq!(services_sent(&a.vss.received()).len(), acked);
    })
    .await;
}

/// How many calls of `kind` (`revokeAuthentication` or
/// `requestAuthentication`) naming `actor` `msgs` holds.
fn auth_calls(msgs: &[NodeMsg], kind: AuthRequest, actor: IpAddr) -> usize {
    msgs.iter()
        .filter(|m| match (kind, m) {
            (AuthRequest::Revoke, NodeMsg::RevokeAuth(addrs))
            | (AuthRequest::Reauthenticate, NodeMsg::RequestAuth(addrs)) => addrs.contains(&actor),
            _ => false,
        })
        .count()
}

/// An authentication revocation is desired state: recorded for `a` (as the
/// denylist's add records one for an adapter docked at a node that stays),
/// it is sent while `a` refuses it, again once `a` acks it, and then no more.
#[tokio::test]
async fn test_an_auth_revocation_is_sent_until_acked() {
    local(async {
        let (h, nodes) = joined(&net(4)).await;
        let a = &nodes[1];
        let adapter: IpAddr = "fd5a:5052:e4:4::99".parse().unwrap();

        a.vss.set_reply(Reply::Refuse);
        h.asm
            .auth_requests
            .add(AuthRequest::Revoke, a.addr, &[adapter]);
        a.vss
            .wait_for("the revocation, refused", |msgs| {
                (auth_calls(msgs, AuthRequest::Revoke, adapter) > 0).then_some(())
            })
            .await;
        a.vss.set_reply(Reply::Ack);
        let refused = auth_calls(&a.vss.received(), AuthRequest::Revoke, adapter);
        a.vss
            .wait_for("the revocation sent again", |msgs| {
                (auth_calls(msgs, AuthRequest::Revoke, adapter) > refused).then_some(())
            })
            .await;
        crate::test_harness::eventually("the revocation acked", || async {
            h.asm
                .auth_requests
                .pending(AuthRequest::Revoke, &a.addr)
                .is_empty()
                .then_some(())
        })
        .await;

        let acked = auth_calls(&a.vss.received(), AuthRequest::Revoke, adapter);
        tokio::time::sleep(HEARTBEATS).await;
        assert_eq!(
            auth_calls(&a.vss.received(), AuthRequest::Revoke, adapter),
            acked,
            "an acked revocation was sent again"
        );
    })
    .await;
}

/// An install's re-authentication request is desired state: each node the
/// install keeps is to be asked, and stays to be asked while it refuses the
/// request, until it acks it.
#[tokio::test]
async fn test_an_install_asks_each_node_to_reauthenticate_until_acked() {
    local(async {
        let base = net(5);
        let (h, nodes) = joined(&base).await;
        let (a, b) = (&nodes[1], &nodes[2]);

        a.vss.set_reply(Reply::Refuse);
        assert!(h.install(&with_oidc(base, "idp")).await.is_success());
        a.vss
            .wait_for("a's re-authentication request, refused", |msgs| {
                (auth_calls(msgs, AuthRequest::Reauthenticate, a.addr) > 0).then_some(())
            })
            .await;
        tokio::time::sleep(HEARTBEATS).await;
        assert_eq!(
            h.asm
                .auth_requests
                .pending(AuthRequest::Reauthenticate, &a.addr)
                .iter()
                .map(|(actor, _)| *actor)
                .collect::<Vec<_>>(),
            [a.addr],
            "a refused the request: it is still to be asked"
        );

        a.vss.set_reply(Reply::Ack);
        for node in [a, b] {
            crate::test_harness::eventually(
                &format!("{} acked the request", node.addr),
                || async {
                    h.asm
                        .auth_requests
                        .pending(AuthRequest::Reauthenticate, &node.addr)
                        .is_empty()
                        .then_some(())
                },
            )
            .await;
        }
    })
    .await;
}

/// Where `node`'s VSS listens in the harness.
fn vss_of(node: IpAddr) -> SocketAddr {
    SocketAddr::new(node, crate::test_harness::VSS_PORT)
}

/// A worker whose registration a later one replaced sends nothing more: a
/// heartbeat under `a`'s old registration, with nothing yet acked under it,
/// sends `a` no configuration, services, topology or visa.
#[tokio::test]
async fn test_a_replaced_worker_sends_nothing() {
    local(async {
        let (h, nodes) = joined(&net(6)).await;
        let a = &nodes[1];
        let old = h.asm.node_topologies.registration(&a.addr).unwrap();
        a.register_vss().await.expect("a registers its VSS again");
        assert_ne!(h.asm.node_topologies.registration(&a.addr), Some(old));

        let stub = StubVss::default();
        let handle = super::vss_open_handle(stub.serve()).await.unwrap();
        let mut acked = super::Acked::default();
        super::do_housekeeping(&mut acked, &h.asm, &vss_of(a.addr), old, &handle).await;
        assert!(
            stub.received().is_empty(),
            "the replaced worker sent {:?}",
            stub.received()
        );
    })
    .await;
}

/// A disconnect removes the node's worker from the map at once: nothing can
/// reach the worker of a session that is gone, and a ping of a later session
/// starts a new one.
#[tokio::test]
async fn test_a_disconnected_nodes_worker_is_gone_at_once() {
    local(async {
        let (h, nodes) = joined(&net(7)).await;
        let a = nodes[1].addr;
        assert!(h.asm.vss_mgr.get_handle(&a).is_some());

        let outcome = crate::journal::disconnect(
            &h.asm,
            a,
            zpr::vsapi::v1::DisconnectReason::Admin,
            crate::journal::Requester::Service("test"),
        )
        .await
        .unwrap();
        assert_eq!(outcome, crate::journal::Outcome::Applied);
        assert!(
            h.asm.vss_mgr.get_handle(&a).is_none(),
            "the disconnected node's worker is still in the map"
        );
    })
    .await;
}

/// A worker whose connect fails tries again, with backoff, while its
/// registration is current: `b`'s VSS answers only from its second try on.
/// One whose registration is forgotten gives up.
#[tokio::test]
async fn test_a_failed_connect_is_retried_while_the_registration_is_current() {
    local(async {
        let net = net(8);
        let h = Harness::start(&net).await;
        let (b, relay) = (net.n("b").addr, net.n("relay").addr);
        let asm = &h.asm;

        // b's VSS cannot be reached yet: there is no stub for it.
        let registration = asm.journal.position() + 1;
        asm.node_topologies.register(asm, b, registration);
        asm.vss_mgr
            .replace_worker(asm.clone(), &b, &vss_of(b), registration, Duration::ZERO)
            .unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;
        let stub = StubVss::default();
        asm.vss_mgr.register_stub_vss(vss_of(b), stub.clone());
        wait_delivered_configuration(&stub).await;

        // The relay's never can, and its registration is forgotten.
        let registration = asm.journal.position() + 1;
        asm.node_topologies.register(asm, relay, registration);
        asm.vss_mgr
            .replace_worker(
                asm.clone(),
                &relay,
                &vss_of(relay),
                registration,
                Duration::ZERO,
            )
            .unwrap();
        asm.node_topologies.forget(&relay);
        crate::test_harness::eventually("the relay's worker gives up", || async {
            (!asm.vss_mgr.has_live_worker(&relay)).then_some(())
        })
        .await;
    })
    .await;
}

/// Wait until `vss` was configured.
async fn wait_delivered_configuration(vss: &StubVss) {
    vss.wait_for("configure", |msgs| (configures(msgs) > 0).then_some(()))
        .await;
}

/// Wait until `node` holds what it should: its desired topology acked under
/// its current registration, and no authentication request pending.
async fn wait_converged(h: &Harness, node: IpAddr) {
    crate::test_harness::eventually(&format!("{node} acked its desired state"), || async {
        let topologies = &h.asm.node_topologies;
        let acked = topologies
            .registration(&node)
            .is_some_and(|registration| topologies.to_send(&node, registration).is_none());
        let pending = [AuthRequest::Revoke, AuthRequest::Reauthenticate]
            .iter()
            .any(|kind| !h.asm.auth_requests.pending(*kind, &node).is_empty());
        (acked && !pending).then_some(())
    })
    .await;
}

/// A worker stopped in the middle of a push converges: `a`'s worker is held
/// in the push of an install's services, and stopped; the worker `a`'s next
/// ping starts sends it the install's services, topology and re-authentication
/// request, and `a` acks them all.
#[tokio::test]
async fn test_a_worker_stopped_mid_push_converges() {
    local(async {
        let base = net(9);
        let (h, nodes) = joined(&base).await;
        let a = &nodes[1];

        a.vss.set_reply(Reply::Hang);
        assert!(h.install(&with_oidc(base, "idp")).await.is_success());
        wait_services(&a.vss, &["idp"]).await;
        h.asm.vss_mgr.stop_worker(&a.addr);

        a.vss.set_reply(Reply::Ack);
        a.ping().await.expect("a's session is live");
        wait_services(&a.vss, &["idp"]).await;
        wait_converged(&h, a.addr).await;
    })
    .await;
}

/// A visa service restarted in the middle of a push converges: `a` resumes
/// its session on the restarted service, whose memory holds no topology or
/// worker for it; its next ping registers it, and its new worker sends it
/// the installed policy's services and its topology, which it acks.
#[tokio::test]
async fn test_a_service_restarted_mid_push_converges() {
    local(async {
        let base = net(10);
        let (mut h, nodes) = joined(&base).await;
        let a = &nodes[1];

        a.vss.set_reply(Reply::Hang);
        assert!(
            h.install(&with_oidc(base.clone(), "idp"))
                .await
                .is_success()
        );
        wait_services(&a.vss, &["idp"]).await;
        drop(nodes);
        h.restart().await;

        let a = h.open(base.n("a")).await.expect("a resumes its session");
        a.attach_vss();
        a.ping().await.expect("a's session is live");
        wait_services(&a.vss, &["idp"]).await;
        wait_converged(&h, a.addr).await;
    })
    .await;
}

/// A ping that starts a worker racing a registration's apply leaves exactly
/// one worker in the map, under the node's current registration. (A ping
/// starts one only if none is running; the apply replaces whatever is.)
#[tokio::test]
async fn test_a_ping_racing_a_registration_leaves_one_worker() {
    local(async {
        let (h, nodes) = joined(&net(11)).await;
        let (asm, a) = (&h.asm, nodes[1].addr);
        for round in 0..200 {
            asm.vss_mgr.stop_worker(&a);
            asm.node_topologies.forget(&a);
            let registration = 1_000_000 + round;
            let start = std::sync::Barrier::new(2);
            std::thread::scope(|threads| {
                threads.spawn(|| {
                    start.wait();
                    if let Some(registration) =
                        asm.node_topologies.ensure_registered(asm, a, || true)
                    {
                        super::start_worker_if_none(asm, a, vss_of(a), registration);
                    }
                });
                threads.spawn(|| {
                    start.wait();
                    asm.node_topologies.register(asm, a, registration);
                    asm.vss_mgr
                        .replace_worker(
                            asm.clone(),
                            &a,
                            &vss_of(a),
                            registration,
                            Duration::from_secs(60),
                        )
                        .unwrap();
                });
            });
            assert_eq!(
                asm.vss_mgr.worker_registration(&a),
                Some(registration),
                "round {round}"
            );
        }
        asm.vss_mgr.stop_worker(&a);
    })
    .await;
}

/// A late ping never undoes a disconnect: a ping that found `a` live, and
/// is held before it registers `a`'s VSS (as after a restart, when nothing
/// is registered), registers nothing and starts no worker once a disconnect
/// applied meanwhile.
#[tokio::test]
async fn test_a_late_ping_registers_nothing_after_a_disconnect() {
    use crate::visareq_worker::race_gate::{self, Point};
    local(async {
        let (h, nodes) = joined(&net(12)).await;
        let a = &nodes[1];
        h.asm.vss_mgr.stop_worker(&a.addr);
        h.asm.node_topologies.forget(&a.addr);

        let (parked, resume) = race_gate::arm(a.addr, Point::BeforePingRegistration);
        let ping = a.ping();
        let mut ping = std::pin::pin!(ping);
        tokio::select! {
            _ = &mut ping => panic!("the ping returned before the gate"),
            _ = parked.notified() => {}
        }
        let outcome = crate::journal::disconnect(
            &h.asm,
            a.addr,
            zpr::vsapi::v1::DisconnectReason::Admin,
            crate::journal::Requester::Service("test"),
        )
        .await
        .unwrap();
        assert_eq!(outcome, crate::journal::Outcome::Applied);
        race_gate::disarm(&a.addr);
        resume.notify_one();
        let _ = ping.await;

        assert_eq!(h.asm.node_topologies.registration(&a.addr), None);
        assert!(h.asm.vss_mgr.get_handle(&a.addr).is_none());
    })
    .await;
}

/// A services list whose push got no ack may have reached the node, so the
/// worker no longer knows what the node holds: `a` acked "first", was sent
/// "second" with no ack, and when an install brings back "first", `a` is
/// sent it again.
#[tokio::test]
async fn test_services_are_sent_again_after_a_push_without_an_ack() {
    local(async {
        let base = net(13);
        let (h, nodes) = joined(&with_oidc(base.clone(), "first")).await;
        let a = &nodes[1];
        wait_services(&a.vss, &["first"]).await;

        a.vss.set_reply(Reply::Refuse);
        assert!(
            h.install(&with_oidc(base.clone(), "second"))
                .await
                .is_success()
        );
        wait_services(&a.vss, &["second"]).await;
        let before = a.vss.received().len();

        a.vss.set_reply(Reply::Ack);
        assert!(h.install(&with_oidc(base, "first")).await.is_success());
        a.vss
            .wait_for("\"first\" sent again", |msgs| {
                services_sent(&msgs[before..])
                    .contains(&vec!["first".to_string()])
                    .then_some(())
            })
            .await;
    })
    .await;
}

/// A ping serves the node's current registration at the address that
/// registration recorded: `a` registers its VSS at a new port while a ping
/// is held before it registers, and the worker that registration started
/// is gone (as when its start could not be queued). The worker the ping
/// starts connects to the new port, not the one the store held when the
/// ping began.
#[tokio::test]
async fn test_a_ping_starts_its_worker_at_the_current_registrations_address() {
    use crate::journal::{OpId, RegisterVss, register_vss};
    use crate::visareq_worker::race_gate::{self, Point};
    local(async {
        let (h, nodes) = joined(&net(14)).await;
        let a = &nodes[1];

        let (parked, resume) = race_gate::arm(a.addr, Point::BeforePingRegistration);
        let ping = a.ping();
        let mut ping = std::pin::pin!(ping);
        tokio::select! {
            _ = &mut ping => panic!("the ping returned before the gate"),
            _ = parked.notified() => {}
        }
        let moved = SocketAddr::new(a.addr, crate::test_harness::VSS_PORT + 1);
        let session = h
            .asm
            .actor_mgr
            .actor_reader()
            .get_actor_by_zpr_addr(&a.addr)
            .ok()
            .and_then(|actor| crate::connection_control::actor_session(&actor).map(str::to_string));
        let request = RegisterVss {
            addr: a.addr,
            session,
            vss: moved,
            vss_visa: None,
        };
        register_vss(&h.asm, OpId::mint(), request).await.unwrap();
        h.asm.vss_mgr.stop_worker(&a.addr);
        race_gate::disarm(&a.addr);
        resume.notify_one();
        ping.await.expect("a's session is live");

        assert_eq!(h.asm.vss_mgr.worker_vss(&a.addr), Some(moved));
        h.asm.vss_mgr.stop_worker(&a.addr);
    })
    .await;
}
