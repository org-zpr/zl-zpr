//! The deliverer (`docs/VS_CONTROL_JOURNAL.md`, "Messages to nodes: desired
//! state and delivery"; org-zpr/zl-zipline#359): what a node's VSS worker
//! sends it, built from current state when sent and sent again until acked.
//!
//! Driven through the [crate::test_harness]: nodes join over the VS-API and
//! their VSS is a stub that records what it is sent. Every node lives under
//! `fd5a:5052:e4::/48`, which no other test uses (race gates are keyed by
//! address), one subnet per test.

use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use zpr::vsapi_types::{ErrorCode, LinkState, ServiceDescriptor};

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
/// until `a` and `b` hold their first configuration, services and topology,
/// and every node holds each visa issued for it so far (its sessions'
/// VS-API visas). A test then changes how a node answers with nothing of
/// the join still on its way: a visa push still to come would otherwise
/// meet a stub told to hang, and hold the worker for its RPC timeout
/// before the send the test waits for.
async fn joined(net: &Net) -> (Harness, Vec<NodeConn>) {
    let h = Harness::start(net).await;
    let nodes = h.join_all(net, &["relay", "a", "b"]).await;
    for conn in &nodes[1..] {
        wait_delivered(&conn.vss).await;
    }
    for conn in &nodes {
        crate::test_harness::eventually(
            &format!("{} holds every visa issued for it", conn.addr),
            || async {
                h.asm
                    .visa_mgr
                    .get_pending_visas_for_node(&conn.addr)
                    .await
                    .is_ok_and(|pending| pending.is_empty())
                    .then_some(())
            },
        )
        .await;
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

/// A node hears only the worker of its newest registration (vs.capnp
/// `VSSConnectRequest`): the worker names the registration it serves when
/// it connects.
#[tokio::test]
async fn test_the_worker_connects_with_its_registration() {
    local(async {
        let (h, nodes) = joined(&net(20)).await;
        let a = &nodes[1];
        let registration = h
            .asm
            .node_topologies
            .registration(&a.addr)
            .expect("a is registered");
        assert_eq!(a.vss.connect_registrations(), [registration]);
    })
    .await;
}

/// Regression guard for the node's fence: a call the node refuses (as it
/// refuses one on a superseded handle) is never an ack. While `a` refuses
/// everything, its pending authentication revocation stays pending, and its
/// new services list is not taken as held: it is sent again at each
/// heartbeat.
#[tokio::test]
async fn test_a_refused_call_acks_nothing() {
    local(async {
        let base = net(21);
        let (h, nodes) = joined(&base).await;
        let a = &nodes[1];
        let adapter: IpAddr = "fd5a:5052:e4:15::99".parse().unwrap();

        a.vss.set_reply(Reply::Refuse);
        h.asm
            .auth_requests
            .add(AuthRequest::Revoke, a.addr, &[adapter]);
        assert!(h.install(&with_oidc(base, "idp")).await.is_success());
        a.vss
            .wait_for("the services sent twice while refused", |msgs| {
                let idp = vec!["idp".to_string()];
                (services_sent(msgs).iter().filter(|s| **s == idp).count() >= 2).then_some(())
            })
            .await;
        assert_eq!(
            h.asm
                .auth_requests
                .pending(AuthRequest::Revoke, &a.addr)
                .iter()
                .map(|(actor, _)| *actor)
                .collect::<Vec<_>>(),
            [adapter],
            "a refused revocation is still pending"
        );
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
/// request, until it acks it. The install leaves the services list as it
/// was, so the node holds it while refusing.
#[tokio::test]
async fn test_an_install_asks_each_node_to_reauthenticate_until_acked() {
    local(async {
        let base = net(5);
        let (h, nodes) = joined(&base).await;
        let (a, b) = (&nodes[1], &nodes[2]);

        a.vss.set_reply(Reply::Refuse);
        assert!(h.install(&base).await.is_success());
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

/// Each authentication request is acked on its own: `a` fails on `y`, as
/// a node that fails part way through a request does, and acks `x`. `x` is
/// acked once and never sent again, while `y` stays pending and is sent
/// again at each push.
#[tokio::test]
async fn test_an_acked_auth_entry_is_not_sent_again() {
    local(async {
        let (h, nodes) = joined(&net(19)).await;
        let a = &nodes[1];
        let x: IpAddr = "fd5a:5052:e4:13::98".parse().unwrap();
        let y: IpAddr = "fd5a:5052:e4:13::99".parse().unwrap();

        for kind in [AuthRequest::Revoke, AuthRequest::Reauthenticate] {
            a.vss.refuse_auth_of(y);
            h.asm.auth_requests.add(kind, a.addr, &[x, y]);
            a.vss
                .wait_for(&format!("{kind:?} of y sent three times"), |msgs| {
                    (auth_calls(msgs, kind, y) >= 3).then_some(())
                })
                .await;
            assert_eq!(
                auth_calls(&a.vss.received(), kind, x),
                1,
                "{kind:?}: x was sent again after it was acked"
            );
            let pending: Vec<IpAddr> = h
                .asm
                .auth_requests
                .pending(kind, &a.addr)
                .iter()
                .map(|(actor, _)| *actor)
                .collect();
            assert_eq!(pending, [y], "{kind:?}: only the refused entry is pending");
            h.asm.auth_requests.forget(&a.addr);
        }
    })
    .await;
}

/// A node that refuses its install's services list is not asked to
/// re-authenticate until it acks the list, by the install or by the
/// housekeeper: `a` refuses everything while an install declares an identity
/// provider, and gets no `requestAuthentication`; once it acks, it gets the
/// list, then the request.
#[tokio::test]
async fn test_a_refused_services_push_holds_the_reauth_request() {
    local(async {
        let base = net(23);
        let (h, nodes) = joined(&base).await;
        let a = &nodes[1];
        let before = a.vss.received().len();

        a.vss.set_reply(Reply::Refuse);
        assert!(h.install(&with_oidc(base, "idp")).await.is_success());
        wait_services(&a.vss, &["idp"]).await;
        tokio::time::sleep(HEARTBEATS).await;
        let refused = a.vss.received().split_off(before);
        assert_eq!(
            auth_calls(&refused, AuthRequest::Reauthenticate, a.addr),
            0,
            "a was asked to re-authenticate while refusing the services list: {refused:?}"
        );

        a.vss.set_reply(Reply::Ack);
        crate::test_harness::eventually("a acked the request", || async {
            h.asm
                .auth_requests
                .pending(AuthRequest::Reauthenticate, &a.addr)
                .is_empty()
                .then_some(())
        })
        .await;
        let after = a.vss.received().split_off(before);
        assert!(auth_calls(&after, AuthRequest::Reauthenticate, a.addr) > 0);
        assert_reauth_follows_services(&after, a.addr, &["idp"]);
    })
    .await;
}

/// A node that lets its authentication calls time out holds up none of the
/// worker's other sends: while `b` holds an authentication revocation
/// unanswered, a visa through it is still delivered to it at once.
#[tokio::test]
async fn test_a_hanging_auth_request_does_not_delay_visa_delivery() {
    local(async {
        let base = net(24).service("b", "web", 80).allow("web", 80);
        let (h, nodes) = joined(&base).await;
        let (a, b) = (&nodes[1], &nodes[2]);
        let adapter: IpAddr = "fd5a:5052:e4:18::99".parse().unwrap();

        b.vss.set_reply(Reply::HangAuth);
        h.asm
            .auth_requests
            .add(AuthRequest::Revoke, b.addr, &[adapter]);
        b.vss
            .wait_for("the revocation, held", |msgs| {
                (auth_calls(msgs, AuthRequest::Revoke, adapter) > 0).then_some(())
            })
            .await;

        let id = a.visa(b.addr, 80).await.issuer_id;
        crate::test_harness::eventually_within(
            &format!("b sent visa {id} while its auth call hangs"),
            Duration::from_secs(3),
            || async {
                b.vss
                    .received()
                    .iter()
                    .any(|m| matches!(m, NodeMsg::Grant(v) if v.issuer_id == id))
                    .then_some(())
            },
        )
        .await;
    })
    .await;
}

/// A node's hanging revocations do not hold its re-authentication
/// requests: while `b` holds a full send's worth of
/// `revokeAuthentication` calls unanswered, a re-authentication request
/// recorded for it is still sent and acked.
#[tokio::test]
async fn test_hanging_revocations_do_not_hold_a_reauth_request() {
    local(async {
        let (h, nodes) = joined(&net(26)).await;
        let b = &nodes[2];
        let adapters: Vec<IpAddr> = (1..=super::AUTH_CALLS_IN_FLIGHT)
            .map(|i| format!("fd5a:5052:e4:1a::{i:x}").parse().unwrap())
            .collect();

        b.vss.set_reply(Reply::HangRevokes);
        h.asm
            .auth_requests
            .add(AuthRequest::Revoke, b.addr, &adapters);
        b.vss
            .wait_for("every revocation call, held", |msgs| {
                let held = msgs
                    .iter()
                    .filter(|m| matches!(m, NodeMsg::RevokeAuth(_)))
                    .count();
                (held == super::AUTH_CALLS_IN_FLIGHT).then_some(())
            })
            .await;

        h.asm
            .auth_requests
            .add(AuthRequest::Reauthenticate, b.addr, &[b.addr]);
        crate::test_harness::eventually_within(
            "b acked the re-authentication request while its revocations hang",
            HEARTBEATS,
            || async {
                h.asm
                    .auth_requests
                    .pending(AuthRequest::Reauthenticate, &b.addr)
                    .is_empty()
                    .then_some(())
            },
        )
        .await;
        assert_eq!(
            h.asm
                .auth_requests
                .pending(AuthRequest::Revoke, &b.addr)
                .len(),
            adapters.len(),
            "the revocations are still held"
        );
        b.vss.set_reply(Reply::Ack);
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
        let handle = super::vss_open_handle(stub.serve(), old).await.unwrap();
        let mut acked = super::Acked::default();
        let mut auth = super::AuthSend::default();
        super::do_housekeeping(&mut acked, &mut auth, &h.asm, &vss_of(a.addr), old, &handle).await;
        assert!(
            stub.received().is_empty(),
            "the replaced worker sent {:?}",
            stub.received()
        );
    })
    .await;
}

/// A disconnect removes the node's registration, and its worker with it, at
/// once: nothing can reach the worker of a session that is gone, and a ping
/// of a later session starts a new one.
#[tokio::test]
async fn test_a_disconnected_nodes_worker_is_gone_at_once() {
    local(async {
        let (h, nodes) = joined(&net(7)).await;
        let a = nodes[1].addr;
        assert!(h.asm.node_topologies.worker(&a).is_some());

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
            h.asm.node_topologies.worker(&a).is_none(),
            "the disconnected node's worker is still registered"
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
        asm.node_topologies
            .register(asm, b, registration, vss_of(b), Duration::ZERO);
        tokio::time::sleep(Duration::from_millis(300)).await;
        let stub = StubVss::default();
        asm.vss_mgr.register_stub_vss(vss_of(b), stub.clone());
        wait_delivered_configuration(&stub).await;

        // The relay's never can, and its registration is forgotten.
        let registration = asm.journal.position() + 1;
        asm.node_topologies
            .register(asm, relay, registration, vss_of(relay), Duration::ZERO);
        let worker = asm.node_topologies.worker(&relay).unwrap();
        asm.node_topologies.forget(&relay);
        crate::test_harness::eventually("the relay's worker gives up", || async {
            (!worker.is_live()).then_some(())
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
/// in the push of an install's services, and `a`'s registration is forgotten,
/// which stops it (as an install that cuts `a` off does); the worker `a`'s
/// next ping has started sends it the install's services, topology and
/// re-authentication request, and `a` acks them all.
#[tokio::test]
async fn test_a_worker_stopped_mid_push_converges() {
    local(async {
        let base = net(9);
        let (h, nodes) = joined(&base).await;
        let a = &nodes[1];

        a.vss.set_reply(Reply::Hang);
        assert!(h.install(&with_oidc(base, "idp")).await.is_success());
        wait_services(&a.vss, &["idp"]).await;
        forget_registration(&h, a.addr);

        a.vss.set_reply(Reply::Ack);
        a.ping().await.expect("a's session is live");
        wait_services(&a.vss, &["idp"]).await;
        wait_converged(&h, a.addr).await;
    })
    .await;
}

/// A visa service restarted in the middle of a push converges: `a` resumes
/// its session on the restarted service, whose memory holds no topology or
/// worker for it and whose startup cleared the VSS addresses it stored, as
/// `main` does; once `a` and the relay report their link, `a` registers its
/// VSS again, and its new worker sends it the installed policy's services
/// and its topology, which it acks.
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
        let policy_services = std::collections::HashSet::new();
        crate::synchronize_state(&h.asm.actor_mgr, &h.asm.net_mgr, &policy_services)
            .await
            .expect("the startup cleanup runs");

        // The relay and `a` resume their sessions and report their link, as
        // after any restart, so the visa service can reach `a` again.
        let relay = h.open(base.n("relay")).await.expect("the relay resumes");
        let a = h.open(base.n("a")).await.expect("a resumes its session");
        relay
            .report_links(&[("a", LinkState::Up)])
            .await
            .expect("link report accepted");
        a.report_links(&[("relay", LinkState::Up)])
            .await
            .expect("link report accepted");
        a.register_vss().await.expect("a registers its VSS again");
        wait_services(&a.vss, &["idp"]).await;
        wait_converged(&h, a.addr).await;
    })
    .await;
}

/// A late ping never undoes a disconnect: a ping that found `a` live, and
/// is held before it looks for `a`'s worker (as after a restart, when nothing
/// is registered), registers nothing and starts no worker once a disconnect
/// applied meanwhile: the resumption it queues names the session that ended.
#[tokio::test]
async fn test_a_late_ping_registers_nothing_after_a_disconnect() {
    use crate::visareq_worker::race_gate::{self, Point};
    local(async {
        let (h, nodes) = joined(&net(12)).await;
        let a = &nodes[1];
        forget_registration(&h, a.addr);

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

        let resumed = wait_resumption(&h, a.addr).await;
        assert_eq!(resumed.outcome, "superseded");
        assert_eq!(h.asm.node_topologies.registration(&a.addr), None);
        assert!(h.asm.node_topologies.worker(&a.addr).is_none());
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

/// A ping resumes the node's VSS at the address its last registration
/// recorded: `a` registers its VSS at a new port while a ping is held before
/// it looks for `a`'s worker, and the worker that registration started exits
/// (as one whose start could not be queued). The worker the ping's
/// resumption starts connects to the new port, not the one the store held
/// when the ping began.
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
        let registered = register_vss(&h.asm, OpId::mint(), request).await.unwrap();
        stop_worker(&h, a.addr).await;
        race_gate::disarm(&a.addr);
        resume.notify_one();
        ping.await.expect("a's session is live");

        let resumed = wait_resumption(&h, a.addr).await;
        assert_eq!(resumed.outcome, "applied");
        assert!(resumed.position > registered.position);
        assert_eq!(h.asm.node_topologies.vss(&a.addr), Some(moved));
        h.asm.node_topologies.forget(&a.addr);
    })
    .await;
}

/// The VS-API session `node` is in now, as a `registerVss` names it.
fn session_of(h: &Harness, node: IpAddr) -> Option<String> {
    h.asm
        .actor_mgr
        .actor_reader()
        .get_actor_by_zpr_addr(&node)
        .ok()
        .and_then(|actor| crate::connection_control::actor_session(&actor).map(str::to_string))
}

/// `node` registers its VSS again, at the harness's address, under its
/// current session: the request its next `registerVss` makes.
fn registration_of(h: &Harness, node: IpAddr) -> crate::journal::RegisterVss {
    crate::journal::RegisterVss {
        addr: node,
        session: session_of(h, node),
        vss: vss_of(node),
        vss_visa: None,
    }
}

/// Long enough for a worker started by a registration to connect
/// ([crate::config::VSS_START_DELAY]), and for one started by a ping to have
/// connected well before.
const WORKERS_CONNECTED: Duration = Duration::from_secs(5);

/// Queue `node`'s registration `request` and hold it on the applier after its
/// commit, before its apply; returns the operation and the gate's resume.
async fn hold_registration_after_commit(
    h: &Harness,
    node: IpAddr,
    request: crate::journal::RegisterVss,
) -> (
    tokio::task::JoinHandle<Result<crate::journal::Committed, crate::error::ServiceError>>,
    std::sync::Arc<tokio::sync::Notify>,
) {
    use crate::visareq_worker::race_gate::{self, Point};
    let (parked, resume) = race_gate::arm(node, Point::AfterCommit);
    let op = tokio::task::spawn_local({
        let asm = h.asm.clone();
        async move { crate::journal::register_vss(&asm, crate::journal::OpId::mint(), request).await }
    });
    tokio::time::timeout(Duration::from_secs(5), parked.notified())
        .await
        .expect("the registration must reach the gate");
    race_gate::disarm(&node);
    (op, resume)
}

/// A ping in a registration's window between its commit and its apply takes
/// no registration of its own: `a` is not registered (as after a cut-off),
/// its `registerVss` has committed at position p and is not yet applied, and
/// `a` pings. Every registration is the log position of the operation that
/// set it, so the ping's is never p, and exactly one worker connects to `a`.
#[tokio::test]
async fn test_a_ping_in_a_registrations_commit_apply_window_takes_no_registration() {
    local(async {
        let (h, nodes) = joined(&net(15)).await;
        let a = &nodes[1];
        forget_registration(&h, a.addr);
        let before = a.vss.connections();

        let (op, resume) =
            hold_registration_after_commit(&h, a.addr, registration_of(&h, a.addr)).await;
        a.ping().await.expect("a's session is live");
        tokio::time::sleep(Duration::from_millis(300)).await;
        let by_ping = h.asm.node_topologies.registration(&a.addr);
        resume.notify_one();
        let committed = op.await.unwrap().unwrap();

        assert_ne!(
            by_ping,
            Some(committed.position),
            "the ping took the registration's own position"
        );
        tokio::time::sleep(WORKERS_CONNECTED).await;
        assert_eq!(
            h.asm.node_topologies.registration(&a.addr),
            Some(committed.position)
        );
        assert_eq!(
            a.vss.connections() - before,
            1,
            "workers that connected to a"
        );
    })
    .await;
}

/// A ping that finds its node's worker exited, while a registration of the
/// node has committed and is not yet applied, leaves one worker: the one the
/// registration starts. (A ping used to start a worker under the old
/// registration, and the apply a second.)
#[tokio::test]
async fn test_a_ping_and_a_registration_start_one_worker() {
    local(async {
        let (h, nodes) = joined(&net(16)).await;
        let a = &nodes[1];
        stop_worker(&h, a.addr).await;
        let before = a.vss.connections();

        let (op, resume) =
            hold_registration_after_commit(&h, a.addr, registration_of(&h, a.addr)).await;
        a.ping().await.expect("a's session is live");
        tokio::time::sleep(Duration::from_millis(300)).await;
        resume.notify_one();
        let committed = op.await.unwrap().unwrap();

        tokio::time::sleep(WORKERS_CONNECTED).await;
        assert_eq!(
            h.asm.node_topologies.registration(&a.addr),
            Some(committed.position)
        );
        assert_eq!(
            a.vss.connections() - before,
            1,
            "workers that connected to a"
        );
    })
    .await;
}

/// A node an install cuts off gets nothing of the new policy (inventory row
/// 8), even from a worker that checked its registration before the install
/// applied: `a`'s worker is held in a push after its check, an install drops
/// `a`'s only link and declares an identity provider, and once released the
/// worker sends `a` no services list naming it.
#[tokio::test]
async fn test_a_cut_off_node_gets_nothing_of_the_new_policy() {
    use crate::visareq_worker::race_gate::{self, Point};
    local(async {
        let base = net(17);
        let (h, nodes) = joined(&base).await;
        let a = &nodes[1];

        let (parked, resume) = race_gate::arm(a.addr, Point::AfterSendCheck);
        tokio::time::timeout(Duration::from_secs(5), parked.notified())
            .await
            .expect("a's worker must reach the gate");
        race_gate::disarm(&a.addr);
        assert!(
            h.install(&with_oidc(base.without_link("relay", "a"), "idp"))
                .await
                .is_success()
        );
        resume.notify_one();
        tokio::time::sleep(HEARTBEATS).await;

        assert!(
            !services_sent(&a.vss.received()).contains(&vec!["idp".to_string()]),
            "cut-off a was sent the new policy's services: {:?}",
            services_sent(&a.vss.received())
        );
    })
    .await;
}

/// The retries of a cut-off node's worker end at the re-authentication
/// deadline (org-zpr/zl-zipline#373). An install drops `a`'s only link, and
/// with it `a`'s registration, but a ping of `a` still arrives and resumes its
/// VSS, which cannot be reached: the resumed worker tries again and again. `a`
/// owes the re-authentication the install asked for, so at the deadline the
/// housekeeper disconnects it, which ends the worker and the registration, and
/// no later ping starts another.
#[tokio::test]
async fn test_a_cut_off_nodes_retries_end_at_the_reauth_deadline() {
    local(async {
        let net = net(27);
        // Leaves several seconds, on a loaded machine too, to see the worker's
        // second attempt, which comes one second after its first.
        let deadline = Duration::from_secs(8);
        // The deadline is stored in whole Unix seconds, so it can fall up to a
        // second before `install + deadline`.
        let earliest = deadline - Duration::from_secs(1);
        let h = Harness::start_with_reauth_deadline(&net, deadline.as_secs()).await;
        let nodes = h.join_all(&net, &["relay", "a"]).await;
        let a = &nodes[1];
        wait_delivered(&a.vss).await;

        // From here on every connection to a's VSS fails, and is counted.
        a.vss.close();
        let installed = Instant::now();
        assert!(
            h.install(&net.without_link("relay", "a"))
                .await
                .is_success()
        );
        assert_eq!(
            h.asm.node_topologies.registration(&a.addr),
            None,
            "the install cuts a off"
        );
        let before = a.vss.connections();

        a.ping().await.expect("a's session is live");
        let resumed = wait_resumption(&h, a.addr).await;
        assert_eq!(resumed.outcome, "applied");
        let worker = crate::test_harness::eventually("a's resumed registration", || async {
            let topologies = &h.asm.node_topologies;
            (topologies.registration(&a.addr) == Some(resumed.position))
                .then(|| topologies.worker(&a.addr))
                .flatten()
        })
        .await;
        crate::test_harness::eventually("two connection attempts", || async {
            (a.vss.connections() - before >= 2).then_some(())
        })
        .await;

        // Before the deadline, a is connected and its worker keeps trying.
        assert!(h.actor(a.addr).await.is_some());
        assert!(worker.is_live(), "the resumed worker gave up by itself");
        assert!(
            installed.elapsed() < earliest,
            "too slow to observe a before its deadline: {:?}",
            installed.elapsed()
        );

        // At the deadline, the worker ends with a's session.
        crate::test_harness::eventually("the cut-off node's worker stops retrying", || async {
            (!worker.is_live()).then_some(())
        })
        .await;
        assert!(
            installed.elapsed() >= earliest,
            "the worker ended {:?} after the install, before the deadline",
            installed.elapsed()
        );
        h.wait_actor_gone(a.addr).await;
        let disconnects = h.operations_about("disconnect", a.addr);
        assert_eq!(disconnects.len(), 1, "a's disconnects: {disconnects:?}");
        assert_eq!(disconnects[0].requested_by, "service housekeeper");
        let cause = disconnects[0].cause.as_deref().unwrap_or_default();
        assert!(cause.contains("no re-authentication"), "cause: {cause}");
        assert_eq!(h.asm.node_topologies.registration(&a.addr), None);
        let refused = a.ping().await.expect_err("a's session has ended");
        assert_eq!(refused.code, ErrorCode::AuthRequired, "{refused}");
    })
    .await;
}

/// Forget `node`'s registration, which stops its worker, as an install that
/// cuts it off does.
fn forget_registration(h: &Harness, node: IpAddr) {
    h.asm.node_topologies.forget(&node);
}

/// Stop `node`'s worker and wait until it has exited, keeping its
/// registration: as a worker that gave up on missed VSS pings.
async fn stop_worker(h: &Harness, node: IpAddr) {
    let worker = h
        .asm
        .node_topologies
        .worker(&node)
        .expect("a registered node");
    worker.tell_stop();
    crate::test_harness::eventually(&format!("the worker of {node} exits"), || async {
        (!worker.is_live()).then_some(())
    })
    .await;
}

/// Wait until a resumption of `node`'s VSS a ping queued has committed, and
/// return its summary: the newest.
async fn wait_resumption(h: &Harness, node: IpAddr) -> admin_api_types::JournalEntry {
    crate::test_harness::eventually(&format!("a resumption of {node}'s VSS"), || async {
        h.operations_about("resumeVss", node).pop()
    })
    .await
}

/// A ping after a restart registers its node once: the restarted service
/// holds no registration for `a`, whose VSS address is still in the store
/// (as when the startup could not clear it); `a` pings twice, and one
/// resumption applies, at whose position `a` is registered, with one worker
/// connecting to `a`.
#[tokio::test]
async fn test_a_ping_after_a_restart_registers_once() {
    local(async {
        let base = net(18);
        let (mut h, nodes) = joined(&base).await;
        drop(nodes);
        h.restart().await;

        let a = h.open(base.n("a")).await.expect("a resumes its session");
        a.attach_vss();
        a.ping().await.expect("a's session is live");
        a.ping().await.expect("a's session is live");
        wait_resumption(&h, a.addr).await;
        tokio::time::sleep(WORKERS_CONNECTED).await;

        let applied: Vec<_> = h
            .operations_about("resumeVss", a.addr)
            .into_iter()
            .filter(|entry| entry.outcome == "applied")
            .collect();
        assert_eq!(applied.len(), 1, "resumptions applied: {applied:?}");
        assert_eq!(
            h.asm.node_topologies.registration(&a.addr),
            Some(applied[0].position)
        );
        assert_eq!(a.vss.connections(), 1, "workers that connected to a");
        wait_converged(&h, a.addr).await;
    })
    .await;
}

/// Assert that each `requestAuthentication` naming `actor` in `msgs` was
/// preceded by a `setServices` and that the last one before it named
/// exactly `want`: the node held `want` when it was asked to re-authenticate.
fn assert_reauth_follows_services(msgs: &[NodeMsg], actor: IpAddr, want: &[&str]) {
    let want: Vec<String> = want.iter().map(|s| s.to_string()).collect();
    let mut held: Option<Vec<String>> = None;
    for msg in msgs {
        match msg {
            NodeMsg::Services(svcs) => held = Some(ids(svcs)),
            NodeMsg::RequestAuth(addrs) if addrs.contains(&actor) => assert_eq!(
                held.as_ref(),
                Some(&want),
                "{actor} was asked to re-authenticate while holding services {held:?}: {msgs:?}"
            ),
            _ => {}
        }
    }
}

/// A re-authentication request never reaches a node ahead of its install's
/// services list: `a`'s worker is held in a push after it read the policy,
/// an install declares an identity provider, and once released, `a` is
/// asked to re-authenticate only after it was sent the list naming it.
#[tokio::test]
async fn test_a_reauth_request_never_rides_with_an_older_services_list() {
    use crate::visareq_worker::race_gate::{self, Point};
    local(async {
        let base = net(22);
        let (h, nodes) = joined(&base).await;
        let a = &nodes[1];
        let before = a.vss.received().len();

        let (parked, resume) = race_gate::arm(a.addr, Point::AfterSendCheck);
        tokio::time::timeout(Duration::from_secs(5), parked.notified())
            .await
            .expect("a's worker must reach the gate");
        race_gate::disarm(&a.addr);
        assert!(h.install(&with_oidc(base, "idp")).await.is_success());
        resume.notify_one();

        crate::test_harness::eventually("a acked the request", || async {
            h.asm
                .auth_requests
                .pending(AuthRequest::Reauthenticate, &a.addr)
                .is_empty()
                .then_some(())
        })
        .await;
        let after = a.vss.received().split_off(before);
        assert!(auth_calls(&after, AuthRequest::Reauthenticate, a.addr) > 0);
        assert_reauth_follows_services(&after, a.addr, &["idp"]);
    })
    .await;
}

/// A send keeps a bounded number of authentication calls in flight: with
/// many entries pending and `b` holding every authentication call, `b` gets
/// exactly that many calls until it answers.
#[tokio::test]
async fn test_an_auth_send_keeps_a_bounded_number_of_calls_in_flight() {
    local(async {
        let (h, nodes) = joined(&net(25)).await;
        let b = &nodes[2];
        let actors: Vec<IpAddr> = (1..=20)
            .map(|i| format!("fd5a:5052:e4:19::{i:x}").parse().unwrap())
            .collect();

        b.vss.set_reply(Reply::HangAuth);
        h.asm
            .auth_requests
            .add(AuthRequest::Revoke, b.addr, &actors);
        let held = |msgs: &[NodeMsg]| {
            msgs.iter()
                .filter(|m| matches!(m, NodeMsg::RevokeAuth(_)))
                .count()
        };
        b.vss
            .wait_for("the first calls, held", |msgs| {
                (held(msgs) > 0).then_some(())
            })
            .await;
        tokio::time::sleep(HEARTBEATS).await;
        assert_eq!(held(&b.vss.received()), super::AUTH_CALLS_IN_FLIGHT);

        b.vss.set_reply(Reply::Ack);
        crate::test_harness::eventually("every revocation acked", || async {
            h.asm
                .auth_requests
                .pending(AuthRequest::Revoke, &b.addr)
                .is_empty()
                .then_some(())
        })
        .await;
    })
    .await;
}
