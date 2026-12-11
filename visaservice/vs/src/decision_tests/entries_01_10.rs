//! Decision tests for entries 1 to 10 of `## Design decisions` in
//! `docs/VISA_SERVICE.md`, from "Trusted-service interplay" to "A departed Zode is
//! removed after a grace (#284)". Each test names the entry it covers; the parts of
//! an entry with no test here, and why, are in the plan's decision-test inventory.

use std::net::SocketAddr;
use std::time::{Duration, SystemTime};

use tokio::time::Instant;

use libeval::attribute::key;
use zpr::vsapi_types::{DisconnectReason, ErrorCode, LinkState};

use super::{three_nodes, two_nodes};
use crate::config;
use crate::test_harness::{
    Harness, NodeConn, NodeMsg, Reply, StubVss, TestNode, eventually, local, oidc_claims,
    oidc_login_blob, unix_now,
};

/// The expiry, in Unix seconds, of attribute `key` on an actor as the admin API
/// describes it.
fn attr_expiry(actor: &serde_json::Value, key: &str) -> u64 {
    let attr = actor["attrs"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["key"] == key)
        .unwrap_or_else(|| panic!("no attribute {key} in {actor}"));
    attr["expires_at"]
        .as_u64()
        .unwrap_or_else(|| panic!("no expiry on {attr}"))
}

/// How many `setTopology` calls `msgs` holds.
fn topologies(msgs: &[NodeMsg]) -> usize {
    msgs.iter()
        .filter(|m| matches!(m, NodeMsg::Topology(_)))
        .count()
}

/// Wait until the node's VSS has had its first configuration, services and
/// topology, so a test can tell later pushes from the ones every join brings.
async fn wait_configured(vss: &StubVss) {
    vss.wait_for("first configure, services and topology", |msgs| {
        let has = |f: fn(&NodeMsg) -> bool| msgs.iter().any(f);
        (has(|m| matches!(m, NodeMsg::Configure))
            && has(|m| matches!(m, NodeMsg::Services(_)))
            && topologies(msgs) > 0)
            .then_some(())
    })
    .await;
}

/// How many `setServices` calls `msgs` holds.
fn services_pushes(msgs: &[NodeMsg]) -> usize {
    msgs.iter()
        .filter(|m| matches!(m, NodeMsg::Services(_)))
        .count()
}

// ---------------------------------------------------------------------------
// 1. Trusted-service interplay (an `oidc` authenticator plus a `file` overlay)
// ---------------------------------------------------------------------------

/// Entry 1: a `file` store keyed on the OIDC identity attribute `user.sub` answers
/// for a user logged in on a Zode (attribute chaining), and the store, though it
/// vends a `user.*` attribute, does not displace the OIDC provider as
/// `user.zpr.authority`, at login or when a refresh re-queries the store.
#[tokio::test]
async fn e01_overlay_chains_on_identity_and_keeps_the_authority() {
    local(async {
        let net = two_nodes()
            .node("srv", "fd5a:5052:d0::5")
            .link("relay", "srv")
            .service("srv", "web", 80)
            .allow("web", 80)
            .oidc(
                "google",
                &["sub -> user.sub", "hd -> user.domain"],
                &["sub"],
            )
            .file_store("hr", 3600, &["dept -> user.dept"]);
        let h = Harness::start_with_files(
            &net,
            &[("hr", r#"{"user.sub": {"alice": {"dept": ["eng"]}}}"#)],
        )
        .await;
        let nodes = h.join_all(&net, &["relay", "zode", "srv"]).await;
        let zode = &nodes[1];
        zode.login(net.n("zode"), oidc_claims("alice"))
            .await
            .expect("login");

        assert_eq!(h.attr(zode.addr, "user.sub").await, ["alice"]);
        assert_eq!(h.attr(zode.addr, "user.dept").await, ["eng"]);
        assert_eq!(h.attr(zode.addr, key::USER_AUTHORITY).await, ["google"]);

        // The overlay changes and is flushed: once the refresh has re-queried it
        // (today a visa request refreshes the requester; the rewrite's
        // housekeeper does it on its own), the new value is on the actor and
        // the authority is still the provider's.
        h.write_ts_file("hr", r#"{"user.sub": {"alice": {"dept": ["ops"]}}}"#);
        let (status, _) = h.admin("DELETE", "/admin/services/hr/cache", None).await;
        assert!(status.is_success(), "{status}");
        eventually("the overlay's new value", || async {
            zode.visa_request(net.n("srv").addr, 80).await;
            (h.attr(zode.addr, "user.dept").await == ["ops"]).then_some(())
        })
        .await;
        assert_eq!(h.attr(zode.addr, key::USER_AUTHORITY).await, ["google"]);
        assert_eq!(h.attr(zode.addr, "user.sub").await, ["alice"]);
    })
    .await;
}

// ---------------------------------------------------------------------------
// 2. Static addresses are granted, never asserted
// ---------------------------------------------------------------------------

/// Entry 2: a node's requested `zpr.addr` is a check, not a grant. A node asking
/// for an address its policy does not pin is refused, and one asking for another
/// node's address is refused without disturbing that node's actor.
#[tokio::test]
async fn e02_a_requested_address_is_checked_not_granted() {
    local(async {
        let net = two_nodes();
        let h = Harness::start(&net).await;
        h.join(net.n("relay")).await;
        let relay_addr = net.n("relay").addr;

        let mut unpinned: TestNode = net.n("zode").clone();
        unpinned.addr = "fd5a:5052:d0::99".parse().unwrap();
        assert!(h.authenticate(&unpinned, false).await.is_err());
        assert!(h.actor(unpinned.addr).await.is_none());

        let mut squatter: TestNode = net.n("zode").clone();
        squatter.addr = relay_addr;
        assert!(h.authenticate(&squatter, false).await.is_err());
        let relay = h.actor(relay_addr).await.expect("relay still there");
        assert_eq!(relay["cn"], "relay");
    })
    .await;
}

// ---------------------------------------------------------------------------
// 3. Authored `zpr.addr` pins retired: adapter static addresses come only from grants
// ---------------------------------------------------------------------------

/// Entry 3: nodes keep their policy-pinned address. A node that authenticates
/// asking for its pinned address gets an actor there with that `zpr.addr`.
#[tokio::test]
async fn e03_a_node_gets_its_pinned_address() {
    local(async {
        let net = two_nodes();
        let h = Harness::start(&net).await;
        let nodes = h.join_all(&net, &["relay", "zode"]).await;
        for conn in &nodes {
            let addr = conn.addr.to_string();
            assert_eq!(h.attr(conn.addr, key::ZPR_ADDR).await, [addr]);
        }
    })
    .await;
}

// ---------------------------------------------------------------------------
// 4. Policy-install re-authentication; bootstrap authentication does not expire
// ---------------------------------------------------------------------------

/// Entry 4: bootstrap authentication does not expire: a node's
/// `device.zpr.authority` is stamped years ahead.
#[tokio::test]
async fn e04_bootstrap_authentication_does_not_expire() {
    local(async {
        let net = two_nodes();
        let h = Harness::start(&net).await;
        h.join(net.n("relay")).await;
        let actor = h.actor(net.n("relay").addr).await.unwrap();
        let ten_years = 10 * 365 * 24 * 3600;
        let now = unix_now();
        assert!(attr_expiry(&actor, key::DEVICE_AUTHORITY) > now + ten_years);
    })
    .await;
}

/// Entry 4: every install asks every connected node, with no diffing (the policy
/// installed is the same one), to re-authenticate; enforcement is by deadline. A
/// node that re-authenticates stays; one that does not is removed once the
/// deadline passes.
#[tokio::test]
async fn e04_install_asks_every_node_and_enforces_the_deadline() {
    local(async {
        let net = three_nodes();
        let deadline = Duration::from_secs(5);
        // The deadline is stored in whole Unix seconds, so it can fall up to a
        // second before `install + deadline`.
        let earliest = deadline - Duration::from_secs(1);
        let h = Harness::start_with_reauth_deadline(&net, deadline.as_secs()).await;
        let nodes = h.join_all(&net, &["relay", "a", "b"]).await;
        for conn in &nodes {
            wait_configured(&conn.vss).await;
        }

        let installed = Instant::now();
        assert!(h.install(&net).await.is_success());
        for conn in &nodes {
            let addr = conn.addr;
            conn.vss
                .wait_for("re-authentication request", |msgs| {
                    msgs.iter()
                        .any(|m| matches!(m, NodeMsg::RequestAuth(a) if a.contains(&addr)))
                        .then_some(())
                })
                .await;
        }
        for cn in ["relay", "a"] {
            let conn = nodes.iter().find(|c| c.addr == net.n(cn).addr).unwrap();
            conn.reauthorize(vec![net.n(cn).ss_blob()])
                .await
                .unwrap_or_else(|e| panic!("{cn} re-authenticates: {e}"));
        }

        // Before the deadline, the node that has not re-authenticated is kept.
        assert!(h.actor(net.n("b").addr).await.is_some());
        assert!(
            installed.elapsed() < earliest,
            "too slow to observe b before its deadline: {:?}",
            installed.elapsed()
        );
        // After it, it is removed.
        h.wait_actor_gone(net.n("b").addr).await;
        assert!(
            installed.elapsed() >= earliest,
            "b removed {:?} after the install, before its deadline",
            installed.elapsed()
        );
        // Well past the deadline, the nodes that re-authenticated are still there.
        tokio::time::sleep(Duration::from_secs(3)).await;
        assert!(h.actor(net.n("relay").addr).await.is_some());
        assert!(h.actor(net.n("a").addr).await.is_some());
    })
    .await;
}

/// Entry 4: the login nonce is minted by the visa service and single-use, spent
/// before the token is checked. A login refused for its token has spent its nonce:
/// a valid token on the same nonce is refused too, and a fresh nonce works.
#[tokio::test]
async fn e04_login_nonce_is_single_use() {
    local(async {
        let net = two_nodes().oidc("google", &["sub -> user.sub"], &["sub"]);
        let h = Harness::start(&net).await;
        let nodes = h.join_all(&net, &["relay", "zode"]).await;
        let zode = &nodes[1];
        let node = net.n("zode");
        let login = |claims: serde_json::Value, nonce: &str| {
            vec![node.ss_blob(), oidc_login_blob(claims, nonce)]
        };
        let mut wrong_audience = oidc_claims("alice");
        wrong_audience["aud"] = serde_json::json!("someone-else");

        let nonce = zode.login_nonce().await.unwrap().nonce;
        assert!(
            zode.reauthorize(login(wrong_audience, &nonce))
                .await
                .is_err()
        );
        assert!(
            zode.reauthorize(login(oidc_claims("alice"), &nonce))
                .await
                .is_err()
        );
        let fresh = zode.login_nonce().await.unwrap().nonce;
        zode.reauthorize(login(oidc_claims("alice"), &fresh))
            .await
            .expect("login on a fresh nonce");
    })
    .await;
}

// ---------------------------------------------------------------------------
// 6. Bootstrap visas, on demand
// ---------------------------------------------------------------------------

/// Entry 6: only the relay may ask for bootstrap visas, and only for a peer its
/// topology names. It gets one visa per direction of the joiner's VS-API flow for
/// each side, without session keys, living about five minutes.
#[tokio::test]
async fn e06_only_the_relay_gets_bootstrap_visas() {
    local(async {
        let net = three_nodes();
        let h = Harness::start(&net).await;
        let nodes = h.join_all(&net, &["relay", "a"]).await;
        let (relay, a) = (&nodes[0], &nodes[1]);
        let observed = SocketAddr::new("192.0.2.7".parse().unwrap(), 5000);

        let err = a.request_bootstrap_visas("b", observed).await.unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidOperation, "{err}");
        let err = relay
            .request_bootstrap_visas("nobody", observed)
            .await
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::NotFound, "{err}");

        let visas = relay.request_bootstrap_visas("b", observed).await.unwrap();
        assert_eq!(visas.peer.len(), 2);
        assert_eq!(visas.relay.len(), 2);
        let latest = SystemTime::now() + Duration::from_secs(5 * 60 + 5);
        for visa in visas.peer.iter().chain(&visas.relay) {
            assert!(visa.expires <= latest, "{visa:?}");
            let keys = &visa.dock_pep.as_ref().expect("dock PEP").session_key;
            assert!(keys.ingress_key.is_empty() && keys.egress_key.is_empty());
        }
    })
    .await;
}

/// Entry 6: the rejoin rule. A request for a joiner that still has a live VS-API
/// session ends that session, so its old handle fails, while its actor stays, so
/// it can reconnect.
#[tokio::test]
async fn e06_a_rejoin_ends_the_previous_session() {
    local(async {
        let net = two_nodes();
        let h = Harness::start(&net).await;
        let nodes = h.join_all(&net, &["relay", "zode"]).await;
        let (relay, zode) = (&nodes[0], &nodes[1]);
        zode.ping().await.expect("live session");

        let observed = SocketAddr::new("192.0.2.7".parse().unwrap(), 5000);
        relay
            .request_bootstrap_visas("zode", observed)
            .await
            .unwrap();
        assert!(zode.ping().await.is_err(), "old session still answers");
        assert!(h.actor(zode.addr).await.is_some());
        h.authenticate(net.n("zode"), true)
            .await
            .expect("the joiner reconnects");
    })
    .await;
}

// ---------------------------------------------------------------------------
// 7. The relay hosts the visa service, with no adapter
// ---------------------------------------------------------------------------

/// Entry 7: the first node to authenticate is the one the visa service docks on,
/// the relay: it is sent no VSS visa, and it, not a later node, may ask for
/// bootstrap visas.
#[tokio::test]
async fn e07_the_first_node_is_the_relay() {
    local(async {
        let net = three_nodes();
        let h = Harness::start(&net).await;
        let observed = SocketAddr::new("192.0.2.7".parse().unwrap(), 5000);
        // `a` comes first, so `a`, not the node named "relay", is the relay.
        let a = h.authenticate(net.n("a"), false).await.unwrap();
        assert!(a.register_vss().await.unwrap().is_empty());
        a.request_bootstrap_visas("relay", observed)
            .await
            .expect("the first node may ask");

        let relay = h.authenticate(net.n("relay"), false).await.unwrap();
        let err = relay
            .request_bootstrap_visas("b", observed)
            .await
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidOperation, "{err}");
    })
    .await;
}

// ---------------------------------------------------------------------------
// 8. A policy pass never waits on a node's VSS
// ---------------------------------------------------------------------------

/// Entry 8: a node whose VSS never answers delays only its own pushes. With `a`
/// hung (the first install's push to it is never answered), two installs in a
/// row, each adding a peering of `b` to a node that never joins, each reach `b`
/// with its own topology well inside the VSS RPC timeout.
#[tokio::test]
async fn e08_a_hung_node_delays_only_its_own_pushes() {
    local(async {
        let net = three_nodes();
        let h = Harness::start(&net).await;
        let nodes = h.join_all(&net, &["relay", "a", "b"]).await;
        let (a, b) = (&nodes[1], &nodes[2]);
        wait_configured(&a.vss).await;
        wait_configured(&b.vss).await;
        a.vss.set_reply(Reply::Hang);
        let a_baseline = topologies(&a.vss.received());

        let mut next = net.clone();
        for round in 1..=2 {
            let peer = format!("c{round}");
            next = next
                .node(&peer, &format!("fd5a:5052:d0::c{round}"))
                .link("b", &peer);
            let link_id = format!("b-{peer}");
            let start = Instant::now();
            assert!(h.install(&next).await.is_success());
            if round == 1 {
                // The install's push reached `a`, which never answers it.
                a.vss
                    .wait_for("an install's topology push to a", |msgs| {
                        (topologies(msgs) > a_baseline).then_some(())
                    })
                    .await;
            }
            let reached_b = b
                .vss
                .wait_for(&format!("b's topology with {link_id}"), |_| {
                    b.vss.received_at().into_iter().find_map(|(at, m)| match m {
                        NodeMsg::Topology(links) if links.iter().any(|l| l.link_id == link_id) => {
                            Some(at)
                        }
                        _ => None,
                    })
                })
                .await;
            // Timed at b's receipt, so waiting for a's push above does not count.
            let took = reached_b - start;
            assert!(
                took < Duration::from_secs(5),
                "install {round} reached b only after {took:?}"
            );
        }
    })
    .await;
}

/// Entry 8: no push to a node the pass cut off. An install that drops `a`'s only
/// link sends `a` neither the new topology nor the re-authentication request every
/// install sends, while `b` gets the request.
#[tokio::test]
async fn e08_no_push_to_a_node_the_pass_cut_off() {
    local(async {
        let net = three_nodes();
        let h = Harness::start(&net).await;
        let nodes = h.join_all(&net, &["relay", "a", "b"]).await;
        let (a, b) = (&nodes[1], &nodes[2]);
        wait_configured(&a.vss).await;
        wait_configured(&b.vss).await;
        let a_services = services_pushes(&a.vss.received());

        assert!(
            h.install(&net.clone().without_link("relay", "a"))
                .await
                .is_success()
        );
        b.vss
            .wait_for("b's re-authentication request", |msgs| {
                msgs.iter()
                    .any(|m| matches!(m, NodeMsg::RequestAuth(_)))
                    .then_some(())
            })
            .await;
        // Long enough for a push queued behind b's to arrive, and for a's
        // stopped VSS worker to have gone.
        tokio::time::sleep(Duration::from_secs(3)).await;
        let a_msgs = a.vss.received();
        assert_eq!(
            services_pushes(&a_msgs),
            a_services,
            "cut-off a was sent a services list"
        );
        for msg in a_msgs {
            match msg {
                NodeMsg::RequestAuth(_) => panic!("cut-off a was asked to re-authenticate"),
                NodeMsg::Topology(links) => assert!(
                    links.iter().any(|l| l.link_id == "relay-a"),
                    "cut-off a was sent the new topology {links:?}"
                ),
                _ => {}
            }
        }
    })
    .await;
}

// ---------------------------------------------------------------------------
// 9. A by-ID fetch returns the node's pending copy
// ---------------------------------------------------------------------------

/// Entry 9: a hop whose copy of a visa has not been delivered yet (its VSS is
/// not registered yet, as for a Zode that has just joined) gets that copy from
/// `visaRequestById`, and the fetch is read-only: once the VSS is registered,
/// the push is still made. The copy is `b`'s own: it
/// arrives from the relay and goes no further.
#[tokio::test]
async fn e09_a_by_id_fetch_returns_the_pending_copy() {
    local(async {
        let net = three_nodes().service("b", "web", 80).allow("web", 80);
        let h = Harness::start(&net).await;
        // As `join_all`, but `b` registers its VSS only after the fetch, so the
        // push cannot have reached it before.
        let relay = h.authenticate(net.n("relay"), false).await.unwrap();
        let a = h.authenticate(net.n("a"), false).await.unwrap();
        let b = h.authenticate(net.n("b"), false).await.unwrap();
        relay
            .report_links(&[("a", LinkState::Up), ("b", LinkState::Up)])
            .await
            .unwrap();
        a.report_links(&[("relay", LinkState::Up)]).await.unwrap();
        b.report_links(&[("relay", LinkState::Up)]).await.unwrap();
        relay.register_vss().await.unwrap();
        a.register_vss().await.unwrap();

        let id = a.visa(b.addr, 80).await.issuer_id;
        let fetched = b.visas_by_id(&[id]).await.expect("fetch by id");
        let [copy] = fetched.as_slice() else {
            panic!("expected b's one copy, got {fetched:?}");
        };
        assert_eq!(copy.issuer_id, id);
        assert_eq!(copy.prev_hop, Some(relay.addr), "{copy:?}");
        assert!(copy.fwd_pep.is_none(), "{copy:?}");

        b.register_vss().await.unwrap();
        b.vss.wait_granted(id).await;
    })
    .await;
}

// ---------------------------------------------------------------------------
// 10. A departed Zode is removed after a grace (#284)
// ---------------------------------------------------------------------------

/// Report `a`'s link to `b` in `state` from both ends.
async fn report_both(a: &NodeConn, a_cn: &str, b: &NodeConn, b_cn: &str, state: LinkState) {
    a.report_links(&[(b_cn, state)]).await.unwrap();
    b.report_links(&[(a_cn, state)]).await.unwrap();
}

/// Entry 10: a Zode with every link down is removed once
/// [config::ZODE_DEPARTURE_GRACE] has passed, and not before; the relay, though
/// it has no link up either, is never removed.
#[tokio::test]
async fn e10_a_departed_zode_is_removed_after_the_grace() {
    local(async {
        let net = two_nodes();
        let h = Harness::start(&net).await;
        let nodes = h.join_all(&net, &["relay", "zode"]).await;
        let (relay, zode) = (&nodes[0], &nodes[1]);

        let start = Instant::now();
        report_both(relay, "relay", zode, "zode", LinkState::Down).await;
        h.wait_actor_gone(zode.addr).await;
        assert!(start.elapsed() >= config::ZODE_DEPARTURE_GRACE);
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(h.actor(relay.addr).await.is_some());
    })
    .await;
}

/// Entry 10: a link that comes back up within the grace cancels the removal.
#[tokio::test]
async fn e10_a_link_back_up_within_the_grace_keeps_the_zode() {
    local(async {
        let net = two_nodes();
        let h = Harness::start(&net).await;
        let nodes = h.join_all(&net, &["relay", "zode"]).await;
        let (relay, zode) = (&nodes[0], &nodes[1]);

        report_both(relay, "relay", zode, "zode", LinkState::Down).await;
        tokio::time::sleep(config::ZODE_DEPARTURE_GRACE / 4).await;
        report_both(relay, "relay", zode, "zode", LinkState::Up).await;
        tokio::time::sleep(config::ZODE_DEPARTURE_GRACE + Duration::from_secs(2)).await;
        assert!(h.actor(zode.addr).await.is_some());
    })
    .await;
}

/// Entry 10: a graceful stop deregisters at once. `notifyDisconnect` with
/// `NodeShutdown` removes the Zode well before the grace.
#[tokio::test]
async fn e10_a_graceful_stop_deregisters_at_once() {
    local(async {
        let net = two_nodes();
        let h = Harness::start(&net).await;
        let nodes = h.join_all(&net, &["relay", "zode"]).await;
        let zode = &nodes[1];

        let start = Instant::now();
        zode.notify_disconnect(DisconnectReason::NodeShutdown)
            .await
            .unwrap();
        h.wait_actor_gone(zode.addr).await;
        assert!(start.elapsed() < config::ZODE_DEPARTURE_GRACE);
    })
    .await;
}
