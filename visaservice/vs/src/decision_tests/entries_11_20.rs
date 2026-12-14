//! Decision tests for entries 11 to 20 of `## Design decisions` in
//! `docs/VISA_SERVICE.md`, from "A lost attribute re-checks the live visas (#265)"
//! to "Actor writes are one transaction (#327)". Each test names the entry it
//! covers; the parts of an entry with no test here, and why, are in the plan's
//! decision-test inventory.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::http::StatusCode;
use serde_json::json;

use super::two_nodes;
use crate::config;
use crate::db::FaultMode;
use libeval::attribute::key;

use crate::test_harness::{
    Harness, Net, NodeConn, NodeMsg, Reply, eventually, eventually_within, local, oidc_claims,
};

/// The node that provides `web` (TCP 80) in these tests.
const SRV: &str = "srv";

/// [two_nodes] plus `srv`, linked to the relay, which provides `web` on TCP 80 to
/// a client whose `key` is `value`.
fn web_net(key: &str, value: &str) -> Net {
    two_nodes()
        .node(SRV, "fd5a:5052:d0::5")
        .link("relay", SRV)
        .service(SRV, "web", 80)
        .allow_if("web", 80, key, value)
}

/// [web_net] for a client logged in with the fixture OIDC provider `google`,
/// whose `hd` claim maps to `user.domain`: `web` admits `user.domain` example.com.
fn login_net() -> Net {
    web_net("user.domain", "example.com").oidc(
        "google",
        &["sub -> user.sub", "hd -> user.domain"],
        &["sub"],
    )
}

/// Bring up the relay, the Zode and `srv` of `net`; returns their sessions in that
/// order.
async fn join_three(h: &Harness, net: &Net) -> Vec<NodeConn> {
    h.join_all(net, &["relay", "zode", SRV]).await
}

/// The Zode's visa to `srv`'s `web`, once `srv` has been sent its copy. Returns
/// the visa ID.
async fn web_visa(zode: &NodeConn, srv: &NodeConn) -> u64 {
    let id = zode.visa(srv.addr, 80).await.issuer_id;
    srv.vss.wait_granted(id).await;
    id
}

/// When `srv` received each revocation of visa `id`, in order.
fn revokes_of(srv: &NodeConn, id: u64) -> Vec<tokio::time::Instant> {
    srv.vss
        .received_at()
        .into_iter()
        .filter(|(_, m)| matches!(m, NodeMsg::Revoke(r) if *r == id))
        .map(|(at, _)| at)
        .collect()
}

// ---------------------------------------------------------------------------
// 11. A lost attribute re-checks the live visas (#265)
// ---------------------------------------------------------------------------

/// Entry 11: a session replacement (the Zode authenticates again as `Reset`)
/// stores a device-only actor, dropping the user's login, so the visa granted on
/// the user's attribute is revoked.
#[tokio::test]
async fn e11_a_session_replacement_that_drops_the_login_revokes() {
    local(async {
        let net = login_net();
        let h = Harness::start(&net).await;
        let nodes = join_three(&h, &net).await;
        let (zode, srv) = (&nodes[1], &nodes[2]);
        zode.login(net.n("zode"), oidc_claims("alice"))
            .await
            .expect("login");
        let id = web_visa(zode, srv).await;

        let _replaced = h
            .authenticate(net.n("zode"), false)
            .await
            .expect("re-authenticates");
        assert!(h.attr(zode.addr, "user.domain").await.is_empty());
        srv.vss.wait_revoked(id).await;
    })
    .await;
}

/// Entry 11: a renewal that keeps the login but no longer carries the claim a
/// visa was granted on revokes that visa.
#[tokio::test]
async fn e11_a_renewal_with_fewer_claims_revokes() {
    local(async {
        let net = login_net();
        let h = Harness::start(&net).await;
        let nodes = join_three(&h, &net).await;
        let (zode, srv) = (&nodes[1], &nodes[2]);
        let claims = oidc_claims("alice");
        zode.login(net.n("zode"), claims.clone())
            .await
            .expect("login");
        let id = web_visa(zode, srv).await;

        let mut fewer = claims.clone();
        fewer["iat"] = json!(claims["iat"].as_u64().unwrap() + 1);
        fewer.as_object_mut().unwrap().remove("hd");
        zode.login(net.n("zode"), fewer).await.expect("renewal");
        assert_eq!(h.attr(zode.addr, "user.sub").await, ["alice"]);
        assert!(h.attr(zode.addr, "user.domain").await.is_empty());
        srv.vss.wait_revoked(id).await;
    })
    .await;
}

// ---------------------------------------------------------------------------
// 12. A policy install recalculates a node's services (#273)
// ---------------------------------------------------------------------------

/// The service IDs the admin API lists for the actor at `addr` (`zpr.services`).
async fn services_of(h: &Harness, addr: std::net::IpAddr) -> Vec<String> {
    h.attr(addr, "zpr.services").await
}

/// Entry 12: an install that stops a node providing a service, and starts it
/// providing another, keeps the node connected, recalculates its services both
/// ways, and revokes the visas to the service it no longer provides.
#[tokio::test]
async fn e12_an_install_recalculates_a_nodes_services() {
    local(async {
        let net = web_net("device.zpr.adapter.cn", "zode")
            .service(SRV, "db", 5432)
            .allow("db", 5432);
        let h = Harness::start(&net).await;
        let nodes = join_three(&h, &net).await;
        let (zode, srv) = (&nodes[1], &nodes[2]);
        let db_visa = zode.visa(srv.addr, 5432).await.issuer_id;
        srv.vss.wait_granted(db_visa).await;

        let next = net
            .clone()
            .without_service(SRV, "db")
            .service(SRV, "api", 8080)
            .allow("api", 8080);
        assert!(h.install(&next).await.is_success());
        srv.vss.wait_revoked(db_visa).await;
        eventually("srv provides api, not db", || async {
            let ids = services_of(&h, srv.addr).await;
            (ids.contains(&"api".to_string()) && !ids.contains(&"db".to_string())).then_some(())
        })
        .await;
        assert!(services_of(&h, srv.addr).await.contains(&"web".to_string()));
        srv.ping().await.expect("srv's session is still live");
    })
    .await;
}

// ---------------------------------------------------------------------------
// 13. Revocation obligations are durable (#289)
// ---------------------------------------------------------------------------

/// Entry 13: a logout returns at once, and the visa that needed the user's
/// attribute is revoked after it. `srv` holds its acknowledgements while the
/// logout runs, so the logout cannot be waiting for the revocation's delivery;
/// once they are released, the revocation completes.
#[tokio::test]
async fn e13_a_logout_revokes_after_it_returns() {
    local(async {
        let net = login_net();
        let h = Harness::start(&net).await;
        let nodes = join_three(&h, &net).await;
        let (zode, srv) = (&nodes[1], &nodes[2]);
        zode.login(net.n("zode"), oidc_claims("alice"))
            .await
            .expect("login");
        let id = web_visa(zode, srv).await;

        srv.vss.set_reply(Reply::Hang);
        tokio::time::timeout(Duration::from_secs(5), zode.logout(net.n("zode")))
            .await
            .expect("logout returns while the revocation is unacknowledged")
            .expect("logout");
        assert!(h.attr(zode.addr, "user.domain").await.is_empty());

        srv.vss.set_reply(Reply::Ack);
        srv.vss.wait_revoked(id).await;
        // Completed: nothing is left pending revocation on srv (an acknowledgement
        // inside the grant horizon is held until the revoke is resent after it).
        eventually_within(
            "the revocation completes on srv",
            config::GRANT_HORIZON + Duration::from_secs(15),
            || async {
                let actor = h.actor(srv.addr).await?;
                (actor["node_details"]["pending_revocation"] == 0).then_some(())
            },
        )
        .await;
    })
    .await;
}

/// Entry 13: a trusted-service flush is a writer too. Once the store stops
/// vending the attribute a visa was granted on, a flush revokes the visa.
#[tokio::test]
async fn e13_a_store_flush_that_drops_an_attribute_revokes() {
    local(async {
        let net = web_net("device.dept", "eng").file_store("hr", 3600, &["dept -> device.dept"]);
        let h = Harness::start_with_files(
            &net,
            &[(
                "hr",
                r#"{"device.zpr.adapter.cn": {"zode": {"dept": ["eng"]}}}"#,
            )],
        )
        .await;
        let nodes = join_three(&h, &net).await;
        let (zode, srv) = (&nodes[1], &nodes[2]);
        assert_eq!(h.attr(zode.addr, "device.dept").await, ["eng"]);
        let id = web_visa(zode, srv).await;

        h.write_ts_file(
            "hr",
            r#"{"device.zpr.adapter.cn": {"zode": {"dept": ["ops"]}}}"#,
        );
        let (status, _) = h.admin("DELETE", "/admin/services/hr/cache", None).await;
        assert!(status.is_success(), "{status}");
        srv.vss.wait_revoked(id).await;
    })
    .await;
}

// ---------------------------------------------------------------------------
// 14. A disconnect's revocation is durable (#290)
// ---------------------------------------------------------------------------

/// Entry 14: a Zode that leaves has its visas revoked on the nodes that hold
/// them.
#[tokio::test]
async fn e14_a_disconnect_revokes_the_departed_nodes_visas() {
    local(async {
        let net = web_net("device.zpr.adapter.cn", "zode");
        let h = Harness::start(&net).await;
        let nodes = join_three(&h, &net).await;
        let (zode, srv) = (&nodes[1], &nodes[2]);
        let id = web_visa(zode, srv).await;

        zode.notify_disconnect(zpr::vsapi_types::DisconnectReason::NodeShutdown)
            .await
            .unwrap();
        srv.vss.wait_revoked(id).await;
    })
    .await;
}

/// Entry 14: revoking a node's bootstrap credential (`/admin/authrevoke`)
/// disconnects it, which revokes its visas.
#[tokio::test]
async fn e14_an_authentication_revocation_revokes_the_nodes_visas() {
    local(async {
        let net = web_net("device.zpr.adapter.cn", "zode");
        let h = Harness::start(&net).await;
        let nodes = join_three(&h, &net).await;
        let (zode, srv) = (&nodes[1], &nodes[2]);
        let id = web_visa(zode, srv).await;

        let (status, body) = h
            .admin(
                "POST",
                "/admin/authrevoke/zode",
                Some(json!({"ty": "bootstrap", "cn": "zode"})),
            )
            .await;
        assert!(status.is_success(), "{status} {body}");
        h.wait_actor_gone(zode.addr).await;
        srv.vss.wait_revoked(id).await;
    })
    .await;
}

// ---------------------------------------------------------------------------
// 15. A grant is atomic against revocation; the visa service keeps the revoke
//     record (#248)
// ---------------------------------------------------------------------------

/// Entry 15: a revoked visa is no longer handed out, and a revoke sent inside the
/// grant horizon is sent again once the horizon has passed, in case it overtook
/// the grant. (The admin API's `DELETE /admin/visas/{id}` is still a placeholder,
/// so a logout revokes the visa here.)
#[tokio::test]
async fn e15_a_revoke_inside_the_horizon_is_resent_after_it() {
    local(async {
        let net = login_net();
        let h = Harness::start(&net).await;
        let nodes = join_three(&h, &net).await;
        let (zode, srv) = (&nodes[1], &nodes[2]);
        zode.login(net.n("zode"), oidc_claims("alice"))
            .await
            .expect("login");
        // No copy is built before the request, so its horizon ends after this.
        let requested = tokio::time::Instant::now();
        let id = web_visa(zode, srv).await;

        zode.logout(net.n("zode")).await.expect("logout");
        srv.vss.wait_revoked(id).await;
        assert!(srv.visas_by_id(&[id]).await.unwrap().is_empty());

        let revokes = eventually_within(
            "the revoke resent after the grant horizon",
            config::GRANT_HORIZON + Duration::from_secs(15),
            || async {
                let at = revokes_of(srv, id);
                (at.len() >= 2).then_some(at)
            },
        )
        .await;
        // Timed at receipt by the stub. The copy was built after `requested`, so
        // its horizon ends no earlier than `requested + GRANT_HORIZON`.
        let (first, second) = (revokes[0] - requested, revokes[1] - requested);
        assert!(
            first < config::GRANT_HORIZON,
            "first revoke after {first:?}"
        );
        assert!(
            second >= config::GRANT_HORIZON,
            "resent after {second:?}, inside the horizon"
        );
    })
    .await;
}

// ---------------------------------------------------------------------------
// 16. Attributes are refreshed ahead of expiry (#275)
// ---------------------------------------------------------------------------

/// Entry 16, the part the rewrite keeps: a visa never outlives the trusted-service
/// attribute it is granted on.
#[tokio::test]
async fn e16_a_visa_does_not_outlive_its_attributes() {
    local(async {
        let net = web_net("device.dept", "eng").file_store("hr", 120, &["dept -> device.dept"]);
        let h = Harness::start_with_files(
            &net,
            &[(
                "hr",
                r#"{"device.zpr.adapter.cn": {"zode": {"dept": ["eng"]}}}"#,
            )],
        )
        .await;
        let nodes = join_three(&h, &net).await;
        let (zode, srv) = (&nodes[1], &nodes[2]);

        let visa = zode.visa(srv.addr, 80).await;
        let actor = h.actor(zode.addr).await.unwrap();
        let attr_expiry = actor["attrs"]
            .as_array()
            .unwrap()
            .iter()
            .find(|a| a["key"] == "device.dept")
            .and_then(|a| a["expires_at"].as_u64())
            .expect("device.dept expiry");
        let visa_expiry = visa.expires.duration_since(UNIX_EPOCH).unwrap().as_secs();
        assert!(visa_expiry <= attr_expiry, "{visa_expiry} > {attr_expiry}");
        assert!(visa.expires > SystemTime::now() + config::MIN_VISA_LIFETIME);
    })
    .await;
}

// ---------------------------------------------------------------------------
// 18. OIDC claims live on the actor (#322)
// ---------------------------------------------------------------------------

/// Entry 18: a login puts the mapped claims on the actor, and a logout takes them
/// off.
#[tokio::test]
async fn e18_claims_live_on_the_actor() {
    local(async {
        let net = login_net();
        let h = Harness::start(&net).await;
        let nodes = join_three(&h, &net).await;
        let zode = &nodes[1];
        zode.login(net.n("zode"), oidc_claims("alice"))
            .await
            .expect("login");
        assert_eq!(h.attr(zode.addr, "user.sub").await, ["alice"]);
        assert_eq!(h.attr(zode.addr, "user.domain").await, ["example.com"]);

        zode.logout(net.n("zode")).await.expect("logout");
        assert!(h.attr(zode.addr, "user.sub").await.is_empty());
        assert!(h.attr(zode.addr, "user.domain").await.is_empty());
    })
    .await;
}

/// Entry 18: a renewal is bound to the login's session: it needs a strictly newer
/// `iat` than the token before it.
#[tokio::test]
async fn e18_a_renewal_needs_a_newer_token() {
    local(async {
        let net = login_net();
        let h = Harness::start(&net).await;
        let nodes = join_three(&h, &net).await;
        let zode = &nodes[1];
        let claims = oidc_claims("alice");
        zode.login(net.n("zode"), claims.clone())
            .await
            .expect("login");

        assert!(zode.login(net.n("zode"), claims.clone()).await.is_err());
        let mut newer = claims.clone();
        newer["iat"] = json!(claims["iat"].as_u64().unwrap() + 1);
        zode.login(net.n("zode"), newer).await.expect("renewal");
    })
    .await;
}

/// Entry 18: a flush of the OIDC provider invalidates every session's claims: the
/// actor's are stripped, with the visa granted on them, and the user logs in
/// again.
#[tokio::test]
async fn e18_a_provider_flush_strips_the_claims() {
    local(async {
        let net = login_net();
        let h = Harness::start(&net).await;
        let nodes = join_three(&h, &net).await;
        let (zode, srv) = (&nodes[1], &nodes[2]);
        zode.login(net.n("zode"), oidc_claims("alice"))
            .await
            .expect("login");
        let id = web_visa(zode, srv).await;

        let (status, _) = h
            .admin("DELETE", "/admin/services/google/cache", None)
            .await;
        assert!(status.is_success(), "{status}");
        srv.vss.wait_revoked(id).await;
        eventually("the claims stripped", || async {
            // Today a visa request refreshes the requester; the rewrite's
            // housekeeper does it on its own.
            zode.visa_request(srv.addr, 80).await;
            h.attr(zode.addr, "user.sub").await.is_empty().then_some(())
        })
        .await;

        assert!(h.attr(zode.addr, key::USER_AUTHORITY).await.is_empty());
        zode.login(net.n("zode"), oidc_claims("alice"))
            .await
            .expect("logs in again");
        assert_eq!(h.attr(zode.addr, "user.sub").await, ["alice"]);
    })
    .await;
}

/// Entry 18: a targeted change notice with identities, on a provider that cannot
/// be queried, is refused with 400 and changes nothing.
#[tokio::test]
async fn e18_a_targeted_change_notice_on_oidc_is_refused() {
    local(async {
        let net = login_net();
        let h = Harness::start(&net).await;
        let nodes = join_three(&h, &net).await;
        let zode = &nodes[1];
        zode.login(net.n("zode"), oidc_claims("alice"))
            .await
            .expect("login");

        let (status, body) = h
            .admin(
                "POST",
                "/admin/services/google/changed",
                Some(json!({"identities": [{"user.sub": "alice"}]})),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(h.attr(zode.addr, "user.sub").await, ["alice"]);
    })
    .await;
}

// ---------------------------------------------------------------------------
// 20. Actor writes are one transaction (#327)
// ---------------------------------------------------------------------------

/// Entry 20: a login whose actor write the store refuses changes nothing, in the
/// admin view or in the store, and the login still lands. Today the caller gets an
/// error and a retry lands; on the journal's applier the login waits while the
/// store refuses its commit (a refusal is waited out, like an unreachable store)
/// and lands whole once the store accepts it. Either way nothing of the login is
/// visible while the store refuses it.
#[tokio::test]
async fn e20_a_refused_actor_write_changes_nothing() {
    local(async {
        let net = login_net();
        let h = Harness::start(&net).await;
        let nodes = join_three(&h, &net).await;
        let zode = &nodes[1];

        // The Zode's actor records and the owner indexes, as persisted.
        let zode_key = format!("actor:{}", zode.addr.to_string().replace(':', "-"));
        let persisted = || h.db.dump(&[&zode_key, "service:", "host:"]);
        let before = persisted();
        assert!(!before.is_empty(), "no persisted records under {zode_key}");

        h.db.set_key_fault("actor:", FaultMode::Reject);
        let mut login = Box::pin(zode.login(net.n("zode"), oidc_claims("alice")));
        let bound = Duration::from_secs(5);
        match tokio::time::timeout(Duration::from_millis(200), &mut login).await {
            // Today: refused with an error; nothing changed, and a retry lands.
            Ok(refused) => {
                assert!(refused.is_err(), "a refused login must not succeed");
                h.db.set_key_fault("actor:", FaultMode::None);
                assert!(h.attr(zode.addr, "user.sub").await.is_empty());
                assert_eq!(persisted(), before, "the refused login changed the store");
                tokio::time::timeout(bound, zode.login(net.n("zode"), oidc_claims("alice")))
                    .await
                    .expect("the retry must not hang")
                    .expect("login retried");
            }
            // The applier: still waiting. With the store still refusing, no part
            // of the login is visible; once it accepts, the login lands whole.
            Err(_) => {
                assert!(h.attr(zode.addr, "user.sub").await.is_empty());
                assert_eq!(persisted(), before, "the refused login changed the store");
                h.db.set_key_fault("actor:", FaultMode::None);
                tokio::time::timeout(bound, login)
                    .await
                    .expect("the login must land once the store accepts it")
                    .expect("the login lands");
            }
        }
        assert_eq!(h.attr(zode.addr, "user.sub").await, ["alice"]);
    })
    .await;
}

/// Entry 20: a renewal whose commit lands in the store but whose reply is lost
/// does not leave the session stuck. Today the caller gets an error and the
/// service does not take the renewal as done, so the same renewal again (a fresh
/// nonce, the same token claims) is not a replay; a journal that answers with the
/// committed outcome instead returns success the first time. Either way the user
/// ends up renewed.
#[tokio::test]
async fn e20_a_renewal_with_a_lost_reply_can_be_retried() {
    local(async {
        let net = login_net();
        let h = Harness::start(&net).await;
        let nodes = join_three(&h, &net).await;
        let zode = &nodes[1];
        let claims = oidc_claims("alice");
        zode.login(net.n("zode"), claims.clone())
            .await
            .expect("login");

        let mut renewed = claims.clone();
        renewed["iat"] = json!(claims["iat"].as_u64().unwrap() + 1);
        renewed["hd"] = json!("example.org");
        // The fault hits this actor's transaction only.
        let zode_key = format!("actor:{}", zode.addr.to_string().replace(':', "-"));
        h.db.set_key_fault(&zode_key, FaultMode::ApplyThenErrorOnce);
        let first = zode.login(net.n("zode"), renewed.clone()).await;
        // The renewal's own transaction hit the fault, and its commit applied.
        let applied =
            h.db.once_fault_hit()
                .expect("the renewal never hit the fault");
        assert!(
            applied.values().any(|v| v.contains("example.org")),
            "the faulted write was not the renewal's: {applied:?}"
        );
        if first.is_err() {
            zode.login(net.n("zode"), renewed)
                .await
                .expect("the same renewal, retried");
        }
        assert_eq!(h.attr(zode.addr, "user.domain").await, ["example.org"]);
    })
    .await;
}
