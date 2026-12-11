//! One test per harness interface: each shows the interface carries what the
//! decision tests rely on.

use std::net::IpAddr;

use zpr::vsapi_types::{LinkState, VisaOp};

use crate::db::DbConnection;
use crate::test_harness::{Harness, Net, NodeMsg, local};

/// A relay and a Zode linked to it.
fn two_nodes() -> Net {
    Net::new()
        .node("relay", "fd5a:5052:3000::1")
        .node("zode", "fd5a:5052:3000::7")
        .link("relay", "zode")
}

/// VS-API: a node authenticates with its bootstrap key, reports its links and
/// registers its VSS, and its session answers `ping`. The first node is the relay,
/// whose VSS visa the service does not mint; a later node gets one VSS visa in the
/// reply.
#[tokio::test]
async fn smoke_vsapi() {
    local(async {
        let net = two_nodes();
        let h = Harness::start(&net).await;
        let relay = h.authenticate(net.n("relay"), false).await.unwrap();
        let zode = h.authenticate(net.n("zode"), false).await.unwrap();
        relay
            .report_links(&[("zode", LinkState::Up)])
            .await
            .unwrap();
        zode.report_links(&[("relay", LinkState::Up)])
            .await
            .unwrap();
        assert!(relay.register_vss().await.unwrap().is_empty());
        let ops = zode.register_vss().await.unwrap();
        assert!(matches!(ops.as_slice(), [VisaOp::Grant(_)]), "{ops:?}");
        zode.ping().await.unwrap();
    })
    .await;
}

/// VSS: once a node registers its VSS, the service connects to it and sends its
/// configuration, its services and its topology.
#[tokio::test]
async fn smoke_vss() {
    local(async {
        let net = two_nodes();
        let h = Harness::start(&net).await;
        let nodes = h.join_all(&net, &["relay", "zode"]).await;
        let zode_vss = &nodes[1].vss;
        zode_vss
            .wait_for("configure, services and topology", |msgs| {
                let has = |f: fn(&NodeMsg) -> bool| msgs.iter().any(f);
                (has(|m| matches!(m, NodeMsg::Configure))
                    && has(|m| matches!(m, NodeMsg::Services(_)))
                    && has(|m| matches!(m, NodeMsg::Topology(_))))
                .then_some(())
            })
            .await;
    })
    .await;
}

/// Admin: the admin API lists the joined nodes, each a node actor at its address.
#[tokio::test]
async fn smoke_admin() {
    local(async {
        let net = two_nodes();
        let h = Harness::start(&net).await;
        h.join_all(&net, &["relay", "zode"]).await;
        for cn in ["relay", "zode"] {
            let actor = h.actor(net.n(cn).addr).await.expect("node listed");
            assert_eq!(actor["cn"], cn);
            assert_eq!(actor["node"], true);
        }
    })
    .await;
}

/// Store: a joined node's actor is in the store.
#[tokio::test]
async fn smoke_store() {
    local(async {
        let net = two_nodes();
        let h = Harness::start(&net).await;
        h.join(net.n("relay")).await;
        let addr: IpAddr = net.n("relay").addr;
        let keys = h.db.scan_match_all("actor:*".to_string()).await.unwrap();
        let encoded = addr.to_string().replace(':', "-");
        assert!(
            keys.iter().any(|k| k.contains(&encoded)),
            "no actor key for {addr} in {keys:?}"
        );
    })
    .await;
}
