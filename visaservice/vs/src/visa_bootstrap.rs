//! Bootstrap visas: the visas that let a joining Zode reach VSAPI *before* it has a VS-API
//! session (ZODE_LINKS.md "Joining through the relay", J1-J8).
//!
//! A Zode joining through the relay has no VS-API session, and maybe no actor, until it has
//! authenticated, and it authenticates by reaching the visa service over VSAPI. Policy
//! evaluation cannot answer for it, so these visas are minted directly from the
//! policy-declared peering, which *is* the authorization (J3).
//!
//! **They are requested on demand** (J2, J8). The relay asks for them over its own VS-API
//! session, with `requestBootstrapVisas(peerCn, observedAddr)`, when the joiner's initial
//! link comes up.
//! Topology carries none, and nothing is minted ahead of time or from traffic. The narrow
//! rule, checked by [request_bootstrap_visas]:
//! - **Only the relay may ask**: the node the visa service docks on, one hop from it
//!   (operator decision, 2026-11-11). A Zode reached over any other link never qualifies, so an
//!   endpoint never carries a joiner's traffic (the non-transit rule).
//! - **Only for a peer in the relay's topology**, named by the CN the relay verified on the
//!   link. The joiner's ZPR address is the one the relay's topology names for that CN, never
//!   anything the joiner claims (J2).
//! - **Only the joiner's VS-API flow**: `joiner:any -> vs:VSAPI` and its reply, one visa
//!   each, short-lived ([BOOTSTRAP_VISA_LIFETIME]).
//!
//! **Every request is a join** (J6). Each one mints new visas, and the relay's request is
//! the proof that the joiner's previous link is gone (one link per peer, rule 5): whatever
//! carried the previous join is torn down first (`journal::bootstrap`).
//!
//! **Every request carries the joiner's substrate address** (zl-zipline#264): the source of
//! its initial link as the relay's socket saw it. That link completed keying with the
//! verified CN, so the address is one the CN holder itself sends from and receives at. A
//! granted request records it ([Assembly::observed_substrate]); it is the joiner's
//! substrate address unless policy declares one
//! ([crate::connection_control::substrate_addr_for]).
//!
//! The request is a control operation on the journal's applier (`journal::bootstrap`);
//! each visa is built by `VisaMgr::bootstrap_visa`.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use libeval::eval_result::Direction;
use tracing::{info, warn};
use zpr::vsapi_types::BootstrapVisas;

use crate::assembly::Assembly;
use crate::db::VisaMetadata;
use crate::error::ServiceError;
use crate::journal::Bootstrap;
use crate::logging::targets::API;
use crate::policy_mgr::PolicySnapshot;

/// Stands in for the ZPL source on a bootstrap visa, which has no matching com policy.
/// The core-visa code reads it to tell a bootstrap visa from a core visa (J5c).
pub const BOOTSTRAP_VISA_ZPL: &str = "<bootstrap: policy peering>";

/// How long a bootstrap visa lives (operator decision, 2026-11-13, J3). It only has to carry the joiner's
/// authentication: the joiner moves onto its own VSAPI visas once it has authenticated
/// (J5a) and lets these expire (J5c). Five minutes covers the hand-off, the
/// `connect`/`authenticate` exchange and the J5a push with a wide margin.
pub const BOOTSTRAP_VISA_LIFETIME: std::time::Duration = std::time::Duration::from_secs(5 * 60);

/// Why [request_bootstrap_visas] refused. The VS-API handler answers each with its vs.capnp
/// error code.
#[derive(Debug)]
pub(crate) enum Refusal {
    /// The caller's VS-API session is no longer current (`authRequired`).
    StaleSession,
    /// The caller is not the relay (`invalidOperation`, J3).
    NotRelay,
    /// The CN names no peer in the caller's topology (`notFound`, J3).
    UnknownPeer,
    /// The observed address names no place to dial, or did not parse (`paramError`).
    UndialableAddr(ServiceError),
    /// The teardown of the previous join or the mint failed (`internal`).
    Failed(ServiceError),
}

/// Whether `node` is the relay: the node the visa service docks on, which hosts it (`vs.zpr`
/// is on the relay's TUN). It is the only node that may ask for a joining peer's bootstrap
/// visas (see the module rules). Its VS-API session and the visa service's VSS connection to
/// it run over `lo` and never reach its dataplane, so it gets no core visas either: no J5a,
/// J5b or J9 (`core_visas`, zl-zipline#279).
pub(crate) fn is_relay(asm: &Assembly, node: &IpAddr) -> bool {
    asm.actor_mgr
        .get_docking_node_for_adapter(&asm.config.get_vs_addr())
        .is_some_and(|dock| dock == *node)
}

/// The ZPR address `relay`'s topology names for `peer_cn`, or `None` if no link of its
/// topology names that CN.
///
/// This is exactly the topology the visa service sends the relay
/// ([crate::vss_worker::topology_links] over `psnap`; every one of those is a relay link,
/// which `proposed_links` always sends): the CN-to-address mapping comes from policy, and
/// a peer that topology leaves out (no CN, a failed pair) is not found.
fn topology_peer_addr(
    asm: &Assembly,
    psnap: &PolicySnapshot,
    relay: &IpAddr,
    peer_cn: &str,
) -> Option<IpAddr> {
    crate::vss_worker::topology_links(
        asm,
        psnap.policy(),
        relay,
        psnap.resolved_peers_for_node(relay),
    )
    .into_iter()
    .find(|link| link.peer_cn == peer_cn)
    .map(|link| link.zpr_addr)
}

/// Whether policy still authorises the bootstrap visa `metadata` describes (operator decision, 2026-11-13): the node
/// it was issued to is still the relay, and that relay's topology under `psnap` still names
/// the joiner, by the CN policy gives the joiner's address. These are the checks
/// [request_bootstrap_visas] mints on ([is_relay], [topology_peer_addr]), and nothing else.
///
/// An operation that judges live visas rechecks a bootstrap visa with this instead of
/// evaluating it as ordinary traffic (`visa_mgr::visa_verdict`): the visa was minted from the
/// peering, not from policy evaluation, so the route and the joiner's link state play no
/// part. They cannot: a live peer's rejoin forgets the joiner's link reports
/// (`journal::bootstrap`), so the joiner has no route until it reports again, and a routed
/// recheck would revoke the very pair that rejoin needs.
///
/// ponytail: the visa does not record the CN it was minted for, so the joiner's CN is read
/// from `psnap`, and a policy that only renames the joiner keeps the pair. It carries only
/// the joiner's unauthenticated VS-API flow and expires within [BOOTSTRAP_VISA_LIFETIME];
/// record the CN on the visa if that ever matters.
pub(crate) fn bootstrap_visa_authorized(
    asm: &Assembly,
    psnap: &PolicySnapshot,
    metadata: &VisaMetadata,
) -> bool {
    // A bootstrap visa is issued to the relay (`VisaMgr::bootstrap_visa`).
    let relay = metadata.requesting_node;
    // The joiner is the client of its VS-API flow: the source of the forward visa and the
    // destination of the reverse one.
    let joiner = match metadata.direction {
        Direction::Forward => metadata.five_tuple.source_addr,
        Direction::Reverse => metadata.five_tuple.dest_addr,
    };
    let Some(joiner_cn) = psnap.policy().node_cn_for_addr(&joiner) else {
        return false;
    };
    is_relay(asm, &relay) && topology_peer_addr(asm, psnap, &relay, joiner_cn) == Some(joiner)
}

/// `requestBootstrapVisas` (J2, J3, J6): `relay`, whose VS-API session is `relay_session`,
/// asks for the bootstrap visas of the peer its topology names `peer_cn`, which it
/// observed at substrate address `observed`.
///
/// The request is a control operation on the journal's applier
/// ([crate::journal::bootstrap]): its plan checks the request ([admit]), ends the
/// joiner's previous join and mints both directions of its VS-API flow, and one commit
/// writes all of it, so a lost reply, a cancelled caller or a crash leaves the request
/// whole or absent. The answer holds the joiner's copies (`peer`) and the relay's
/// (`relay`), forward first; a pair withdrawn before it is handed over is refused
/// ([Refusal::Failed]), and the relay asks again.
pub(crate) async fn request_bootstrap_visas(
    asm: &Arc<Assembly>,
    relay: &IpAddr,
    relay_session: Option<&str>,
    peer_cn: &[u8],
    observed: Option<SocketAddr>,
) -> Result<BootstrapVisas, Refusal> {
    let request = Bootstrap::new(*relay, relay_session, peer_cn, observed);
    let minted = crate::journal::bootstrap(asm, request)
        .await
        .map_err(Refusal::Failed)??;
    let peer = minted.peer;
    // Test seam: an operation landing between this request's apply and its
    // reply. Compiled out of release.
    #[cfg(test)]
    crate::visareq_worker::race_gate::pause_if_gated(
        &peer,
        crate::visareq_worker::race_gate::Point::BeforeGrant,
    )
    .await;
    let mut peer_copies = Vec::with_capacity(BootstrapVisas::VISAS_PER_LIST);
    let mut relay_copies = Vec::with_capacity(BootstrapVisas::VISAS_PER_LIST);
    for visa in minted.visas {
        let actualized = async {
            let peer_copy = asm
                .visa_mgr
                .actualize_visa_for_target_node(visa.clone(), &peer)
                .await?;
            let relay_copy = asm
                .visa_mgr
                .actualize_visa_for_target_node(visa, relay)
                .await?;
            Ok::<_, ServiceError>((peer_copy, relay_copy))
        };
        let (peer_copy, relay_copy) = actualized.await.map_err(Refusal::Failed)?;
        peer_copies.push(peer_copy);
        relay_copies.push(relay_copy);
    }
    // The atomic grant (zl-zipline#248): a later operation -- a newer request for
    // the joiner, its disconnect -- may have withdrawn the pair since it applied.
    // Checked last, with nothing awaited between the check and the reply, and
    // for every copy: the relay hands both over or none.
    let withdrawn = peer_copies.iter().find(|visa| {
        !asm.visa_mgr.still_grantable(visa.issuer_id, &peer)
            || !asm.visa_mgr.still_grantable(visa.issuer_id, relay)
    });
    if let Some(visa) = withdrawn {
        return Err(Refusal::Failed(ServiceError::Internal(format!(
            "bootstrap visa {} for {peer} was withdrawn before it was handed over",
            visa.issuer_id
        ))));
    }
    info!(target: API, "relay {relay}: bootstrap visas {:?} for joiner at {peer}", peer_copies.iter().map(|v| v.issuer_id).collect::<Vec<_>>());
    Ok(BootstrapVisas {
        peer: peer_copies,
        relay: relay_copies,
    })
}

/// Check a bootstrap request against the narrow rule (see the module rules), in this
/// order: `relay`'s VS-API session `relay_session` is still current, `relay` is the relay,
/// `peer_cn` names a peer in its topology under `psnap`, and `observed` is dialable. Returns
/// the joiner's address and its observed substrate address, with an IPv4-mapped IPv6
/// address as plain IPv4: the relay's socket may be dual-stack, and an IPv4-only peer
/// cannot dial the mapped form. Reads memory only: the bootstrap operation's plan calls it
/// ([crate::journal::bootstrap]).
///
/// `peer_cn` is the raw bytes off the wire, decoded only once the session and relay checks
/// have passed (operator decision, 2026-11-13): a caller that may not ask is refused the same way whatever it
/// sent, and bytes that are not UTF-8 name no peer. Likewise `observed` is `None` when it
/// did not parse, and is refused only after those checks.
pub(crate) fn admit(
    asm: &Assembly,
    psnap: &PolicySnapshot,
    relay: &IpAddr,
    relay_session: Option<&str>,
    peer_cn: &[u8],
    observed: Option<SocketAddr>,
) -> Result<(IpAddr, SocketAddr), Refusal> {
    let current = asm
        .actor_mgr
        .actor_reader()
        .get_actor_by_zpr_addr(relay)
        .ok()
        .filter(|actor| actor.is_node());
    if current
        .as_ref()
        .is_none_or(|actor| crate::connection_control::actor_session(actor) != relay_session)
    {
        warn!(target: API, "requestBootstrapVisas from {relay}: its session is no longer current");
        return Err(Refusal::StaleSession);
    }
    if !is_relay(asm, relay) {
        return Err(Refusal::NotRelay);
    }
    let Ok(peer_cn) = std::str::from_utf8(peer_cn) else {
        return Err(Refusal::UnknownPeer);
    };
    let Some(peer) = topology_peer_addr(asm, psnap, relay, peer_cn) else {
        return Err(Refusal::UnknownPeer);
    };
    let Some(observed) = observed else {
        return Err(Refusal::UndialableAddr(ServiceError::Param(
            "observedAddr is not a valid socket address".into(),
        )));
    };
    let observed = SocketAddr::new(observed.ip().to_canonical(), observed.port());
    crate::connection_control::require_dialable_substrate(observed)
        .map_err(Refusal::UndialableAddr)?;
    info!(target: API, "relay {relay}: joiner {peer_cn} at {peer} observed at {observed}");
    Ok((peer, observed))
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::sync::Arc;

    use crate::assembly::tests::new_assembly_for_tests;
    use crate::config;
    use crate::visareq_worker::{VisaDecision, process_visa_request_for_test};
    use zpr::vsapi_types::PacketDesc;

    /// Assembly for the bootstrap tests: policy declares one `via_node`<->`future_peer`
    /// peering, and `via_node` is connected and docks the visa service. The peer is left
    /// unconnected (no actor, no route) -- callers that want it connected add its actor.
    async fn build_bootstrap_test_asm(via_node: IpAddr, future_peer: IpAddr) -> Assembly {
        build_bootstrap_test_asm_with_cns(via_node, &[future_peer], &[]).await
    }

    /// As [build_bootstrap_test_asm], with one peering from `via_node` to each of
    /// `future_peers` (link ids `link-vp`, `link-vp1`, ...), and node join policies declaring
    /// the given node CNs (what `Policy::node_cn_for_addr` reads).
    async fn build_bootstrap_test_asm_with_cns(
        via_node: IpAddr,
        future_peers: &[IpAddr],
        node_cns: &[(IpAddr, &str)],
    ) -> Assembly {
        use crate::db::PolicyRepo;
        use crate::policy_mgr::PolicyMgr;
        use crate::test_helpers::{FakeResolver, make_peering, policy_with_peerings_and_node_cns};
        use crate::trusted_services::TrustedServicesMgr;
        use std::path::PathBuf;

        let mut asm = new_assembly_for_tests(None).await;
        asm.policy_mgr = PolicyMgr::new_with_initial_policy(
            policy_with_peerings_and_node_cns(
                &future_peers
                    .iter()
                    .enumerate()
                    .map(|(i, peer)| {
                        let link_id = if i == 0 {
                            "link-vp".to_string()
                        } else {
                            format!("link-vp{i}")
                        };
                        make_peering(via_node, *peer, &link_id, vec![])
                    })
                    .collect::<Vec<_>>(),
                node_cns,
            ),
            PolicyRepo::new(asm.state_db.clone()),
            Arc::new(FakeResolver::ip_only()),
            Arc::new(TrustedServicesMgr::new()),
            PathBuf::from("."),
            PathBuf::from("."),
            asm.actor_mgr.actor_reader(),
            None,
            crate::config::VSConfig::default().get_vs_addr(),
        )
        .await
        .unwrap();
        asm.topo_mgr.add_node(via_node).unwrap();
        asm.actor_mgr
            .hack_set_vs_docking_node(&via_node)
            .await
            .unwrap();
        asm
    }

    /// The two directions of a future peer's VSAPI flow, as a node's dataplane would ask about
    /// them: the peer's own SYN, and the visa service's reply to it.
    fn bootstrap_flow_packets(asm: &Assembly, future_peer: &IpAddr) -> (PacketDesc, PacketDesc) {
        let vs_addr = asm.config.get_vs_addr().to_string();
        let peer = future_peer.to_string();
        let vsapi_port = asm.config.core.vsapi_port.unwrap_or(config::VSAPI_PORT);
        (
            PacketDesc::new_tcp(&peer, &vs_addr, 40000, vsapi_port).unwrap(),
            PacketDesc::new_tcp(&vs_addr, &peer, vsapi_port, 40000).unwrap(),
        )
    }

    /// J8: a topology send carries no bootstrap visas. Building the relay's links for a peer
    /// that has not connected mints nothing for it: its bootstrap visas come only from the
    /// relay's on-demand `requestBootstrapVisas` (J2, J3).
    #[tokio::test]
    async fn topology_links_mint_no_bootstrap_visas_for_an_unconnected_peer() {
        let relay: IpAddr = "fd5a:5052:3000::1".parse().unwrap(); // connected, docks the VS
        let joiner: IpAddr = "fd5a:5052:3000::7".parse().unwrap(); // no actor, no route
        let asm = Arc::new(
            build_bootstrap_test_asm_with_cns(
                relay,
                &[joiner],
                &[(relay, "relay.zpr"), (joiner, "joiner.zpr")],
            )
            .await,
        );

        let links = crate::vss_worker::topology_links(
            &asm,
            &asm.policy_mgr.get_current(),
            &relay,
            resolved_peers(&asm, &relay),
        );

        assert_eq!(links.len(), 1, "the link to the joiner is still proposed");
        assert!(
            asm.visa_mgr
                .get_visa_ids_for_actors(&[joiner])
                .await
                .unwrap()
                .is_empty(),
            "nothing is minted for the joiner by a topology send"
        );
    }

    /// J8: there is no traffic-triggered bootstrap path. The relay asking about either
    /// direction of an actor-less peer's VSAPI flow goes through normal evaluation, which
    /// denies it: the peer has no actor.
    #[tokio::test]
    async fn vsapi_request_about_an_actorless_peer_is_denied() {
        let relay: IpAddr = "fd5a:5052:3000::1".parse().unwrap(); // connected, docks the VS
        let joiner: IpAddr = "fd5a:5052:3000::7".parse().unwrap(); // no actor, no route
        let asm = Arc::new(build_bootstrap_test_asm(relay, joiner).await);
        let (syn_pkt, reply_pkt) = bootstrap_flow_packets(&asm, &joiner);

        for pkt in [syn_pkt, reply_pkt] {
            assert!(
                matches!(
                    process_visa_request_for_test(asm.clone(), relay, pkt)
                        .await
                        .unwrap(),
                    VisaDecision::Deny(_)
                ),
                "no bootstrap visa is minted from traffic"
            );
        }
        assert!(
            asm.visa_mgr
                .get_visa_ids_for_actors(&[joiner])
                .await
                .unwrap()
                .is_empty()
        );
    }

    /// The `(link_id, substrate)` pairs `send_topology` would resolve for `node`, read the same
    /// way: from the current snapshot.
    fn resolved_peers(asm: &Assembly, node: &IpAddr) -> Vec<crate::policy_mgr::ResolvedPeer> {
        asm.policy_mgr
            .get_current_snapshot()
            .resolved_peers_for_node(node)
    }

    /// Every link of a topology send names its peer's CN, read from the peer's node join
    /// policy (zl-zipline#221): the CN the peer's link certificate must carry.
    #[tokio::test]
    async fn topology_links_carry_the_peer_cn_from_policy() {
        let via_node: IpAddr = "fd5a:5052:3000::1".parse().unwrap();
        let future_peer: IpAddr = "fd5a:5052:3000::7".parse().unwrap();
        let asm = Arc::new(
            build_bootstrap_test_asm_with_cns(
                via_node,
                &[future_peer],
                &[(via_node, "relay.zpr"), (future_peer, "laptop-a.zpr")],
            )
            .await,
        );
        let links = crate::vss_worker::topology_links(
            &asm,
            &asm.policy_mgr.get_current(),
            &via_node,
            resolved_peers(&asm, &via_node),
        );
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].zpr_addr, future_peer);
        assert_eq!(links[0].peer_cn, "laptop-a.zpr");
    }

    /// A peer whose CN policy does not declare is left out of the topology send
    /// (operator decision, 2026-11-11): its node would refuse an unnamed peer anyway (zl-zipline#220), and its
    /// bootstrap visas would have no CN to be bound to.
    #[tokio::test]
    async fn topology_links_skip_a_peer_without_a_cn() {
        let via_node: IpAddr = "fd5a:5052:3000::1".parse().unwrap();
        let future_peer: IpAddr = "fd5a:5052:3000::7".parse().unwrap();
        let asm = Arc::new(
            build_bootstrap_test_asm_with_cns(via_node, &[future_peer], &[(via_node, "relay.zpr")])
                .await,
        );
        let links = crate::vss_worker::topology_links(
            &asm,
            &asm.policy_mgr.get_current(),
            &via_node,
            resolved_peers(&asm, &via_node),
        );
        assert!(
            links.is_empty(),
            "no CN for {future_peer}: link skipped, got {links:?}"
        );
    }

    /// R13a (ZODE_LINKS.md): once a link failed with each end dialing, the visa service leaves
    /// it out of both ends' topology until the pair is cleared (a (re)connect of either end),
    /// and proposes it again after that. Other links of the same node are unaffected.
    #[tokio::test]
    async fn topology_links_leave_out_a_failed_pair_until_it_is_cleared() {
        use zpr::vsapi_types::{LinkState, LinkStateReport};
        let relay: IpAddr = "fd5a:5052:3000::1".parse().unwrap();
        let a: IpAddr = "fd5a:5052:3000::a".parse().unwrap();
        let b: IpAddr = "fd5a:5052:3000::b".parse().unwrap();
        let asm = Arc::new(
            build_bootstrap_test_asm_with_cns(
                relay,
                &[a, b],
                &[(relay, "relay.zpr"), (a, "a.zpr"), (b, "b.zpr")],
            )
            .await,
        );
        // The peers each end's topology names, by ZPR address.
        let peers_of = |node: IpAddr| {
            let asm = asm.clone();
            async move {
                let mut peers: Vec<IpAddr> = crate::vss_worker::topology_links(
                    &asm,
                    &asm.policy_mgr.get_current(),
                    &node,
                    resolved_peers(&asm, &node),
                )
                .iter()
                .map(|l| l.zpr_addr)
                .collect();
                peers.sort();
                peers
            }
        };
        assert_eq!(peers_of(relay).await, vec![a, b]);
        assert_eq!(peers_of(a).await, vec![relay]);

        // The relay reports two attempts of its link to A failed.
        for attempt in [0, 1] {
            asm.topo_mgr.record_link_states(
                &relay,
                None,
                vec![LinkStateReport {
                    peer_cn: "a.zpr".to_string(),
                    state: LinkState::Failed,
                    attempt,
                    lost: 0,
                }],
                &|| asm.policy_mgr.get_current_snapshot(),
            );
        }
        assert_eq!(
            peers_of(relay).await,
            vec![b],
            "left out of the reporter's topology"
        );
        assert!(
            peers_of(a).await.is_empty(),
            "and out of the peer's topology"
        );

        // A (re)connects: the pair is cleared and proposed again.
        assert_eq!(asm.topo_mgr.clear_failed_pairs_for(&a), vec![relay]);
        assert_eq!(peers_of(relay).await, vec![a, b]);
        assert_eq!(peers_of(a).await, vec![relay]);
    }
}
