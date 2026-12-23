use crate::address_pool::AddressPool;
use crate::prelude::*;
use crate::{visa_mgmt, visa_table};

use libnode::vss::{
    ConfigureResponse, ConnectResponse, HandleFence, ListProcessingResponse, SetTopologyResponse,
    VSSCall, VSSMessage,
};
use tokio::sync::mpsc;
use zpr::vsapi_types::{ApiResponseError, ErrorCode, Link, Param, ParamValue, VisaOp, pname};

/// The node's one serial VSS handler: every connect and every call, from
/// every VSS connection, and every VS-API session end, is judged by the
/// fence ([VssFence]) and handled in the order it is read from `queue`. The
/// fence is this handler's alone: nothing else reads or changes it.
pub async fn launch(asm: Arc<Assembly>, mut queue: mpsc::Receiver<VSSMessage>) {
    let mut fence = VssFence::default();
    while let Some(msg) = queue.recv().await {
        handle_message(&asm, &mut fence, msg);
    }
}

/// Handle one VSS message: a connect is accepted or refused by the fence; a
/// call is refused, with no effect, unless the fence admits its handle; a
/// session end closes the fence's session, resets the topology version,
/// and is answered.
fn handle_message(asm: &Arc<Assembly>, fence: &mut VssFence, msg: VSSMessage) {
    match msg {
        VSSMessage::Connect(registration, resp_tx) => {
            let resp = fence.connect(registration);
            if let Err(e) = &resp {
                info!(target: VSS_RPC, "refused a VSS connect under registration {registration}: {}", e.message);
            }
            let _ = resp_tx.send(resp);
        }
        VSSMessage::Call(handle, call) => match fence.admit(handle) {
            Ok(()) => handle_call(asm, call),
            Err(e) => {
                info!(target: VSS_RPC, "refused a VSS call on a handle under registration {} (session {}): {}", handle.registration, handle.session, e.message);
                refuse_call(call, e);
            }
        },
        // The session boundary in the queue order. Every call of the old
        // session read before it was handled against the old state; every
        // one read after it is refused. The VS-API worker waits for the
        // answer before it changes any node state for the transition.
        VSSMessage::EndSession(reply) => {
            fence.end_session();
            asm.zode_links.end_session();
            let _ = reply.send(());
        }
    }
}

/// Which visa service worker this node hears (vs.capnp `VSSConnectRequest`):
/// only the one of the newest registration connected in the current VS-API
/// session. A worker a newer registration replaced, or one connected in an
/// earlier session, may still have calls in flight; the visa service cannot
/// recall them, so the node refuses them here, in its one serial handler.
#[derive(Debug, Default)]
struct VssFence {
    /// Advanced at each VS-API session end. A handle connected under an
    /// earlier value is refused, whatever its registration.
    session: u64,
    /// The highest registration connected in this session.
    highest: u64,
}

impl VssFence {
    /// The VS-API session has ended: every handle connected before now is
    /// refused, and the next session judges registrations afresh, since a
    /// visa service whose store was wiped numbers them from the start again.
    fn end_session(&mut self) {
        self.session += 1;
        self.highest = 0;
    }

    /// Judge a connect under `registration`: refused if below the highest
    /// registration of this session, otherwise accepted, raising the
    /// highest. An accepted connect is answered with the session its handle
    /// belongs to.
    fn connect(&mut self, registration: u64) -> ConnectResponse {
        if registration < self.highest {
            return Err(superseded(format!(
                "registration {registration} is below {}, the newest connected in this session",
                self.highest
            )));
        }
        self.highest = registration;
        Ok(self.session)
    }

    /// Whether a call on `handle` is heard: only if the handle was connected
    /// in this session and its registration is not below the highest.
    fn admit(&self, handle: HandleFence) -> Result<(), ApiResponseError> {
        if handle.session != self.session {
            return Err(superseded(format!(
                "the handle was connected in an earlier VS-API session ({}, now {})",
                handle.session, self.session
            )));
        }
        if handle.registration < self.highest {
            return Err(superseded(format!(
                "registration {} is below {}, the newest connected in this session",
                handle.registration, self.highest
            )));
        }
        Ok(())
    }
}

/// The error the fence answers a refused connect or call with.
fn superseded(message: String) -> ApiResponseError {
    ApiResponseError {
        code: ErrorCode::OutOfSync,
        message,
        retry_in: 0,
    }
}

/// Answer a call the fence refused with `err`, and do nothing else: a list
/// call reports none processed, every other call the error. The visa
/// service takes neither as an ack.
fn refuse_call(call: VSSCall, err: ApiResponseError) {
    match call {
        VSSCall::PushVisaOp(_, resp_tx)
        | VSSCall::RevokeAuth(_, resp_tx)
        | VSSCall::RequestAuthentication(_, resp_tx) => {
            let _ = resp_tx.send(ListProcessingResponse::Failed {
                processed: 0,
                e: err.code,
            });
        }
        VSSCall::SetServices(_, resp_tx)
        | VSSCall::Configure(_, resp_tx)
        | VSSCall::SetTopology(_, _, resp_tx) => {
            let _ = resp_tx.send(Err(err));
        }
    }
}

/// Act on a call the fence admitted.
fn handle_call(asm: &Arc<Assembly>, call: VSSCall) {
    match call {
        VSSCall::PushVisaOp(ops, resp_tx) => {
            let mut processed = 0u32;
            let mut failed = false;
            for op in ops {
                match process_visaop(asm, op) {
                    Ok(()) => processed += 1,
                    Err(e) => {
                        error!(target: VISA_MGMT, "error processing pushed visa op: {e}");
                        failed = true;
                        break;
                    }
                }
            }
            let resp = if failed {
                ListProcessingResponse::Failed {
                    processed,
                    e: ErrorCode::Internal,
                }
            } else {
                ListProcessingResponse::Ack { processed }
            };
            let _ = resp_tx.send(resp);
        }

        VSSCall::RevokeAuth(addrs, resp_tx) => {
            // zipline#45 C5: no actor docks on a Zode, so every revoked
            // address is acked as a no-op (zl-zipline#234).
            let processed = process_revoke_auth(asm, &addrs);
            let _ = resp_tx.send(ListProcessingResponse::Ack { processed });
        }

        VSSCall::RequestAuthentication(addrs, resp_tx) => {
            // zipline#121 K1: classify each address and start re-auth
            // where we can; the ack reports what was accepted, never the
            // outcome — outcomes reach the VS as authenticate/reauthorize
            // calls in their own time.
            let outcome = process_request_authentication(asm, &addrs);
            if outcome.start_self_reauth {
                spawn_self_reauth(asm);
            }
            let _ = resp_tx.send(ListProcessingResponse::Ack {
                processed: outcome.processed,
            });
        }

        VSSCall::SetServices(services, resp_tx) => {
            debug!(target: VSS_RPC, "received services update with {} entries", services.len());
            let mut svcs = asm.vs_auth_services.write().unwrap();
            svcs.update(None, services);
            let _ = resp_tx.send(Ok(()));
        }

        VSSCall::Configure(params, resp_tx) => {
            debug!(target: VSS_RPC, "received VSS configuration update with {} entries", params.len());
            let resp = process_configuration(asm, params);
            let _ = resp_tx.send(resp);
        }

        VSSCall::SetTopology(links, version, resp_tx) => {
            debug!(target: VSS_RPC, "setTopology version {version} with {} links", links.len());
            let resp = process_topology(asm, links, version);
            let _ = resp_tx.send(resp);
        }
    }
}

pub fn process_visaop(asm: &Arc<Assembly>, op: VisaOp) -> Result<(), visa_table::VisaTableError> {
    match op {
        VisaOp::Grant(visa) => {
            let visa_id = visa.issuer_id;
            debug!(target: VISA_MGMT, "received pushed visa, id={visa_id}");
            match visa_mgmt::insert_visa(asm, visa) {
                Ok(_) => {}
                // A forward-only visa on a node with forwarding off is
                // dropped (insert_visa has logged it) but the op still
                // counts as processed: failing the push would make the VS
                // retry it and block every visa queued behind it
                // (zl-zipline#219).
                Err(visa_table::VisaTableError::ForwardingDisabled(_)) => {}
                Err(e) => return Err(e),
            }
        }
        VisaOp::RevokeVisaId(id) => {
            debug!(target: VISA_MGMT, "received pushed revocation, id={id}");
            visa_mgmt::handle_revocation(asm, id as VisaId)?;
        }
    }
    Ok(())
}

/// Process a VSS `revokeAuthentication` (zipline#45 C5). No actor docks
/// on a Zode (zl-zipline#234), so there is no link to terminate: every
/// address is logged and acked as successfully processed, a no-op. The
/// Zode's own address is no exception: its `Internal` local-actor link is
/// never closed. Returns the number of addresses processed (all of them).
pub fn process_revoke_auth(_asm: &Arc<Assembly>, addrs: &[std::net::IpAddr]) -> u32 {
    for addr in addrs {
        debug!(target: VSS_RPC, "revoke_auth: {addr} is not docked on this node (no-op)");
    }
    addrs.len() as u32
}

/// What [process_request_authentication] decided: how many addresses were
/// accepted for the ack (K1), and whether the caller should start the node's
/// in-place self re-auth. Splitting decision from action keeps the
/// classification synchronously testable.
pub struct RequestAuthOutcome {
    pub processed: u32,
    pub start_self_reauth: bool,
}

/// Classify each address of a VSS `requestAuthentication` (zipline#121, K1).
///
/// - The node's own address while a user is logged in on this Zode
///   (zl-zipline#233, operator decision, 2026-11-13): answered with a silent renewal of the
///   login, which [crate::zode_login::answer_policy_reauth] spawns, falling
///   back to K2 itself only when no renewal can be had — counted.
/// - The node's own address: start an in-place self re-auth against the VS —
///   counted, and coalesced onto a running attempt if one is in flight
///   ([Assembly::self_reauth_in_flight] stays set until that attempt
///   resolves; a coalesced address is still counted, because re-auth for it
///   *is* underway).
/// - Any other address: skipped and not counted. No actor docks on a Zode
///   (zl-zipline#234).
///
/// Sets [Assembly::self_reauth_in_flight] when it decides to start a self
/// re-auth; the caller must then actually spawn it (see [spawn_self_reauth])
/// and that task clears the flag when done.
pub fn process_request_authentication(
    asm: &Arc<Assembly>,
    addrs: &[std::net::IpAddr],
) -> RequestAuthOutcome {
    use std::sync::atomic::Ordering;

    let local_addrs = asm.get_local_zpr_addrs_std();
    let mut processed = 0u32;
    let mut start_self_reauth = false;

    for addr in addrs {
        if local_addrs.contains(addr) {
            // Our own address with a user logged in (zl-zipline#233, operator decision, 2026-11-13):
            // a silent renewal answers it and keeps the user; K2 would
            // drop the login. Counted: re-authorization is underway.
            if crate::zode_login::answer_policy_reauth(asm) {
                processed += 1;
                continue;
            }
            // Our own address: re-authenticate ourselves to the VS (K2).
            // swap(true) is the claim: false -> we start one; true -> one is
            // already in flight and this request coalesces onto it.
            if !start_self_reauth && !asm.self_reauth_in_flight.swap(true, Ordering::SeqCst) {
                start_self_reauth = true;
            } else {
                debug!(target: VSS_RPC,
                    "request_auth: self re-auth already in flight, coalescing request for {addr}");
            }
            processed += 1;
            continue;
        }

        // Not this Zode's address: skipped, not counted (K1).
        debug!(target: VSS_RPC,
            "request_auth: {addr} is not this node's address; skipping");
    }

    RequestAuthOutcome {
        processed,
        start_self_reauth,
    }
}

/// Spawn the in-place self re-authentication decided by
/// [process_request_authentication] (zipline#121, K2): re-run
/// connect/challenge/authenticate on the existing VS session via
/// [libnode::vsconn::VSConnHandle::reauthenticate]. Failure is logged and
/// nothing else — the old handle stays in place and the VS deadline decides.
/// Always clears [Assembly::self_reauth_in_flight] when the attempt
/// resolves. Runs on the local set (the VSS worker runs there too).
pub fn spawn_self_reauth(asm: &Arc<Assembly>) {
    use libnode::vsconn::{NodeConnect, StateFlag};
    use std::sync::atomic::Ordering;

    let Some(vsconn) = asm.vsconn.as_ref().cloned() else {
        error!(target: VSS_RPC, "request_auth: no VS connection on this assembly; cannot self re-auth");
        asm.self_reauth_in_flight.store(false, Ordering::SeqCst);
        return;
    };

    let zpr_addr = asm.get_local_dock_addr();
    let a2a_dh_pubkey = x25519_dalek::PublicKey::from(&asm.a2a_dh_keypair);
    let asm = asm.clone();

    tokio::task::spawn_local(async move {
        let req = NodeConnect {
            zpr_addr,
            // We hold session state with the VS; K2's Reconnect keeps docked
            // adapters, visas and router links undisturbed.
            state: StateFlag::HasState,
            a2a_dh_pubkey,
            // A re-authenticating connect reports it too; the same value is
            // not a change to the visa service (H5).
            lan_addr: crate::zbolt::lan_candidate(&asm.config.get()),
        };
        match vsconn.reauthenticate(req).await {
            Ok(()) => {
                info!(target: VSS_RPC, "self re-authentication with the visa service succeeded");
                // The visa service built a new, device-only actor: a
                // Zode's own login is gone (zl-zipline#233).
                crate::zode_login::session_replaced(&asm);
            }
            Err(e) => {
                // Keep the old handle (the run loop already did); the VS
                // re-auth deadline decides whether we are revoked.
                error!(target: VSS_RPC, "self re-authentication with the visa service failed: {e:?}");
            }
        }
        asm.self_reauth_in_flight.store(false, Ordering::SeqCst);
    });
}

/// Visa service sends configuration info here. Currently includes:
/// - AAA network to use (will be updated on the assembly).
fn process_configuration(asm: &Arc<Assembly>, params: Vec<Param>) -> ConfigureResponse {
    let mut aaa_ipnet_str = None;

    for param in params {
        match param.name.as_str() {
            pname::AAA_PREFIX => match param.value {
                ParamValue::StrParam(s) => {
                    if aaa_ipnet_str.is_some() {
                        error!(target: VSS_RPC, "multiple AAA_PREFIX parameters received");
                        return Err(ApiResponseError {
                            code: ErrorCode::ParamError,
                            message: "multiple AAA_PREFIX parameters".into(),
                            retry_in: 0,
                        });
                    }
                    aaa_ipnet_str = Some(s);
                }
                _ => {
                    error!(target: VSS_RPC, "invalid value type for AAA_PREFIX param");
                    return Err(ApiResponseError {
                        code: ErrorCode::ParamError,
                        message: "invalid type for AAA_PREFIX".into(),
                        retry_in: 0,
                    });
                }
            },
            _ => {
                info!(target: VSS_RPC, "unrecognized configuration parameter: {}", param.name);
            }
        }
    }

    if let Some(net) = aaa_ipnet_str {
        match net.parse() {
            Ok(ipnet) => {
                let pool = AddressPool::new(ipnet).map_err(|e| {
                    error!(target: VSS_RPC, "rejected AAA_PREFIX value: {e}");
                    ApiResponseError {
                        code: ErrorCode::ParamError,
                        message: format!("AAA_PREFIX rejected"),
                        retry_in: 0,
                    }
                })?;

                debug!(target: VSS_RPC, "updating local AAA address pool with network {}", ipnet);
                asm.address_pool.lock().unwrap().replace(pool);
            }
            Err(e) => {
                error!(target: VSS_RPC, "invalid AAA_PREFIX value: {e}");
                return Err(ApiResponseError {
                    code: ErrorCode::ParamError,
                    message: format!("invalid AAA_PREFIX"),
                    retry_in: 0,
                });
            }
        }
    }

    Ok(())
}

/// Store the topology the visa service pushed at `version` and apply it to
/// the Zode link records (zl-zipline#250, ZODE_LINKS.md rules 12 and 13),
/// unless this VS-API session already applied one at or above `version`:
/// that one is acknowledged and not applied
/// ([crate::zode_links::receive_topology]).
fn process_topology(asm: &Arc<Assembly>, links: Vec<Link>, version: u64) -> SetTopologyResponse {
    let count = links.len();
    let described = describe_links(&links);
    if !crate::zode_links::receive_topology(asm, links, version) {
        info!(target: VSS_RPC, "topology version {version} already applied; acknowledged, not applied again");
        return Ok(());
    }
    // The netns tests match this line (integration-test/lib/zode_funcs.sh).
    info!(target: VSS_RPC, "received topology update with {count} links (version {version})");
    for line in described {
        info!(target: VSS_RPC, "{line}");
    }
    Ok(())
}

/// One log line per link of a topology: its peer, ZPR address, CN, LAN
/// fields and `reverseDial`. The pair key itself is never logged (H2).
fn describe_links(links: &[Link]) -> Vec<String> {
    let mut lines = Vec::with_capacity(links.len());
    for (i, link) in links.iter().enumerate() {
        // `peer` is unset when the visa service does not know the peer's
        // substrate address (ZODE_LINKS.md rule 13b).
        let peer = match &link.peer {
            Some(peer) => std::net::SocketAddr::new(peer.addr, peer.port).to_string(),
            None => "unset".to_owned(),
        };
        // ZBOLT v1.1: the peer's LAN candidate, and whether there is a
        // pair key. The key itself is never logged (H2).
        let lan_peer = match &link.lan_peer {
            Some(lan) => std::net::SocketAddr::new(lan.addr, lan.port).to_string(),
            None => "unset".to_owned(),
        };
        let pair_key = if link.zbolt_key.is_some() {
            "set"
        } else {
            "unset"
        };
        lines.push(format!("[link {i}]-> peer {peer}, zpr addr {}, peer cn {:?}, lan peer {lan_peer}, pair key {pair_key}, reverse dial {}", link.zpr_addr, link.peer_cn, link.reverse_dial));
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::assembly::test::{TestAssemblyBuilder, create_assembly};
    use crate::link_state::LinkState;
    use std::net::IpAddr;
    use std::time::SystemTime;
    use tokio::task::LocalSet;
    use zpr_utils::net_defs::IpAddress;

    /// The log line of a received link says which end the visa service asked
    /// to dial.
    #[test]
    fn describe_links_shows_reverse_dial() {
        let mut link = crate::peer_table::test::topology_link("b");
        assert!(describe_links(&[link.clone()])[0].ends_with(", reverse dial false"));
        link.reverse_dial = true;
        assert!(describe_links(&[link])[0].ends_with(", reverse dial true"));
    }

    /// Connect a VSS handle under `registration`, as the visa service's
    /// worker does: the handle's fence, or why the node refused it.
    fn connect(
        asm: &Arc<Assembly>,
        fence: &mut VssFence,
        registration: u64,
    ) -> Result<HandleFence, ApiResponseError> {
        let (resp_tx, mut resp_rx) = tokio::sync::oneshot::channel();
        handle_message(asm, fence, VSSMessage::Connect(registration, resp_tx));
        resp_rx
            .try_recv()
            .expect("a connect is answered at once")
            .map(|session| HandleFence {
                registration,
                session,
            })
    }

    /// A services list naming one actor-authentication service, `id`.
    fn services(id: &str) -> Vec<zpr::vsapi_types::ServiceDescriptor> {
        vec![zpr::vsapi_types::ServiceDescriptor {
            stype: zpr::vsapi_types::ServiceT::ActorAuthentication,
            service_id: id.to_string(),
            service_uri: String::new(),
            zpr_addr: std::net::Ipv6Addr::UNSPECIFIED.into(),
            oidc: None,
        }]
    }

    /// Send `setServices([id])` on `handle`, and return the node's answer.
    fn set_services(
        asm: &Arc<Assembly>,
        fence: &mut VssFence,
        handle: HandleFence,
        id: &str,
    ) -> Result<(), ApiResponseError> {
        let (resp_tx, mut resp_rx) = tokio::sync::oneshot::channel();
        handle_message(
            asm,
            fence,
            VSSMessage::Call(handle, VSSCall::SetServices(services(id), resp_tx)),
        );
        resp_rx.try_recv().expect("a call is answered at once")
    }

    /// End the VS-API session, as the node's VS-API worker does before a
    /// new one: through the handler, which answers once it is done.
    fn end_session(asm: &Arc<Assembly>, fence: &mut VssFence) {
        let (reply_tx, mut reply_rx) = tokio::sync::oneshot::channel();
        handle_message(asm, fence, VSSMessage::EndSession(reply_tx));
        reply_rx.try_recv().expect("the end is answered at once");
    }

    /// The service ids of the services list the node holds.
    fn held_services(asm: &Assembly) -> Vec<String> {
        asm.vs_auth_services
            .read()
            .unwrap()
            .services
            .iter()
            .map(|s| s.service_id.clone())
            .collect()
    }

    /// A refused call's answer: an `outOfSync` error.
    fn assert_refused(res: Result<(), ApiResponseError>) {
        assert_eq!(
            res.expect_err("the call is refused").code,
            ErrorCode::OutOfSync
        );
    }

    /// Once a worker connected under registration R2, a `setServices` still
    /// in flight from the worker of R1, which R2 replaced, is refused and
    /// changes nothing: the node keeps R2's list.
    #[test]
    fn test_a_replaced_registrations_set_services_is_refused() {
        let asm = Arc::new(create_assembly(TestAssemblyBuilder::new()));
        let mut fence = VssFence::default();
        end_session(&asm, &mut fence);
        let r1 = connect(&asm, &mut fence, 10).unwrap();
        let r2 = connect(&asm, &mut fence, 20).unwrap();
        set_services(&asm, &mut fence, r2, "r2").unwrap();

        assert_refused(set_services(&asm, &mut fence, r1, "r1"));
        assert_eq!(held_services(&asm), ["r2"]);
    }

    /// Once a worker connected under R2, a `pushVisaOp` from R1's worker is
    /// refused: none processed, the visa not installed.
    #[test]
    fn test_a_replaced_registrations_push_visa_op_is_refused() {
        use crate::visa_table::tests::{never_expires, new_vsapi_visa_tcp_default};
        let mut builder = node_builder("10.1.1.1".parse().unwrap());
        builder.visa_table = Some(visa_table::VisaTable::new());
        let asm = Arc::new(create_assembly(builder));
        let mut fence = VssFence::default();
        end_session(&asm, &mut fence);
        let r1 = connect(&asm, &mut fence, 10).unwrap();
        connect(&asm, &mut fence, 20).unwrap();

        let (resp_tx, mut resp_rx) = tokio::sync::oneshot::channel();
        let grant = VisaOp::Grant(new_vsapi_visa_tcp_default(8201, never_expires()));
        handle_message(
            &asm,
            &mut fence,
            VSSMessage::Call(r1, VSSCall::PushVisaOp(vec![grant], resp_tx)),
        );
        match resp_rx.try_recv().expect("a call is answered at once") {
            ListProcessingResponse::Failed { processed: 0, e } => {
                assert_eq!(e, ErrorCode::OutOfSync)
            }
            other => panic!("the push is refused, got {other:?}"),
        }
        assert!(!asm.visa_table.read().unwrap().contains(8201));
    }

    /// A connect below the highest registration connected in this session
    /// is refused; one at the highest is accepted.
    #[test]
    fn test_a_connect_below_the_highest_registration_is_refused() {
        let asm = Arc::new(create_assembly(TestAssemblyBuilder::new()));
        let mut fence = VssFence::default();
        end_session(&asm, &mut fence);
        connect(&asm, &mut fence, 20).unwrap();

        let refused = connect(&asm, &mut fence, 10).expect_err("the connect is refused");
        assert_eq!(refused.code, ErrorCode::OutOfSync);
        connect(&asm, &mut fence, 20).expect("a connect at the highest is accepted");
    }

    /// A new VS-API session judges registrations afresh: a connect under a
    /// registration below the last session's highest is accepted, as after
    /// a visa service whose store was wiped.
    #[test]
    fn test_after_a_session_end_a_lower_registration_connects() {
        let asm = Arc::new(create_assembly(TestAssemblyBuilder::new()));
        let mut fence = VssFence::default();
        end_session(&asm, &mut fence);
        connect(&asm, &mut fence, 20).unwrap();

        end_session(&asm, &mut fence);
        let handle =
            connect(&asm, &mut fence, 5).expect("a lower registration connects in a new session");
        set_services(&asm, &mut fence, handle, "new").unwrap();
        assert_eq!(held_services(&asm), ["new"]);
    }

    /// A new VS-API session ends every handle connected before it: a call
    /// on one is refused, even though its registration is above the new
    /// session's (reset) highest.
    #[test]
    fn test_after_a_session_end_an_older_handle_is_refused() {
        let asm = Arc::new(create_assembly(TestAssemblyBuilder::new()));
        let mut fence = VssFence::default();
        end_session(&asm, &mut fence);
        let old = connect(&asm, &mut fence, 20).unwrap();
        set_services(&asm, &mut fence, old, "old").unwrap();

        end_session(&asm, &mut fence);
        assert_refused(set_services(&asm, &mut fence, old, "stale"));
        assert_eq!(held_services(&asm), ["old"]);
    }

    /// A second session end in a row is harmless: after two, a connect
    /// under a registration below the last session's highest is accepted,
    /// and a call on its handle is admitted.
    #[test]
    fn test_a_double_session_end_is_harmless() {
        let asm = Arc::new(create_assembly(TestAssemblyBuilder::new()));
        let mut fence = VssFence::default();
        end_session(&asm, &mut fence);
        connect(&asm, &mut fence, 20).unwrap();

        end_session(&asm, &mut fence);
        end_session(&asm, &mut fence);
        let handle = connect(&asm, &mut fence, 5).expect("the connect is accepted");
        set_services(&asm, &mut fence, handle, "new").expect("the call is admitted");
        assert_eq!(held_services(&asm), ["new"]);
    }

    /// The session boundary is in the queue order: a connect queued before
    /// the session end is judged in the old session, even when the
    /// handler reads it after the end. So an old worker's connect under a
    /// high registration, read late, does not lock out the new session's
    /// worker under a low one (a visa service whose store was wiped).
    #[test]
    fn test_a_connect_queued_before_the_session_end_is_judged_in_the_old_session() {
        let asm = Arc::new(create_assembly(TestAssemblyBuilder::new()));
        let mut fence = VssFence::default();
        let (tx, mut rx) = mpsc::channel(8);
        let (old_tx, mut old_rx) = tokio::sync::oneshot::channel();
        tx.try_send(VSSMessage::Connect(1000, old_tx)).unwrap();
        let (end_tx, _end_rx) = tokio::sync::oneshot::channel();
        tx.try_send(VSSMessage::EndSession(end_tx)).unwrap();
        let (new_tx, mut new_rx) = tokio::sync::oneshot::channel();
        tx.try_send(VSSMessage::Connect(5, new_tx)).unwrap();
        while let Ok(msg) = rx.try_recv() {
            handle_message(&asm, &mut fence, msg);
        }

        let old = HandleFence {
            registration: 1000,
            session: old_rx.try_recv().unwrap().expect("accepted in its session"),
        };
        let new = HandleFence {
            registration: 5,
            session: new_rx
                .try_recv()
                .unwrap()
                .expect("the new session's connect is accepted"),
        };
        set_services(&asm, &mut fence, new, "new").unwrap();
        assert_refused(set_services(&asm, &mut fence, old, "old"));
        assert_eq!(held_services(&asm), ["new"]);
    }

    /// Send `setTopology(links)` at `version` on `handle`, and return the
    /// node's answer.
    fn set_topology(
        asm: &Arc<Assembly>,
        fence: &mut VssFence,
        handle: HandleFence,
        links: Vec<Link>,
        version: u64,
    ) -> Result<(), ApiResponseError> {
        let (resp_tx, mut resp_rx) = tokio::sync::oneshot::channel();
        handle_message(
            asm,
            fence,
            VSSMessage::Call(handle, VSSCall::SetTopology(links, version, resp_tx)),
        );
        resp_rx.try_recv().expect("a call is answered at once")
    }

    /// Topology versions are reset at the session boundary in the queue
    /// order: an old session's `setTopology` read before the session end
    /// does not raise the version the new session is judged against. So
    /// after a visa service whose store was wiped, the new session's first
    /// topology is applied, whatever its version.
    #[tokio::test(start_paused = true)]
    async fn test_an_old_sessions_topology_does_not_outrank_the_new_sessions() {
        use crate::zode_links::tests::{driven_zode, peer};
        LocalSet::new()
            .run_until(async {
                let (asm, _egress) = driven_zode("fd5a::10", "a", None);
                let mut fence = VssFence::default();
                end_session(&asm, &mut fence);
                let old = connect(&asm, &mut fence, 20).unwrap();
                set_topology(&asm, &mut fence, old, vec![], 50).unwrap();

                end_session(&asm, &mut fence);
                let new = connect(&asm, &mut fence, 1).unwrap();
                let links = vec![peer("b", "fd5a::20", 7170)];
                set_topology(&asm, &mut fence, new, links.clone(), 3).unwrap();
                assert_eq!(
                    *asm.topology.read().unwrap(),
                    links,
                    "the new session's topology 3 is applied"
                );
            })
            .await
    }

    /// An `AAA_PREFIX` configuration parameter.
    fn aaa_prefix(value: &str) -> Param {
        Param {
            name: pname::AAA_PREFIX.to_string(),
            value: ParamValue::StrParam(value.to_string()),
        }
    }

    /// AAA kept unused in v1 (docs/ZODE_LINKS.md,
    /// Design decisions, "AAA kept, unused"): the visa service still pushes
    /// `Configure([AAA_PREFIX])`, and the Zode fills its AAA pool from it. A prefix that does not parse, or is longer than /88, is
    /// refused and leaves the pool as it was; so is a second AAA_PREFIX.
    #[test]
    fn test_configure_aaa_prefix_fills_the_pool_and_refuses_a_bad_one() {
        let asm = Arc::new(create_assembly(TestAssemblyBuilder::new()));
        assert!(asm.address_pool.lock().unwrap().is_none());

        let good = "fd5a:5052:0:aaa::/64";
        process_configuration(&asm, vec![aaa_prefix(good)]).unwrap();
        let prefix = |asm: &Assembly| {
            asm.address_pool
                .lock()
                .unwrap()
                .as_ref()
                .map(|pool| pool.get_prefix())
        };
        assert_eq!(prefix(&asm).as_deref(), Some(good));

        for bad in [
            vec![aaa_prefix("not a prefix")],
            vec![aaa_prefix("fd5a:5052:0:aaa::/96")],
            vec![aaa_prefix(good), aaa_prefix(good)],
        ] {
            let err = process_configuration(&asm, bad).unwrap_err();
            assert_eq!(err.code, ErrorCode::ParamError);
            assert_eq!(prefix(&asm).as_deref(), Some(good), "the pool is unchanged");
        }
    }

    /// With `forwarding` off, a pushed forward-only visa is refused and
    /// dropped, but the op is still acked so the visa service's push queue
    /// keeps flowing; the next op in the batch is processed
    /// (zl-zipline#219, operator decision, 2026-11-11).
    #[test]
    fn test_pushed_forward_only_visa_is_dropped_and_acked_when_forwarding_off() {
        use crate::visa_table::tests::{
            never_expires, new_vsapi_visa_forward_only, new_vsapi_visa_tcp_default,
        };
        let mut builder = node_builder("10.1.1.1".parse().unwrap());
        builder.visa_table = Some(visa_table::VisaTable::new());
        let asm = Arc::new(create_assembly(builder));
        assert!(!asm.config.get().forwarding);

        let next_hop: IpAddr = "fd5a:5052:8::99".parse().unwrap();
        let fwd_only = VisaOp::Grant(new_vsapi_visa_forward_only(8001, never_expires(), next_hop));
        let full = VisaOp::Grant(new_vsapi_visa_tcp_default(8002, never_expires()));

        assert!(
            process_visaop(&asm, fwd_only).is_ok(),
            "a refused push is acked"
        );
        assert!(process_visaop(&asm, full).is_ok());

        let table = asm.visa_table.read().unwrap();
        assert!(!table.contains(8001), "the refused visa is not stored");
        assert!(table.contains(8002), "later ops are still processed");
    }

    /// A visa ID always names the same visa (operator decision, 2026-11-13; ZODE_LINKS.md
    /// "visas are immutable"). A pushed grant for an ID this Zode already
    /// holds is acked and dropped: the stored visa, its bindings and the
    /// timeout queue stay exactly as they were, and the two visas' contents
    /// are never compared.
    #[test]
    fn test_pushed_grant_for_a_held_visa_id_is_acked_and_dropped() {
        use crate::visa_table::StreamBinding;
        use crate::visa_table::tests::{never_expires, new_vsapi_visa_tcp_default};
        use zpr::packet_info::ForwardingEntry;
        let mut builder = node_builder("10.1.1.1".parse().unwrap());
        builder.visa_table = Some(visa_table::VisaTable::new());
        let asm = Arc::new(create_assembly(builder));

        let original = new_vsapi_visa_tcp_default(8101, never_expires());
        process_visaop(&asm, VisaOp::Grant(original.clone())).unwrap();
        let binding = StreamBinding {
            ingress: ForwardingEntry(1, 5),
            egress: ForwardingEntry(2, 6),
        };
        asm.visa_table
            .write()
            .unwrap()
            .bind(8101, binding.clone(), SystemTime::now())
            .unwrap();

        // Same ID, different contents: another configuration, a next hop,
        // and an expiry already past. (A full visa: a forward-only one
        // would be refused earlier, with forwarding off on this node.)
        let mut other = new_vsapi_visa_tcp_default(8101, crate::visa_table::tests::ALREADY_EXPIRED);
        other.fwd_pep = Some(zpr::vsapi_types::FwdPep {
            next_hop: "fd5a:5052:8::99".parse().unwrap(),
            style: zpr::vsapi_types::FwdPepStyle::OneWay,
        });
        other.config = original.config + 1;
        assert!(
            process_visaop(&asm, VisaOp::Grant(other)).is_ok(),
            "the duplicate push is acked"
        );

        let table = asm.visa_table.read().unwrap();
        assert_eq!(table.get(8101).unwrap().visa(), &original);
        assert_eq!(table.bindings(8101), &[binding]);
        assert_eq!(table.timeout_queue.len(), 1, "no second timeout entry");
    }

    /// A node-mode assembly whose own (configured) ZPR address is `own`:
    /// a node's local addresses are its configured `zpr_addr`.
    /// zl-zipline#220: a topology update that drops a peer's CN closes its
    /// live Zode link; links to peers still in the topology stay up. Both
    /// peers dialed this Zode, which sits above them (fd5a:5052::10).
    #[tokio::test]
    async fn test_topology_update_closes_zode_link_whose_cn_left() {
        use crate::link_state::ZodeEnd;
        use crate::peer_table::test::{insert_zode_peer_with_verified_cn, topology_link};
        LocalSet::new()
            .run_until(async {
                let asm = Arc::new(create_assembly(node_builder(
                    "fd5a:5052::10".parse().unwrap(),
                )));
                process_topology(
                    &asm,
                    vec![topology_link("a.zpr"), topology_link("b.zpr")],
                    1,
                )
                .unwrap();
                let answered = |cn| {
                    let id = insert_zode_peer_with_verified_cn(&asm, cn, LinkState::Active);
                    let peer = asm.peer_table.get(id).unwrap();
                    peer.link_state_machine
                        .set_zode_end(ZodeEnd::Answerer)
                        .unwrap();
                    id
                };
                let a = answered("a.zpr");
                let b = answered("b.zpr");

                process_topology(&asm, vec![topology_link("a.zpr")], 2).unwrap();

                let state = |id| {
                    asm.peer_table
                        .get(id)
                        .unwrap()
                        .link_state_machine
                        .get_state()
                };
                assert_eq!(state(a), LinkState::Active);
                assert_eq!(state(b), LinkState::Closing);
            })
            .await
    }

    fn node_builder(own: IpAddr) -> TestAssemblyBuilder {
        TestAssemblyBuilder {
            config: Some(rcu::RcuBox::new(crate::config::Config {
                zpr_addr: vec![own],
                ..Default::default()
            })),
            ..TestAssemblyBuilder::new()
        }
    }

    /// A Zode assembly whose own address `own` is held by its `Internal`
    /// local-actor peer, as `main.rs` sets it up, plus one Active Zode link
    /// that owns no address. Returns the Zode link's id.
    fn zode_with_internal_pair(own: IpAddr) -> (Arc<Assembly>, LinkId) {
        use crate::peer_table::test::insert_zode_peer_with_verified_cn;
        use zpr::packet_info::LOCAL_ACTOR_LINK_ID;
        let asm = Arc::new(create_assembly(node_builder(own)));
        let (local_actor, _dock) = asm
            .peer_table
            .insert_internal_peer_pair(|_, _| std::future::pending::<()>());
        assert_eq!(local_actor.get(), LOCAL_ACTOR_LINK_ID);
        asm.peer_table
            .get(LOCAL_ACTOR_LINK_ID)
            .unwrap()
            .actor_auth
            .add_internal_address(IpAddress::new_from_std(&own));
        let zode = insert_zode_peer_with_verified_cn(&asm, "b.zpr", LinkState::Active);
        (asm, zode)
    }

    /// The link state of `link_id`.
    fn link_state_of(asm: &Assembly, link_id: LinkId) -> LinkState {
        asm.peer_table
            .get(link_id)
            .unwrap()
            .link_state_machine
            .get_state()
    }

    /// K1 (zipline#45 C5, #121): a `revokeAuthentication` or
    /// `requestAuthentication` for an address that no link owns changes
    /// nothing. A revocation counts it as processed (a no-op ack); a
    /// request does not count it.
    #[tokio::test]
    async fn test_revoke_and_request_for_unowned_address_are_noops() {
        LocalSet::new()
            .run_until(async {
                let own: IpAddr = "fd5a:5052:1::1".parse().unwrap();
                let unknown: IpAddr = "fd5a:5052:1::99".parse().unwrap();
                let (asm, zode) = zode_with_internal_pair(own);

                assert_eq!(process_revoke_auth(&asm, &[unknown]), 1);
                let outcome = process_request_authentication(&asm, &[unknown]);
                assert_eq!(outcome.processed, 0, "an unknown address is not counted");
                assert!(!outcome.start_self_reauth);
                assert!(
                    !asm.self_reauth_in_flight
                        .load(std::sync::atomic::Ordering::SeqCst)
                );
                assert_eq!(link_state_of(&asm, zode), LinkState::Active);
            })
            .await
    }

    /// The Zode's own address is held by its `Internal` local-actor peer.
    /// A `requestAuthentication` for it goes down the self re-auth path
    /// (K2) and is counted; a `revokeAuthentication` for it is acked. Neither
    /// terminates the `Internal` link nor touches the Zode link.
    #[tokio::test]
    async fn test_revoke_and_request_for_own_address_keep_internal_link() {
        use zpr::packet_info::LOCAL_ACTOR_LINK_ID;
        LocalSet::new()
            .run_until(async {
                let own: IpAddr = "fd5a:5052:1::1".parse().unwrap();
                let (asm, zode) = zode_with_internal_pair(own);
                let internal_before = link_state_of(&asm, LOCAL_ACTOR_LINK_ID);

                let outcome = process_request_authentication(&asm, &[own]);
                assert_eq!(outcome.processed, 1);
                assert!(outcome.start_self_reauth, "own address starts K2");

                assert_eq!(process_revoke_auth(&asm, &[own]), 1);

                assert_eq!(link_state_of(&asm, LOCAL_ACTOR_LINK_ID), internal_before);
                assert!(
                    asm.peer_table
                        .get(LOCAL_ACTOR_LINK_ID)
                        .unwrap()
                        .actor_auth
                        .owns_address(&IpAddress::new_from_std(&own)),
                    "the Internal peer keeps the Zode's own address"
                );
                assert_eq!(link_state_of(&asm, zode), LinkState::Active);
            })
            .await
    }

    /// zipline#121 K1: the node's own address in a `requestAuthentication`
    /// starts exactly one self re-auth and counts in the ack; an unknown
    /// address is skipped and NOT counted.
    #[tokio::test]
    async fn test_request_auth_own_address_starts_self_reauth_unknown_not_counted() {
        LocalSet::new()
            .run_until(async {
                let own: IpAddr = "10.1.1.1".parse().unwrap();
                let unknown: IpAddr = "10.0.0.99".parse().unwrap();
                let asm = Arc::new(create_assembly(node_builder(own)));

                let outcome = process_request_authentication(&asm, &[own, unknown]);
                assert_eq!(
                    outcome.processed, 1,
                    "own address counted, unknown skipped (K1)"
                );
                assert!(
                    outcome.start_self_reauth,
                    "own address must start a self re-auth"
                );
                assert!(
                    asm.self_reauth_in_flight
                        .load(std::sync::atomic::Ordering::SeqCst),
                    "the in-flight flag must be claimed for the started re-auth"
                );
            })
            .await
    }

    /// zipline#121 K1/K2: a second `requestAuthentication` naming the node's
    /// own address while a self re-auth is already in flight is coalesced —
    /// still counted in the ack (re-auth for it IS underway) but no second
    /// attempt is started. Once the attempt resolves (flag cleared), the
    /// next request starts a fresh one.
    #[tokio::test]
    async fn test_request_auth_second_own_address_in_flight_is_coalesced() {
        LocalSet::new()
            .run_until(async {
                let own: IpAddr = "10.1.1.1".parse().unwrap();
                let asm = Arc::new(create_assembly(node_builder(own)));

                let first = process_request_authentication(&asm, &[own]);
                assert!(first.start_self_reauth, "first request starts the re-auth");
                assert_eq!(first.processed, 1);

                // The attempt is still in flight (flag set): coalesce.
                let second = process_request_authentication(&asm, &[own]);
                assert!(
                    !second.start_self_reauth,
                    "second request while in flight must be coalesced, not started"
                );
                assert_eq!(
                    second.processed, 1,
                    "a coalesced own-address is still counted: its re-auth is underway"
                );

                // The attempt resolves; the next request starts a new one.
                asm.self_reauth_in_flight
                    .store(false, std::sync::atomic::Ordering::SeqCst);
                let third = process_request_authentication(&asm, &[own]);
                assert!(
                    third.start_self_reauth,
                    "after the attempt resolves a new request must start again"
                );
            })
            .await
    }
}
