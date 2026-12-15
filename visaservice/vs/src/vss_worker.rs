//! Each node's VSS service is managed by a worker here on the VS side.

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;
use tokio::time::MissedTickBehavior;
use tokio_rustls::TlsConnector;
use tokio_util::compat::*;
use tracing::{debug, error, info, trace, warn};

use libeval::policy::Policy;
use zpr::vsapi::v1;
use zpr::vsapi_types::{
    ApiResponseError, Link, LinkRole, Param, ServiceDescriptor, SockAddr, Visa, VisaOp, pname,
};
use zpr::write_to::WriteTo;

use crate::assembly::Assembly;
use crate::config;
use crate::counters::CounterType;
use crate::error::{ServiceError, VssSyncError};
use crate::logging::targets::VSS;
use crate::net_mgr;
use crate::policy_mgr::{PolicySnapshot, ResolvedPeer};
use crate::vss::VssCmd;

/// Default timeout for a single Cap'n Proto RPC call.
const DEFAULT_RPC_TIMEOUT: Duration = Duration::from_secs(10);

/// Minimum (and initial) timeout for a ping RPC call.
const PING_MIN_TIMEOUT: Duration = Duration::from_secs(1);

#[derive(Debug, Default)]
struct VssState {
    last_configure: Option<Instant>,
    services_state: AgedState,
    topology_state: AgedState,
    /// Where this worker's first topology sync stands ([send_topology]). Tracked on its
    /// own: `topology_state` goes back to "needs sync" after every `SetTopology` command.
    first_sync: FirstSync,
}

/// The progress of a VSS worker's first topology sync, a pair change (R13a; see
/// [send_topology]).
#[derive(Debug, Default)]
enum FirstSync {
    /// Not attempted yet: the node's failed pairs are still to be cleared.
    #[default]
    Due,
    /// Cleared, but no topology has reached the node yet. Holds the other ends of the
    /// cleared pairs, owed a re-proposal once a send succeeds.
    Pending(Vec<IpAddr>),
    /// Delivered, and the node's links re-proposed to its peers.
    Done,
}

impl VssState {
    fn needs_configure(&self) -> bool {
        self.last_configure.is_none()
    }

    /// Indicates that the initial configuration call was performed.
    fn mark_configured(&mut self) {
        self.last_configure = Some(Instant::now());
    }

    fn needs_set_services(&self) -> bool {
        self.services_state.needs_sync()
    }

    fn mark_services_updated(&mut self) {
        self.services_state.last_update = Instant::now();
    }

    /// Indicates we have sent the services list across.
    fn mark_services_synced(&mut self) {
        self.services_state.mark_synced();
    }

    fn needs_set_topology(&self) -> bool {
        self.topology_state.needs_sync()
    }

    /// If topology effecting this node has been updated, indicate that here.
    /// Marking it updated makes housekeeping re-send topology if the inline
    /// set-topology RPC fails, so the node never sticks with stale topology.
    fn mark_topology_updated(&mut self) {
        self.topology_state.last_update = Instant::now();
    }

    /// Indicates we have sent the topology information across.
    fn mark_topology_synced(&mut self) {
        self.topology_state.mark_synced();
    }

    /// The topology last sent may be out of date: housekeeping sends it again.
    fn mark_topology_stale(&mut self) {
        self.topology_state.last_sync = None;
    }
}

#[derive(Debug)]
struct AgedState {
    last_update: Instant,
    last_sync: Option<Instant>,
}

impl AgedState {
    fn needs_sync(&self) -> bool {
        self.last_sync.is_none() || self.last_sync.as_ref().unwrap() < &self.last_update
    }

    fn mark_synced(&mut self) {
        self.last_sync = Some(Instant::now());
    }
}

impl Default for AgedState {
    fn default() -> Self {
        Self {
            last_update: Instant::now(),
            last_sync: None,
        }
    }
}

/// Run-loop for a thread that manages a VSS connection to a node.
///
/// `node_addr` is the nodes ZPR address and the socket that its VSS is listening on.
pub async fn vss_worker_loop(
    asm: Arc<Assembly>,
    node_addr: SocketAddr,
    mut cmd_rx: mpsc::Receiver<VssCmd>,
) {
    // Open connect to VSS.
    info!(target: VSS, "connecting to VSS at {}", node_addr);

    let vss_handle = match open_vss(&asm, node_addr).await {
        Ok(h) => h,
        Err(e) => {
            error!(target: VSS, "failed to connect to VSS at {}: {}", node_addr, e);
            asm.counters.incr(CounterType::VssErrors);
            return;
        }
    };

    info!(target: VSS, "now connected to VSS at {}", node_addr);
    let mut state = VssState::default();
    do_housekeeping(&mut state, &asm, &node_addr, &vss_handle).await;

    let ping_timeout = tokio::time::sleep(config::VSS_PING_INTERVAL);
    tokio::pin!(ping_timeout);
    let mut ping_failures = 0;

    let mut heartbeat = tokio::time::interval(config::VSS_HEARTBEAT_INTERVAL);
    heartbeat.set_missed_tick_behavior(MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            cmd_opt = cmd_rx.recv() => {
                match cmd_opt {
                    Some(cmd) => match cmd {
                        VssCmd::Stop() => {
                            info!(target: VSS, "stop called on VSS worker for {}", node_addr);
                            break;
                        }
                        VssCmd::PushVisas(visas, resp_tx) => {
                            if let Err(e) = resp_tx.send(push_queued_visas(&asm, &node_addr.ip(), &vss_handle, visas).await) {
                                error!(target: VSS, "failed to send response for push-visas command: {:?}", e);
                                asm.counters.incr(CounterType::VssErrors);
                            }
                        }
                        VssCmd::RevokeVisasById(visa_ids, resp_tx) => {
                            if let Err(e) = resp_tx.send(vss_do_revoke_visas(&vss_handle, &visa_ids).await) {
                                error!(target: VSS, "failed to send response for revoke-visas command: {:?}", e);
                                asm.counters.incr(CounterType::VssErrors);
                            }
                        }
                        VssCmd::RevokeAuthsByZprAddr(zpr_addrs, resp_tx) => {
                            if let Err(e) = resp_tx.send(vss_do_revoke_auths(&vss_handle, &zpr_addrs).await) {
                                error!(target: VSS, "failed to send response for revoke-auths command: {:?}", e);
                                asm.counters.incr(CounterType::VssErrors);
                            }
                        }
                        VssCmd::RequestAuthsByZprAddr(zpr_addrs, resp_tx) => {
                            if let Err(e) = resp_tx.send(vss_do_request_auths(&vss_handle, &zpr_addrs).await) {
                                error!(target: VSS, "failed to send response for request-auths command: {:?}", e);
                                asm.counters.incr(CounterType::VssErrors);
                            }
                        }
                        VssCmd::SetServices(services, resp_tx) => {
                            state.mark_services_updated();
                            if let Err(e) = resp_tx.send(vss_do_set_services(&vss_handle, services).await) {
                                error!(target: VSS, "failed to send response for set-services command: {:?}", e);
                                asm.counters.incr(CounterType::VssErrors);
                            }
                        }
                        VssCmd::Configure(params, resp_tx) => {
                            if let Err(e) = resp_tx.send(vss_do_configure(&vss_handle, params).await) {
                                error!(target: VSS, "failed to send response for configure command: {:?}", e);
                                asm.counters.incr(CounterType::VssErrors);
                            }
                        }
                        VssCmd::SetTopology(psnap, resp_tx) => {
                            state.mark_topology_updated();
                            if let Err(e) = resp_tx.send(set_topology_on_command(&mut state, &asm, &node_addr.ip(), &vss_handle, psnap).await) {
                                error!(target: VSS, "failed to send response for set-topology command: {:?}", e);
                                asm.counters.incr(CounterType::VssErrors);
                            }
                        }
                    }
                    None => {
                        // Uh oh - channel closed.
                        warn!(target: VSS, "command channel closed for VSS worker for {}", node_addr);
                        break;
                    }
                }
            }

            _ = heartbeat.tick() => {
                do_housekeeping(&mut state, &asm, &node_addr, &vss_handle).await;
            }

            () = &mut ping_timeout => {
                let ping_dur = PING_MIN_TIMEOUT + Duration::from_secs(ping_failures);
                match rpc_with_timeout("ping", ping_dur, vss_handle.ping_request().send().promise).await {
                    Ok(ping_response_rdr) => {
                        match ping_response_rdr.get().unwrap().get_res().unwrap().which().unwrap() {
                            v1::ok_or_error::Which::Ok(_) => {
                                trace!(target: VSS, "ping to VSS at {} succeeded", node_addr);
                                asm.actor_mgr.update_node_last_seen(&node_addr.ip()).await.ok(); // Ignore errors.
                                ping_failures = 0;
                            }
                            v1::ok_or_error::Which::Error(err_rdr) => {
                                let err_obj = err_rdr.unwrap();
                                error!(target: VSS, "VSS ping returns error: code={:?} msg={:?}", err_obj.get_code(), err_obj.get_message());
                                asm.counters.incr(CounterType::VssErrors);
                                // TODO: What does this even mean? We got a reply but it is a coded error message? Should we just disconnect from node?
                                ping_failures += 1;
                            }
                        }
                    }
                    Err(VssSyncError::Timeout(_)) => {
                        warn!(target: VSS, "ping to VSS at {} timed out", node_addr);
                        asm.counters.incr(CounterType::VssErrors);
                        ping_failures += 1;
                    }
                    Err(_) => {
                        warn!(target: VSS, "ping to VSS at {} failed", node_addr);
                        asm.counters.incr(CounterType::VssErrors);
                        ping_failures += 1;
                    }
                }
                if ping_failures == 0 {
                    ping_timeout.as_mut().reset(tokio::time::Instant::now() + config::VSS_PING_INTERVAL);
                } else if ping_failures < config::VSS_MAX_PING_FAILURES as u64 {
                    ping_timeout.as_mut().reset(tokio::time::Instant::now() + Duration::from_secs(1));
                } else {
                    error!(target: VSS, "too many VSS ping failures to {}, exiting VSS worker", node_addr);
                    return;
                }
            }
        }
    }
}

/// Open a TCP connection to `remote` from the local address `local`.
///
/// The visa service must originate VSS traffic from its own ZPR address
/// (`vs_addr`). On a relay Zode the TUN also carries the relay's own address,
/// and the kernel's source-address choice could pick that one instead; the
/// relay grants the visa service's visas only for `vs_addr`, so such a
/// connection would be dropped. Binding first removes the choice. A `local`
/// that is not a local address, or of a different family than `remote`, is
/// an error — never a silent fallback to a kernel-chosen source.
async fn connect_from(local: IpAddr, remote: SocketAddr) -> std::io::Result<tokio::net::TcpStream> {
    let sock = if local.is_ipv4() {
        tokio::net::TcpSocket::new_v4()?
    } else {
        tokio::net::TcpSocket::new_v6()?
    };
    sock.bind(SocketAddr::new(local, 0))?;
    sock.connect(remote).await
}

/// Open the VSS connection to the node whose VSS listens on `node_addr`: a
/// ready-to-use VSS handle client ([vss_connect]). In a test, a stub VSS that the
/// decision-test harness registered for `node_addr` answers instead
/// ([crate::vss_mgr::VssMgr::stub_vss]); the `connect` RPC still runs.
async fn open_vss(
    asm: &Assembly,
    node_addr: SocketAddr,
) -> Result<v1::v_s_s_handle::Client, VssSyncError> {
    #[cfg(test)]
    if let Some(stub) = asm.vss_mgr.stub_vss(&node_addr) {
        return vss_open_handle(stub.serve()).await;
    }
    vss_connect(asm.config.get_vs_addr(), node_addr).await
}

/// Perform TCP connect (from `local`, see [connect_from]), TLS handshake,
/// Cap'n Proto RPC bootstrap, and the initial connect RPC, returning a
/// ready-to-use VSS handle client.
async fn vss_connect(
    local: IpAddr,
    node_addr: SocketAddr,
) -> Result<v1::v_s_s_handle::Client, VssSyncError> {
    let sock = connect_from(local, node_addr)
        .await
        .map_err(|e| VssSyncError::Internal(format!("TCP connect from {local}: {e}")))?;

    let tls = tls_connect()
        .connect(node_addr.ip().into(), sock)
        .await
        .map_err(|e| VssSyncError::Internal(format!("TLS handshake: {e}")))?;

    let (reader, writer) = tokio::io::split(tls);
    let network = capnp_rpc::twoparty::VatNetwork::new(
        tokio::io::BufReader::new(reader).compat(),
        tokio::io::BufWriter::new(writer).compat_write(),
        capnp_rpc::rpc_twoparty_capnp::Side::Client,
        capnp::message::ReaderOptions::new(),
    );
    let mut rpc_system = capnp_rpc::RpcSystem::new(Box::new(network), None);
    let vss_service: v1::visa_support_service::Client =
        rpc_system.bootstrap(capnp_rpc::rpc_twoparty_capnp::Side::Server);
    tokio::task::spawn_local(rpc_system);

    vss_open_handle(vss_service).await
}

/// The initial `connect` RPC on a node's `VisaSupportService`, returning its VSS
/// handle client.
async fn vss_open_handle(
    vss_service: v1::visa_support_service::Client,
) -> Result<v1::v_s_s_handle::Client, VssSyncError> {
    let req = vss_service.connect_request();
    let handle_result_rdr =
        rpc_with_timeout("connect", DEFAULT_RPC_TIMEOUT, req.send().promise).await?;

    let handle_result_ok_or_error = handle_result_rdr.get()?.get_resp()?;
    match handle_result_ok_or_error.which().unwrap() {
        v1::result::Which::Ok(vss_handle_obj) => Ok(vss_handle_obj.unwrap()),
        v1::result::Which::Error(err_obj) => {
            let err_obj = err_obj.unwrap();
            Err(VssSyncError::Internal(format!(
                "VSS rejected connect: code={:?} msg={:?}",
                err_obj.get_code(),
                err_obj.get_message(),
            )))
        }
    }
}

/// One heartbeat of the worker for the node whose VSS listens on `vss_addr`: the initial
/// configuration sends, J9 core-visa renewal, then the pending visa and revoke queues.
async fn do_housekeeping(
    state: &mut VssState,
    asm: &Arc<Assembly>,
    vss_addr: &SocketAddr,
    vss_handle: &v1::v_s_s_handle::Client,
) {
    let node_addr = &vss_addr.ip();
    // Currently these three items are all onoly part of intiial VSS connection.
    // Once they are sent, they are not sent again.
    if state.needs_configure() {
        send_configure(state, asm, node_addr, vss_handle).await;
    }
    if state.needs_set_services() {
        send_auth_services(state, asm, node_addr, vss_handle).await;
    }
    if state.needs_set_topology() {
        send_topology(state, asm, node_addr, vss_handle).await;
    }

    // Drop any expired visas from the in-memory store before working the queues.
    if let Err(e) = asm.visa_mgr.purge_expired_visas() {
        warn!(target: VSS, "failed to purge expired visas: {e}");
    }

    // J9: renew the node's core visas before they expire. Their copies are queued
    // pending-install, so the push just below starts delivering them (ingress last).
    if let Err(e) = crate::core_visas::renew_core_visas(
        asm,
        node_addr,
        vss_addr.port(),
        std::time::SystemTime::now(),
    )
    .await
    {
        warn!(target: VSS, "core visa renewal for node {node_addr} failed, retrying next heartbeat: {e}");
    }

    send_pending_visas(asm, node_addr, vss_handle).await;
    send_pending_revokes(asm, node_addr, vss_handle).await;

    // TODO: Check for pending authentication revocations.
}

/// If there are pending visas for this node, use VSS api to send them over.
/// Update DB state if we are successful.
async fn send_pending_visas(
    asm: &Assembly,
    node_addr: &IpAddr,
    vss_handle: &v1::v_s_s_handle::Client,
) {
    // Ingress copies wait for the other hops' acks (gate g89 q4): see
    // `VisaMgr::deliverable_visas_for_node`.
    match asm.visa_mgr.deliverable_visas_for_node(node_addr).await {
        Ok(pending_visas) => {
            let mut actualized = Vec::new();
            for visa in pending_visas {
                let issuer_id = visa.issuer_id;
                match asm
                    .visa_mgr
                    .actualize_visa_for_target_node(visa, node_addr)
                    .await
                {
                    Ok(a_visa) => actualized.push(a_visa),
                    Err(e) => {
                        error!(target: VSS, "failed to actualize pending visa {issuer_id} for node {}: {}", node_addr, e);
                    }
                }
            }
            if !actualized.is_empty() {
                match vss_do_push_visas(vss_handle, &actualized).await {
                    Ok(processed) => {
                        // Update our state for the processed visas.
                        // TODO: Need to consider that housekeeping will run frequently, possibly bombarding
                        // nodes that for some reason are not accepting visas. Not sure correct solution yet.
                        for pushed in actualized.iter().take(processed) {
                            if let Err(e) = asm
                                .visa_mgr
                                .visa_installed(pushed.issuer_id, &node_addr)
                                .await
                            {
                                // TODO: Means it will be attempt to be installed next housekeeping run.
                                warn!(target: VSS,
                                    "error marking visa {} as installed for node {node_addr}: {e}", pushed.issuer_id
                                );
                            }
                        }

                        debug!(target: VSS, "successfully pushed {} pending visas to node {}", actualized.len(), node_addr);
                    }
                    Err(e) => {
                        error!(target: VSS, "failed to push {} pending visas to node {}: {}", actualized.len(), node_addr, e);
                        return;
                    }
                }
            }
        }
        Err(e) => {
            warn!(target: VSS, "failed to get pending visas for node {}: {}", node_addr, e);
        }
    }
}

/// If there are visas pending revocation for this node, send the revokes over
/// VSS and tear down the acked ones. Mirrors `send_pending_visas`.
///
/// No per-id staleness re-check is needed: a `PendingRevoke` is final, nothing
/// moves a node back out of it.
async fn send_pending_revokes(
    asm: &Assembly,
    node_addr: &IpAddr,
    vss_handle: &v1::v_s_s_handle::Client,
) {
    let ids = match asm
        .visa_mgr
        .get_pending_revoke_visa_ids_for_node(node_addr)
        .await
    {
        Ok(ids) => ids,
        Err(e) => {
            warn!(target: VSS, "failed to get pending-revoke visas for node {}: {}", node_addr, e);
            return;
        }
    };
    if ids.is_empty() {
        return; // Nothing to revoke; skip the RPC.
    }

    // When the revoke left: the grant horizon is judged by it, not by when the ack is
    // processed (zl-zipline#248, `VisaMgr::revoke_acked`).
    let sent_at = tokio::time::Instant::now();
    match vss_do_revoke_visas(vss_handle, &ids).await {
        Ok(processed) => {
            // Tear down state for the acked ids (same prefix convention as install).
            for &id in ids.iter().take(processed) {
                asm.visa_mgr.revoke_acked(*node_addr, id, sent_at).await;
            }
            debug!(target: VSS, "revoked {} of {} pending visas on node {}", processed, ids.len(), node_addr);
        }
        Err(e) => {
            error!(target: VSS, "failed to revoke {} pending visas on node {}: {}", ids.len(), node_addr, e);
        }
    }
}

async fn send_configure(
    state: &mut VssState,
    asm: &Arc<Assembly>,
    node_addr: &IpAddr,
    vss_handle: &v1::v_s_s_handle::Client,
) {
    // The AAA net is stored in the actor properties, but it is statically tied to
    // the node ZPR address so we just recompute it here.
    let aaa_net = net_mgr::aaa_network_for_node(node_addr);
    let params = vec![Param::new_str(
        pname::AAA_PREFIX.into(),
        aaa_net.to_string(),
    )];
    debug!(target: VSS, "sending configure to VSS at {node_addr}");
    match vss_do_configure(vss_handle, params).await {
        Ok(_) => {
            debug!(target: VSS, "{node_addr} configured successfully");
            state.mark_configured();
        }
        Err(e) => {
            warn!(target: VSS, "failed to configure VSS at {node_addr}: {e}");
            asm.counters.incr(CounterType::VssErrors);
        }
    }
}

async fn send_auth_services(
    state: &mut VssState,
    asm: &Arc<Assembly>,
    node_addr: &IpAddr,
    vss_handle: &v1::v_s_s_handle::Client,
) {
    match asm.actor_mgr.get_auth_services_list(asm.clone()).await {
        Ok(services) => {
            debug!(target: VSS, "sending initial auth services list to VSS at {}", node_addr);
            if let Err(e) = vss_do_set_services(&vss_handle, services).await {
                error!(target: VSS, "failed to send initial auth services list to VSS at {}: {}", node_addr, e);
                asm.counters.incr(CounterType::VssErrors);
            } else {
                debug!(target: VSS, "initial auth services list sent to VSS at {}", node_addr);
                state.mark_services_synced();
            }
        }
        Err(e) => {
            warn!(target: VSS, "failed to get auth services list for VSS at {}: {}", node_addr, e);
        }
    }
}

/// Send `node_addr` its topology from housekeeping, and handle the worker's first sync.
///
/// The first topology sync a VSS worker delivers to its node is a pair change (R13a,
/// ZODE_LINKS.md rule 13a; zl-zipline#287, pd plan p89). Its first attempt clears the
/// node's failed pairs, so the topology it sends already holds those links. A failed
/// attempt is retried at the next heartbeat without clearing again. Once a send
/// succeeds, here or for a `SetTopology` command, [complete_first_sync] clears the
/// node's failed pairs once more (a peer whose dial window ended while the node could
/// not yet accept it may have reported `failed` meanwhile) and re-proposes the node's
/// links to its peers (`vsapi_worker::repropose_links_to_peers`). This covers two windows the session
/// start cannot:
/// - a joiner known only by its observation is named to its peers at its session
///   start, before its own topology arrives over VSS. An owner whose rule-6 window
///   ends first reports the pair `failed`; the joiner's first sync clears it and the
///   owner tries once more;
/// - a direct link that goes `down` while one end has no live worker is not proposed
///   again (`repropose_link_after_down` skips it); that end's next worker's first sync
///   tells its peers.
///
/// The bound: a failed pair gets one more try per VSS worker start (two clears, and one
/// re-proposal, per worker, however often the first send fails). A link's outcome
/// never starts a worker (workers start only on `registerVss` and on a VS-API `ping`
/// that finds none), so link outcomes and retries cannot loop.
///
/// Known races, accepted (operator, 2026-12-03; tracked in org-zpr/zl-zipline#323).
/// Each can leave a direct link on the relay until the next pair change, never a wrong
/// link:
/// - re-proposal before the corrected topology: when the clear after the send finds a
///   pair, the peers are re-proposed at once, while the node gets its corrected
///   topology only at the next heartbeat; an owner whose rule-6 window ends first is
///   refused and may report `failed` again;
/// - a late `failed` from a dial before the sync: an owner's report from its earlier
///   window can land after [complete_first_sync] clears the pair, so the re-proposal
///   leaves the link out;
/// - a superseded worker: a worker replaced by `VssMgr::restart_vss_worker` can still
///   clear its node's failed pairs, for its replacement, before it reads its `Stop`.
async fn send_topology(
    state: &mut VssState,
    asm: &Arc<Assembly>,
    node_addr: &IpAddr,
    vss_handle: &v1::v_s_s_handle::Client,
) {
    if let FirstSync::Due = state.first_sync {
        state.first_sync = FirstSync::Pending(clear_failed_pairs(asm, node_addr).await);
    }
    let psnap = asm.policy_mgr.get_current_snapshot();
    debug!(target: VSS, "sending initial topology to VSS at {}", node_addr);
    if let Err(e) = vss_do_set_topology(vss_handle, asm.clone(), node_addr, psnap).await {
        error!(target: VSS, "failed to send initial topology to VSS at {}: {}", node_addr, e);
        asm.counters.incr(CounterType::VssErrors);
        return;
    }
    debug!(target: VSS, "initial topology sent to VSS at {}", node_addr);
    state.mark_topology_synced();
    complete_first_sync(state, asm, node_addr).await;
}

/// A `SetTopology` command: send `node_addr` the topology of `psnap` at once. A send
/// that succeeds while the first sync is pending completes it ([complete_first_sync]),
/// as a housekeeping send would.
async fn set_topology_on_command(
    state: &mut VssState,
    asm: &Arc<Assembly>,
    node_addr: &IpAddr,
    vss_handle: &v1::v_s_s_handle::Client,
    psnap: PolicySnapshot,
) -> Result<(), VssSyncError> {
    vss_do_set_topology(vss_handle, asm.clone(), node_addr, psnap).await?;
    complete_first_sync(state, asm, node_addr).await;
    Ok(())
}

/// Called after a topology reached `node_addr`. If the first sync is pending, clear the
/// node's failed pairs once more, re-propose its links to its peers, and mark the first
/// sync done. A pair that clear found was marked while the delivered topology was
/// built, so that topology lacks its link: housekeeping sends the node its topology
/// again at the next heartbeat.
async fn complete_first_sync(state: &mut VssState, asm: &Arc<Assembly>, node_addr: &IpAddr) {
    let FirstSync::Pending(mut cleared) = std::mem::replace(&mut state.first_sync, FirstSync::Done)
    else {
        return;
    };
    let cleared_again = clear_failed_pairs(asm, node_addr).await;
    if !cleared_again.is_empty() {
        state.mark_topology_stale();
    }
    cleared.extend(cleared_again);
    crate::vsapi_worker::repropose_links_to_peers(asm, node_addr, cleared);
}

/// Clear `node_addr`'s failed pairs (R13a) under the topology guard, and drop it before
/// returning, so the caller's next RPC runs without it: no guard holder awaits a node RPC
/// (TopoOps rules), so taking it from a worker cannot deadlock. Returns the other ends of
/// the cleared pairs.
async fn clear_failed_pairs(asm: &Assembly, node_addr: &IpAddr) -> Vec<IpAddr> {
    let ops = asm.topo_mgr.ops().await;
    asm.topo_mgr.clear_failed_pairs_for(&ops, node_addr)
}

#[derive(Debug)]
struct NoVerification;

// Implement the dangerous trait ServerCertVerifier NoVerification which will
// just always approve the connection
impl ServerCertVerifier for NoVerification {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::RSA_PKCS1_SHA1,
            SignatureScheme::ECDSA_SHA1_Legacy,
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::RSA_PKCS1_SHA512,
            SignatureScheme::ECDSA_NISTP521_SHA512,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::ED25519,
            SignatureScheme::ED448,
            SignatureScheme::ML_DSA_44,
            SignatureScheme::ML_DSA_65,
            SignatureScheme::ML_DSA_87,
        ]
    }
}

// Create a dangerous connector - the verifier will always approve
// TODO decide if we want to use an actual certificate
pub(crate) fn tls_connect() -> TlsConnector {
    let cfg = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoVerification))
        .with_no_client_auth();

    TlsConnector::from(Arc::new(cfg))
}

/// Wrap a Cap'n Proto RPC future with a timeout, mapping errors.
async fn rpc_with_timeout<F, T>(
    name: &'static str,
    duration: Duration,
    fut: F,
) -> Result<T, VssSyncError>
where
    F: Future<Output = Result<T, capnp::Error>>,
{
    match tokio::time::timeout(duration, fut).await {
        Ok(Ok(result)) => Ok(result),
        Ok(Err(capnp_err)) => Err(capnp_err.into()),
        Err(_elapsed) => Err(VssSyncError::Timeout(name.to_string())),
    }
}

/// Map a Cap'n Proto ok-or-error reader to a `Result`, converting API errors.
fn check_ok_or_error(r: v1::ok_or_error::Reader<'_>) -> Result<(), VssSyncError> {
    match r.which().unwrap() {
        v1::ok_or_error::Which::Ok(_) => Ok(()),
        v1::ok_or_error::Which::Error(err_rdr) => {
            let api_err = ApiResponseError::try_from(err_rdr.unwrap())?;
            Err(VssSyncError::from(api_err))
        }
    }
}

/// Send a batch of visa ops (grants and/or revokes) via the VSS `push_visa_op`
/// call. Returns the number of ops positively ack'd by the node. Treats zero
/// ops processed as an error. `label` names the RPC in a timeout error and in
/// the partial-success log (`"push-visas"` or `"revoke-visas"`), so a failed
/// revoke does not read as a failed push.
async fn vss_do_visa_ops(
    vss_handle: &v1::v_s_s_handle::Client,
    ops: &[VisaOp],
    label: &'static str,
) -> Result<usize, VssSyncError> {
    let mut req = vss_handle.push_visa_op_request();
    let req_builder = req.get();
    let mut ops_list_builder = req_builder.init_ops(ops.len() as u32);

    // Each VisaOp writes itself as either a Grant or a RevokeVisaId.
    for (i, op) in ops.iter().enumerate() {
        let mut op_builder = ops_list_builder.reborrow().get(i as u32);
        op.write_to(&mut op_builder);
    }

    let push_response_rdr =
        rpc_with_timeout(label, DEFAULT_RPC_TIMEOUT, req.send().promise).await?;

    // Response is an Ack struct (TODO: Add this to the vsapi types in the `zpr` crate, common/)
    let ack_response = push_response_rdr.get()?.get_ack()?;
    if ack_response.get_ok() {
        // At least one op was processed. In this case we return the number processed and
        // log the error (if any).
        let processed = ack_response.get_processed() as usize;
        if processed < ops.len() {
            let err_rdr = ack_response.get_error()?;
            let err_obj = ApiResponseError::try_from(err_rdr)?;
            error!(target: VSS, "{label} partially succeeded: {} of {} processed, error code={:?} msg={}",
            processed, ops.len(), err_obj.code, err_obj.message);
        }
        return Ok(processed);
    } else {
        // No ops were processed.  Return error or zero ?? Not sure.
        let err_rdr = ack_response.get_error()?;
        let err_obj = ApiResponseError::try_from(err_rdr)?;
        return Err(err_obj.into());
    }
}

/// Push the visas of a [VssCmd::PushVisas] command, which may have waited in the
/// worker's queue, to the node at `node`; returns the number positively ack'd.
///
/// A copy that is no longer grantable -- revoked, acknowledged gone or withheld while
/// the command waited -- is dropped first (zl-zipline#248). This worker task also sends
/// the node's revokes, so a revoke marked after this check goes out after the push and
/// cannot overtake it, however long the command waited.
async fn push_queued_visas(
    asm: &Assembly,
    node: &IpAddr,
    vss_handle: &v1::v_s_s_handle::Client,
    visas: Vec<Visa>,
) -> Result<usize, VssSyncError> {
    let grantable: Vec<Visa> = visas
        .into_iter()
        .filter(|v| asm.visa_mgr.still_grantable(v.issuer_id, node))
        .collect();
    if grantable.is_empty() {
        return Ok(0);
    }
    vss_do_push_visas(vss_handle, &grantable).await
}

/// Push visa grants to the node, returning the number positively ack'd.
async fn vss_do_push_visas(
    vss_handle: &v1::v_s_s_handle::Client,
    visas: &[Visa],
) -> Result<usize, VssSyncError> {
    let ops: Vec<VisaOp> = visas.iter().cloned().map(VisaOp::Grant).collect();
    vss_do_visa_ops(vss_handle, &ops, "push-visas").await
}

/// Revoke visas on the node by ID, returning the number positively ack'd.
async fn vss_do_revoke_visas(
    vss_handle: &v1::v_s_s_handle::Client,
    ids: &[u64],
) -> Result<usize, VssSyncError> {
    let ops: Vec<VisaOp> = ids.iter().map(|id| VisaOp::RevokeVisaId(*id)).collect();
    vss_do_visa_ops(vss_handle, &ops, "revoke-visas").await
}

/// Revoke authentications on the node for the given ZPR addresses via the
/// `revokeAuthentication` RPC, returning the number positively ack'd. The ack
/// handling mirrors [vss_do_visa_ops]: ok with a short count logs the partial
/// success, `ok = false` maps the carried error.
async fn vss_do_revoke_auths(
    vss_handle: &v1::v_s_s_handle::Client,
    addrs: &[IpAddr],
) -> Result<usize, VssSyncError> {
    let mut req = vss_handle.revoke_authentication_request();
    let req_builder = req.get();
    let mut addrs_list_builder = req_builder.init_addrs(addrs.len() as u32);
    for (i, addr) in addrs.iter().enumerate() {
        let mut addr_builder = addrs_list_builder.reborrow().get(i as u32);
        addr.write_to(&mut addr_builder);
    }

    let revoke_response_rdr =
        rpc_with_timeout("revoke-auths", DEFAULT_RPC_TIMEOUT, req.send().promise).await?;

    let ack_response = revoke_response_rdr.get()?.get_ack()?;
    if ack_response.get_ok() {
        // At least one revocation was processed. Return the number processed and
        // log the error (if any) for a partial success.
        let processed = ack_response.get_processed() as usize;
        if processed < addrs.len() {
            let err_rdr = ack_response.get_error()?;
            let err_obj = ApiResponseError::try_from(err_rdr)?;
            error!(target: VSS, "revoke-auths partially succeeded: {} of {} processed, error code={:?} msg={}",
            processed, addrs.len(), err_obj.code, err_obj.message);
        }
        Ok(processed)
    } else {
        // No revocations were processed.
        let err_rdr = ack_response.get_error()?;
        let err_obj = ApiResponseError::try_from(err_rdr)?;
        Err(err_obj.into())
    }
}

/// Ask the node to start re-authentication for the given ZPR addresses via
/// the `requestAuthentication` RPC, returning the number positively ack'd
/// (contract K1, zipline#123). Ack handling mirrors [vss_do_revoke_auths]:
/// the ack means the node *started* re-auth for `processed` addresses —
/// unknown addresses are skipped and not counted; outcomes are judged later
/// by `zpr.vinst`, never by this ack.
async fn vss_do_request_auths(
    vss_handle: &v1::v_s_s_handle::Client,
    addrs: &[IpAddr],
) -> Result<usize, VssSyncError> {
    let mut req = vss_handle.request_authentication_request();
    let req_builder = req.get();
    let mut addrs_list_builder = req_builder.init_addrs(addrs.len() as u32);
    for (i, addr) in addrs.iter().enumerate() {
        let mut addr_builder = addrs_list_builder.reborrow().get(i as u32);
        addr.write_to(&mut addr_builder);
    }

    let request_response_rdr =
        rpc_with_timeout("request-auths", DEFAULT_RPC_TIMEOUT, req.send().promise).await?;

    let ack_response = request_response_rdr.get()?.get_ack()?;
    if ack_response.get_ok() {
        // At least one request was accepted. Return the number accepted and
        // log the error (if any) for a partial acceptance.
        let processed = ack_response.get_processed() as usize;
        if processed < addrs.len() {
            let err_rdr = ack_response.get_error()?;
            let err_obj = ApiResponseError::try_from(err_rdr)?;
            error!(target: VSS, "request-auths partially accepted: {} of {} processed, error code={:?} msg={}",
            processed, addrs.len(), err_obj.code, err_obj.message);
        }
        Ok(processed)
    } else {
        // No requests were accepted.
        let err_rdr = ack_response.get_error()?;
        let err_obj = ApiResponseError::try_from(err_rdr)?;
        Err(err_obj.into())
    }
}

async fn vss_do_set_services(
    vss_handle: &v1::v_s_s_handle::Client,
    services: Vec<ServiceDescriptor>,
) -> Result<(), VssSyncError> {
    let mut req = vss_handle.set_services_request();
    let req_builder = req.get();
    let mut svc_list_builder = req_builder.init_svcs(services.len() as u32);
    for (i, svc) in services.iter().enumerate() {
        let mut svc_builder = svc_list_builder.reborrow().get(i as u32);
        svc.write_to(&mut svc_builder);
    }
    let set_response_rdr =
        rpc_with_timeout("set-services", DEFAULT_RPC_TIMEOUT, req.send().promise).await?;
    let set_response_ok_or_err = set_response_rdr.get()?;
    check_ok_or_error(set_response_ok_or_err.get_res().unwrap())
}

async fn vss_do_configure(
    vss_handle: &v1::v_s_s_handle::Client,
    params: Vec<Param>,
) -> Result<(), VssSyncError> {
    let mut req = vss_handle.configure_request();
    let req_builder = req.get();
    let mut params_builder = req_builder.init_params(params.len() as u32);
    for (i, param) in params.iter().enumerate() {
        let mut param_builder = params_builder.reborrow().get(i as u32);
        param.write_to(&mut param_builder);
    }
    let configure_response_rdr =
        rpc_with_timeout("configure", DEFAULT_RPC_TIMEOUT, req.send().promise).await?;
    let configure_response_ok_or_err = configure_response_rdr.get()?;
    check_ok_or_error(configure_response_ok_or_err.get_res().unwrap())
}

/// Send the node's links via the `setTopology` RPC, built from `psnap`
/// ([proposed_links]). No links means no peers.
///
/// This is the one place the wire-level vsapi `Link` structs are built and sent.
/// `node_addr` is the ZPR address of the node on the other end of `vss_handle`; the
/// links are that node's view of the topology.
///
/// A failed address lookup fails the send, so the caller leaves the topology unsynced
/// and the worker's heartbeat sends it again: no link goes out with a guessed address.
async fn vss_do_set_topology(
    vss_handle: &v1::v_s_s_handle::Client,
    asm: Arc<Assembly>,
    node_addr: &IpAddr,
    psnap: PolicySnapshot,
) -> Result<(), VssSyncError> {
    // Each link names its peer's ZPR address and CN. It carries no visas (J8): a relay asks
    // for a joining peer's bootstrap visas when that peer's link comes up
    // (`requestBootstrapVisas`, see [crate::visa_bootstrap]).
    let links = proposed_links(&asm, &psnap, node_addr)
        .await
        .map_err(|e| VssSyncError::Internal(format!("building the topology: {e}")))?;

    let mut req = vss_handle.set_topology_request();
    let mut req_builder = req.get();
    // ponytail: the journal's position stands in for the node's topology
    // version until the visa service keeps one per node.
    req_builder.set_version(asm.journal.position());
    let mut peer_list_builder = req_builder.init_links(links.len() as u32);

    for (i, link) in links.iter().enumerate() {
        let mut peer_builder = peer_list_builder.reborrow().get(i as u32);
        link.write_to(&mut peer_builder);
    }
    let set_response_rdr =
        rpc_with_timeout("set-topology", DEFAULT_RPC_TIMEOUT, req.send().promise).await?;
    let set_response_ok_or_err = set_response_rdr.get()?;
    check_ok_or_error(set_response_ok_or_err.get_res().unwrap())
}

/// The `Link`s the visa service proposes to `node_addr`, all read from `psnap`
/// (ZODE_LINKS.md rule 13b, zl-zipline#255): it proposes a link only when it can work,
/// and never asks a Zode to dial an address it does not know.
///
/// The candidates are [topology_links] (R13a and the CN rule apply there). Of those:
/// - a **relay link** -- one end is the relay, the node the visa service docks on
///   ([crate::visa_bootstrap::is_relay]; the v1 relay,
///   docs/SYSTEM_OVERVIEW.md, Design decisions, "The relay Zode hosts the visa service
///   on one TUN") -- is always proposed: an endpoint dials its configured initial link,
///   and the relay must know a joiner's CN before the joiner connects (J2). `peer` is
///   the other end's known address, or unset if there is none (the relay never dials a
///   joiner);
/// - a **direct link** is proposed only when both ends have a known address, and its
///   `peer` is the other end's. Which end dials is the Zodes' rule, not copied here;
/// - a direct link gets the **LAN fields** (ZBOLT v1.1, org-zpr/zl-zipline#340) only
///   under the same-public-IP gate ([lan_gate_holds]) and when either end has a LAN
///   candidate: `lan_peer` is the peer's candidate, if it has one, and `zbolt_key` the
///   pair's key ([crate::topology_mgr::TopologyMgr::zbolt_key]). If `psnap` is the
///   current policy, every other pair of `node_addr` loses a key older than this build
///   ([crate::topology_mgr::TopologyMgr::retain_zbolt_keys_for]).
///
/// A known address is [known_substrate_addr]. A lookup that fails, or a key that cannot
/// be minted, is an error: the caller leaves the topology unsynced and it is sent again,
/// never with a guess.
pub(crate) async fn proposed_links(
    asm: &Assembly,
    psnap: &PolicySnapshot,
    node_addr: &IpAddr,
) -> Result<Vec<Link>, ServiceError> {
    // Read first: keys minted after this point are newer than this build, and it must
    // not evict them (see TopologyMgr::retain_zbolt_keys_for).
    let key_epoch = asm.topo_mgr.zbolt_key_epoch();
    let candidates = topology_links(
        asm,
        psnap.policy(),
        node_addr,
        psnap.resolved_peers_for_node(node_addr),
    );
    let node_is_relay = crate::visa_bootstrap::is_relay(asm, node_addr);
    let own_policy_addr = crate::connection_control::substrate_addr_from_topology(psnap, node_addr);
    let own_addr = known_substrate_addr(asm, own_policy_addr, node_addr).await?;
    let own_lan = asm.lan_candidates.get(node_addr);
    let own_has_policy_addr = has_policy_addr(psnap, node_addr);
    let mut links = Vec::with_capacity(candidates.len());
    // The peers whose link got LAN fields: their pair keys are kept.
    let mut keep = Vec::new();
    for mut link in candidates {
        // `link.peer` holds the peer's policy address, if policy declares one.
        let peer_policy_addr = link.peer.clone().map(SocketAddr::from);
        let peer_addr = known_substrate_addr(asm, peer_policy_addr, &link.zpr_addr).await?;
        let is_relay_link = node_is_relay || crate::visa_bootstrap::is_relay(asm, &link.zpr_addr);
        if !is_relay_link && (own_addr.is_none() || peer_addr.is_none()) {
            let missing = if own_addr.is_none() {
                node_addr
            } else {
                &link.zpr_addr
            };
            info!(target: VSS, "direct link {} between {node_addr} and {}: no known address for {missing}; left out of topology", link.link_id, link.zpr_addr);
            continue;
        }
        link.peer = peer_addr.map(|addr| SockAddr {
            addr: addr.ip(),
            port: addr.port(),
        });
        let peer_lan = asm.lan_candidates.get(&link.zpr_addr);
        if !is_relay_link
            && (own_lan.is_some() || peer_lan.is_some())
            && lan_gate_holds(own_has_policy_addr, own_addr, peer_addr, || {
                has_policy_addr(psnap, &link.zpr_addr)
            })
        {
            link.lan_peer = peer_lan.map(|addr| SockAddr {
                addr: addr.ip(),
                port: addr.port(),
            });
            link.zbolt_key = Some(asm.topo_mgr.zbolt_key(node_addr, &link.zpr_addr)?);
            keep.push(link.zpr_addr);
        }
        links.push(link);
    }
    // Only a build from the current policy evicts keys: a queued build from an older
    // snapshot may lack a pair the current policy has, whose key its other end holds.
    if psnap.vinst() == asm.policy_mgr.get_current_snapshot().vinst() {
        asm.topo_mgr
            .retain_zbolt_keys_for(node_addr, &keep, key_epoch);
    }
    Ok(links)
}

/// The same-public-IP gate of ZBOLT v1.1 (`docs/VISA_SERVICE.md`, "LAN candidates
/// and pair keys"): true when a direct link may carry LAN fields. Neither end has a
/// policy address on any of its links ([has_policy_addr], the same test for both ends, so
/// the answer is the same from either end; the peer's is evaluated last, only when the
/// rest holds), and both ends' known addresses (`*_addr`, from [known_substrate_addr],
/// which without a policy address is the relay's observation stored as the
/// `SUBSTRATE_ADDR` claim, so the gate survives a visa-service restart) have the same IP
/// after canonicalization: two Zodes seen behind one NAT. An IPv4-mapped IPv6
/// observation equals its IPv4 form. The caller excludes relay links.
fn lan_gate_holds(
    own_has_policy_addr: bool,
    own_addr: Option<SocketAddr>,
    peer_addr: Option<SocketAddr>,
    peer_has_policy_addr: impl FnOnce() -> bool,
) -> bool {
    if own_has_policy_addr {
        return false;
    }
    let same_ip = match (own_addr, peer_addr) {
        (Some(own), Some(peer)) => own.ip().to_canonical() == peer.ip().to_canonical(),
        _ => false,
    };
    same_ip && !peer_has_policy_addr()
}

/// True if policy declares a substrate address for `node` on any of its links, whether
/// or not it resolves. One pass over the node's own peer list, no allocation: the gate
/// asks it for every eligible pair of a topology build.
fn has_policy_addr(psnap: &PolicySnapshot, node: &IpAddr) -> bool {
    psnap
        .policy()
        .get_peers_for_node(node)
        .is_some_and(|peers| peers.iter().any(|peer| peer.local_substrate.is_some()))
}

/// The known substrate address of `node` (plan p37 rule 3): `policy_addr`, its
/// DNS-resolved policy address, if policy declares one; else the `SUBSTRATE_ADDR` claim
/// on its stored node actor ([crate::connection_control::substrate_claim]), that is
/// while the node is registered. Nothing else: `None` means unknown.
///
/// The claim is policy's address or the relay's observation of the node's initial link,
/// never the node's own word (`connection_control::substrate_addr_for`, zl-zipline#264).
/// An observation goes stale once its node is gone: a Zode that vanished without
/// rejoining may have lost that IP to someone else (DHCP or CGNAT reassignment), and
/// peers must not be pointed at the new holder. A rejoin replaces the claim when the
/// relay asks for the joiner's bootstrap visas, before its next session starts.
///
/// "Registered" means a stored node actor, the same notion of a live session as the
/// departure check and `core_visas::require_current_session` use. The node's VSS worker
/// plays no part (zl-zipline#287, pd plan p89): it exits on its own after missed VSS
/// pings while the VS-API session stays up, and gating on it dropped healthy direct
/// links from every topology built in that window.
///
/// Accepted trade-off (operator, 2026-12-03). A Zode that vanishes without a disconnect
/// keeps its observation known until its actor is removed: by `notify_disconnect`, by
/// the departure removal ([crate::config::ZODE_DEPARTURE_GRACE] after a peer reports a
/// link of it `down`, zl-zipline#284), or by the startup cull (`ActorMgr::refresh_state`,
/// which runs only when the visa service starts and removes a node last seen more than
/// 4 h before). The longer window: a Zode that left while the visa service was down has
/// its actor restored at startup; a peer's dial to its old address ends `failed`, not
/// `down`, and `failed` schedules no departure check, so the actor stays until a later
/// visa-service start finds it stale, which may be never. The pair is marked failed
/// (R13a) and left out, so the cost is one wasted dial per pair until a session start
/// clears it. The window is safe because a dial that reaches whoever holds the address
/// now is refused by the dialer's CN check (`check_keyed_peer`, `Refusal::WrongCn`, in
/// the core's `zode_links`): a peer is never linked to the wrong Zode. Upgrade path, if
/// the window ever matters: gate on VS-API liveness instead (for example the node's
/// last-seen time from its VS-API pings, every 5 s).
pub(crate) async fn known_substrate_addr(
    asm: &Assembly,
    policy_addr: Option<SocketAddr>,
    node: &IpAddr,
) -> Result<Option<SocketAddr>, ServiceError> {
    if policy_addr.is_some() {
        return Ok(policy_addr);
    }
    Ok(match asm.actor_mgr.get_actor_by_zpr_addr(node).await? {
        Some(actor) if actor.is_node() => crate::connection_control::substrate_claim(&actor),
        _ => None,
    })
}

/// The candidate `Link`s of `node_addr`'s topology message: one per resolved peer, each
/// naming the peer's ZPR address and CN, with `peer` = the peer's policy address if
/// policy declares one. No link carries visas (J8). A link whose owner reported it
/// `failed` is left out until the pair is cleared (R13a, `TopologyMgr::is_failed_pair`).
/// [proposed_links] decides which candidates are sent, and with which `peer`.
///
/// `policy` must be the snapshot `peers` was computed from.
pub(crate) fn topology_links(
    asm: &Assembly,
    policy: &Policy,
    node_addr: &IpAddr,
    peers: Vec<ResolvedPeer>,
) -> Vec<Link> {
    // Both ends of an edge share a link_id, and each end's `remote_zpr_addr` is only
    // meaningful under its own node key -- so resolve the link within `node_addr`'s peers.
    let node_peers = policy.get_peers_for_node(node_addr).unwrap_or_default();
    let mut links: Vec<Link> = Vec::with_capacity(peers.len());
    for (link_id, sock_addr) in peers {
        // `zpr_addr` is required on the wire (the reader rejects a link without it), so a
        // link with no peer entry cannot be sent at all: skip it.
        let Some(peer) = node_peers.iter().find(|p| p.link_id == link_id) else {
            warn!(target: VSS, "no peer entry for link {link_id} under node {node_addr}; skipping it (zprAddr unknown)");
            continue;
        };
        // R13a (ZODE_LINKS.md): the visa service owns the retry policy. The owner reported
        // this link failed, so neither end is told about it until something about the pair
        // changes; dropping it from topology also closes it (R12).
        if asm
            .topo_mgr
            .is_failed_pair(node_addr, &peer.remote_zpr_addr)
        {
            info!(target: VSS, "link {link_id} between {node_addr} and {} was reported failed; left out of topology", peer.remote_zpr_addr);
            continue;
        }
        // The CN the peer's link certificate must carry (zl-zipline#221). A peer policy does
        // not name is left out (operator, pd g44 q2): its node would refuse an unnamed peer
        // (zl-zipline#220), and a relay could not ask for its bootstrap visas by CN (J2).
        let Some(peer_cn) = policy.node_cn_for_addr(&peer.remote_zpr_addr) else {
            warn!(target: VSS, "no CN in policy for peer {} of node {node_addr} (link {link_id}); skipping the link", peer.remote_zpr_addr);
            continue;
        };
        links.push(Link {
            link_id,
            role: LinkRole::Active, // only "active" support at the moment.
            peer: sock_addr.map(|sock_addr| SockAddr {
                addr: sock_addr.ip(),
                port: sock_addr.port(),
            }),
            zpr_addr: peer.remote_zpr_addr,
            peer_cn: peer_cn.to_string(),
            lan_peer: None,
            zbolt_key: None,
        });
    }
    links
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::rc::Rc;

    /// In-process capnp `VSSHandle` server whose `revoke_authentication` records
    /// the received addresses and answers with a configurable `Ack` — the same
    /// local-stub spirit as `oidc/jwks.rs` `test_support`. Its `set_topology` records
    /// the peer ZPR addresses of each topology it accepts, after failing the first
    /// `topology_failures` calls. `during_topology`, if set, runs once inside the first
    /// `set_topology` call, before it answers: something that happens while the RPC is
    /// in flight. Its `push_visa_op` records the ids of the revokes it receives in
    /// `revoked_ids` and then fails, so every visa-op RPC fails.
    #[derive(Default)]
    struct StubVss {
        seen: Rc<RefCell<Vec<IpAddr>>>,
        revoked_ids: Rc<RefCell<Vec<u64>>>,
        ack_ok: bool,
        processed: u32,
        error_msg: Option<String>,
        topologies: Rc<RefCell<Vec<Vec<IpAddr>>>>,
        topology_failures: std::cell::Cell<u32>,
        during_topology: RefCell<Option<std::pin::Pin<Box<dyn Future<Output = ()>>>>>,
    }

    impl v1::v_s_s_handle::Server for StubVss {
        async fn push_visa_op(
            self: Rc<Self>,
            params: v1::v_s_s_handle::PushVisaOpParams,
            _results: v1::v_s_s_handle::PushVisaOpResults,
        ) -> Result<(), capnp::Error> {
            for op_rdr in params.get()?.get_ops()?.iter() {
                let op = VisaOp::try_from(op_rdr)
                    .map_err(|e| capnp::Error::failed(format!("bad visa op: {e}")))?;
                if let VisaOp::RevokeVisaId(id) = op {
                    self.revoked_ids.borrow_mut().push(id);
                }
            }
            Err(capnp::Error::failed("stub: push_visa_op fails".into()))
        }

        async fn revoke_authentication(
            self: Rc<Self>,
            params: v1::v_s_s_handle::RevokeAuthenticationParams,
            mut results: v1::v_s_s_handle::RevokeAuthenticationResults,
        ) -> Result<(), capnp::Error> {
            let addrs_rdr = params.get()?.get_addrs()?;
            for addr_rdr in addrs_rdr.iter() {
                let addr = IpAddr::try_from(addr_rdr)
                    .map_err(|e| capnp::Error::failed(format!("bad addr: {e}")))?;
                self.seen.borrow_mut().push(addr);
            }
            let mut ack = results.get().init_ack();
            ack.set_ok(self.ack_ok);
            ack.set_processed(self.processed);
            if let Some(msg) = &self.error_msg {
                let mut err = ack.init_error();
                err.set_code(v1::ErrorCode::Internal);
                err.set_message(msg);
            }
            Ok(())
        }

        async fn set_topology(
            self: Rc<Self>,
            params: v1::v_s_s_handle::SetTopologyParams,
            mut results: v1::v_s_s_handle::SetTopologyResults,
        ) -> Result<(), capnp::Error> {
            let during = self.during_topology.borrow_mut().take();
            if let Some(during) = during {
                during.await;
            }
            if self.topology_failures.get() > 0 {
                self.topology_failures.set(self.topology_failures.get() - 1);
                return Err(capnp::Error::failed("stub: set_topology fails".into()));
            }
            let mut peers = Vec::new();
            for link_rdr in params.get()?.get_links()?.iter() {
                let link = Link::try_from(link_rdr)
                    .map_err(|e| capnp::Error::failed(format!("bad link: {e}")))?;
                peers.push(link.zpr_addr);
            }
            self.topologies.borrow_mut().push(peers);
            results.get().init_res().set_ok(());
            Ok(())
        }
    }

    /// Wire a [StubVss] to a `VSSHandle` client over an in-memory duplex pipe
    /// (twoparty RPC both ways). Must run inside a `LocalSet`.
    fn start_stub(stub: StubVss) -> v1::v_s_s_handle::Client {
        let (client_side, server_side) = tokio::io::duplex(64 * 1024);

        // Server vat.
        let (sr, sw) = tokio::io::split(server_side);
        let server_network = capnp_rpc::twoparty::VatNetwork::new(
            tokio::io::BufReader::new(sr).compat(),
            tokio::io::BufWriter::new(sw).compat_write(),
            capnp_rpc::rpc_twoparty_capnp::Side::Server,
            capnp::message::ReaderOptions::new(),
        );
        let server_client: v1::v_s_s_handle::Client = capnp_rpc::new_client(stub);
        let server_rpc =
            capnp_rpc::RpcSystem::new(Box::new(server_network), Some(server_client.clone().client));
        tokio::task::spawn_local(server_rpc);

        // Client vat.
        let (cr, cw) = tokio::io::split(client_side);
        let client_network = capnp_rpc::twoparty::VatNetwork::new(
            tokio::io::BufReader::new(cr).compat(),
            tokio::io::BufWriter::new(cw).compat_write(),
            capnp_rpc::rpc_twoparty_capnp::Side::Client,
            capnp::message::ReaderOptions::new(),
        );
        let mut client_rpc = capnp_rpc::RpcSystem::new(Box::new(client_network), None);
        let handle: v1::v_s_s_handle::Client =
            client_rpc.bootstrap(capnp_rpc::rpc_twoparty_capnp::Side::Server);
        tokio::task::spawn_local(client_rpc);

        handle
    }

    /// zl-zipline#248 (codex P1): a copy revoked while its push waited in the worker's
    /// queue is not sent. The worker sends revokes from the same task, so a revoke marked
    /// after this check goes out after the push and cannot overtake it. The stub VSS
    /// fails every visa-op RPC, so any push would fail.
    #[tokio::test]
    async fn test_queued_push_of_a_revoked_copy_is_not_sent() {
        let local = tokio::task::LocalSet::new();
        local
            .run_until(async {
                let cn = "zode-248-push.zpr";
                let (asm, _cc, addr, _privkey) =
                    crate::connection_control::tests::zode_fixture(cn).await;
                let id = crate::connection_control::tests::create_zode_files_visa(&asm, addr).await;
                let visa = asm.visa_mgr.get_visa_by_id(id).await.unwrap().unwrap();
                assert!(asm.visa_mgr.mark_visa_revoked(id).await.unwrap());
                let handle = start_stub(StubVss {
                    seen: Rc::new(RefCell::new(Vec::new())),
                    ack_ok: true,
                    processed: 0,
                    error_msg: None,
                    ..Default::default()
                });

                let pushed = push_queued_visas(&asm, &addr, &handle, vec![visa]).await;

                assert_eq!(pushed.ok(), Some(0), "nothing is sent for a revoked copy");
            })
            .await;
    }

    /// A failed revoke RPC leaves the ids pending revocation, so the next pass sends
    /// them again, and tears nothing down. The stub VSS fails the revoke RPC.
    #[tokio::test]
    async fn test_failed_revoke_rpc_leaves_ids_pending_revoke() {
        let local = tokio::task::LocalSet::new();
        local
            .run_until(async {
                let cn = "zode-revoke-fails.zpr";
                let (asm, _cc, addr, _privkey) =
                    crate::connection_control::tests::zode_fixture(cn).await;
                let id = crate::connection_control::tests::create_zode_files_visa(&asm, addr).await;
                assert!(asm.visa_mgr.mark_visa_revoked(id).await.unwrap());
                let revoked_ids = Rc::new(RefCell::new(Vec::new()));
                let handle = start_stub(StubVss {
                    revoked_ids: revoked_ids.clone(),
                    ..Default::default()
                });

                send_pending_revokes(&asm, &addr, &handle).await;

                assert_eq!(*revoked_ids.borrow(), vec![id], "the revoke was sent");

                assert_eq!(
                    asm.visa_mgr
                        .get_pending_revoke_visa_ids_for_node(&addr)
                        .await
                        .unwrap(),
                    vec![id],
                    "the id stays pending revocation"
                );
                assert!(
                    asm.visa_mgr.get_visa_by_id(id).await.unwrap().is_some(),
                    "the visa is not torn down"
                );
            })
            .await;
    }

    /// An ok ack with `processed = n` maps to `Ok(n)`, and the node saw exactly
    /// the addresses we sent, in order.
    #[tokio::test]
    async fn test_revoke_auths_sends_addrs_and_returns_processed_count() {
        let local = tokio::task::LocalSet::new();
        local
            .run_until(async {
                let seen = Rc::new(RefCell::new(Vec::new()));
                let handle = start_stub(StubVss {
                    seen: seen.clone(),
                    ack_ok: true,
                    processed: 2,
                    error_msg: None,
                    ..Default::default()
                });

                let addrs: Vec<IpAddr> = vec![
                    "fd5a:5052:4000::a".parse().unwrap(),
                    "10.1.2.3".parse().unwrap(),
                ];
                let n = vss_do_revoke_auths(&handle, &addrs)
                    .await
                    .expect("revoke-auths should succeed on an ok ack");
                assert_eq!(n, 2, "processed count must come from the ack");
                assert_eq!(
                    *seen.borrow(),
                    addrs,
                    "node must see exactly the sent addrs"
                );
            })
            .await;
    }

    /// An `ok = false` ack with an error maps to `Err(VssSyncError)`.
    #[tokio::test]
    async fn test_revoke_auths_error_ack_maps_to_err() {
        let local = tokio::task::LocalSet::new();
        local
            .run_until(async {
                let seen = Rc::new(RefCell::new(Vec::new()));
                let handle = start_stub(StubVss {
                    seen: seen.clone(),
                    ack_ok: false,
                    processed: 0,
                    error_msg: Some("revocation rejected".to_string()),
                    ..Default::default()
                });

                let addrs: Vec<IpAddr> = vec!["fd5a:5052:4000::a".parse().unwrap()];
                let res = vss_do_revoke_auths(&handle, &addrs).await;
                match res {
                    Err(VssSyncError::ApiResponse(_, msg, _)) => {
                        assert!(msg.contains("revocation rejected"), "unexpected msg: {msg}");
                    }
                    other => panic!("expected ApiResponse error, got {other:?}"),
                }
            })
            .await;
    }

    /// The VSS connection must leave from the visa service's own address
    /// (`vs_addr`), not whichever local address the kernel would pick. On
    /// Linux the whole of 127/8 is local, so 127.0.0.2 is a second address on
    /// the same interface — the relay Zode's two-addresses-on-one-TUN case.
    /// The listener does not speak TLS, so the connect itself fails after
    /// the TCP handshake; only the source address the listener saw matters.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn vss_connect_originates_from_vs_addr() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listen_addr = listener.local_addr().unwrap();
        let accepted = tokio::spawn(async move {
            let (_sock, peer) = listener.accept().await.unwrap();
            peer.ip()
        });

        let vs_addr: IpAddr = "127.0.0.2".parse().unwrap();
        let res = tokio::time::timeout(Duration::from_secs(5), vss_connect(vs_addr, listen_addr))
            .await
            .expect("vss_connect hung");
        assert!(
            res.is_err(),
            "the listener does not speak TLS, so connect must fail"
        );

        let peer_ip = accepted.await.unwrap();
        assert_eq!(
            peer_ip, vs_addr,
            "VSS connection must originate from vs_addr"
        );
    }

    /// A source address that is not local cannot be bound: the connect must
    /// fail rather than silently fall back to a kernel-chosen source.
    #[tokio::test]
    async fn connect_from_reports_unbindable_source() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listen_addr = listener.local_addr().unwrap();

        // 192.0.2.1 is TEST-NET-1 (RFC 5737): never assigned to a host.
        let not_local: IpAddr = "192.0.2.1".parse().unwrap();
        let res = connect_from(not_local, listen_addr).await;
        assert!(
            res.is_err(),
            "binding a non-local source must fail, got {res:?}"
        );
    }

    /// Tests for which links the visa service proposes and with which `peer`
    /// (ZODE_LINKS.md rule 13b, zl-zipline#255).
    mod proposed {
        use super::*;
        use crate::db::FakeDb;
        use crate::test_helpers::{make_node_actor_defexp, make_peering};
        use std::collections::HashMap;
        use zpr::policy_types::{NetAddr, Peering};

        /// The relay: the visa service docks on it. Policy declares its address.
        pub(super) const R: &str = "fd5a:5052:3000::1";
        /// Endpoints with no address in policy: the relay observes theirs when they join.
        pub(super) const A: &str = "fd5a:5052:3000::a";
        pub(super) const B: &str = "fd5a:5052:3000::b";
        /// Nodes whose address policy declares.
        pub(super) const C: &str = "fd5a:5052:3000::c";
        const D: &str = "fd5a:5052:3000::d";

        pub(super) fn ip(s: &str) -> IpAddr {
            s.parse().unwrap()
        }

        pub(super) fn sa(s: &str) -> SocketAddr {
            s.parse().unwrap()
        }

        /// The policy address of `node` on its links, if policy declares one.
        fn policy_port(node: &str) -> Option<u16> {
            match node {
                R => Some(7000),
                C => Some(7003),
                D => Some(7004),
                _ => None,
            }
        }

        /// A peering of `a` and `b`, each end at its own ZPR address with its
        /// [policy_port], or with no address where policy declares none.
        fn peering(a: &str, b: &str, link_id: &str) -> Peering {
            let mut peering = make_peering(ip(a), ip(b), link_id, vec![]);
            peering.substrate_a = policy_port(a).map(|port| NetAddr::new_for_ip_or_host(a, port));
            peering.substrate_b = policy_port(b).map(|port| NetAddr::new_for_ip_or_host(b, port));
            peering
        }

        /// An assembly whose policy links the relay R to A, B and C, and declares the
        /// direct links A-B and C-D, with a CN for every node. The visa service docks
        /// on R. No node has a VS-API session yet; see [connect].
        async fn build() -> (Arc<Assembly>, Arc<FakeDb>) {
            let peerings = [
                peering(R, A, "link-ra"),
                peering(R, B, "link-rb"),
                peering(R, C, "link-rc"),
                peering(A, B, "link-ab"),
                peering(C, D, "link-cd"),
            ];
            build_with(&peerings, &[R, A, B, C, D]).await
        }

        /// An assembly whose policy declares `peerings`, with a CN (its own ZPR
        /// address) for each of `nodes`. The visa service docks on R. No node has a
        /// VS-API session yet; see [connect].
        pub(super) async fn build_with(
            peerings: &[Peering],
            nodes: &[&str],
        ) -> (Arc<Assembly>, Arc<FakeDb>) {
            let (asm, event_rx, db) =
                crate::assembly::tests::new_assembly_with_event_rx_and_db(None).await;
            std::mem::forget(event_rx);
            let cns: Vec<(IpAddr, &str)> = nodes.iter().map(|n| (ip(n), *n)).collect();
            asm.policy_mgr
                .update_policy_from_container_bytes(
                    crate::test_helpers::policy_with_peerings_and_node_cns(peerings, &cns),
                )
                .await
                .unwrap();
            asm.topo_mgr.add_node(ip(R)).unwrap();
            asm.actor_mgr
                .hack_set_vs_docking_node(&ip(R))
                .await
                .unwrap();
            (Arc::new(asm), db)
        }

        /// `node` starts a VS-API session whose stored substrate address claim is
        /// `substrate`, with a live VSS worker.
        pub(super) async fn connect(asm: &Assembly, node: &str, substrate: &str) {
            asm.actor_mgr
                .add_node(
                    &make_node_actor_defexp(node, node, substrate),
                    false,
                    &Default::default(),
                )
                .await
                .unwrap();
            let (tx, rx) = tokio::sync::mpsc::channel(1);
            asm.vss_mgr.insert_test_handle(ip(node), tx);
            std::mem::forget(rx);
        }

        /// `node`'s VSS worker exits on its own (its command channel closes), as after
        /// missed VSS pings; its VS-API session and its node actor stay.
        fn stop_vss_worker(asm: &Assembly, node: &str) {
            let (tx, _closed) = tokio::sync::mpsc::channel(1);
            asm.vss_mgr.insert_test_handle(ip(node), tx);
        }

        /// `node`'s VS-API session ends without a rejoin: its VSS worker exits and its
        /// node actor is removed, as the disconnect teardown
        /// (`crate::journal::disconnect`) removes it.
        pub(super) async fn end_session(asm: &Assembly, node: &str) {
            stop_vss_worker(asm, node);
            asm.actor_mgr
                .remove_actor_by_zpr_addr(&ip(node))
                .await
                .unwrap();
        }

        /// `node`'s proposed links, by peer ZPR address: `peer -> Link.peer`.
        async fn links_of(asm: &Assembly, node: &str) -> HashMap<IpAddr, Option<SocketAddr>> {
            let psnap = asm.policy_mgr.get_current_snapshot();
            proposed_links(asm, &psnap, &ip(node))
                .await
                .expect("no lookup fails")
                .into_iter()
                .map(|link| (link.zpr_addr, link.peer.map(SocketAddr::from)))
                .collect()
        }

        /// The relay's topology names a joiner that policy gives no address and that
        /// has not connected yet, with `peer` unset: the relay never dials it, and must
        /// know the joiner's CN before the joiner connects (J2).
        #[tokio::test]
        async fn a_relay_link_to_an_unaddressed_unconnected_joiner_has_no_peer() {
            let (asm, _db) = build().await;
            let relay = links_of(&asm, R).await;
            assert_eq!(relay.get(&ip(A)), Some(&None), "{relay:?}");
            assert_eq!(relay.get(&ip(B)), Some(&None), "{relay:?}");
        }

        /// Once the joiner connects, the relay's link to it names its stored address,
        /// and the joiner's link to the relay names the relay's policy address.
        #[tokio::test]
        async fn a_relay_link_names_the_joiners_stored_address_once_it_connects() {
            let (asm, _db) = build().await;
            connect(&asm, A, "192.0.2.10:7000").await;
            assert_eq!(
                links_of(&asm, R).await.get(&ip(A)),
                Some(&Some(sa("192.0.2.10:7000")))
            );
            assert_eq!(
                links_of(&asm, A).await.get(&ip(R)),
                Some(&Some(sa("[fd5a:5052:3000::1]:7000")))
            );
        }

        /// A direct link (neither end is the relay) with one end's address unknown is
        /// proposed to neither end: no Zode is asked to dial a link it cannot make.
        #[tokio::test]
        async fn a_direct_link_with_one_end_unknown_is_left_out_at_both_ends() {
            let (asm, _db) = build().await;
            connect(&asm, A, "192.0.2.10:7000").await;
            let a = links_of(&asm, A).await;
            assert!(!a.contains_key(&ip(B)), "{a:?}");
            let b = links_of(&asm, B).await;
            assert!(!b.contains_key(&ip(A)), "{b:?}");
            assert!(b.contains_key(&ip(R)), "B's relay link stays: {b:?}");
        }

        /// A direct link with both ends' stored addresses known is proposed to both
        /// ends, each naming the other's address.
        #[tokio::test]
        async fn a_direct_link_with_both_ends_known_names_the_other_end() {
            let (asm, _db) = build().await;
            connect(&asm, A, "192.0.2.10:7000").await;
            connect(&asm, B, "198.51.100.20:7001").await;
            assert_eq!(
                links_of(&asm, A).await.get(&ip(B)),
                Some(&Some(sa("198.51.100.20:7001")))
            );
            assert_eq!(
                links_of(&asm, B).await.get(&ip(A)),
                Some(&Some(sa("192.0.2.10:7000")))
            );
        }

        /// A policy address is a known address with or without a session, and wins over
        /// a session's claim: links between policy-addressed nodes are unchanged.
        #[tokio::test]
        async fn a_policy_address_wins_and_needs_no_session() {
            let (asm, _db) = build().await;
            connect(&asm, C, "192.0.2.99:1").await;
            assert_eq!(
                links_of(&asm, R).await.get(&ip(C)),
                Some(&Some(sa("[fd5a:5052:3000::c]:7003")))
            );
            assert_eq!(
                links_of(&asm, C).await.get(&ip(D)),
                Some(&Some(sa("[fd5a:5052:3000::d]:7004")))
            );
            assert_eq!(
                links_of(&asm, D).await.get(&ip(C)),
                Some(&Some(sa("[fd5a:5052:3000::c]:7003")))
            );
        }

        /// A stored claim that names no dialable address (a bare IP from an adapter-path
        /// connect, an unspecified IP, port 0) is not a known address, and it does not
        /// fail the topology: the relay link is still proposed, with `peer` unset, and
        /// the direct link left out (visaservice#68 review, Copilot).
        #[tokio::test]
        async fn a_claim_that_is_not_a_dialable_address_is_unknown() {
            let (asm, _db) = build().await;
            connect(&asm, B, "198.51.100.20:7001").await;
            for claim in ["192.0.2.10", "0.0.0.0:7000", "192.0.2.10:0"] {
                connect(&asm, A, "192.0.2.10:7000").await;
                let mut actor = asm
                    .actor_mgr
                    .get_actor_by_zpr_addr(&ip(A))
                    .await
                    .unwrap()
                    .unwrap();
                actor
                    .add_attribute(
                        libeval::attribute::Attribute::builder(
                            libeval::attribute::key::SUBSTRATE_ADDR,
                        )
                        .value(claim),
                    )
                    .unwrap();
                asm.actor_mgr
                    .update_actor(&actor, &asm.policy_service_names())
                    .await
                    .unwrap();
                assert_eq!(links_of(&asm, R).await.get(&ip(A)), Some(&None), "{claim}");
                let b = links_of(&asm, B).await;
                assert!(!b.contains_key(&ip(A)), "{claim}: {b:?}");
            }
        }

        /// No stale observations (zl-zipline#264): once a node's session ends without a
        /// rejoin (its node actor is removed), its stored address is no longer known. Its
        /// peer may hold that IP now (DHCP, CGNAT), so the direct link is left out and the
        /// relay link has no `peer`. A policy address is unaffected.
        #[tokio::test]
        async fn a_stored_address_is_unknown_once_the_session_ends() {
            let (asm, _db) = build().await;
            connect(&asm, A, "192.0.2.10:7000").await;
            connect(&asm, B, "198.51.100.20:7001").await;
            connect(&asm, C, "192.0.2.99:1").await;
            end_session(&asm, A).await;
            end_session(&asm, C).await;
            let b = links_of(&asm, B).await;
            assert!(!b.contains_key(&ip(A)), "{b:?}");
            assert_eq!(links_of(&asm, R).await.get(&ip(A)), Some(&None));
            assert_eq!(
                links_of(&asm, R).await.get(&ip(C)),
                Some(&Some(sa("[fd5a:5052:3000::c]:7003")))
            );
        }

        /// zl-zipline#287: a VSS-only outage keeps the direct link. A's VSS worker exits
        /// while A stays registered (its node actor is stored), so A's stored address is
        /// still known: B is still proposed the healthy A-B link at it, and the relay's
        /// link to A still names it.
        #[tokio::test]
        async fn a_vss_only_outage_keeps_the_direct_link() {
            let (asm, _db) = build().await;
            connect(&asm, A, "192.0.2.10:7000").await;
            connect(&asm, B, "198.51.100.20:7001").await;
            stop_vss_worker(&asm, A);
            assert!(!asm.vss_mgr.has_live_worker(&ip(A)));
            assert_eq!(
                links_of(&asm, B).await.get(&ip(A)),
                Some(&Some(sa("192.0.2.10:7000"))),
                "B's topology keeps the A-B link"
            );
            assert_eq!(
                links_of(&asm, R).await.get(&ip(A)),
                Some(&Some(sa("192.0.2.10:7000"))),
                "the relay's link to A keeps A's address"
            );
        }

        /// `node`'s VSS command queue, captured: the receiver gets every command the visa
        /// service sends `node`'s worker, such as a `SetTopology` re-proposal.
        fn capture_vss(asm: &Assembly, node: &str) -> mpsc::Receiver<VssCmd> {
            let (tx, rx) = mpsc::channel(8);
            asm.vss_mgr.insert_test_handle(ip(node), tx);
            rx
        }

        /// The links proposed to `node` by the next `SetTopology` on `rx` within a
        /// second, by peer ZPR address; `None` if none arrives.
        async fn next_topology_of(
            asm: &Assembly,
            node: &str,
            rx: &mut mpsc::Receiver<VssCmd>,
        ) -> Option<HashMap<IpAddr, Option<SocketAddr>>> {
            let Ok(Some(VssCmd::SetTopology(psnap, _))) =
                tokio::time::timeout(Duration::from_secs(1), rx.recv()).await
            else {
                return None;
            };
            let links = proposed_links(asm, &psnap, &ip(node)).await.unwrap();
            Some(
                links
                    .into_iter()
                    .map(|link| (link.zpr_addr, link.peer.map(SocketAddr::from)))
                    .collect(),
            )
        }

        /// A, the owner of the A-B link, sends a link-state snapshot listing B as `state`.
        async fn a_reports_b(asm: &Assembly, state: zpr::vsapi_types::LinkState) {
            asm.topo_mgr.record_link_states(
                &asm.topo_mgr.ops().await,
                &ip(A),
                None,
                vec![zpr::vsapi_types::LinkStateReport {
                    peer_cn: B.to_string(),
                    state,
                    attempt: 0,
                }],
                &|| asm.policy_mgr.get_current_snapshot(),
            );
        }

        /// A, the owner of the A-B link, reports it `failed` (R13a). A report counts only
        /// from a node in the topology, so A is added to it first.
        async fn a_reports_b_failed(asm: &Assembly) {
            asm.topo_mgr.add_node(ip(A)).unwrap();
            a_reports_b(asm, zpr::vsapi_types::LinkState::Failed).await;
            assert!(asm.topo_mgr.is_failed_pair(&ip(A), &ip(B)));
        }

        /// A reports the A-B link `failed` again after the mark was cleared. Its snapshot
        /// first stops listing it `failed`, as a retried link does, so the next `failed`
        /// counts as new (`LinkStateTable::record_failures`).
        async fn a_reports_b_failed_again(asm: &Assembly) {
            a_reports_b(asm, zpr::vsapi_types::LinkState::Down).await;
            a_reports_b(asm, zpr::vsapi_types::LinkState::Failed).await;
            assert!(asm.topo_mgr.is_failed_pair(&ip(A), &ip(B)));
        }

        /// p89 finding (b): a VSS worker's first topology sync re-proposes its Zode's
        /// links to its peers, so a peer that missed a re-proposal while the worker was
        /// gone is told again. Only the first sync does: a later one sends B nothing.
        #[tokio::test]
        async fn a_workers_first_topology_sync_re_proposes_the_zodes_links() {
            tokio::task::LocalSet::new()
                .run_until(async {
                    let (asm, _db) = build().await;
                    connect(&asm, A, "192.0.2.10:7000").await;
                    connect(&asm, B, "198.51.100.20:7001").await;
                    let mut b_vss = capture_vss(&asm, B);
                    let stub = start_stub(StubVss::default());
                    let mut state = VssState::default();

                    send_topology(&mut state, &asm, &ip(A), &stub).await;
                    let b = next_topology_of(&asm, B, &mut b_vss)
                        .await
                        .expect("A's first sync re-proposes the A-B link to B");
                    assert_eq!(b.get(&ip(A)), Some(&Some(sa("192.0.2.10:7000"))));

                    send_topology(&mut state, &asm, &ip(A), &stub).await;
                    assert!(
                        next_topology_of(&asm, B, &mut b_vss).await.is_none(),
                        "a later sync re-proposes nothing"
                    );
                })
                .await;
        }

        /// p89 finding (a): a VSS worker's first topology sync is a pair change (R13a).
        /// It clears the Zode's failed pairs before it builds the Zode's topology, so
        /// the topology delivered to A names B, and B is proposed the link again.
        #[tokio::test]
        async fn a_workers_first_topology_sync_clears_its_failed_pairs() {
            tokio::task::LocalSet::new()
                .run_until(async {
                    let (asm, _db) = build().await;
                    connect(&asm, A, "192.0.2.10:7000").await;
                    connect(&asm, B, "198.51.100.20:7001").await;
                    a_reports_b_failed(&asm).await;
                    let mut b_vss = capture_vss(&asm, B);
                    let topologies = Rc::new(RefCell::new(Vec::new()));
                    let stub = start_stub(StubVss {
                        topologies: topologies.clone(),
                        ..Default::default()
                    });

                    send_topology(&mut VssState::default(), &asm, &ip(A), &stub).await;

                    assert_eq!(topologies.borrow().len(), 1);
                    assert!(
                        topologies.borrow()[0].contains(&ip(B)),
                        "A's topology names B: {:?}",
                        topologies.borrow()
                    );
                    assert!(!asm.topo_mgr.is_failed_pair(&ip(A), &ip(B)));
                    let b = next_topology_of(&asm, B, &mut b_vss)
                        .await
                        .expect("B is proposed the link again");
                    assert!(b.contains_key(&ip(A)), "{b:?}");
                })
                .await;
        }

        /// A first sync whose send fails re-proposes nothing yet: it keeps what it owes
        /// and re-proposes once, after the send that succeeds.
        #[tokio::test]
        async fn a_failed_first_send_keeps_the_re_proposal_for_the_retry() {
            tokio::task::LocalSet::new()
                .run_until(async {
                    let (asm, _db) = build().await;
                    connect(&asm, A, "192.0.2.10:7000").await;
                    connect(&asm, B, "198.51.100.20:7001").await;
                    a_reports_b_failed(&asm).await;
                    let mut b_vss = capture_vss(&asm, B);
                    let stub = start_stub(StubVss {
                        topology_failures: std::cell::Cell::new(1),
                        ..Default::default()
                    });
                    let mut state = VssState::default();

                    send_topology(&mut state, &asm, &ip(A), &stub).await;
                    assert!(
                        next_topology_of(&asm, B, &mut b_vss).await.is_none(),
                        "nothing is re-proposed before A has its topology"
                    );

                    send_topology(&mut state, &asm, &ip(A), &stub).await;
                    assert!(
                        next_topology_of(&asm, B, &mut b_vss).await.is_some(),
                        "B is re-proposed after the send that succeeds"
                    );

                    send_topology(&mut state, &asm, &ip(A), &stub).await;
                    assert!(
                        next_topology_of(&asm, B, &mut b_vss).await.is_none(),
                        "B is re-proposed exactly once"
                    );
                })
                .await;
        }

        /// Codex review: a failed first send clears the node's failed pairs only once, so
        /// a pair marked failed again while the send keeps failing stays marked (one more
        /// try per worker start). The send that succeeds clears it again.
        #[tokio::test]
        async fn a_failing_first_sync_clears_the_failed_pairs_only_once() {
            tokio::task::LocalSet::new()
                .run_until(async {
                    let (asm, _db) = build().await;
                    connect(&asm, A, "192.0.2.10:7000").await;
                    connect(&asm, B, "198.51.100.20:7001").await;
                    a_reports_b_failed(&asm).await;
                    let topologies = Rc::new(RefCell::new(Vec::new()));
                    let stub = start_stub(StubVss {
                        topologies: topologies.clone(),
                        topology_failures: std::cell::Cell::new(2),
                        ..Default::default()
                    });
                    let mut state = VssState::default();

                    send_topology(&mut state, &asm, &ip(A), &stub).await;
                    assert!(!asm.topo_mgr.is_failed_pair(&ip(A), &ip(B)));
                    a_reports_b_failed_again(&asm).await;
                    send_topology(&mut state, &asm, &ip(A), &stub).await;
                    assert!(
                        asm.topo_mgr.is_failed_pair(&ip(A), &ip(B)),
                        "a second failing attempt clears nothing"
                    );
                    send_topology(&mut state, &asm, &ip(A), &stub).await;
                    assert!(!asm.topo_mgr.is_failed_pair(&ip(A), &ip(B)));

                    // The retry was built while the pair was marked, so A's delivered
                    // topology lacks B; the success's clear makes the next heartbeat send
                    // A its topology again, now with B (Codex pass 4).
                    assert!(!topologies.borrow().last().unwrap().contains(&ip(B)));
                    assert!(state.needs_set_topology(), "A's topology is sent again");
                    send_topology(&mut state, &asm, &ip(A), &stub).await;
                    assert!(topologies.borrow().last().unwrap().contains(&ip(B)));
                })
                .await;
        }

        /// Codex pass 4: a `SetTopology` command whose send succeeds while the first sync
        /// is pending completes it, so the node's peers are told even if no later
        /// housekeeping send succeeds.
        #[tokio::test]
        async fn a_topology_command_completes_a_pending_first_sync() {
            tokio::task::LocalSet::new()
                .run_until(async {
                    let (asm, _db) = build().await;
                    connect(&asm, A, "192.0.2.10:7000").await;
                    connect(&asm, B, "198.51.100.20:7001").await;
                    let mut b_vss = capture_vss(&asm, B);
                    let stub = start_stub(StubVss {
                        topology_failures: std::cell::Cell::new(1),
                        ..Default::default()
                    });
                    let mut state = VssState::default();
                    send_topology(&mut state, &asm, &ip(A), &stub).await;
                    assert!(next_topology_of(&asm, B, &mut b_vss).await.is_none());

                    let psnap = asm.policy_mgr.get_current_snapshot();
                    set_topology_on_command(&mut state, &asm, &ip(A), &stub, psnap)
                        .await
                        .unwrap();
                    assert!(
                        next_topology_of(&asm, B, &mut b_vss).await.is_some(),
                        "B is re-proposed after the command's send"
                    );
                })
                .await;
        }

        /// Codex review: B's first sync is in flight when A, the owner, reports the link
        /// `failed` (its dial window ended before B had its topology). Once B has its
        /// topology, A is still proposed the link: the failure belongs to the dial that
        /// B could not yet accept.
        #[tokio::test]
        async fn a_failure_reported_during_the_first_sync_is_cleared_too() {
            tokio::task::LocalSet::new()
                .run_until(async {
                    let (asm, _db) = build().await;
                    connect(&asm, A, "192.0.2.10:7000").await;
                    connect(&asm, B, "198.51.100.20:7001").await;
                    let mut a_vss = capture_vss(&asm, A);
                    let reporter = asm.clone();
                    let stub = start_stub(StubVss {
                        during_topology: RefCell::new(Some(Box::pin(async move {
                            a_reports_b_failed(&reporter).await;
                        }))),
                        ..Default::default()
                    });

                    send_topology(&mut VssState::default(), &asm, &ip(B), &stub).await;

                    assert!(!asm.topo_mgr.is_failed_pair(&ip(A), &ip(B)));
                    let a = next_topology_of(&asm, A, &mut a_vss)
                        .await
                        .expect("A is proposed its links again");
                    assert!(a.contains_key(&ip(B)), "{a:?}");
                })
                .await;
        }

        /// A session lookup that fails is an error, never a guessed or missing address:
        /// the send fails and the topology stays unsynced, so the worker retries it.
        /// Actor reads come from memory (zl-zipline#347), so the failing lookup
        /// reads an undecodable actor record.
        #[tokio::test]
        async fn a_failed_lookup_fails_the_topology() {
            let (asm, db) = build().await;
            connect(&asm, A, "192.0.2.10:7000").await;
            crate::test_helpers::make_actor_records_undecodable(&asm, &db).await;
            let psnap = asm.policy_mgr.get_current_snapshot();
            assert!(proposed_links(&asm, &psnap, &ip(R)).await.is_err());
        }
    }

    /// Tests for the ZBOLT v1.1 LAN fields of a proposed link (`Link.lanPeer`,
    /// `Link.zboltKey`; org-zpr/zl-zipline#340): the same-public-IP gate and the
    /// pair keys.
    mod lan {
        use super::proposed::{A, B, C, R, build_with, connect, end_session, ip, sa};
        use super::*;
        use crate::test_helpers::make_peering;
        use std::time::Instant;
        use zpr::policy_types::{NetAddr, Peering};
        use zpr::vsapi_types::ZboltKey;

        /// A third endpoint with no address in policy.
        const E: &str = "fd5a:5052:3000::e";

        /// The public IP every endpoint here is observed at, unless a test says
        /// otherwise: they sit behind one NAT.
        const SITE_A: &str = "203.0.113.7:40001";
        const SITE_B: &str = "203.0.113.7:40002";
        const SITE_C: &str = "203.0.113.7:40003";
        const SITE_E: &str = "203.0.113.7:40005";
        const SITE_R: &str = "203.0.113.7:40009";

        /// Each node's LAN candidate in these tests.
        fn lan_of(node: &str) -> SocketAddr {
            match node {
                A => sa("10.1.0.10:5001"),
                B => sa("10.1.0.11:5001"),
                C => sa("10.1.0.12:5001"),
                E => sa("10.1.0.14:5001"),
                R => sa("10.1.0.19:5001"),
                _ => unreachable!("no candidate for {node}"),
            }
        }

        /// A peering of `a` and `b`. Only C has a policy address, at the site's
        /// public IP, so only the policy address keeps C's links from the gate. The
        /// relay R is observed like an endpoint, so a relay link is told apart by its
        /// role alone.
        fn peering(a: &str, b: &str, link_id: &str) -> Peering {
            let policy_addr =
                |n: &str| (n == C).then(|| NetAddr::new_for_ip_or_host("203.0.113.7", 7003));
            let mut peering = make_peering(ip(a), ip(b), link_id, vec![]);
            peering.substrate_a = policy_addr(a);
            peering.substrate_b = policy_addr(b);
            peering
        }

        /// The relay R linked to A, B and E; the direct links A-B, A-E, B-E and
        /// C-E. Nobody is connected yet.
        async fn build_same_site() -> Arc<Assembly> {
            let peerings = [
                peering(R, A, "link-ra"),
                peering(R, B, "link-rb"),
                peering(R, E, "link-re"),
                peering(A, B, "link-ab"),
                peering(A, E, "link-ae"),
                peering(B, E, "link-be"),
                peering(C, E, "link-ce"),
            ];
            build_with(&peerings, &[R, A, B, C, E]).await.0
        }

        /// `node` connects observed at `substrate` and reports its [lan_of]
        /// candidate.
        async fn connect_with_lan(asm: &Assembly, node: &str, substrate: &str) {
            connect(asm, node, substrate).await;
            asm.lan_candidates
                .start_session(ip(node), Some(lan_of(node)), Instant::now());
        }

        /// `node`'s proposed link to `peer`, if it is proposed.
        async fn link_to(asm: &Assembly, node: &str, peer: &str) -> Option<Link> {
            let psnap = asm.policy_mgr.get_current_snapshot();
            proposed_links(asm, &psnap, &ip(node))
                .await
                .expect("no lookup fails")
                .into_iter()
                .find(|link| link.zpr_addr == ip(peer))
        }

        /// `node`'s link to `peer` as `(lanPeer, zboltKey)`; panics if the link is
        /// not proposed.
        async fn lan_fields(
            asm: &Assembly,
            node: &str,
            peer: &str,
        ) -> (Option<SocketAddr>, Option<ZboltKey>) {
            let link = link_to(asm, node, peer)
                .await
                .unwrap_or_else(|| panic!("{node} is proposed no link to {peer}"));
            (link.lan_peer.map(SocketAddr::from), link.zbolt_key)
        }

        /// Assert that neither end of `a`-`b` gets LAN fields.
        async fn assert_no_lan_fields(asm: &Assembly, a: &str, b: &str) {
            assert_eq!(lan_fields(asm, a, b).await, (None, None), "{a} -> {b}");
            assert_eq!(lan_fields(asm, b, a).await, (None, None), "{b} -> {a}");
        }

        /// The key both ends of `a`-`b` get; asserts they get the same one.
        async fn pair_key_of(asm: &Assembly, a: &str, b: &str) -> ZboltKey {
            let (_, ab) = lan_fields(asm, a, b).await;
            let (_, ba) = lan_fields(asm, b, a).await;
            let ab = ab.unwrap_or_else(|| panic!("{a} -> {b} has no key"));
            assert_eq!(
                Some(&ab),
                ba.as_ref(),
                "both ends of {a}-{b} get the same key"
            );
            ab
        }

        #[tokio::test]
        async fn same_public_ip_gets_lan_fields() {
            let asm = build_same_site().await;
            connect_with_lan(&asm, A, SITE_A).await;
            connect_with_lan(&asm, B, SITE_B).await;
            assert_eq!(lan_fields(&asm, A, B).await.0, Some(lan_of(B)));
            assert_eq!(lan_fields(&asm, B, A).await.0, Some(lan_of(A)));
            pair_key_of(&asm, A, B).await;
            // `peer` is still the public address: the LAN fields only add to it.
            let link = link_to(&asm, A, B).await.unwrap();
            assert_eq!(link.peer.map(SocketAddr::from), Some(sa(SITE_B)));
        }

        #[tokio::test]
        async fn an_ipv4_mapped_observation_compares_equal() {
            let asm = build_same_site().await;
            connect_with_lan(&asm, A, "[::ffff:203.0.113.7]:40001").await;
            connect_with_lan(&asm, B, SITE_B).await;
            assert_eq!(lan_fields(&asm, A, B).await.0, Some(lan_of(B)));
            assert_eq!(lan_fields(&asm, B, A).await.0, Some(lan_of(A)));
        }

        #[tokio::test]
        async fn only_the_end_with_a_candidate_is_named() {
            let asm = build_same_site().await;
            connect_with_lan(&asm, A, SITE_A).await;
            connect(&asm, B, SITE_B).await;
            assert_eq!(lan_fields(&asm, B, A).await.0, Some(lan_of(A)));
            assert_eq!(lan_fields(&asm, A, B).await.0, None);
            pair_key_of(&asm, A, B).await;
        }

        #[tokio::test]
        async fn different_public_ips_get_none() {
            let asm = build_same_site().await;
            connect_with_lan(&asm, A, SITE_A).await;
            connect_with_lan(&asm, B, "198.51.100.20:40002").await;
            assert_no_lan_fields(&asm, A, B).await;
        }

        #[tokio::test]
        async fn neither_end_with_a_candidate_gets_none() {
            let asm = build_same_site().await;
            connect(&asm, A, SITE_A).await;
            connect(&asm, B, SITE_B).await;
            assert_no_lan_fields(&asm, A, B).await;
        }

        #[tokio::test]
        async fn a_policy_address_on_either_end_gets_none() {
            let asm = build_same_site().await;
            connect_with_lan(&asm, C, SITE_C).await;
            connect_with_lan(&asm, E, SITE_E).await;
            assert_no_lan_fields(&asm, C, E).await;
        }

        #[tokio::test]
        async fn relay_links_never_get_lan_fields() {
            let asm = build_same_site().await;
            connect_with_lan(&asm, R, SITE_R).await;
            connect_with_lan(&asm, A, SITE_A).await;
            assert_no_lan_fields(&asm, R, A).await;
        }

        /// A policy address on any link of the peer keeps the pair out, as one on any
        /// link of this end does: the gate is the same from both ends. Here policy
        /// declares B's address (at the site's public IP) only on its link to C, not on
        /// A-B, and B's stored claim is that policy address.
        #[tokio::test]
        async fn a_policy_address_on_another_link_of_the_peer_gets_none() {
            let mut b_c = peering(B, C, "link-bc");
            b_c.substrate_a = Some(NetAddr::new_for_ip_or_host("203.0.113.7", 7010));
            let peerings = [
                peering(R, A, "link-ra"),
                peering(R, B, "link-rb"),
                peering(A, B, "link-ab"),
                b_c,
            ];
            let asm = build_with(&peerings, &[R, A, B, C]).await.0;
            connect_with_lan(&asm, A, SITE_A).await;
            connect_with_lan(&asm, B, "203.0.113.7:7010").await;
            assert_no_lan_fields(&asm, A, B).await;
        }

        /// A build from a policy snapshot older than the current one (a queued
        /// `SetTopology`) evicts no key: it may lack a pair the current policy has, whose
        /// key the other end already holds.
        #[tokio::test]
        async fn a_build_from_an_older_policy_evicts_no_key() {
            let without_ab = [peering(R, A, "link-ra"), peering(R, B, "link-rb")];
            let asm = build_with(&without_ab, &[R, A, B]).await.0;
            let old_psnap = asm.policy_mgr.get_current_snapshot();
            let with_ab = [
                peering(R, A, "link-ra"),
                peering(R, B, "link-rb"),
                peering(A, B, "link-ab"),
            ];
            let cns: Vec<(IpAddr, &str)> = [R, A, B].iter().map(|n| (ip(n), *n)).collect();
            asm.policy_mgr
                .update_policy_from_container_bytes(
                    crate::test_helpers::policy_with_peerings_and_node_cns(&with_ab, &cns),
                )
                .await
                .unwrap();
            connect_with_lan(&asm, A, SITE_A).await;
            connect_with_lan(&asm, B, SITE_B).await;
            let key = pair_key_of(&asm, A, B).await;
            let stale = proposed_links(&asm, &old_psnap, &ip(A)).await.unwrap();
            assert!(stale.iter().all(|link| link.zpr_addr != ip(B)));
            assert_eq!(pair_key_of(&asm, A, B).await, key);
        }

        #[tokio::test]
        async fn two_pairs_never_share_a_key() {
            let asm = build_same_site().await;
            connect_with_lan(&asm, A, SITE_A).await;
            connect_with_lan(&asm, B, SITE_B).await;
            connect_with_lan(&asm, E, SITE_E).await;
            let ab = pair_key_of(&asm, A, B).await;
            let ae = pair_key_of(&asm, A, E).await;
            let be = pair_key_of(&asm, B, E).await;
            assert_ne!(ab, ae);
            assert_ne!(ab, be);
            assert_ne!(ae, be);
        }

        #[tokio::test]
        async fn a_session_start_rotates_the_key() {
            let asm = build_same_site().await;
            connect_with_lan(&asm, A, SITE_A).await;
            connect_with_lan(&asm, B, SITE_B).await;
            let k1 = pair_key_of(&asm, A, B).await;
            {
                let ops = asm.topo_mgr.ops().await;
                crate::vsapi_worker::session_start_pair_change(&asm, &ops, &ip(B), Some(lan_of(B)));
            }
            let k2 = pair_key_of(&asm, A, B).await;
            assert_ne!(k1, k2);
            assert_eq!(asm.lan_candidates.get(&ip(B)), Some(lan_of(B)));
        }

        #[tokio::test]
        async fn a_first_sync_keeps_the_key() {
            let asm = build_same_site().await;
            connect_with_lan(&asm, A, SITE_A).await;
            connect_with_lan(&asm, B, SITE_B).await;
            let k1 = pair_key_of(&asm, A, B).await;
            let mut state = VssState {
                first_sync: FirstSync::Pending(clear_failed_pairs(&asm, &ip(B)).await),
                ..Default::default()
            };
            complete_first_sync(&mut state, &asm, &ip(B)).await;
            assert_eq!(pair_key_of(&asm, A, B).await, k1);
        }

        #[tokio::test]
        async fn the_key_goes_when_the_pair_leaves_the_topology() {
            let asm = build_same_site().await;
            connect_with_lan(&asm, A, SITE_A).await;
            connect_with_lan(&asm, B, SITE_B).await;
            let k1 = pair_key_of(&asm, A, B).await;
            end_session(&asm, B).await;
            assert!(link_to(&asm, A, B).await.is_none());
            connect_with_lan(&asm, B, SITE_B).await;
            assert_ne!(pair_key_of(&asm, A, B).await, k1);
        }
    }
}
