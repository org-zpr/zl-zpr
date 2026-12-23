//! Each node's VSS service is managed by a worker here on the VS side.

use futures::StreamExt;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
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
use crate::node_auth::AuthRequest;
use crate::policy_mgr::{PolicySnapshot, ResolvedPeer};
use crate::vss::VssCmd;

/// Default timeout for a single Cap'n Proto RPC call.
const DEFAULT_RPC_TIMEOUT: Duration = Duration::from_secs(10);

/// Minimum (and initial) timeout for a ping RPC call.
const PING_MIN_TIMEOUT: Duration = Duration::from_secs(1);

/// What the node acked of the state that is acked by content: its
/// configuration (the AAA network, the one parameter it carries) and the
/// services list, as last sent and acked under this worker. `None` until
/// the first ack, so a new worker sends both once, and again after a send
/// that got no ack, which may have reached the node. The topology is acked
/// by version instead ([crate::node_topology]).
#[derive(Debug, Default)]
struct Acked {
    aaa_net: Option<String>,
    services: Option<Vec<ServiceDescriptor>>,
}

/// The worker's sends of pending authentication requests, one slot per
/// kind, each holding its send while it runs ([send_auth_requests]). They
/// run beside the worker, not in it, so a node that lets those calls time
/// out holds up nothing else the worker sends: its configuration, services
/// and topology, its core-visa renewal, and its visa queues. Nor does one
/// kind hold up the other: a node's hanging revocations do not delay its
/// re-authentication requests. At most one send of each kind runs at a
/// time, and the worker aborts them when it exits.
#[derive(Default)]
struct AuthSend {
    revoke: Option<tokio::task::JoinHandle<()>>,
    reauthenticate: Option<tokio::task::JoinHandle<()>>,
}

impl AuthSend {
    /// The slot of the send of `kind`.
    fn slot(&mut self, kind: AuthRequest) -> &mut Option<tokio::task::JoinHandle<()>> {
        match kind {
            AuthRequest::Revoke => &mut self.revoke,
            AuthRequest::Reauthenticate => &mut self.reauthenticate,
        }
    }
}

impl Drop for AuthSend {
    /// Abort the sends still running: their worker is gone.
    fn drop(&mut self) {
        for send in [self.revoke.take(), self.reauthenticate.take()]
            .into_iter()
            .flatten()
        {
            send.abort();
        }
    }
}

/// How many authentication calls one send keeps in flight at once
/// ([send_auth_requests]), per kind.
const AUTH_CALLS_IN_FLIGHT: usize = 8;

/// The first wait before a worker tries a failed connect again, and the
/// longest: each failure doubles it up to the longest.
const CONNECT_RETRY_FIRST: Duration = Duration::from_secs(1);
const CONNECT_RETRY_MAX: Duration = Duration::from_secs(30);

/// Whether a worker of `node`'s VSS under `registration` is still the
/// node's: the registration is the node's current one
/// ([crate::node_topology::NodeTopologies::registration]). A worker that is
/// not sends nothing more, and stops: a later registration started the
/// worker that serves the node now, or its session ended.
fn is_current(asm: &Assembly, node: &IpAddr, registration: u64) -> bool {
    asm.node_topologies.registration(node) == Some(registration)
}

/// Run-loop for a thread that manages a VSS connection to a node.
///
/// `node_addr` is the nodes ZPR address and the socket that its VSS is listening on.
/// `registration` is the node's VSS registration this worker serves
/// ([crate::node_topology]): the worker runs, and sends, only while it is
/// current ([is_current]).
pub async fn vss_worker_loop(
    asm: Arc<Assembly>,
    node_addr: SocketAddr,
    registration: u64,
    mut cmd_rx: mpsc::Receiver<VssCmd>,
) {
    let node = node_addr.ip();
    let Some(vss_handle) = connect_while_current(&asm, node_addr, registration, &mut cmd_rx).await
    else {
        return;
    };

    info!(target: VSS, "now connected to VSS at {}", node_addr);
    let mut acked = Acked::default();
    let mut auth = AuthSend::default();
    do_housekeeping(
        &mut acked,
        &mut auth,
        &asm,
        &node_addr,
        registration,
        &vss_handle,
    )
    .await;

    let ping_timeout = tokio::time::sleep(config::VSS_PING_INTERVAL);
    tokio::pin!(ping_timeout);
    let mut ping_failures = 0;

    let mut heartbeat = tokio::time::interval(config::VSS_HEARTBEAT_INTERVAL);
    heartbeat.set_missed_tick_behavior(MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            cmd_opt = cmd_rx.recv() => {
                let Some(cmd) = cmd_opt else {
                    // Uh oh - channel closed.
                    warn!(target: VSS, "command channel closed for VSS worker for {}", node_addr);
                    break;
                };
                if !is_current(&asm, &node, registration) {
                    info!(target: VSS, "VSS worker for {node_addr} under registration {registration} is no longer the node's; exiting");
                    refuse_command(cmd);
                    break;
                }
                match cmd {
                    VssCmd::Stop() => {
                        info!(target: VSS, "stop called on VSS worker for {}", node_addr);
                        break;
                    }
                    VssCmd::PushVisas(visas, resp_tx) => {
                        if let Err(e) = resp_tx.send(push_queued_visas(&asm, &node, &vss_handle, visas).await) {
                            error!(target: VSS, "failed to send response for push-visas command: {:?}", e);
                            asm.counters.incr(CounterType::VssErrors);
                        }
                    }
                    VssCmd::Push => {
                        push_desired(&mut acked, &mut auth, &asm, &node, registration, &vss_handle).await;
                    }
                }
            }

            _ = heartbeat.tick() => {
                if !is_current(&asm, &node, registration) {
                    info!(target: VSS, "VSS worker for {node_addr} under registration {registration} is no longer the node's; exiting");
                    break;
                }
                do_housekeeping(&mut acked, &mut auth, &asm, &node_addr, registration, &vss_handle).await;
            }

            () = &mut ping_timeout => {
                if !is_current(&asm, &node, registration) {
                    info!(target: VSS, "VSS worker for {node_addr} under registration {registration} is no longer the node's; exiting");
                    break;
                }
                let ping_dur = PING_MIN_TIMEOUT + Duration::from_secs(ping_failures);
                match rpc_with_timeout("ping", ping_dur, vss_handle.ping_request().send().promise).await {
                    Ok(ping_response_rdr) => {
                        match ping_response_rdr.get().unwrap().get_res().unwrap().which().unwrap() {
                            v1::ok_or_error::Which::Ok(_) => {
                                trace!(target: VSS, "ping to VSS at {} succeeded", node_addr);
                                // Liveness counts only from the VSS that serves the node now.
                                if is_current(&asm, &node, registration) {
                                    asm.actor_mgr.update_node_last_seen(&node).await.ok(); // Ignore errors.
                                }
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

/// Connect to the VSS at `vss_addr` ([open_vss]), trying again with backoff
/// after a failure while `registration` is the node's current one
/// ([is_current]). Commands that arrive meanwhile are answered as if the
/// connection were down ([refuse_command]), except a stop, which ends the
/// attempt. `None` once the worker is to stop.
async fn connect_while_current(
    asm: &Assembly,
    vss_addr: SocketAddr,
    registration: u64,
    cmd_rx: &mut mpsc::Receiver<VssCmd>,
) -> Option<v1::v_s_s_handle::Client> {
    let mut backoff = CONNECT_RETRY_FIRST;
    loop {
        if !is_current(asm, &vss_addr.ip(), registration) {
            info!(target: VSS, "VSS worker for {vss_addr} under registration {registration} is no longer the node's; not connecting");
            return None;
        }
        info!(target: VSS, "connecting to VSS at {}", vss_addr);
        match open_vss(asm, vss_addr, registration).await {
            Ok(handle) => return Some(handle),
            Err(e) => {
                error!(target: VSS, "failed to connect to VSS at {vss_addr}: {e}; trying again in {backoff:?}");
                asm.counters.incr(CounterType::VssErrors);
            }
        }
        let retry_at = tokio::time::Instant::now() + backoff;
        loop {
            tokio::select! {
                () = tokio::time::sleep_until(retry_at) => break,
                cmd = cmd_rx.recv() => match cmd {
                    None | Some(VssCmd::Stop()) => return None,
                    Some(cmd) => refuse_command(cmd),
                },
            }
        }
        backoff = (backoff * 2).min(CONNECT_RETRY_MAX);
    }
}

/// Answer `cmd` as a worker with no connection to its VSS does: a caller
/// waiting for a reply gets [VssSyncError::ConnClosed]. What a push would
/// have sent is sent by the worker that serves the node once it is
/// connected.
fn refuse_command(cmd: VssCmd) {
    match cmd {
        VssCmd::PushVisas(_, resp_tx) => {
            let _ = resp_tx.send(Err(VssSyncError::ConnClosed));
        }
        VssCmd::Stop() | VssCmd::Push => {}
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

/// Open the VSS connection to the node whose VSS listens on `node_addr`, for
/// the worker serving `registration`: a ready-to-use VSS handle client
/// ([vss_connect]). In a test, a stub VSS that the
/// decision-test harness registered for `node_addr` answers instead
/// ([crate::vss_mgr::VssMgr::stub_vss]); the `connect` RPC still runs.
async fn open_vss(
    asm: &Assembly,
    node_addr: SocketAddr,
    registration: u64,
) -> Result<v1::v_s_s_handle::Client, VssSyncError> {
    #[cfg(test)]
    if let Some(stub) = asm.vss_mgr.stub_vss(&node_addr) {
        return vss_open_handle(stub.serve(), registration).await;
    }
    vss_connect(asm.config.get_vs_addr(), node_addr, registration).await
}

/// Perform TCP connect (from `local`, see [connect_from]), TLS handshake,
/// Cap'n Proto RPC bootstrap, and the initial connect RPC under
/// `registration` ([vss_open_handle]), returning a ready-to-use VSS handle
/// client.
///
/// Every phase is bounded: the TCP connect and the TLS handshake together by
/// [DEFAULT_RPC_TIMEOUT], the connect RPC by its own. An attempt that fails
/// after the RPC system started stops it, which closes the connection, so a
/// worker that retries leaves nothing behind.
async fn vss_connect(
    local: IpAddr,
    node_addr: SocketAddr,
    registration: u64,
) -> Result<v1::v_s_s_handle::Client, VssSyncError> {
    let transport = async {
        let sock = connect_from(local, node_addr)
            .await
            .map_err(|e| VssSyncError::Internal(format!("TCP connect from {local}: {e}")))?;
        tls_connect()
            .connect(node_addr.ip().into(), sock)
            .await
            .map_err(|e| VssSyncError::Internal(format!("TLS handshake: {e}")))
    };
    let tls = tokio::time::timeout(DEFAULT_RPC_TIMEOUT, transport)
        .await
        .map_err(|_| {
            VssSyncError::Timeout(format!(
                "TCP connect and TLS handshake with {node_addr} took over {DEFAULT_RPC_TIMEOUT:?}"
            ))
        })??;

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
    let rpc_task = tokio::task::spawn_local(rpc_system);

    let handle = vss_open_handle(vss_service, registration).await;
    if handle.is_err() {
        rpc_task.abort();
    }
    handle
}

/// The initial `connect` RPC on a node's `VisaSupportService`, returning its VSS
/// handle client. It names `registration`, the registration the worker
/// serves: the node refuses the connect, and every later call on a handle,
/// once it has accepted a newer registration (vs.capnp `VSSConnectRequest`).
async fn vss_open_handle(
    vss_service: v1::visa_support_service::Client,
    registration: u64,
) -> Result<v1::v_s_s_handle::Client, VssSyncError> {
    let mut req = vss_service.connect_request();
    req.get().init_req().set_registration(registration);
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

/// One heartbeat of the worker for the node whose VSS listens on `vss_addr`: push
/// what the node should hold ([push_desired]), J9 core-visa renewal, then the
/// pending visa and revoke queues.
async fn do_housekeeping(
    acked: &mut Acked,
    auth: &mut AuthSend,
    asm: &Arc<Assembly>,
    vss_addr: &SocketAddr,
    registration: u64,
    vss_handle: &v1::v_s_s_handle::Client,
) {
    let node_addr = &vss_addr.ip();
    push_desired(acked, auth, asm, node_addr, registration, vss_handle).await;
    if !is_current(asm, node_addr, registration) {
        return;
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

    if !is_current(asm, node_addr, registration) {
        return;
    }
    send_pending_visas(asm, node_addr, vss_handle).await;
    if !is_current(asm, node_addr, registration) {
        return;
    }
    send_pending_revokes(asm, node_addr, vss_handle).await;
}

/// Push `node_addr` what it should hold and has not acked, each part built
/// from current state now: its configuration and its services list, each
/// sent while it differs from what the node last acked ([Acked]), its
/// topology ([send_topology]), then the authentication revocations and
/// re-authentication requests pending for it, which a send beside the worker
/// carries ([AuthSend]). Called at every heartbeat and on a [VssCmd::Push]; a
/// part that fails is sent again the next time.
///
/// The policy and the topology are read in one locked step with the check
/// that this worker's registration is current
/// ([crate::node_topology::NodeTopologies::deliverable]), so the node is sent
/// nothing an install that cut it off published: that install forgot the
/// registration first.
///
/// The pending authentication requests are read before that step (their
/// lock comes first), and the re-authentication requests are sent only once
/// the node holds the services list built from that step's policy. An
/// install publishes its policy before it records its requests, and the
/// housekeeper records one only for an install already published
/// ([crate::auth_sweep]), so a request read first was recorded under the
/// policy read after it or an older one: the node is never asked to
/// re-authenticate ahead of the services list. A node that has not acked
/// the list keeps the requests pending for the next push. Revocations do not
/// depend on the list. While an earlier send of a kind is still running, the
/// requests of that kind stay pending for the push after it ends.
async fn push_desired(
    acked: &mut Acked,
    auth: &mut AuthSend,
    asm: &Arc<Assembly>,
    node_addr: &IpAddr,
    registration: u64,
    vss_handle: &v1::v_s_s_handle::Client,
) {
    let revokes = asm.auth_requests.pending(AuthRequest::Revoke, node_addr);
    let reauths = asm
        .auth_requests
        .pending(AuthRequest::Reauthenticate, node_addr);
    let Some(deliverable) = asm
        .node_topologies
        .deliverable(asm, node_addr, registration)
    else {
        return;
    };
    #[cfg(test)]
    crate::visareq_worker::race_gate::pause_if_gated(
        node_addr,
        crate::visareq_worker::race_gate::Point::AfterSendCheck,
    )
    .await;
    send_configuration(acked, asm, node_addr, vss_handle).await;
    let holds_services =
        send_services(acked, asm, &deliverable.policy, node_addr, vss_handle).await;
    if let Some((version, links)) = deliverable.topology {
        send_topology(asm, node_addr, registration, version, &links, vss_handle).await;
    }
    let mut sends = vec![(AuthRequest::Revoke, revokes)];
    if holds_services {
        sends.push((AuthRequest::Reauthenticate, reauths));
    }
    for (kind, pending) in sends {
        let slot = auth.slot(kind);
        let running = slot.as_ref().is_some_and(|send| !send.is_finished());
        if running || pending.is_empty() {
            continue;
        }
        *slot = Some(tokio::task::spawn_local(send_auth_requests(
            asm.clone(),
            *node_addr,
            registration,
            kind,
            pending,
            vss_handle.clone(),
        )));
    }
}

/// Send `node` each entry of `pending`, the requests of `kind` pending for
/// it ([crate::node_auth::AuthRequests::pending]), each in a call of its own
/// ([send_auth_request]), up to [AUTH_CALLS_IN_FLIGHT] at once: a node that
/// lets the calls time out costs the send one RPC timeout per that many
/// entries, not one per entry, and a large batch does not flood the
/// connection its visa calls share.
async fn send_auth_requests(
    asm: Arc<Assembly>,
    node: IpAddr,
    registration: u64,
    kind: AuthRequest,
    pending: crate::node_auth::Pending,
    vss_handle: v1::v_s_s_handle::Client,
) {
    let sends = pending
        .iter()
        .map(|entry| send_auth_request(&asm, node, registration, kind, *entry, &vss_handle));
    futures::stream::iter(sends)
        .buffer_unordered(AUTH_CALLS_IN_FLIGHT)
        .collect::<Vec<()>>()
        .await;
}

/// Send `node` the request of `kind` for one pending `entry`, in a call of
/// its own, so it is acked on its own and an entry the node acked is never
/// sent again: the node answers a call naming several actors with a count
/// that cannot tell which of them it failed on (it skips the addresses it
/// does not know, contract K1). Nothing is sent if the worker's
/// `registration` is no longer current, or the entry is no longer pending
/// under its stamp (an earlier send acked it after the push read it). The
/// entry is removed once the node acks it under `registration`, if that is
/// still current: an ack from a VSS a later registration replaced counts for
/// nothing, as a topology ack does. A reply that carries an error, a refusal
/// or a failed call leaves the entry pending, for the next push.
async fn send_auth_request(
    asm: &Assembly,
    node: IpAddr,
    registration: u64,
    kind: AuthRequest,
    entry: (IpAddr, u64),
    vss_handle: &v1::v_s_s_handle::Client,
) {
    if !is_current(asm, &node, registration) || !asm.auth_requests.is_pending(kind, &node, &entry) {
        return;
    }
    let addrs = [entry.0];
    let answered = match kind {
        AuthRequest::Revoke => vss_do_revoke_auths(vss_handle, &addrs).await,
        AuthRequest::Reauthenticate => vss_do_request_auths(vss_handle, &addrs).await,
    };
    match answered {
        Ok(_) => {
            debug!(target: VSS, "node {node} acked {kind:?} of {}", entry.0);
            asm.auth_requests.acked(kind, &node, &[entry], || {
                is_current(asm, &node, registration)
            });
        }
        Err(e) => {
            warn!(target: VSS, "node {node} did not ack {kind:?} of {}, sending it again: {e}", entry.0);
            asm.counters.incr(CounterType::VssErrors);
        }
    }
}

/// If there are pending visas for this node, use VSS api to send them over.
/// Update DB state if we are successful.
async fn send_pending_visas(
    asm: &Assembly,
    node_addr: &IpAddr,
    vss_handle: &v1::v_s_s_handle::Client,
) {
    // Ingress copies wait for the other hops' acks (operator decision, 2026-11-13): see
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

/// Send `node_addr` its configuration, its AAA network, if it has not acked
/// it ([Acked]). The AAA network is stored in the actor properties, but it is
/// statically tied to the node's ZPR address, so it is recomputed here.
async fn send_configuration(
    acked: &mut Acked,
    asm: &Arc<Assembly>,
    node_addr: &IpAddr,
    vss_handle: &v1::v_s_s_handle::Client,
) {
    let aaa_net = net_mgr::aaa_network_for_node(node_addr).to_string();
    if acked.aaa_net.as_ref() == Some(&aaa_net) {
        return;
    }
    let params = vec![Param::new_str(pname::AAA_PREFIX.into(), aaa_net.clone())];
    debug!(target: VSS, "sending configure to VSS at {node_addr}");
    match vss_do_configure(vss_handle, &params).await {
        Ok(_) => {
            debug!(target: VSS, "{node_addr} configured successfully");
            acked.aaa_net = Some(aaa_net);
        }
        Err(e) => {
            // It may have reached the node: what the node holds is unknown.
            acked.aaa_net = None;
            warn!(target: VSS, "failed to configure VSS at {node_addr}: {e}");
            asm.counters.incr(CounterType::VssErrors);
        }
    }
}

/// Send `node_addr` the authentication services list of `policy` if it
/// differs from the one the node last acked ([Acked]). Returns whether the
/// node holds that list now: it acked it in this call or earlier.
async fn send_services(
    acked: &mut Acked,
    asm: &Assembly,
    policy: &PolicySnapshot,
    node_addr: &IpAddr,
    vss_handle: &v1::v_s_s_handle::Client,
) -> bool {
    let mut services = crate::actor_mgr::auth_services_list(policy.policy());
    // Policy lists them in no fixed order: compare and send them in one.
    services.sort_by(|x, y| x.service_id.cmp(&y.service_id));
    if acked.services.as_ref() == Some(&services) {
        return true;
    }
    debug!(target: VSS, "sending auth services list ({} entries) to VSS at {}", services.len(), node_addr);
    match vss_do_set_services(vss_handle, &services).await {
        Ok(()) => {
            debug!(target: VSS, "auth services list sent to VSS at {}", node_addr);
            acked.services = Some(services);
            true
        }
        Err(e) => {
            // It may have reached the node: what the node holds is unknown.
            acked.services = None;
            error!(target: VSS, "failed to send auth services list to VSS at {}: {}", node_addr, e);
            asm.counters.incr(CounterType::VssErrors);
            false
        }
    }
}

/// Send `node_addr` its desired topology `links` at `version`, which its
/// worker under `registration` read as not acked
/// ([crate::node_topology::NodeTopologies::deliverable]); then, once the node
/// echoes the version, queue the ack ([crate::journal::TopologyAck]) and wait
/// for it. Called by [push_desired].
///
/// A send that fails, or an echo of another version, is retried at the next
/// heartbeat. Nothing is sent, and no ack is queued, while the acked version
/// is the desired one, so an idle network commits no topology operation.
async fn send_topology(
    asm: &Arc<Assembly>,
    node_addr: &IpAddr,
    registration: u64,
    version: u64,
    links: &[Link],
    vss_handle: &v1::v_s_s_handle::Client,
) {
    debug!(target: VSS, "sending topology version {version} ({} links) to node {node_addr}", links.len());
    match vss_do_set_topology(vss_handle, version, links).await {
        Ok(echoed) if echoed == version => {}
        Ok(echoed) => {
            warn!(target: VSS, "node {node_addr} answered topology version {version} with version {echoed}; sending it again");
            return;
        }
        Err(e) => {
            error!(target: VSS, "failed to send topology version {version} to node {node_addr}: {e}");
            asm.counters.incr(CounterType::VssErrors);
            return;
        }
    }
    let ack = crate::journal::TopologyAck {
        node: *node_addr,
        registration,
        version,
    };
    match crate::journal::topology_acked(asm, ack).await {
        Ok(outcome) => {
            debug!(target: VSS, "node {node_addr} acked topology version {version}: {outcome:?}");
        }
        Err(e) => {
            warn!(target: VSS, "node {node_addr} acked topology version {version}, but the ack did not commit: {e}");
        }
    }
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
/// `revokeAuthentication` RPC, returning the number processed, or the error
/// the reply carries ([auth_ack]).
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
    auth_ack(
        revoke_response_rdr.get()?.get_ack()?,
        "revoke-auths",
        addrs.len(),
    )
}

/// Read the `Ack` of an authentication request (`label`) that named `sent`
/// addresses: the number processed, or the error it carries. A reply with an
/// error acks nothing, even one that is `ok` with some addresses processed: the
/// caller sends them all again, which the node's handling makes safe (contract
/// K1). A reply with fewer processed and no error is a whole ack: the node
/// skipped the addresses it does not know, and would skip them again.
fn auth_ack(ack: v1::ack::Reader<'_>, label: &str, sent: usize) -> Result<usize, VssSyncError> {
    let processed = ack.get_processed() as usize;
    if ack.has_error() {
        let err_obj = ApiResponseError::try_from(ack.get_error()?)?;
        if ack.get_ok() {
            error!(target: VSS, "{label} failed in part: {processed} of {sent} processed, error code={:?} msg={}; none counts as acked",
                err_obj.code, err_obj.message);
        }
        return Err(err_obj.into());
    }
    if !ack.get_ok() {
        return Err(VssSyncError::Internal(format!(
            "{label} answered not ok with no error"
        )));
    }
    Ok(processed)
}

/// Ask the node to start re-authentication for the given ZPR addresses via
/// the `requestAuthentication` RPC, returning the number positively ack'd
/// (contract K1, zipline#123), read by [auth_ack] as for [vss_do_revoke_auths]:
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
    auth_ack(
        request_response_rdr.get()?.get_ack()?,
        "request-auths",
        addrs.len(),
    )
}

/// Send the node `services` via the `setServices` RPC.
async fn vss_do_set_services(
    vss_handle: &v1::v_s_s_handle::Client,
    services: &[ServiceDescriptor],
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

/// Configure the node with `params` via the `configure` RPC.
async fn vss_do_configure(
    vss_handle: &v1::v_s_s_handle::Client,
    params: &[Param],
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

/// Send a node `links` at topology `version` via the `setTopology` RPC, and
/// return the version its reply echoes. The links are built at apply
/// ([crate::node_topology]); each names its peer's ZPR address and CN and
/// carries no visas (J8): a relay asks for a joining peer's bootstrap visas when
/// that peer's link comes up (`requestBootstrapVisas`, see
/// [crate::visa_bootstrap]).
async fn vss_do_set_topology(
    vss_handle: &v1::v_s_s_handle::Client,
    version: u64,
    links: &[Link],
) -> Result<u64, VssSyncError> {
    let mut req = vss_handle.set_topology_request();
    let mut req_builder = req.get();
    req_builder.set_version(version);
    let mut peer_list_builder = req_builder.init_links(links.len() as u32);
    for (i, link) in links.iter().enumerate() {
        let mut peer_builder = peer_list_builder.reborrow().get(i as u32);
        link.write_to(&mut peer_builder);
    }
    let response_rdr =
        rpc_with_timeout("set-topology", DEFAULT_RPC_TIMEOUT, req.send().promise).await?;
    let response = response_rdr.get()?;
    check_ok_or_error(response.get_res()?)?;
    Ok(response.get_version())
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
///   `peer` is the other end's. `reverse_dial` says which end dials, the same at both
///   ends ([crate::topology_mgr::TopologyMgr::is_reversed_pair]); a relay link never
///   sets it;
/// - a direct link gets the **LAN fields** (ZBOLT v1.1, org-zpr/zl-zipline#340) only
///   under the same-public-IP gate ([lan_gate_holds]) and when either end has a LAN
///   candidate: `lan_peer` is the peer's candidate, if it has one, and `zbolt_key` the
///   pair's key ([crate::topology_mgr::TopologyMgr::zbolt_key]). If `psnap` is the
///   current policy, every other pair of `node_addr` loses a key older than this build
///   ([crate::topology_mgr::TopologyMgr::retain_zbolt_keys_for]).
///
/// A known address is [known_substrate_addr]. A lookup that fails, or a key that cannot
/// be minted, is an error: the caller ([crate::node_topology]) keeps the node's previous
/// links, never a guess.
pub(crate) fn proposed_links(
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
    let own_addr = known_substrate_addr(asm, own_policy_addr, node_addr)?;
    let own_lan = asm.lan_candidates.get(node_addr);
    let own_has_policy_addr = has_policy_addr(psnap, node_addr);
    let mut links = Vec::with_capacity(candidates.len());
    // The peers whose link got LAN fields: their pair keys are kept.
    let mut keep = Vec::new();
    for mut link in candidates {
        // `link.peer` holds the peer's policy address, if policy declares one.
        let peer_policy_addr = link.peer.clone().map(SocketAddr::from);
        let peer_addr = known_substrate_addr(asm, peer_policy_addr, &link.zpr_addr)?;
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
        link.reverse_dial =
            !is_relay_link && asm.topo_mgr.is_reversed_pair(node_addr, &link.zpr_addr);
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

/// The known substrate address of `node` (zl-zipline#255): `policy_addr`, its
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
/// plays no part (zl-zipline#287): it exits on its own after missed VSS
/// pings while the VS-API session stays up, and gating on it dropped healthy direct
/// links from every topology built in that window.
///
/// Accepted trade-off (operator, 2026-12-03). A Zode that vanishes without a disconnect
/// keeps its observation known until its actor is removed: by `notify_disconnect`, by
/// the departure removal ([crate::config::ZODE_DEPARTURE_GRACE] after a peer reports a
/// link of it `down`, zl-zipline#284), or by the startup cull (`ActorMgr::refresh_state`,
/// which runs only when the visa service starts and removes a node last seen more than
/// 4 h before). The longer window: a Zode that left while the visa service was down has
/// its actor restored at startup, and its links stay proposed. It has no VSS registration,
/// so a peer that owns the link is given no address to dial ([crate::node_topology],
/// "Delivery condition"); a peer that does not own it only punches there. So no failed
/// dial shows that it left: unless a peer still lists its link to it as `down`, which
/// starts a departure check, the actor stays until a later visa-service start finds it
/// stale, which may be never. The window is safe because a dial that reaches whoever
/// holds the address now is refused by the dialer's CN check (`check_keyed_peer`, `Refusal::WrongCn`, in
/// the core's `zode_links`): a peer is never linked to the wrong Zode. Upgrade path, if
/// the window ever matters: gate on VS-API liveness instead (for example the node's
/// last-seen time from its VS-API pings, every 5 s).
pub(crate) fn known_substrate_addr(
    asm: &Assembly,
    policy_addr: Option<SocketAddr>,
    node: &IpAddr,
) -> Result<Option<SocketAddr>, ServiceError> {
    if policy_addr.is_some() {
        return Ok(policy_addr);
    }
    match asm.actor_mgr.actor_reader().get_actor_by_zpr_addr(node) {
        Ok(actor) if actor.is_node() => Ok(crate::connection_control::substrate_claim(&actor)),
        Ok(_) | Err(crate::error::StoreError::NotFound(_)) => Ok(None),
        Err(e) => Err(ServiceError::from(e)),
    }
}

/// The candidate `Link`s of `node_addr`'s topology message: one per resolved peer, each
/// naming the peer's ZPR address and CN, with `peer` = the peer's policy address if
/// policy declares one. No link carries visas (J8). A link that failed with each end
/// dialing is left out until the pair is cleared (R13a, `TopologyMgr::is_failed_pair`).
/// [proposed_links] decides which candidates are sent, with which `peer`, and who dials.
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
        // R13a (ZODE_LINKS.md): the visa service owns the retry policy. Each end dialed
        // this link and reported it failed, so neither end is told about it until something about the pair
        // changes; dropping it from topology also closes it (R12).
        if asm
            .topo_mgr
            .is_failed_pair(node_addr, &peer.remote_zpr_addr)
        {
            info!(target: VSS, "link {link_id} between {node_addr} and {} was reported failed; left out of topology", peer.remote_zpr_addr);
            continue;
        }
        // The CN the peer's link certificate must carry (zl-zipline#221). A peer policy does
        // not name is left out (operator decision, 2026-11-11): its node would refuse an unnamed peer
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
            reverse_dial: false,
        });
    }
    links
}

#[cfg(test)]
mod delivery_tests;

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
            results.get().set_version(params.get()?.get_version());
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

    /// An ok ack with a short count and no error is a whole ack (the node
    /// skipped addresses it does not know, contract K1): `Ok(processed)`.
    #[tokio::test]
    async fn test_revoke_auths_short_count_without_error_is_an_ack() {
        let local = tokio::task::LocalSet::new();
        local
            .run_until(async {
                let handle = start_stub(StubVss {
                    ack_ok: true,
                    processed: 1,
                    ..Default::default()
                });
                let addrs: Vec<IpAddr> = vec![
                    "fd5a:5052:4000::a".parse().unwrap(),
                    "fd5a:5052:4000::b".parse().unwrap(),
                ];
                let n = vss_do_revoke_auths(&handle, &addrs)
                    .await
                    .expect("a short count without an error is an ack");
                assert_eq!(n, 1);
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
        let res =
            tokio::time::timeout(Duration::from_secs(5), vss_connect(vs_addr, listen_addr, 1))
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

    /// A VSS that accepts the TCP connection and then never answers the TLS
    /// handshake does not hold the worker: the attempt fails with a timeout,
    /// so a worker retrying its connect still gets to check its
    /// registration and its stop.
    #[tokio::test(start_paused = true)]
    async fn vss_connect_times_out_on_a_silent_peer() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listen_addr = listener.local_addr().unwrap();
        let held = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            std::future::pending::<()>().await;
            drop(sock);
        });

        let local: IpAddr = "127.0.0.1".parse().unwrap();
        let res = tokio::time::timeout(DEFAULT_RPC_TIMEOUT * 3, vss_connect(local, listen_addr, 1))
            .await
            .expect("vss_connect hung on a silent peer");
        assert!(
            matches!(res, Err(VssSyncError::Timeout(_))),
            "the attempt must fail with a timeout"
        );
        held.abort();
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
        /// `substrate`, and registers a VSS served by a live worker.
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
            asm.node_topologies.serve_for_test(asm, ip(node), tx);
            std::mem::forget(rx);
        }

        /// `node`'s VSS worker exits on its own (its command channel closes), as after
        /// missed VSS pings; its VS-API session, its node actor and its
        /// registration stay.
        fn stop_vss_worker(asm: &Assembly, node: &str) {
            let registration = asm.node_topologies.registration(&ip(node));
            let (tx, _closed) = tokio::sync::mpsc::channel(1);
            asm.node_topologies.register_for_test(
                asm,
                ip(node),
                registration.unwrap_or(asm.journal.position() + 1),
                Some(tx),
            );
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
            assert!(!asm.node_topologies.has_live_worker(&ip(A)));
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
        /// service sends `node`'s worker, such as a `Push` nudge.
        fn capture_vss(asm: &Assembly, node: &str) -> mpsc::Receiver<VssCmd> {
            let (tx, rx) = mpsc::channel(8);
            asm.node_topologies.serve_for_test(asm, ip(node), tx);
            rx
        }

        /// Whether a `Push` nudge reaches `rx` within a second.
        async fn nudged(rx: &mut mpsc::Receiver<VssCmd>) -> bool {
            matches!(
                tokio::time::timeout(Duration::from_secs(1), rx.recv()).await,
                Ok(Some(VssCmd::Push))
            )
        }

        /// `node`'s desired links, by peer ZPR address: `peer -> Link.peer`.
        fn desired_links_of(asm: &Assembly, node: &str) -> HashMap<IpAddr, Option<SocketAddr>> {
            let (_, links) = asm
                .node_topologies
                .desired(&ip(node))
                .expect("the node is registered");
            links
                .into_iter()
                .map(|link| (link.zpr_addr, link.peer.map(SocketAddr::from)))
                .collect()
        }

        /// Register `node`'s VSS at the next log position, as its `registerVss`
        /// would, keeping the worker a test gave it, and return the
        /// registration.
        fn register(asm: &Assembly, node: &str) -> u64 {
            let registration = asm.journal.position() + 1;
            asm.node_topologies
                .register_for_test(asm, ip(node), registration, None);
            registration
        }

        /// A, then B, reports the A-B link `failed`: it failed with each end dialing
        /// (R13a). A report counts only from a node in the topology, so each is added
        /// to it first.
        async fn ab_fails_both_ways(asm: &Assembly) {
            for (reporter, peer_cn) in [(A, B), (B, A)] {
                asm.topo_mgr.add_node(ip(reporter)).unwrap();
                asm.topo_mgr.record_link_states(
                    &ip(reporter),
                    None,
                    vec![zpr::vsapi_types::LinkStateReport {
                        peer_cn: peer_cn.to_string(),
                        state: zpr::vsapi_types::LinkState::Failed,
                        attempt: 0,
                        lost: 0,
                    }],
                    &|| asm.policy_mgr.get_current_snapshot(),
                );
            }
            assert!(asm.topo_mgr.is_failed_pair(&ip(A), &ip(B)));
        }

        /// The topology step of a push by `node`'s worker under `registration`
        /// ([push_desired]): what it may send is read with its registration check,
        /// then sent.
        async fn send_topology_now(
            asm: &Arc<Assembly>,
            node: &IpAddr,
            registration: u64,
            stub: &v1::v_s_s_handle::Client,
        ) {
            let topology = asm
                .node_topologies
                .deliverable(asm, node, registration)
                .and_then(|deliverable| deliverable.topology);
            if let Some((version, links)) = topology {
                send_topology(asm, node, registration, version, &links, stub).await;
            }
        }

        /// A worker sends its node the desired topology until the node acks it, and
        /// then nothing: a second heartbeat neither sends nor commits anything.
        #[tokio::test]
        async fn a_worker_sends_the_desired_topology_until_it_is_acked() {
            tokio::task::LocalSet::new()
                .run_until(async {
                    let (asm, _db) = build().await;
                    connect(&asm, A, "192.0.2.10:7000").await;
                    let registration = register(&asm, A);
                    let topologies = Rc::new(RefCell::new(Vec::new()));
                    let stub = start_stub(StubVss {
                        topologies: topologies.clone(),
                        topology_failures: std::cell::Cell::new(1),
                        ..Default::default()
                    });

                    send_topology_now(&asm, &ip(A), registration, &stub).await;
                    assert!(topologies.borrow().is_empty(), "the first send fails");
                    assert!(asm.node_topologies.to_send(&ip(A), registration).is_some());

                    send_topology_now(&asm, &ip(A), registration, &stub).await;
                    assert_eq!(topologies.borrow().len(), 1);
                    assert!(asm.node_topologies.to_send(&ip(A), registration).is_none());
                    let position = asm.journal.position();

                    send_topology_now(&asm, &ip(A), registration, &stub).await;
                    assert_eq!(topologies.borrow().len(), 1, "nothing is sent again");
                    assert_eq!(asm.journal.position(), position, "nothing is committed");
                })
                .await;
        }

        /// #323 race 3, a superseded worker: a worker of a registration that a later
        /// one replaced sends nothing, and its ack is superseded and clears none of
        /// the node's failed pairs.
        #[tokio::test]
        async fn an_ack_from_a_replaced_worker_changes_nothing() {
            tokio::task::LocalSet::new()
                .run_until(async {
                    let (asm, _db) = build().await;
                    connect(&asm, A, "192.0.2.10:7000").await;
                    connect(&asm, B, "198.51.100.20:7001").await;
                    let old = register(&asm, A);
                    let version = asm.node_topologies.to_send(&ip(A), old).unwrap().0;
                    asm.node_topologies
                        .register_for_test(&asm, ip(A), old + 1, None);
                    ab_fails_both_ways(&asm).await;
                    let topologies = Rc::new(RefCell::new(Vec::new()));
                    let stub = start_stub(StubVss {
                        topologies: topologies.clone(),
                        ..Default::default()
                    });

                    send_topology_now(&asm, &ip(A), old, &stub).await;
                    assert!(
                        topologies.borrow().is_empty(),
                        "the old worker sends nothing"
                    );

                    let ack = crate::journal::TopologyAck {
                        node: ip(A),
                        registration: old,
                        version,
                    };
                    let outcome = crate::journal::topology_acked(&asm, ack).await.unwrap();
                    assert_eq!(
                        outcome,
                        crate::journal::Outcome::Superseded(
                            crate::node_topology::ACK_OF_OLD_REGISTRATION.into()
                        )
                    );
                    assert!(asm.topo_mgr.is_failed_pair(&ip(A), &ip(B)));
                })
                .await;
        }

        /// The first topology a node acks under a registration is a
        /// pair change (R13a): it clears the node's failed pairs, and the refresh that
        /// follows gives both ends the link again.
        #[tokio::test]
        async fn the_first_ack_clears_the_failed_pairs() {
            tokio::task::LocalSet::new()
                .run_until(async {
                    let (asm, _db) = build().await;
                    connect(&asm, A, "192.0.2.10:7000").await;
                    connect(&asm, B, "198.51.100.20:7001").await;
                    ab_fails_both_ways(&asm).await;
                    let b_registration = register(&asm, B);
                    let (version, _) = asm.node_topologies.desired(&ip(B)).unwrap();
                    asm.node_topologies
                        .record_ack(&ip(B), b_registration, version);
                    let a_registration = register(&asm, A);
                    assert!(!desired_links_of(&asm, A).contains_key(&ip(B)));
                    assert!(!desired_links_of(&asm, B).contains_key(&ip(A)));
                    let mut b_vss = capture_vss(&asm, B);

                    let stub = start_stub(StubVss::default());
                    send_topology_now(&asm, &ip(A), a_registration, &stub).await;

                    assert!(!asm.topo_mgr.is_failed_pair(&ip(A), &ip(B)));
                    assert!(desired_links_of(&asm, A).contains_key(&ip(B)));
                    assert!(desired_links_of(&asm, B).contains_key(&ip(A)));
                    assert!(nudged(&mut b_vss).await, "B is sent the link again");
                    assert!(
                        asm.node_topologies
                            .to_send(&ip(B), b_registration)
                            .is_some()
                    );
                })
                .await;
        }

        /// #323 race 1, a re-proposal before the corrected topology: A, the owner of
        /// the A-B link, is given B's address only once B, the answering end, acked a
        /// topology holding the link. B's ack nudges A.
        #[tokio::test]
        async fn the_owner_dials_only_once_the_answering_end_holds_the_link() {
            tokio::task::LocalSet::new()
                .run_until(async {
                    let (asm, _db) = build().await;
                    connect(&asm, A, "192.0.2.10:7000").await;
                    connect(&asm, B, "198.51.100.20:7001").await;
                    register(&asm, A);
                    let b_registration = register(&asm, B);
                    assert_eq!(
                        desired_links_of(&asm, A).get(&ip(B)),
                        Some(&None),
                        "held back until B holds the link"
                    );
                    assert_eq!(
                        desired_links_of(&asm, B).get(&ip(A)),
                        Some(&Some(sa("192.0.2.10:7000"))),
                        "the answering end knows the owner's address"
                    );
                    let mut a_vss = capture_vss(&asm, A);

                    let stub = start_stub(StubVss::default());
                    send_topology_now(&asm, &ip(B), b_registration, &stub).await;

                    assert_eq!(
                        desired_links_of(&asm, A).get(&ip(B)),
                        Some(&Some(sa("198.51.100.20:7001")))
                    );
                    assert!(nudged(&mut a_vss).await, "A is sent the link");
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
            assert!(proposed_links(&asm, &psnap, &ip(R)).is_err());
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
            let stale = proposed_links(&asm, &old_psnap, &ip(A)).unwrap();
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
                crate::vsapi_worker::session_start_pair_change(&asm, &ip(B), Some(lan_of(B)));
            }
            let k2 = pair_key_of(&asm, A, B).await;
            assert_ne!(k1, k2);
            assert_eq!(asm.lan_candidates.get(&ip(B)), Some(lan_of(B)));
        }

        /// The first topology a node acks clears its failed pairs but never rotates
        /// its pair keys: the topology it acked holds the key its peers are given.
        #[tokio::test]
        async fn a_first_ack_keeps_the_key() {
            let asm = build_same_site().await;
            connect_with_lan(&asm, A, SITE_A).await;
            connect_with_lan(&asm, B, SITE_B).await;
            let k1 = pair_key_of(&asm, A, B).await;
            asm.node_topologies.register_for_test(&asm, ip(B), 1, None);
            let ack = crate::journal::TopologyAck {
                node: ip(B),
                registration: 1,
                version: 1,
            };
            let outcome = crate::journal::topology_acked(&asm, ack).await.unwrap();
            assert_eq!(outcome, crate::journal::Outcome::Applied);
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
