use chrono::prelude::{DateTime, Utc};
use openssl::rand::rand_bytes;
use rustls::ServerConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::cell::Cell;
use std::net::{IpAddr, SocketAddr};
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio_rustls::TlsAcceptor;
use tokio_util::compat::*;
use tracing::{debug, error, info, trace, warn};

use ::zpr::vsapi::v1 as vsapi;
use libeval::actor::Actor;
use libeval::attribute::{Attribute, key};
use zpr::vsapi_types::{
    ConnectRequest, ConnectType, Connection, LinkStateReport, PacketDesc, Param, ParamValue,
    PublicKey, ReauthRequest, SockAddr, VSConnectRequest, VisaOp, pname,
};
use zpr::write_to::WriteTo;

use crate::assembly::Assembly;
use crate::config;
use crate::counters::CounterType;
use crate::error::{ServiceError, StoreError};
use crate::event_mgr::VsEvent;
use crate::journal::{OpId, Outcome};
use crate::link_state::validate_snapshot;
use crate::listeners::{
    ListenerError, ListenerRole, TLS_HANDSHAKE_TIMEOUT, accept_loop, accept_tls_within,
    unknown_addr,
};
use crate::logging::targets::API;
use crate::login_nonce::MintError;
use crate::net_mgr;
use crate::packet::describe_five_tuple;
use crate::topology_mgr::TopologyMgr;
use crate::visareq_worker::{VisaDecision, request_visa_wait_response};

/// Serve the capnp VS-API on `listener`, which `main` has already bound to
/// `vs_addr` and put into the listening state (zl-zipline#266).
///
/// Each connection is served in its own task, TLS handshake included, so a
/// slow or stuck client cannot block `accept` for everyone, and an error on
/// one connection is logged at `warn!` with the peer address and ends only
/// that connection (zl-zipline#266, Q2). The handshake must finish within
/// [TLS_HANDSHAKE_TIMEOUT], so a client that never completes it cannot hold
/// its socket for ever. The listener stops only when [accept_loop] does, on
/// an `accept` error that means the listener is broken; the error is
/// returned so that `main` can stop the service.
pub async fn launch(
    asm: Arc<Assembly>,
    listener: tokio::net::TcpListener,
) -> Result<(), ListenerError> {
    let stopped = |addr, e| ListenerError::stopped(ListenerRole::VsApi, addr, e);
    let listen = listener
        .local_addr()
        .map_err(|e| stopped(unknown_addr(), e))?;
    info!(target: API, "VSAPI service listening on {} (capnp)", listen);
    let acceptor =
        tls_acceptor(listen).map_err(|e| stopped(listen, std::io::Error::other(e.to_string())))?;

    accept_loop(listener, ListenerRole::VsApi, |sock, addr| {
        info!(target: API, "TCP connection from {}", addr);
        // capnp-rpc is `!Send`, so the connection task stays on this thread.
        tokio::task::spawn_local(serve_vsapi_connection(
            asm.clone(),
            acceptor.clone(),
            sock,
            addr,
        ));
    })
    .await
}

/// Serve one VS-API connection: TLS handshake, then the capnp RPC system
/// until the peer goes away. Every error here ends only this connection and
/// is logged with the peer address.
async fn serve_vsapi_connection(
    asm: Arc<Assembly>,
    acceptor: TlsAcceptor,
    sock: tokio::net::TcpStream,
    addr: SocketAddr,
) {
    if let Err(e) = sock.set_nodelay(true) {
        warn!(target: API, "VSAPI connection from {addr}: cannot set TCP_NODELAY: {e}");
    }

    let Some(tls) = accept_tls_within(
        &acceptor,
        sock,
        addr,
        TLS_HANDSHAKE_TIMEOUT,
        ListenerRole::VsApi,
    )
    .await
    else {
        return;
    };
    info!(target: API, "TLS connection from {addr}");
    serve_vsapi_rpc(asm, tls, addr).await;
}

/// Serve the capnp VS-API over `stream`, an established connection from the node
/// at `addr`, until the peer goes away. Production passes the TLS stream; the
/// decision-test harness passes an in-memory pipe (`test_harness`).
pub(crate) async fn serve_vsapi_rpc<S>(asm: Arc<Assembly>, stream: S, addr: SocketAddr)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + 'static,
{
    let (reader, writer) = tokio::io::split(stream);

    let network = capnp_rpc::twoparty::VatNetwork::new(
        tokio::io::BufReader::new(reader).compat(),
        tokio::io::BufWriter::new(writer).compat_write(),
        capnp_rpc::rpc_twoparty_capnp::Side::Server,
        capnp::message::ReaderOptions::new(),
    );

    let vs_service: vsapi::visa_service::Client =
        capnp_rpc::new_client(VisaServiceImpl { asm, remote: addr });

    let rpc_system = capnp_rpc::RpcSystem::new(Box::new(network), Some(vs_service.client));
    if let Err(e) = rpc_system.await {
        debug!(target: API, "VSAPI connection from {addr} ended: {e}");
    }
}

// This function creates a certificate, and the clients will not require verification of the
// cert. In the future, we may actually want to share a cert between the VSAPI and VSS in VS/VSConn in Libnode2
pub(crate) fn tls_acceptor(listen: SocketAddr) -> Result<TlsAcceptor, Box<dyn std::error::Error>> {
    let self_signed_cert = rcgen::generate_simple_self_signed(vec![listen.to_string()])?;
    // Create self signed certificate that does not require client authentication
    let cert_der = self_signed_cert.cert.der();
    let key_der = self_signed_cert.signing_key.serialize_der();

    // Convert the cert into a format the
    let chain = vec![CertificateDer::from(cert_der.clone())];
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der));

    let cfg = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(chain, key)?;

    Ok(TlsAcceptor::from(Arc::new(cfg)))
}

#[allow(dead_code)]
struct VisaServiceImpl {
    asm: Arc<Assembly>,
    remote: SocketAddr,
}

#[allow(dead_code)]
struct VSGateImpl {
    a2a_dh_pubkey: Option<PublicKey>,
    asm: Arc<Assembly>,
    remote: SocketAddr,
    remote_cn: String,
    req_zpr_addr: IpAddr,

    // This is set in `challenge` call and read in the `authenticate` call.
    // Safe to use here since the capn proto rpc is confined to a single thread.
    challenge_data: Cell<[u8; 32]>,

    // If node passes the "reconnect" flag.
    reconnect: bool,

    /// The node's LAN candidate from its `connect` params (ZBOLT v1.1), already
    /// validated. Applied in `authenticate`, where the session starts.
    lan_addr: Option<SocketAddr>,
}

/// The answer to a call from a handle whose session has ended.
const NOT_CONNECTED: (vsapi::ErrorCode, &str) = (
    vsapi::ErrorCode::AuthRequired,
    "node is no longer connected; re-authenticate",
);

#[allow(dead_code)]
struct VSHandleImpl {
    asm: Arc<Assembly>,
    node: Actor,
    /// The session generation this handle is bound to, captured from the
    /// node actor's [key::SESSION] attribute at construction (zipline#123,
    /// PR #41 review): [Self::node_is_live] compares it against the STORED
    /// actor's session on every gated call, so a handle minted before a
    /// disconnect/reconnect (or before the address was reused) goes dead
    /// even though some node still occupies the address.
    session: Option<String>,
}

impl VSGateImpl {
    #[allow(dead_code)]
    fn new(
        asm: Arc<Assembly>,
        remote: SocketAddr,
        remote_cn: String,
        req_zpr_addr: IpAddr,
        a2a_dh_pubkey: Option<PublicKey>,
        reconnect: bool,
        lan_addr: Option<SocketAddr>,
    ) -> Self {
        VSGateImpl {
            asm,
            remote,
            remote_cn,
            challenge_data: Cell::new([0u8; 32]),
            req_zpr_addr,
            a2a_dh_pubkey,
            reconnect,
            lan_addr,
        }
    }
}

/// This visa service's wall clock in Unix milliseconds: the `vsNowMs` of an
/// `authenticate` or `ping` reply (zl-zipline#281).
fn vs_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

/// Set `actor`'s substrate address claim to `addr` (the address its peers dial), logging a
/// change. `addr` is [crate::connection_control::substrate_addr_for]'s answer, never the
/// node's own word (zl-zipline#264). The caller persists the actor.
pub(crate) fn set_substrate_claim(actor: &mut Actor, addr: SocketAddr) {
    let stored = crate::connection_control::substrate_claim(actor);
    if stored != Some(addr) {
        info!(target: API, "node {:?} substrate address {stored:?} -> {addr}", actor.get_cn());
    }
    actor
        .add_attribute(Attribute::builder(key::SUBSTRATE_ADDR).value(addr.to_string()))
        .expect("substrate address attribute is unvalidated and cannot fail");
}

impl VSHandleImpl {
    fn new(asm: Arc<Assembly>, node: Actor) -> Self {
        let session = node
            .get_attribute(key::SESSION)
            .and_then(|a| a.get_single_value().ok().map(str::to_string));
        VSHandleImpl { asm, node, session }
    }

    /// Capability-liveness gate (zipline#123, K2): a `VSHandleImpl` holds a
    /// snapshot of the node actor, and capnp keeps the capability alive for as
    /// long as the client holds it — so a node dropped by a disconnect
    /// could keep using its old handle indefinitely. Every handler consults
    /// this first: the stored actor must still exist at the handle's address,
    /// still be a node, and — because an address can be reused or reconnected
    /// at (PR #41 review, Codex P1) — carry the SAME session generation this
    /// handle was minted under. A dropped node gets `authRequired` and must
    /// re-authenticate through `connect`.
    fn node_is_live(&self) -> bool {
        let Some(addr) = self.node.get_zpr_addr() else {
            return false;
        };
        let stored = match self
            .asm
            .actor_mgr
            .actor_reader()
            .get_actor_by_zpr_addr(addr)
        {
            Ok(actor) if actor.is_node() => actor,
            _ => return false,
        };
        // Session binding: the stored actor's generation must match the one
        // captured at handle construction. A mismatch means the address was
        // re-authenticated (reuse or reconnect) after this handle was minted.
        // Two `None`s compare equal deliberately: an actor persisted before
        // this attribute existed keeps its live handle working.
        let stored_session = stored
            .get_attribute(key::SESSION)
            .and_then(|a| a.get_single_value().ok().map(str::to_string));
        stored_session == self.session
    }

    /// The identity of a request this handle's node named `wire` (its
    /// `opId`): scoped to the node's CN ([OpId::of_node]). Refused unless
    /// `wire` is 16 bytes.
    fn request_id(&self, wire: &[u8]) -> Result<OpId, &'static str> {
        let wire: &[u8; 16] = wire.try_into().map_err(|_| "opId must be 16 bytes")?;
        let cn = self.node.get_cn().ok_or("node has no CN")?;
        Ok(OpId::of_node(cn, wire))
    }

    /// The first try of a `registerVss` named `id`: prepare the node's VSS
    /// visa, then register the VSS at `vss` on the applier. Returns the
    /// visas to grant, or the error to answer with.
    async fn register_vss_once(
        &self,
        id: OpId,
        node: &IpAddr,
        vss: SocketAddr,
    ) -> Result<Vec<zpr::vsapi_types::Visa>, (vsapi::ErrorCode, &'static str)> {
        // The node's VSS visa, on the visa path, prepared first so a registration
        // whose visa cannot be issued replaces nothing: issued only while this
        // handle's session is still current.
        let prepared = self
            .asm
            .visa_mgr
            .post_register_vss_visas_for_node(self.asm.clone(), node, &vss, self.session.as_deref())
            .await;

        // Test seam (zl-zipline#248): a revoke landing between the preparation and
        // the grant. Compiled out of release.
        #[cfg(test)]
        crate::visareq_worker::race_gate::pause_if_gated(
            node,
            crate::visareq_worker::race_gate::Point::BeforeGrant,
        )
        .await;

        // A visa that cannot be issued leaves the registration as it is. A superseded
        // handle is told to re-authenticate rather than hear about the failure.
        let initial_visas = match prepared {
            Ok(visas) => visas,
            Err(e) if self.node_is_live() => {
                error!(target: API, "failed to initialize node VSS for {:?}: {}", self.node.get_cn(), e);
                return Err((vsapi::ErrorCode::Internal, "failed to initialize node VSS"));
            }
            Err(_) => {
                warn!(target: API, "register_vss from superseded handle {:?}: refused", self.node.get_cn());
                return Err(NOT_CONNECTED);
            }
        };

        // The registration itself is a control operation on the journal's applier: it
        // records the VSS address and starts the node's VSS worker, if the node is still
        // in this handle's session. Its outcome record keeps the VSS visa's id, so a
        // retry is answered with the same visa.
        let request = crate::journal::RegisterVss {
            addr: *node,
            session: self.session.clone(),
            vss,
            vss_visa: initial_visas.first().map(|visa| visa.issuer_id),
        };
        match crate::journal::register_vss(&self.asm, id, request).await {
            Ok(committed) => self.registered_vss_visas(node, committed).await,
            Err(e) => {
                error!(target: API, "failed to register VSS for {:?}: {}", self.node.get_cn(), e);
                Err((vsapi::ErrorCode::Internal, "failed to initialize node VSS"))
            }
        }
    }

    /// The visas to grant for the `registerVss` of `node` that ended as
    /// `committed`: the VSS visa its outcome record names, read from the
    /// store, if it applied. One that did not apply was superseded: the
    /// node's session ended, so it re-authenticates. The visa is gone if it
    /// was revoked or purged since: the node registers again.
    async fn registered_vss_visas(
        &self,
        node: &IpAddr,
        committed: crate::journal::Committed,
    ) -> Result<Vec<zpr::vsapi_types::Visa>, (vsapi::ErrorCode, &'static str)> {
        let visa = match (committed.outcome, committed.reply) {
            (Outcome::Applied, Some(crate::journal::Reply::VssRegistered { visa })) => visa,
            (outcome, _) => {
                warn!(target: API, "register_vss from superseded handle {:?}: refused ({outcome:?})", self.node.get_cn());
                return Err(NOT_CONNECTED);
            }
        };
        self.asm
            .visa_mgr
            .vss_visas_by_id(node, visa)
            .await
            .map_err(|e| {
                error!(target: API, "failed to read the VSS visa of {:?}: {}", self.node.get_cn(), e);
                (vsapi::ErrorCode::Internal, "failed to initialize node VSS")
            })
    }

    /// Squash (but log) any errors.
    async fn update_last_seen_time(&self, node_addr: &IpAddr) {
        match self.asm.actor_mgr.update_node_last_seen(node_addr).await {
            Ok(_) => (),
            Err(e) => {
                warn!(target: API, "failed to update last-seen time for node at addr {}: {}", node_addr, e);
            }
        }
    }

    /// Process a visa request and either return an API error or a visa decision.
    /// `reading` is the in-progress mark as the handler read it, first thing: the
    /// request carries it to its commit check ([crate::journal::mark]).
    async fn do_visa_request(
        &self,
        args: vsapi::v_s_handle::VisaRequestParams,
        reading: crate::journal::mark::Reading,
        timeout: Duration,
    ) -> Result<VisaDecision, (vsapi::ErrorCode, String)> {
        let Some(requestor_ip) = self.node.get_zpr_addr() else {
            warn!(target: API, "visa_request called by node {:?} with no ZPR address assigned", self.node.get_cn());
            return Err((
                vsapi::ErrorCode::InvalidOperation,
                "node has no ZPR address assigned".to_string(),
            ));
        };

        let vreq = match args.get() {
            Ok(a) => match a.get_req() {
                Ok(r) => r,
                Err(e) => {
                    error!(target: API, "error getting visa request: {}", e);
                    return Err((
                        vsapi::ErrorCode::Internal,
                        "internal error getting visa request".to_string(),
                    ));
                }
            },
            Err(e) => {
                error!(target: API, "error getting visa request args: {}", e);
                return Err((
                    vsapi::ErrorCode::Internal,
                    "internal error getting visa request args".to_string(),
                ));
            }
        };

        let cp_pdesc = match vreq.get_packet() {
            Ok(p) => p,
            Err(e) => {
                error!(target: API, "error getting packet description: {}", e);
                return Err((
                    vsapi::ErrorCode::Internal,
                    "internal error getting packet description".to_string(),
                ));
            }
        };

        let previous_id = {
            let pid = vreq.get_previous_id();
            if pid > 0 { Some(pid) } else { None }
        };
        if previous_id.is_some() {
            warn!(target: API, "visa_request: supplied previous_id is ignored (TODO)");
        }

        let pdesc: PacketDesc = match cp_pdesc.try_into() {
            Ok(pd) => pd,
            Err(e) => {
                error!(target: API, "error parsing packet description: {}", e);
                return Err((
                    vsapi::ErrorCode::Internal,
                    format!("invalid packet description: {}", e),
                ));
            }
        };

        debug!(target: API, "preparing visa request from node {} for packet {}", requestor_ip, describe_five_tuple(&pdesc.five_tuple));

        // Note that we assume that everything above this has taken no time.
        match request_visa_wait_response(&self.asm, requestor_ip, pdesc, reading, timeout).await {
            Ok(vd) => Ok(vd),
            Err(e) => {
                error!(target: API, "error processing visa request: {}", e);
                Err((
                    vsapi::ErrorCode::Internal,
                    "visa request processing failed".to_string(),
                ))
            }
        }
    }
}

/// Mint a login nonce for the node at `node_addr` whose handle was minted under
/// VS-API session `session`. The stored session (memory the applier writes) is
/// checked first, so a stale handle that passed the liveness gate just before a
/// reconnect cannot mint (#63 review). A reconnect that applies after the check
/// is caught by the store: a mint for a session older than one the node already
/// holds nonces under is refused and sweeps nothing, so a stale handle cannot
/// sweep away the new session's nonces. A mismatch is [MintError::StaleSession].
async fn mint_login_nonce_for_handle(
    asm: &Assembly,
    node_addr: IpAddr,
    session: &str,
) -> Result<(String, SystemTime), MintError> {
    if crate::core_visas::require_current_session(asm, &node_addr, Some(session))
        .await
        .is_err()
    {
        return Err(MintError::StaleSession);
    }
    asm.cc
        .login_nonces
        .mint(node_addr, session, SystemTime::now())
}

/// The steps of a VS-API session start (`authenticate`, or `open`) of `node` that must
/// precede any topology built for the session, run on the journal's applier.
/// In order:
/// - forget the failed attempts of `node`'s pairs (R13a: the pair changed);
/// - rotate the ZBOLT pair keys of `node`'s pairs, so a Zode that left or rejoined
///   holds no key a current peer still answers to (ZBOLT v1.1);
/// - record the session's LAN candidate `lan_addr`, subject to the change limit
///   ([crate::lan_candidates::LanCandidates::start_session]).
///
/// The topology refresh after the operation proposes the changed links to the peers,
/// and hands them the new keys. The node's VSS registration stays: a reconnect keeps
/// the node's state and its VSS worker, and a fresh connect forgets it in its own apply
/// ([crate::journal::join]).
pub(crate) fn session_start_pair_change(
    asm: &Assembly,
    node: &IpAddr,
    lan_addr: Option<SocketAddr>,
) {
    asm.topo_mgr.clear_failed_pairs_for(node);
    asm.topo_mgr.rotate_zbolt_keys_for(node);
    asm.lan_candidates
        .start_session(*node, lan_addr, std::time::Instant::now());
}

/// The steps of a VS-API session end of `node` (a disconnect, or a rejoin that ends the
/// previous session), run on the journal's applier: forget the session's LAN
/// candidate (its change history stays, H5), its VSS registration and the
/// authentication requests pending for it, and drop the pair keys of `node`'s pairs, so
/// the map holds no key of a session that is gone. The next session start mints fresh
/// ones ([session_start_pair_change]).
pub(crate) fn session_end_pair_change(asm: &Assembly, node: &IpAddr) {
    asm.lan_candidates.forget(node);
    asm.node_topologies.forget(node);
    asm.auth_requests.forget(node);
    asm.topo_mgr.rotate_zbolt_keys_for(node);
}

/// An end of the direct link between `reporter` and `peer` has newly reported it `down`
/// (zl-zipline#268; ZODE_LINKS.md rules 10, 13 and 13a): after
/// [config::LINK_REPROPOSE_DELAY], queue its re-proposal to its owner
/// ([crate::journal::Repropose]), which the applier supersedes if the link came up, was
/// reported failed (with the other end to dial, or for good), left policy, or was
/// proposed again since the report. Reports from
/// both ends of the pair therefore lead to one re-proposal. Spawning does not wait, so
/// this is safe on the applier.
///
/// A relay link is left alone: its endpoint redials its initial link itself (rule 11),
/// and losing it ends the endpoint's VS-API session, whose rejoin proposes its links
/// again.
pub(crate) fn schedule_link_repropose(asm: &Arc<Assembly>, reporter: IpAddr, peer: IpAddr) {
    if crate::visa_bootstrap::is_relay(asm, &reporter)
        || crate::visa_bootstrap::is_relay(asm, &peer)
    {
        debug!(target: API, "relay link {reporter} <-> {peer} reported down: not proposed again");
        return;
    }
    let (owner, answerer) = if crate::node_topology::owns(asm, &reporter, &peer) {
        (reporter, peer)
    } else {
        (peer, reporter)
    };
    let request = crate::journal::Repropose {
        owner,
        peer: answerer,
        after: asm.node_topologies.desired_version(&owner).unwrap_or(0),
    };
    info!(target: API, "link {reporter} <-> {peer} reported down: proposing it again in {:?}", config::LINK_REPROPOSE_DELAY);
    let asm = asm.clone();
    tokio::spawn(async move {
        tokio::time::sleep(config::LINK_REPROPOSE_DELAY).await;
        if let Err(e) = crate::journal::repropose(&asm, request).await {
            warn!(target: API, "re-proposal of link {reporter} <-> {peer} failed: {e}");
        }
    });
}

/// A link of `node` has just gone down, or a peer has newly reported it `down`
/// (zl-zipline#284): unless `node` is the relay, has no stored node actor, or still has a
/// link up, read its current VS-API session under `ops` and spawn [remove_if_departed] to
/// remove it if it is still in that session with every link down
/// [config::ZODE_DEPARTURE_GRACE] later.
///
/// One check per outage ([TopologyMgr::mark_departure]): a further loss in the same
/// session is covered by the pending check and does not extend its grace, and a link of
/// the node coming up drops the pending check, so the next loss starts a new grace. A
/// peer's newly reported `down` counts as a loss too, so a Zode whose link never came up
/// (it left before its first `up`) is removed as well.
///
/// The relay is never removed: the visa service docks on it, and its own departure ends
/// the visa service's reach anyway.
///
/// A link lost without a report -- its peer's rejoin teardown, a policy change -- starts
/// no check: that is no evidence the node left, and its surviving peers report it `down`
/// if it did.
///
/// ponytail: only link-state reports schedule checks, so the actor of a Zode that departs
/// while the visa service is down is restored at startup and stays. Add a startup sweep
/// if that ever matters.
pub(crate) fn schedule_departure_check(asm: &Arc<Assembly>, node: IpAddr) {
    if crate::visa_bootstrap::is_relay(asm, &node) || asm.topo_mgr.has_a_link_up(&node) {
        return;
    }
    let actor = match asm.actor_mgr.actor_reader().get_actor_by_zpr_addr(&node) {
        Ok(actor) if actor.is_node() => actor,
        Ok(_) | Err(StoreError::NotFound(_)) => return, // already gone (a disconnect), or not a node
        Err(e) => {
            warn!(target: API, "Zode {node}: cannot read its actor to schedule a departure check: {e}");
            return;
        }
    };
    let session = actor
        .get_attribute(key::SESSION)
        .and_then(|a| a.get_single_value().ok().map(str::to_string));
    let Some(token) = asm.topo_mgr.mark_departure(&node, session.as_deref()) else {
        return; // the pending check for this session covers this loss
    };
    debug!(target: API, "Zode {node}: no link up; checking for departure in {:?}", config::ZODE_DEPARTURE_GRACE);
    tokio::spawn(remove_if_departed(
        asm.clone(),
        node,
        session,
        token,
        config::ZODE_DEPARTURE_GRACE,
    ));
}

/// The delayed half of [schedule_departure_check]: after `grace`, remove `node` if its
/// check (`token`) is still pending, it is still the same VS-API session (`session`),
/// and none of its router links is up.
///
/// The token check drops a check whose outage ended (a link came up) or whose node's
/// newer session has a check of its own. The session check keeps a Zode that
/// rejoined meanwhile (a rejoin always stamps a new session, before the Zode is back) and
/// leaves alone one that is already gone. The link check keeps a Zode one of whose links
/// is up again: a link is up only while both ends report it up, and a departed Zode's
/// surviving peer reports it `down`.
///
/// All three checks are the disconnect's own: it names the session and the check's token,
/// and the applier judges them in the removal's plan, so they are atomic against a
/// rejoin, a link coming up, `notify_disconnect` and a policy install. The applier takes
/// the check when it removes the node, or when it refuses the removal; a removal that
/// fails before the applier judges it takes its own check.
async fn remove_if_departed(
    asm: Arc<Assembly>,
    node: IpAddr,
    session: Option<String>,
    token: u64,
    grace: Duration,
) {
    tokio::time::sleep(grace).await;
    let request = crate::journal::Disconnect {
        departure: Some(token),
        ..crate::journal::Disconnect::of(node, session, vsapi::DisconnectReason::Timeout)
    };
    match crate::journal::disconnect_session(
        &asm,
        request,
        crate::journal::Requester::Service("departure check"),
    )
    .await
    {
        Ok(crate::journal::Outcome::Applied) => {
            info!(target: API, "Zode {node}: every link down for {grace:?}; removed it (zl-zipline#284)");
        }
        Ok(crate::journal::Outcome::Superseded(why)) => {
            debug!(target: API, "Zode {node}: kept: {why}");
        }
        // The applier dropped the check's token if it refused the removal, so the
        // next link report that finds every link down schedules a new one.
        Ok(rejected) => {
            warn!(target: API, "Zode {node}: removal after its departure failed: {rejected:?}");
        }
        // A removal that failed before the applier judged it drops its own check
        // here, for the same reason. Only this check's token is taken: a newer
        // check, or one a link coming up already dropped, is left alone.
        Err(e) => {
            warn!(target: API, "Zode {node}: removal after its departure failed: {e}");
            asm.topo_mgr.take_departure(&node, token);
        }
    }
}

/// How often a J5a issue that failed is tried again for the same session (see
/// [start_session_core_visas]).
const CORE_VISA_RETRY_INTERVAL: Duration = Duration::from_secs(1);

/// J5a: a VS-API session for `node` has just started (`authenticate`, or `open` for a
/// reconnect), so issue the node its own VSAPI pair ([crate::core_visas::issue_vsapi_visas]).
///
/// The relay, the node the visa service docks on, gets none: its session runs over `lo`
/// ([crate::visa_bootstrap::is_relay], zl-zipline#279). `authenticate` records that
/// docking node before it calls this, so the relay's first session is recognised too.
///
/// The first try runs inline. On a first join it usually fails: the joiner has not yet
/// reported its link to the relay, so the link is not routable (R14) and the pair has no
/// route. So a failure is retried every [CORE_VISA_RETRY_INTERVAL], in the background, until
/// the pair is issued, the session is no longer the node's current one (issuance refuses a
/// stale session), or [crate::visa_bootstrap::BOOTSTRAP_VISA_LIFETIME] has passed. By then
/// the bootstrap pair has expired, the session breaks, and the node rejoins (J10), which
/// starts a new session and tries again.
pub(crate) async fn start_session_core_visas(asm: &Arc<Assembly>, node_actor: &Actor) {
    let Some(node) = node_actor.get_zpr_addr().copied() else {
        return; // every authenticated node has one; nothing to issue for without it
    };
    if crate::visa_bootstrap::is_relay(asm, &node) {
        info!(target: API, "node {node} hosts the visa service: its VS-API session runs over lo, so no VSAPI visas (J5a)");
        return;
    }
    let session = node_actor
        .get_attribute(key::SESSION)
        .and_then(|a| a.get_single_value().ok().map(str::to_string));
    let Err(e) = crate::core_visas::issue_vsapi_visas(asm, &node, session.as_deref()).await else {
        return;
    };
    warn!(target: API, "node {node}: cannot issue its VSAPI visas yet (J5a), retrying: {e}");
    let asm = asm.clone();
    tokio::task::spawn_local(async move {
        let deadline = tokio::time::Instant::now() + crate::visa_bootstrap::BOOTSTRAP_VISA_LIFETIME;
        while tokio::time::Instant::now() < deadline {
            tokio::time::sleep(CORE_VISA_RETRY_INTERVAL).await;
            if crate::core_visas::require_current_session(&asm, &node, session.as_deref())
                .await
                .is_err()
            {
                debug!(target: API, "node {node}: session replaced; J5a retry stops");
                return;
            }
            match crate::core_visas::issue_vsapi_visas(&asm, &node, session.as_deref()).await {
                Ok(_) => return,
                Err(e) => debug!(target: API, "node {node}: J5a retry failed: {e}"),
            }
        }
        error!(target: API, "node {node}: gave up issuing its VSAPI visas (J5a); it rejoins when its bootstrap visas expire (J10)");
    });
}

/// Helper to write an error into a capnp error builder with a retry of zero.
fn write_error(bldr: &mut vsapi::error::Builder, code: vsapi::ErrorCode, message: &str) {
    bldr.set_code(code);
    bldr.set_message(message);
    bldr.set_retry_in(0);
}

/// Whether `actor` was approved (its `zpr.vinst`, stamped by `approve_connection`)
/// under the policy that is current now. Call on the journal's applier: policy installs
/// are operations there too, so the answer holds until the operation applies.
pub(crate) fn approved_under_current_policy(asm: &Assembly, actor: &Actor) -> bool {
    crate::auth_sweep::actor_vinst(actor) == asm.policy_mgr.get_current_snapshot().vinst()
}

/// Convert a vsapi schema IpAddr into a rust ip address.
fn ipaddr_from_capnp(addr: vsapi::ip_addr::Reader) -> Result<std::net::IpAddr, capnp::Error> {
    match addr.which()? {
        vsapi::ip_addr::V4(ipv4) => {
            let octets = ipv4?;
            if octets.len() != 4 {
                return Err(capnp::Error::failed(
                    "invalid ipv4 address length".to_string(),
                ));
            }
            Ok(std::net::IpAddr::V4(std::net::Ipv4Addr::new(
                octets[0], octets[1], octets[2], octets[3],
            )))
        }
        vsapi::ip_addr::V6(ipv6) => {
            let octets = ipv6?;
            if octets.len() != 16 {
                return Err(capnp::Error::failed(
                    "invalid ipv6 address length".to_string(),
                ));
            }
            let mut octets_copy = [0u8; 16];
            octets_copy.copy_from_slice(&octets);
            Ok(std::net::IpAddr::V6(std::net::Ipv6Addr::from(octets_copy)))
        }
    }
}

/// Log, in one line, that the visa service ignores the params in `params` that `call`
/// (`connect` or `open`, sent by the node `node_cn`) does not know: those whose name is
/// not in `known`. Logs nothing if there are none.
///
/// Only their number and the length of the longest name: the text is the caller's,
/// unbounded, and arrives before the node has authenticated, so it never goes into the
/// log. One line per call, so one request cannot flood the log.
fn log_ignored_params(call: &str, node_cn: &str, params: &[Param], known: &[&str]) {
    let lengths: Vec<usize> = params
        .iter()
        .filter(|param| !known.contains(&param.name.as_str()))
        .map(|param| param.name.len())
        .collect();
    if let Some(longest) = lengths.iter().max() {
        warn!(target: API, "node {node_cn} sent {} unknown param(s) on {call}: ignored (longest name: {longest} bytes)", lengths.len());
    }
}

impl VisaServiceImpl {
    /// Helper for the connect routine -- returns the one connect param we require,
    /// zpr_addr, plus the node's A2A DH public key if it sent one, and the LAN
    /// candidate of the node `node_cn` if it sent a valid `lan_addr`
    /// ([crate::lan_candidates::lan_addr_from_params]; an invalid one is ignored, never
    /// refused).
    ///
    /// Any other param is ignored and logged ([log_ignored_params]), so a node may send a
    /// param this visa service does not know yet (zl-zipline#381). That includes a
    /// leftover `substrate_addr`, which must never be read: a node's substrate address is
    /// never its own word (zl-zipline#264,
    /// [crate::connection_control::substrate_addr_for]).
    fn parse_my_connect_params(
        &self,
        params: &[Param],
        node_cn: &str,
    ) -> Result<(IpAddr, Option<PublicKey>, Option<SocketAddr>), ServiceError> {
        let mut node_zpr_addr = None;
        let mut a2a_dh_pubkey = None;

        // Before any param is checked, so that a call refused below logs them too. The
        // names are those of the match arms.
        let known = [pname::ZPR_ADDR, pname::A2A_DH_PUBKEY, pname::LAN_ADDR];
        log_ignored_params("connect", node_cn, params, &known);

        for pp in params {
            match pp.name.as_str() {
                pname::ZPR_ADDR => match &pp.value {
                    ParamValue::IpParam(ipa) => node_zpr_addr = Some(ipa.clone()),
                    _ => {
                        return Err(ServiceError::Param(format!(
                            "param {} has invalid type",
                            pname::ZPR_ADDR
                        )));
                    }
                },

                pname::A2A_DH_PUBKEY => match &pp.value {
                    ParamValue::X25519PubKey(pubkey) => {
                        a2a_dh_pubkey = Some(PublicKey::new(pubkey.as_bytes()));
                    }
                    _ => {
                        return Err(ServiceError::Param(format!(
                            "param {} has invalid type",
                            pname::A2A_DH_PUBKEY
                        )));
                    }
                },

                // Read by lan_addr_from_params below, which checks its type.
                pname::LAN_ADDR => {}

                // Unknown: ignored, and logged above.
                _ => {}
            }
        }

        let Some(node_zpr_addr) = node_zpr_addr else {
            return Err(ServiceError::Param("ZPR_ADDR param missing".into()));
        };
        let lan_addr = crate::lan_candidates::lan_addr_from_params(params, node_cn);
        Ok((node_zpr_addr, a2a_dh_pubkey, lan_addr))
    }

    /// Helper to handle errors during connect call.
    /// Returns a Capn Proto OK, but an API level error.
    fn ok_with_connect_error(
        &self,
        mut results: vsapi::visa_service::ConnectResults,
        code: vsapi::ErrorCode,
        message: &str,
    ) -> Result<(), capnp::Error> {
        self.asm.counters.incr(CounterType::NodeConnectionsFailed);
        let res_builder = results.get().init_resp();
        let mut err_builder = res_builder.init_error();
        write_error(&mut err_builder, code, message);
        Ok(())
    }

    /// Helper to handle errors during connect call.
    /// Returns a Capn Proto OK, but an API level error.
    fn ok_with_open_error(
        &self,
        mut results: vsapi::visa_service::OpenResults,
        code: vsapi::ErrorCode,
        message: &str,
    ) -> Result<(), capnp::Error> {
        self.asm.counters.incr(CounterType::NodeConnectionsFailed);
        let res_builder = results.get().init_resp();
        let mut err_builder = res_builder.init_error();
        write_error(&mut err_builder, code, message);
        Ok(())
    }
}

impl vsapi::visa_service::Server for VisaServiceImpl {
    // Node connection request to the Visa Service.
    // The node must pass its ZPR_ADDR as a connect param. Unknown params are ignored.
    async fn connect(
        self: Rc<Self>,
        params: vsapi::visa_service::ConnectParams,
        mut results: vsapi::visa_service::ConnectResults,
    ) -> Result<(), capnp::Error> {
        debug!(target: API, "connect call from {}", self.remote);

        let vs_connect_request_rdr = params.get()?.get_req()?;

        let vs_connect_request = match VSConnectRequest::try_from(vs_connect_request_rdr) {
            Ok(req) => req,
            Err(e) => {
                return self.ok_with_connect_error(
                    results,
                    vsapi::ErrorCode::ParamError,
                    &format!("failed to parse connect request: {e}"),
                );
            }
        };

        // There must be at least one param (zpr addr)
        let parsed_params = match vs_connect_request.params {
            Some(p) => p,
            None => {
                return self.ok_with_connect_error(
                    results,
                    vsapi::ErrorCode::ParamError,
                    "connect params missing",
                );
            }
        };

        let (node_zpr_addr, a2a_dh_pubkey, lan_addr) =
            match self.parse_my_connect_params(&parsed_params, &vs_connect_request.cn) {
                Ok(parsed) => parsed,
                Err(e) => {
                    return self.ok_with_connect_error(
                        results,
                        vsapi::ErrorCode::ParamError,
                        format!("{e}").as_str(),
                    );
                }
            };

        info!(target: API, "node {} requests zpr addr {} (CONNECT_TYPE={:?})", vs_connect_request.cn, node_zpr_addr, vs_connect_request.ctype);

        // The requested address is an unauthenticated claim. A node reaches VSAPI from its ZPR
        // address using a bootstrap visa pinned to that address, so the address it claims must
        // be the one we are talking to; past this point `node_zpr_addr` is source-verified.
        //
        // The check is skipped when VSAPI is not bound to a ZPR address (`vs_addr` set to
        // loopback or a substrate address for local development) -- there is no fabric
        // enforcing the source there, so there is nothing to compare against. Not a supported
        // production configuration.
        let remote_ip = self.remote.ip();
        if zpr::addrs::is_zpr_addr(&remote_ip) && remote_ip != node_zpr_addr {
            warn!(target: API, "node {} connecting from ZPR addr {} claims addr {}: rejected", vs_connect_request.cn, remote_ip, node_zpr_addr);
            return self.ok_with_connect_error(
                results,
                vsapi::ErrorCode::ParamError,
                "zpr addr does not match connection source",
            );
        }

        match vs_connect_request.ctype {
            ConnectType::Reset => {}
            ConnectType::Reconnect => {
                // Node thinks it has state which means it may have connected adapters and a bunch of
                // visas already. If we don't know anything about this node we can deny this.

                let existing_actor = match self
                    .asm
                    .actor_mgr
                    .get_actor_by_zpr_addr(&node_zpr_addr)
                    .await
                {
                    Ok(Some(actor)) => actor,
                    Ok(None) => {
                        return self.ok_with_connect_error(
                            results,
                            vsapi::ErrorCode::OutOfSync,
                            "no state",
                        );
                    }
                    Err(e) => {
                        error!(target: API, "error checking existing state for reconnecting node {}: {}", node_zpr_addr, e);
                        return self.ok_with_connect_error(
                            results,
                            vsapi::ErrorCode::Internal,
                            "internal error during reconnect",
                        );
                    }
                };
                if !existing_actor.is_node() {
                    warn!(target: API, "reconnect attempt denied for {}: found {:?}", node_zpr_addr, existing_actor.get_cn());
                    return self.ok_with_connect_error(
                        results,
                        vsapi::ErrorCode::InvalidOperation,
                        "address in use",
                    );
                }
            }
        }

        let mut res_builder = results.get().init_resp();

        let vs_gate: vsapi::v_s_gate::Client = capnp_rpc::new_client(VSGateImpl::new(
            self.asm.clone(),
            self.remote,
            vs_connect_request.cn,
            node_zpr_addr,
            a2a_dh_pubkey,
            vs_connect_request.ctype == ConnectType::Reconnect,
            lan_addr,
        ));

        res_builder.set_ok(vs_gate)?;

        Ok(())
    }

    async fn open(
        self: Rc<Self>,
        params: vsapi::visa_service::OpenParams,
        mut results: vsapi::visa_service::OpenResults,
    ) -> Result<(), capnp::Error> {
        debug!(target: API, "open call from {}", self.remote);

        let vs_connect_request_rdr = params.get()?.get_req()?;
        let vs_connect_request = match VSConnectRequest::try_from(vs_connect_request_rdr) {
            Ok(req) => req,
            Err(e) => {
                return self.ok_with_open_error(
                    results,
                    vsapi::ErrorCode::ParamError,
                    &format!("failed to parse connect request: {e}"),
                );
            }
        };

        // `open` reads no param but `lan_addr` (ZBOLT v1.1): the node is the source of
        // this VS-API connection, already authenticated, and its substrate address is never
        // its own word (zl-zipline#264). Any other param is ignored and logged, as on
        // `connect` (zl-zipline#381).
        let params = vs_connect_request.params.as_deref().unwrap_or_default();
        log_ignored_params("open", &vs_connect_request.cn, params, &[pname::LAN_ADDR]);
        let lan_addr = crate::lan_candidates::lan_addr_from_params(params, &vs_connect_request.cn);

        let node_zpr_addr = self.remote.ip();
        info!(target: API, "node {} requests open from addr {} (CONNECT_TYPE={:?})", vs_connect_request.cn, node_zpr_addr, vs_connect_request.ctype);

        if matches!(vs_connect_request.ctype, ConnectType::Reset) {
            warn!(target: API, "{} requests RESET: not yet implemented", vs_connect_request.cn);
        }
        // The session's state is the open's, on the journal's applier: the
        // node's actor with a new session (the open's log position) and its
        // substrate claim kept current, committed at once (zl-zipline#357).
        let request = crate::journal::Open::new(node_zpr_addr, lan_addr);
        let opened = match crate::journal::open(&self.asm, request).await {
            Ok(Ok(opened)) => opened,
            Ok(Err(crate::journal::Outcome::Rejected(why))) => {
                let code = match why.as_str() {
                    crate::journal::open::NO_STATE => vsapi::ErrorCode::OutOfSync,
                    crate::journal::open::NOT_A_NODE => {
                        warn!(target: API, "reconnect attempt denied for {node_zpr_addr}: not a node");
                        vsapi::ErrorCode::InvalidOperation
                    }
                    _ => {
                        error!(target: API, "open of {node_zpr_addr} refused: {why}");
                        vsapi::ErrorCode::Internal
                    }
                };
                return self.ok_with_open_error(results, code, &why);
            }
            Ok(Err(outcome)) => {
                error!(target: API, "open of {node_zpr_addr}: {outcome:?}");
                return self.ok_with_open_error(
                    results,
                    vsapi::ErrorCode::Internal,
                    "internal error during open",
                );
            }
            Err(e) => {
                error!(target: API, "open of {node_zpr_addr} failed: {e}");
                return self.ok_with_open_error(
                    results,
                    vsapi::ErrorCode::Internal,
                    "internal error during open",
                );
            }
        };
        let existing_actor = opened.actor;

        start_session_core_visas(&self.asm, &existing_actor).await;

        // Skip ahead to the handle:
        let vs_handle: vsapi::v_s_handle::Client =
            capnp_rpc::new_client(VSHandleImpl::new(self.asm.clone(), existing_actor));
        let mut res_builder = results.get().init_resp();
        res_builder.set_ok(vs_handle)?;
        Ok(())
    }
}

impl VSGateImpl {
    /// Helper to handle errors during authenticate call.
    /// Returns a Capn Proto OK, but an API level error.
    fn ok_with_authenticate_error(
        &self,
        mut results: vsapi::v_s_gate::AuthenticateResults,
        code: vsapi::ErrorCode,
        message: &str,
    ) -> Result<(), capnp::Error> {
        self.asm.counters.incr(CounterType::NodeConnectionsFailed);
        let res_builder = results.get().init_res();
        let mut err_builder = res_builder.init_error();
        write_error(&mut err_builder, code, message);
        Ok(())
    }
}

impl vsapi::v_s_gate::Server for VSGateImpl {
    async fn challenge(
        self: Rc<Self>,
        _params: vsapi::v_s_gate::ChallengeParams,
        mut results: vsapi::v_s_gate::ChallengeResults,
    ) -> Result<(), capnp::Error> {
        debug!(target: API, "challenge call from {} as {}", self.remote, self.remote_cn);
        let mut res_builder = results.get().init_challenge();
        res_builder.set_alg(vsapi::ChallengeAlg::RsaSha256Pkcs1v15);
        let mut challenge_data = [0u8; 32];
        rand_bytes(&mut challenge_data).unwrap();
        res_builder.set_bytes(&challenge_data);
        self.challenge_data.set(challenge_data);
        Ok(())
    }

    /// Authenticate VSAPI call is also the "authorize_connect" call for a node.
    async fn authenticate(
        self: Rc<Self>,
        params: vsapi::v_s_gate::AuthenticateParams,
        mut results: vsapi::v_s_gate::AuthenticateResults,
    ) -> Result<(), capnp::Error> {
        debug!(target: API, "authenticate from {} as {}", self.remote, self.remote_cn);
        let cresp = params.get()?.get_cresp()?; // has challenge (bytes), timestamp (uint64), bytes (bytes)

        let challenge_presented = cresp.get_challenge()?;

        // We must have sent challenge data ... meaning it cannot all be zeros.
        if challenge_presented.iter().all(|&b| b == 0) {
            warn!(target: API, "all zeros challenge presented from {}, authenticate fails", self.remote_cn);
            return self.ok_with_authenticate_error(
                results,
                vsapi::ErrorCode::InvalidOperation, // TODO: New code 'AuthError'
                "invalid challenge",
            );
        }

        // Must match the challenge we sent.
        if challenge_presented != &self.challenge_data.get() {
            warn!(target: API, "invalid challenge from {}, authenticate fails", self.remote_cn);
            return self.ok_with_authenticate_error(
                results,
                vsapi::ErrorCode::InvalidOperation, // TODO: New code 'AuthError'
                "challenge mismatch",
            );
        }

        // Challenge is one time use - so we set our memory of it to zeros.
        self.challenge_data.set([0u8; 32]);

        // Time must be within acceptable range.
        let unix_ts = cresp.get_timestamp();
        let now = SystemTime::now();
        let my_unix_ts = now.duration_since(UNIX_EPOCH).unwrap().as_secs();
        if my_unix_ts.abs_diff(unix_ts) > config::MAX_CLOCK_SKEW_SECS {
            warn!(target: API, "excess clock skew from {}, authenticate fails", self.remote_cn);
            return self.ok_with_authenticate_error(
                results,
                vsapi::ErrorCode::Internal,
                "excess clock skew",
            );
        }

        let challenge_response = cresp.get_bytes()?;

        // Perform the authentication
        //
        let approved = match self
            .asm
            .cc
            .authenticate_node(
                self.asm.clone(),
                challenge_presented,
                unix_ts,
                &self.remote_cn,
                challenge_response,
                self.req_zpr_addr,
                self.a2a_dh_pubkey.as_ref(),
            )
            .await
        {
            Ok(approved) => approved,
            Err(ServiceError::AuthenticationFailed(reason)) => {
                warn!(target: API, "authentication failed for {}: {}", self.remote_cn, reason);
                return self.ok_with_authenticate_error(
                    results,
                    vsapi::ErrorCode::AuthError,
                    format!("authentication failed: {reason}").as_str(),
                );
            }
            Err(ServiceError::Param(reason)) => {
                warn!(target: API, "param error during authentication for {}: {}", self.remote_cn, reason);
                return self.ok_with_authenticate_error(
                    results,
                    vsapi::ErrorCode::ParamError,
                    format!("param error: {reason}").as_str(),
                );
            }
            Err(e) => {
                error!(target: API, "internal error during authentication for {}: {}", self.remote_cn, e);
                return self.ok_with_authenticate_error(
                    results,
                    vsapi::ErrorCode::Internal,
                    "internal error during authentication",
                );
            }
        };

        let Some(node_cn) = approved.actor.get_cn().map(str::to_owned) else {
            error!(target: API, "auth subsystem failed to set a CN on an authenticated node");
            return self.ok_with_authenticate_error(
                results,
                vsapi::ErrorCode::Internal,
                "assertion failed (CN)",
            );
        };

        // The rest is the join's, on the journal's applier: the address, the
        // session, the node's state and, for a Reset, the teardown of its
        // previous session, all committed at once (zl-zipline#357). A node
        // that reached us over a link is reachable only at the address it
        // asked for.
        let request = crate::journal::Join::new(
            approved,
            self.req_zpr_addr,
            zpr::addrs::is_zpr_addr(&self.remote.ip()),
            self.reconnect,
            self.lan_addr,
        );
        let joined = match crate::journal::join(
            &self.asm,
            request,
            crate::journal::Requester::Node(self.req_zpr_addr),
        )
        .await
        {
            Ok(Ok(joined)) => joined,
            Ok(Err(crate::journal::Outcome::Superseded(why))) => {
                warn!(target: API, "join of {node_cn} superseded: {why}; node to retry");
                return self.ok_with_authenticate_error(
                    results,
                    vsapi::ErrorCode::TemporarilyUnavailable,
                    "policy changed during authentication; retry",
                );
            }
            Ok(Err(outcome)) => {
                info!(target: API, "join of {node_cn} refused: {outcome:?}");
                let why = match outcome {
                    crate::journal::Outcome::Rejected(why) => why,
                    other => format!("{other:?}"),
                };
                return self.ok_with_authenticate_error(results, vsapi::ErrorCode::AuthError, &why);
            }
            Err(e) => {
                error!(target: API, "failed to join authenticated node {node_cn}: {e}");
                return self.ok_with_authenticate_error(
                    results,
                    vsapi::ErrorCode::Internal,
                    "state update failed",
                );
            }
        };
        let node_actor = joined.actor;
        let node_zpr_addr = *node_actor
            .get_zpr_addr()
            .expect("a joined node has an address");
        info!(
            target: API,
            "successfully authenticated node {node_cn} from {:?} and assigned ip {node_zpr_addr} and AAA net {}",
            self.remote,
            net_mgr::aaa_network_for_node(&node_zpr_addr),
        );

        // The join has committed: announce it and tell the node's peers.
        if let Err(e) = self
            .asm
            .event_mgr
            .record_event(VsEvent::ActorJoins(node_zpr_addr))
            .await
        {
            error!(target: API, "failed to record actor joins event for node {node_cn}: {e}");
        }
        self.asm.counters.incr(CounterType::NodeConnectionsSuccess);

        start_session_core_visas(&self.asm, &node_actor).await;

        let vs_handle: vsapi::v_s_handle::Client =
            capnp_rpc::new_client(VSHandleImpl::new(self.asm.clone(), node_actor));
        let mut res_builder = results.get().init_res();
        res_builder.set_ok(vs_handle)?;
        // Our clock, so the node can measure its offset from it (zl-zipline#281).
        results.get().set_vs_now_ms(vs_now_ms());

        Ok(())
    }
}

impl vsapi::v_s_handle::Server for VSHandleImpl {
    /// Node should call this after it has authenticated itself and it has installed its
    /// ZPR address into its tables.
    ///
    /// The VS mints a NEW visa for VS->VSS communications every time (J5b) and hands the
    /// node its copy with this call. Everything else pending for the node is pushed over
    /// VSS once the connection is up (operator decision, 2026-11-13).
    ///
    async fn register_vss(
        self: Rc<Self>,
        params: vsapi::v_s_handle::RegisterVssParams,
        mut res: vsapi::v_s_handle::RegisterVssResults,
    ) -> Result<(), capnp::Error> {
        debug!(target: API, "register_vss from {:?}", self.node.get_cn());
        if !self.node_is_live() {
            warn!(target: API, "register_vss from disconnected node {:?}: refused", self.node.get_cn());
            let res_builder = res.get().init_res();
            let mut err_builder = res_builder.init_error();
            write_error(
                &mut err_builder,
                vsapi::ErrorCode::AuthRequired,
                "node is no longer connected; re-authenticate",
            );
            return Ok(());
        }
        let saddr_rdr = params.get()?.get_addr()?;

        let node_zpr_addr = self.node.get_zpr_addr().unwrap();
        self.update_last_seen_time(node_zpr_addr).await;

        let vss_sockaddr: SockAddr = match SockAddr::try_from(saddr_rdr) {
            Ok(addr) => addr,
            Err(e) => {
                error!(target: API, "failed to convert addr arg to SockAddr: {}", e);
                let res_builder = res.get().init_res();
                let mut err_builder = res_builder.init_error();
                write_error(
                    &mut err_builder,
                    vsapi::ErrorCode::ParamError,
                    "invalid sockaddr",
                );
                return Ok(());
            }
        };

        // The socket addr address must match node address I think.
        if vss_sockaddr.addr != *node_zpr_addr {
            error!(target: API, "VSS socket address '{}' does not match node address '{}' for {:?}", vss_sockaddr.addr, node_zpr_addr, self.node.get_cn());
            let res_builder = res.get().init_res();
            let mut err_builder = res_builder.init_error();
            write_error(
                &mut err_builder,
                vsapi::ErrorCode::ParamError,
                "VSS socket address does not match node address",
            );
            return Ok(());
        }

        let saddr: SocketAddr = vss_sockaddr.into();
        let id = match self.request_id(params.get()?.get_op_id()?) {
            Ok(id) => id,
            Err(why) => {
                let mut err_builder = res.get().init_res().init_error();
                write_error(&mut err_builder, vsapi::ErrorCode::ParamError, why);
                return Ok(());
            }
        };

        // A retry of a registration that got no answer is answered from its
        // outcome record, with the VSS visa the first try prepared, read again
        // from the store; otherwise this is the first try.
        let registered = match self.asm.journal.outcome_of(&id).await {
            Ok(Some(committed)) => self.registered_vss_visas(node_zpr_addr, committed).await,
            Ok(None) => self.register_vss_once(id, node_zpr_addr, saddr).await,
            Err(e) => {
                error!(target: API, "failed to read the registerVss outcome for {:?}: {}", self.node.get_cn(), e);
                Err((vsapi::ErrorCode::Internal, "failed to initialize node VSS"))
            }
        };
        let initial_visas = match registered {
            Ok(visas) => visas,
            Err((code, msg)) => {
                let mut err_builder = res.get().init_res().init_error();
                write_error(&mut err_builder, code, msg);
                return Ok(());
            }
        };

        // The atomic grant (zl-zipline#248): the visas were prepared before the
        // registration applied, and one may have been revoked, acknowledged or quarantined meanwhile (a
        // link-down report can revoke one while preparation waits). One store step per
        // visa decides whether it goes out, before the reply is built; it also releases
        // the ingress (relay-side) copy of the VSS visa to the relay's VSS push (ingress
        // last, operator decision, 2026-11-13). If any is refused, the call fails with an internal error,
        // as a visa revoked at commit does: the node calls register_vss again and gets a
        // new VSS visa (J5b).
        //
        // TODO: Improve vsapi by adding a way for node to request its installed visas.
        // https://github.com/org-zpr/zpr-visaservice/issues/108
        for visa in &initial_visas {
            let granted = match self
                .asm
                .visa_mgr
                .grant_copy(visa.issuer_id, node_zpr_addr)
                .await
            {
                Ok(granted) => granted,
                Err(e) => {
                    error!(target: API, "failed to grant visa {} to {:?}: {}", visa.issuer_id, self.node.get_cn(), e);
                    false
                }
            };
            if !granted {
                warn!(target: API, "visa {} for {:?} was revoked before it was granted; failing register_vss", visa.issuer_id, self.node.get_cn());
                let res_builder = res.get().init_res();
                let mut err_builder = res_builder.init_error();
                write_error(
                    &mut err_builder,
                    vsapi::ErrorCode::Internal,
                    "failed to initialize node VSS",
                );
                return Ok(());
            }
        }

        // An `open` or a join may have replaced the session since the registration
        // applied: the superseded handle is told to re-authenticate. Checked last,
        // with nothing awaited between the check and the reply.
        if !self.node_is_live() {
            warn!(target: API, "register_vss from superseded handle {:?}: refused at its grant", self.node.get_cn());
            let res_builder = res.get().init_res();
            let mut err_builder = res_builder.init_error();
            write_error(
                &mut err_builder,
                vsapi::ErrorCode::AuthRequired,
                "node is no longer connected; re-authenticate",
            );
            return Ok(());
        }
        let res_builder = res.get().init_res();
        let mut ok_builder = res_builder.initn_ok(initial_visas.len() as u32);

        for (i, visa) in initial_visas.iter().enumerate() {
            let mut vop_builder = ok_builder.reborrow().get(i as u32);

            let vop = VisaOp::Grant(visa.clone());
            vop.write_to(&mut vop_builder);
        }

        Ok(())
    }

    // When an adapter (or node, which for connection stuff _acts_ like an adapter) connects to a node,
    // a node ends up making a call here to authorize the connection.  If successful the VS returns
    // a ZPR address for the adapter, and an expiration time.
    //
    // TODO: How do we handle re-connect or re-auth?
    async fn authorize_connect(
        self: Rc<Self>,
        params: vsapi::v_s_handle::AuthorizeConnectParams,
        mut results: vsapi::v_s_handle::AuthorizeConnectResults,
    ) -> Result<(), capnp::Error> {
        debug!(target: API, "authorize_connect from {:?}", self.node.get_cn());
        if !self.node_is_live() {
            warn!(target: API, "authorize_connect from disconnected node {:?}: refused", self.node.get_cn());
            let mut err_builder = results.get().init_resp().init_error();
            write_error(
                &mut err_builder,
                vsapi::ErrorCode::AuthRequired,
                "node is no longer connected; re-authenticate",
            );
            return Ok(());
        }

        let cr_rdr = params.get()?.get_req()?;
        let creq = ConnectRequest::try_from(cr_rdr).map_err(|e| {
            capnp::Error::failed(format!("failed to parse ConnectionRequest: {}", e))
        })?;

        let connect_via = self.node.get_zpr_addr().unwrap();
        self.update_last_seen_time(connect_via).await;
        let approved = match self
            .asm
            .cc
            .approve_adapter_or_node(self.asm.clone(), creq, connect_via)
            .await
        {
            Ok(approved) => approved,
            Err(e) => {
                warn!(target: API, "connection authorization failed for node {:?}: {}", connect_via, e);
                let mut err_builder = results.get().init_resp().init_error();
                // An error the auth path already classified for the wire carries its
                // exact code and retry hint (zipline#11; `ErrorCode` in vs.capnp); everything else
                // stays a blanket authError. Neither branch echoes internal detail.
                match e {
                    ServiceError::ApiResponse(api) => {
                        err_builder.set_code(api.code.into());
                        err_builder.set_message(&api.message);
                        err_builder.set_retry_in(api.retry_in);
                    }
                    _ => write_error(
                        &mut err_builder,
                        vsapi::ErrorCode::AuthError,
                        format!("adapter authorization failed: {}", e).as_str(),
                    ),
                }
                self.asm.counters.incr(CounterType::AuthorizeConnectFailed);
                return Ok(());
            }
        };

        // The rest is the connect's, on the journal's applier: whether this
        // handle's session and the approval still hold, the actor's address,
        // and its state, all committed at once (zl-zipline#357).
        let cn = approved.actor.get_cn().map(str::to_owned);
        let request = crate::journal::Connect::new(approved, *connect_via, self.session.clone());
        let connected = match crate::journal::connect(&self.asm, request).await {
            Ok(Ok(actor)) => Ok(actor),
            Ok(Err(crate::journal::Outcome::Superseded(why)))
                if why == crate::journal::connect::CALLER_GONE =>
            {
                Err((
                    vsapi::ErrorCode::AuthRequired,
                    "node is no longer connected; re-authenticate".to_string(),
                ))
            }
            Ok(Err(crate::journal::Outcome::Superseded(_))) => Err((
                vsapi::ErrorCode::TemporarilyUnavailable,
                "policy changed during authorization; retry".to_string(),
            )),
            Ok(Err(crate::journal::Outcome::Rejected(why))) => Err((
                vsapi::ErrorCode::AuthError,
                format!("adapter authorization failed: {why}"),
            )),
            Ok(Err(outcome)) => Err((
                vsapi::ErrorCode::Internal,
                format!("connect ended as {outcome:?}"),
            )),
            Err(e) => {
                error!(target: API, "failed to connect {cn:?} through {connect_via}: {e}");
                Err((
                    vsapi::ErrorCode::Internal,
                    "state update failed".to_string(),
                ))
            }
        };
        let actor = match connected {
            Ok(actor) => actor,
            Err((code, msg)) => {
                warn!(target: API, "authorize_connect for {cn:?} via {connect_via} refused: {msg}");
                let mut err_builder = results.get().init_resp().init_error();
                write_error(&mut err_builder, code, &msg);
                self.asm.counters.incr(CounterType::AuthorizeConnectFailed);
                return Ok(());
            }
        };
        let actor_addr = *actor
            .get_zpr_addr()
            .expect("a connected actor has an address");

        {
            let expires_val = if let Some(exp) = actor.get_authentication_expiration() {
                let dt: DateTime<Utc> = exp.into();
                dt.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
            } else {
                "never".to_string()
            };
            info!(
                target: API,
                "successfully authorized {} {:?} with address {actor_addr} (expires {})",
                if actor.is_node() { "node" } else { "adapter" },
                actor.get_cn(),
                expires_val
            );
        }
        let zpr_con = Connection::new(actor_addr, connect_auth_expires(&actor));
        let mut resp_builder = results.get().init_resp().init_ok();
        zpr_con.write_to(&mut resp_builder);

        let evt = VsEvent::ActorJoins(actor_addr);
        if let Err(e) = self.asm.event_mgr.record_event(evt).await {
            warn!(target: API, "failed to record actor joins event for adapter {:?}: {}", actor.get_cn(), e);
        }

        // If a node just connected, the next thing it will try to do is open a connection
        // to VSAPI. We do not generate a visa since we currently have no mechanism to
        // hand the visa down to the new node. Instead, we plan to let the new node issue
        // a request (like an adapter) to its new peer which will need to somehow get the
        // visa installed on the node node (not link an adapter).

        // TODO: Is this counter name misleading?  We use node-connection-success for VSAPI node-authorization calls.
        // This success is for the VSAPI authorize_connect call which could be authorizing an
        // actor with role node or adapter.
        self.asm.counters.incr(CounterType::AuthorizeConnectSuccess);

        Ok(())
    }

    async fn reauthorize(
        self: Rc<Self>,
        params: vsapi::v_s_handle::ReauthorizeParams,
        mut results: vsapi::v_s_handle::ReauthorizeResults,
    ) -> Result<(), capnp::Error> {
        debug!(target: API, "reauthorize from {:?}", self.node.get_cn());
        if !self.node_is_live() {
            warn!(target: API, "reauthorize from disconnected node {:?}: refused", self.node.get_cn());
            let mut err_builder = results.get().init_resp().init_error();
            write_error(
                &mut err_builder,
                vsapi::ErrorCode::AuthRequired,
                "node is no longer connected; re-authenticate",
            );
            return Ok(());
        }

        let params = params.get()?;
        let req = ReauthRequest::try_from(params.get_req()?)
            .map_err(|e| capnp::Error::failed(format!("failed to parse ReauthRequest: {}", e)))?;
        let zpr_addr = req.zpr_addr;
        let blobs = req.blobs;
        let id = match self.request_id(params.get_op_id()?) {
            Ok(id) => id,
            Err(why) => {
                let mut err_builder = results.get().init_resp().init_error();
                write_error(&mut err_builder, vsapi::ErrorCode::ParamError, why);
                return Ok(());
            }
        };

        let connect_via = self.node.get_zpr_addr().unwrap();
        self.update_last_seen_time(connect_via).await;

        // A retry of a reauthorize that got no answer is answered from its
        // outcome record: its blobs are not checked again (a login's nonce is
        // spent), and it is not applied again. Otherwise this is the first try.
        let auth_expires = match self.asm.journal.outcome_of(&id).await {
            Ok(Some(committed)) => match (committed.outcome, committed.reply) {
                (Outcome::Applied, Some(crate::journal::Reply::Reauthorized { auth_expires })) => {
                    Ok(auth_expires)
                }
                (outcome, _) => Err(crate::connection_control::reauthorize_refusal(outcome)),
            },
            Ok(None) => self
                .asm
                .cc
                .reauthorize_actor_as(
                    id,
                    self.asm.clone(),
                    zpr_addr,
                    blobs,
                    connect_via,
                    self.session.as_deref(),
                )
                .await
                .map(|actor| {
                    let dt: DateTime<Utc> = connect_auth_expires(&actor).into();
                    info!(
                        target: API,
                        "reauthorized {} {:?} at address {zpr_addr} (expires {})",
                        if actor.is_node() { "node" } else { "adapter" },
                        actor.get_cn(),
                        dt.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
                    );
                    connect_auth_expires_secs(&actor)
                }),
            Err(e) => Err(e),
        };
        let auth_expires = match auth_expires {
            Ok(auth_expires) => auth_expires,
            Err(e) => {
                info!(target: API, "reauthorize failed for actor {zpr_addr} via node {:?}: {}", self.node.get_cn(), e);
                let mut err_builder = results.get().init_resp().init_error();
                // Same wire discipline as authorize_connect: an error the
                // reauth path already classified carries its exact code and
                // retry hint; everything else stays a blanket authError.
                // Neither branch echoes internal detail.
                match e {
                    ServiceError::ApiResponse(api) => {
                        err_builder.set_code(api.code.into());
                        err_builder.set_message(&api.message);
                        err_builder.set_retry_in(api.retry_in);
                    }
                    _ => write_error(
                        &mut err_builder,
                        vsapi::ErrorCode::AuthError,
                        "reauthorization failed",
                    ),
                }
                return Ok(());
            }
        };

        let zpr_con = Connection {
            zpr_addr,
            auth_expires,
        };
        let mut resp_builder = results.get().init_resp().init_ok();
        zpr_con.write_to(&mut resp_builder);
        Ok(())
    }

    async fn notify_disconnect(
        self: Rc<Self>,
        req: vsapi::v_s_handle::NotifyDisconnectParams,
        mut resp: vsapi::v_s_handle::NotifyDisconnectResults,
    ) -> Result<(), capnp::Error> {
        debug!(target: API, "notify_disconnect from {:?}", self.node.get_cn());
        // Liveness gate BEFORE parsing or acting on the notice (PR #41 review,
        // Codex P1): a node dropped by a disconnect retains its capnp
        // capability, and without this gate that dead handle could still
        // drive a disconnect for any address and remove live actor state.
        if !self.node_is_live() {
            warn!(target: API, "notify_disconnect from disconnected node {:?}: refused", self.node.get_cn());
            let res_builder = resp.get().init_res();
            let mut err_builder = res_builder.init_error();
            write_error(
                &mut err_builder,
                vsapi::ErrorCode::AuthRequired,
                "node is no longer connected; re-authenticate",
            );
            return Ok(());
        }
        let dnotice = req.get()?.get_req()?;

        // If no ZPR address is specified that means that the node itself is disconnecting.
        let maybe_zpr_addr = if dnotice.has_zpr_addr() {
            let zpr_ipaddr = dnotice.get_zpr_addr()?;
            Some(ipaddr_from_capnp(zpr_ipaddr)?)
        } else {
            // populate with the actor ZPR addr.
            self.node.get_zpr_addr().cloned()
        };

        // I believe we need a ZPR address here otherwise this is just a NOP.
        if maybe_zpr_addr.is_none() {
            warn!(target: API, "notify_disconnect but no zpr address passed or derivable from actor {:?}", self.node.get_cn());
            let res_builder = resp.get().init_res();
            let mut err_builder = res_builder.init_error();
            write_error(
                &mut err_builder,
                vsapi::ErrorCode::InvalidOperation,
                "disconnect requires zpr address",
            );
            return Ok(());
        }
        let zpr_addr = maybe_zpr_addr.unwrap();

        // Scope the disconnect to the calling node (zipline#182): a live node
        // may disconnect only itself, an adapter docked to it, or an AAA actor
        // whose registered docking node is the caller. Without this check any
        // live node could name any actor or node and a disconnect would
        // tear it down — one subverted node could deny the whole ZPRnet,
        // breaking the SECURITY_MODEL.md Case 2 containment. An unknown target
        // has no docking entry and so falls out here as a refusal, which is
        // the safe default. Mirrors the session bindings `reauthorize` has.
        //
        // This is the handler's early check, on the memory the applier writes. The
        // disconnect names the session this handle is bound to (never the one
        // stored now, which may be a reconnect's), the caller's authority and the
        // target's session as read here, and the applier judges all three again
        // in its plan: a handle whose node
        // reconnected meanwhile, or a target that rejoined or re-docked, finds the
        // disconnect superseded, and nothing of the new session is torn down.
        // A caller with no ZPR address cannot own anything; refuse.
        #[cfg(test)]
        if let Some(caller) = self.node.get_zpr_addr() {
            crate::visareq_worker::race_gate::pause_if_gated(
                caller,
                crate::visareq_worker::race_gate::Point::BeforeDisconnectQueued,
            )
            .await;
        }
        let Some(asked_by) = self.node.get_zpr_addr().and_then(|caller| {
            crate::journal::disconnect::AskedBy::now(
                &self.asm,
                *caller,
                self.session.clone(),
                zpr_addr,
            )
        }) else {
            warn!(
                target: API,
                "notify_disconnect from node {:?} for out-of-scope target {}: refused",
                self.node.get_cn(), zpr_addr
            );
            let res_builder = resp.get().init_res();
            let mut err_builder = res_builder.init_error();
            write_error(
                &mut err_builder,
                vsapi::ErrorCode::InvalidOperation,
                "disconnect target is not the calling node or docked to it",
            );
            return Ok(());
        };

        let reason = dnotice.get_reason_code()?;
        debug!(
            target: API,
            "disconnect call from node {:?} for {} with reason {:?}",
            self.node.get_cn(), zpr_addr, reason
        );

        // The disconnect ends the target's session as it is now. The applier checks
        // the caller's authority and the session again in its plan: a target that
        // rejoins or re-docks meanwhile is a new session or docking, which the
        // disconnect leaves alone.
        let session = self
            .asm
            .actor_mgr
            .actor_reader()
            .get_actor_by_zpr_addr(&zpr_addr)
            .ok()
            .and_then(|actor| crate::connection_control::actor_session(&actor).map(str::to_string));
        let by = crate::journal::Requester::Node(asked_by.node);
        let request = crate::journal::Disconnect {
            asked_by: Some(asked_by),
            ..crate::journal::Disconnect::of(zpr_addr, session, reason)
        };
        let result = crate::journal::disconnect_session(&self.asm, request, by)
            .await
            .map_err(|e| e.to_string());
        let applied = match result {
            Ok(crate::journal::Outcome::Applied) => true,
            // A handle whose node reconnected before the plan finds its disconnect
            // superseded, and is told to re-authenticate, as one refused at the
            // liveness gate above is.
            Ok(crate::journal::Outcome::Superseded(why)) if !self.node_is_live() => {
                warn!(target: API, "notify_disconnect from superseded handle {:?}: refused ({why})", self.node.get_cn());
                let res_builder = resp.get().init_res();
                let mut err_builder = res_builder.init_error();
                write_error(
                    &mut err_builder,
                    vsapi::ErrorCode::AuthRequired,
                    "node is no longer connected; re-authenticate",
                );
                return Ok(());
            }
            Ok(crate::journal::Outcome::Superseded(why)) => {
                debug!(target: API, "disconnect of {zpr_addr}: nothing to do: {why}");
                false
            }
            Ok(crate::journal::Outcome::Rejected(e)) | Err(e) => {
                warn!(target: API, "error processing disconnect of {}: {}", zpr_addr, e);
                let res_builder = resp.get().init_res();
                let mut err_builder = res_builder.init_error();
                write_error(
                    &mut err_builder,
                    vsapi::ErrorCode::Internal,
                    "internal error during disconnect",
                );
                return Ok(());
            }
        };
        if applied {
            let evt = VsEvent::ActorLeaves(zpr_addr, reason);
            if let Err(e) = self.asm.event_mgr.record_event(evt).await {
                warn!(target: API, "failed to record actor leaves event for {}: {}", zpr_addr, e);
            }
        }
        let mut res_builder = resp.get().init_res();
        res_builder.set_ok(());
        Ok(())
    }

    /// A node reports which of its links are up (zl-zipline#224). The call carries a
    /// snapshot: every link the node has, by peer CN, replacing its previous report.
    /// The visa service routes over a link only while both ends report it up; a link
    /// that goes down has the visas crossing it revoked, so their flows re-request and
    /// get a route around it. A link coming up affects new visas only. A `failed` entry
    /// of the end that dials a direct link counts as a failed attempt (R13a): after the
    /// first the link is proposed with the other end dialing, after the second it is left
    /// out of both ends' topology until either end reconnects or registers a new VSS. A
    /// `down` entry newly listed for a direct link schedules one delayed re-proposal to its owner
    /// ([schedule_link_repropose], zl-zipline#268), so the owner tries once more.
    ///
    /// The report is an operation on the journal applier ([crate::journal::link_state]):
    /// one numbered at or below the session's last applied report is superseded and
    /// answered `ok`, so the node stops resending it.
    ///
    /// Errors: `authRequired` on a dead handle; `paramError` for more entries than the
    /// node's policy-declared links, an empty peerCn, or a peerCn listed twice;
    /// `internal` if the report could not be recorded.
    async fn report_link_states(
        self: Rc<Self>,
        params: vsapi::v_s_handle::ReportLinkStatesParams,
        mut results: vsapi::v_s_handle::ReportLinkStatesResults,
    ) -> Result<(), capnp::Error> {
        /// Answer with an error and log why.
        fn refuse(
            results: &mut vsapi::v_s_handle::ReportLinkStatesResults,
            code: vsapi::ErrorCode,
            msg: &str,
        ) {
            let mut err_builder = results.get().init_res().init_error();
            write_error(&mut err_builder, code, msg);
        }

        let Some(reporter) = self.node.get_zpr_addr().cloned() else {
            refuse(
                &mut results,
                vsapi::ErrorCode::InvalidOperation,
                "node has no ZPR address assigned",
            );
            return Ok(());
        };

        // Decode, then validate at the trust boundary before storing anything.
        let params = params.get()?;
        let seq = params.get_seq();
        let mut entries = Vec::new();
        for reader in params.get_links()?.iter() {
            match LinkStateReport::try_from(reader) {
                Ok(e) => entries.push(e),
                Err(e) => {
                    warn!(target: API, "report_link_states from {reporter}: undecodable entry: {e}");
                    refuse(
                        &mut results,
                        vsapi::ErrorCode::ParamError,
                        "undecodable link-state entry",
                    );
                    return Ok(());
                }
            }
        }
        let psnap = self.asm.policy_mgr.get_current_snapshot();
        let declared_peers = psnap.policy().get_peers_for_node(&reporter).unwrap_or(&[]);
        let entries = match validate_snapshot(entries, declared_peers.len()) {
            Ok(entries) => entries,
            Err(why) => {
                warn!(target: API, "report_link_states from {reporter}: {why}");
                refuse(&mut results, vsapi::ErrorCode::ParamError, &why);
                return Ok(());
            }
        };

        // Entries that match no declared peer's CN are kept (they are harmless and may
        // race a policy change) but can never make a link usable; note them.
        let cn_of = TopologyMgr::policy_cn_lookup(&psnap);
        for e in &entries {
            let known = declared_peers
                .iter()
                .any(|p| cn_of(&p.remote_zpr_addr).as_deref() == Some(e.peer_cn.as_str()));
            if !known {
                debug!(target: API, "report_link_states from {reporter}: peerCn '{}' matches no declared peer", e.peer_cn);
            }
        }

        // The report is an operation on the journal applier, which stores it with
        // the CNs of the policy current then, and revokes the visas over the links
        // it takes down in its commit (crate::journal::link_state). The applier
        // orders reports by `seq`: a pipelined older snapshot that arrives after a
        // newer one is superseded, and acked all the same.
        let report = crate::journal::LinkStates {
            reporter,
            session: self.session.clone(),
            seq,
            entries,
        };
        match crate::journal::report_link_states(&self.asm, report).await {
            Ok(Outcome::Superseded(why)) if why == crate::journal::link_state::STALE_SESSION => {
                warn!(target: API, "report_link_states from disconnected node {:?}: refused", self.node.get_cn());
                refuse(
                    &mut results,
                    vsapi::ErrorCode::AuthRequired,
                    "node is no longer connected; re-authenticate",
                );
            }
            Ok(Outcome::Applied | Outcome::Superseded(_)) => {
                results.get().init_res().set_ok(());
            }
            Ok(Outcome::Rejected(why)) => {
                warn!(target: API, "report_link_states from {reporter}: rejected: {why}");
                refuse(&mut results, vsapi::ErrorCode::Internal, &why);
            }
            Err(e) => {
                warn!(target: API, "report_link_states from {reporter}: {e}");
                refuse(
                    &mut results,
                    vsapi::ErrorCode::Internal,
                    "internal error recording the report",
                );
            }
        }
        Ok(())
    }

    async fn visa_request(
        self: Rc<Self>,
        args: vsapi::v_s_handle::VisaRequestParams,
        mut response: vsapi::v_s_handle::VisaRequestResults,
    ) -> Result<(), capnp::Error> {
        // The in-progress mark, read before anything the decision rests on, the
        // node's liveness and the request itself included ([crate::journal::mark]).
        let reading = self.asm.journal.mark.read();
        debug!(target: API, "visa_request from {:?}", self.node.get_cn());
        if !self.node_is_live() {
            warn!(target: API, "visa_request from disconnected node {:?}: refused", self.node.get_cn());
            let res_builder = response.get().init_resp();
            let mut err_builder = res_builder.init_error();
            write_error(
                &mut err_builder,
                vsapi::ErrorCode::AuthRequired,
                "node is no longer connected; re-authenticate",
            );
            return Ok(());
        }

        self.asm.counters.incr(CounterType::VsApiVisaRequests);

        // A node must have an address.
        let requestor_addr = self
            .node
            .get_zpr_addr()
            .expect("programming error - node must have an address");
        self.update_last_seen_time(requestor_addr).await;

        match self
            .do_visa_request(args, reading, config::DEFAULT_VISA_REQ_TIMEOUT)
            .await
        {
            Ok(decision) => match decision {
                VisaDecision::Allow(visa, _route) => {
                    // Test seam (zl-zipline#248): a revoke landing between the
                    // commit and the grant. Compiled out of release.
                    #[cfg(test)]
                    crate::visareq_worker::race_gate::pause_if_gated(
                        requestor_addr,
                        crate::visareq_worker::race_gate::Point::BeforeGrant,
                    )
                    .await;
                    // The atomic grant (zl-zipline#248): one store step decides
                    // whether the copy goes out, before the reply is built. A copy
                    // revoked since its commit is not handed out; the reply is the
                    // internal error a visa revoked at commit gets, and the node
                    // re-requests.
                    let granted = match self
                        .asm
                        .visa_mgr
                        .grant_copy(visa.issuer_id, requestor_addr)
                        .await
                    {
                        Ok(granted) => granted,
                        Err(e) => {
                            error!(target: API, "failed to grant visa {} to {}: {}", visa.issuer_id, requestor_addr, e);
                            false
                        }
                    };
                    if granted {
                        // TODO: Do something with the route
                        let res_builder = response.get().init_resp();
                        let mut visa_bldr = res_builder.init_allow();
                        visa.write_to(&mut visa_bldr);
                    } else {
                        warn!(target: API, "visa {} for {} was revoked before it was granted; not handing it out", visa.issuer_id, requestor_addr);
                        let res_builder = response.get().init_resp();
                        let mut err_builder = res_builder.init_error();
                        write_error(
                            &mut err_builder,
                            vsapi::ErrorCode::Internal,
                            "visa request processing failed",
                        );
                    }
                }
                VisaDecision::Deny(denial_reason) => {
                    let mut res_builder = response.get().init_resp();
                    res_builder.set_deny(denial_reason.into());
                }
            },

            Err((code, msg)) => {
                error!(target: API, "internal error ({code:?})processing visa_request: {msg}");
                let res_builder = response.get().init_resp();
                let mut err_builder = res_builder.init_error();
                write_error(&mut err_builder, code, &msg);
            }
        }
        return Ok(());
    }

    async fn ping(
        self: Rc<Self>,
        _req: vsapi::v_s_handle::PingParams,
        mut results: vsapi::v_s_handle::PingResults,
    ) -> Result<(), capnp::Error> {
        let node_cn = self.node.get_cn().unwrap_or("<unknown>");
        trace!(target: API, "ping from {node_cn}");
        // Our clock, on every reply, so the node can keep its offset from it
        // current (zl-zipline#281).
        results.get().set_vs_now_ms(vs_now_ms());
        if !self.node_is_live() {
            warn!(target: API, "ping from disconnected node {node_cn}: refused");
            let res_builder = results.get().init_res();
            let mut err_builder = res_builder.init_error();
            write_error(
                &mut err_builder,
                vsapi::ErrorCode::AuthRequired,
                "node is no longer connected; re-authenticate",
            );
            return Ok(());
        }
        if let Some(addr) = self.node.get_zpr_addr() {
            self.update_last_seen_time(addr).await;
        }
        self.asm.counters.incr(CounterType::VsApiPings);

        // A node that registered a VSS and has no live worker for it, as
        // after a restart, a cut-off or a worker that gave up, asks for one:
        // an operation, so only the applier registers the node, and the
        // applier checks this session and re-reads the VSS address in order.
        // Not waited for: the ping has nothing to reply with.
        if let Some(node_addr) = self.node.get_zpr_addr()
            && let Ok(Some(_)) = self.asm.actor_mgr.get_node_vss(node_addr).await
        {
            #[cfg(test)]
            crate::visareq_worker::race_gate::pause_if_gated(
                node_addr,
                crate::visareq_worker::race_gate::Point::BeforePingRegistration,
            )
            .await;
            if !self.asm.node_topologies.has_live_worker(node_addr) {
                crate::journal::resume_vss(
                    &self.asm,
                    crate::journal::ResumeVss {
                        addr: *node_addr,
                        session: self.session.clone(),
                    },
                );
            }
        }

        let mut res_builder = results.get().init_res();
        res_builder.set_ok(());
        Ok(())
    }

    /// `getLoginNonce` (zl-zipline#232): mint a visa-service OIDC login nonce
    /// for the calling node's OWN login. The nonce is bound, in the
    /// [crate::login_nonce::LoginNonceStore], to this node's actor address and
    /// to the VS-API session generation this handle was minted under, so only
    /// this node, in this session, can spend it on a `reauthorize` that gains
    /// its user namespace. Errors (vs.capnp): `authRequired` on a dead handle,
    /// `quotaExceeded` when the node already holds the maximum number of
    /// outstanding nonces.
    async fn get_login_nonce(
        self: Rc<Self>,
        _params: vsapi::v_s_handle::GetLoginNonceParams,
        mut results: vsapi::v_s_handle::GetLoginNonceResults,
    ) -> Result<(), capnp::Error> {
        debug!(target: API, "get_login_nonce from {:?}", self.node.get_cn());
        let addr_and_session = self.node.get_zpr_addr().copied().zip(self.session.clone());
        let (true, Some((node_addr, session))) = (self.node_is_live(), addr_and_session) else {
            warn!(target: API, "get_login_nonce from disconnected node {:?}: refused", self.node.get_cn());
            write_error(
                &mut results.get().init_res().init_error(),
                vsapi::ErrorCode::AuthRequired,
                "node is no longer connected; re-authenticate",
            );
            return Ok(());
        };
        self.update_last_seen_time(&node_addr).await;

        match mint_login_nonce_for_handle(&self.asm, node_addr, &session).await {
            Ok((nonce, expires)) => {
                let expires_at = expires
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs();
                let mut ok = results.get().init_res().init_ok();
                ok.set_nonce(&nonce);
                ok.set_expires_at(expires_at);
            }
            Err(MintError::QuotaExceeded) => {
                info!(target: API, "get_login_nonce from {:?}: outstanding nonce limit reached", self.node.get_cn());
                write_error(
                    &mut results.get().init_res().init_error(),
                    vsapi::ErrorCode::QuotaExceeded,
                    "too many outstanding login nonces",
                );
            }
            Err(MintError::StaleSession) => {
                warn!(target: API, "get_login_nonce from {:?}: the node re-authenticated; stale handle refused", self.node.get_cn());
                write_error(
                    &mut results.get().init_res().init_error(),
                    vsapi::ErrorCode::AuthRequired,
                    "node is no longer connected; re-authenticate",
                );
            }
            Err(MintError::Random(e)) => {
                error!(target: API, "get_login_nonce: random source failed: {e}");
                write_error(
                    &mut results.get().init_res().init_error(),
                    vsapi::ErrorCode::Internal,
                    "internal error",
                );
            }
        }
        Ok(())
    }

    /// The relay asks for a joining Zode's bootstrap visas when that Zode's initial link
    /// comes up (ZODE_LINKS.md J2, J3, J6); see
    /// [crate::visa_bootstrap::request_bootstrap_visas] for the rule and what a request does
    /// to the joiner's previous join. A trust boundary: only the node the visa service
    /// docks on may ask, and only for a CN in its own topology.
    ///
    /// Errors (vs.capnp): `authRequired` on a dead handle; `invalidOperation` when the
    /// caller is not the relay, whatever its `peerCn`; `notFound` when `peerCn` names no
    /// peer in the caller's topology (or is not valid UTF-8); `paramError` when
    /// `observedAddr` names no place to dial (or does not parse); `internal` when the visas
    /// could not be minted.
    async fn request_bootstrap_visas(
        self: Rc<Self>,
        params: vsapi::v_s_handle::RequestBootstrapVisasParams,
        mut results: vsapi::v_s_handle::RequestBootstrapVisasResults,
    ) -> Result<(), capnp::Error> {
        debug!(target: API, "request_bootstrap_visas from {:?}", self.node.get_cn());
        let refuse = |results: &mut vsapi::v_s_handle::RequestBootstrapVisasResults,
                      code: vsapi::ErrorCode,
                      message: &str| {
            write_error(&mut results.get().init_res().init_error(), code, message);
        };
        let (true, Some(relay)) = (self.node_is_live(), self.node.get_zpr_addr().copied()) else {
            warn!(target: API, "request_bootstrap_visas from disconnected node {:?}: refused", self.node.get_cn());
            refuse(
                &mut results,
                vsapi::ErrorCode::AuthRequired,
                "node is no longer connected; re-authenticate",
            );
            return Ok(());
        };
        self.update_last_seen_time(&relay).await;
        // Handed over undecoded: it is decoded only after the relay check (operator decision, 2026-11-13), so a
        // caller that may not ask gets `invalidOperation` whatever bytes it sent.
        let peer_cn = params.get()?.get_peer_cn()?.as_bytes();
        // For logging only: the decoded CN is never used for a decision here.
        let peer_cn_for_log = String::from_utf8_lossy(peer_cn);
        // Like `peer_cn`, refused only after the relay check if it does not parse.
        let observed = params
            .get()?
            .get_observed_addr()
            .ok()
            .and_then(|reader| zpr::vsapi_types::SockAddr::try_from(reader).ok())
            .map(SocketAddr::from);

        let refusal = match crate::visa_bootstrap::request_bootstrap_visas(
            &self.asm,
            &relay,
            self.session.as_deref(),
            peer_cn,
            observed,
        )
        .await
        {
            Ok(visas) => {
                visas.write_to(&mut results.get().init_res().init_ok());
                return Ok(());
            }
            Err(refusal) => refusal,
        };
        use crate::visa_bootstrap::Refusal;
        let (code, message) = match refusal {
            Refusal::StaleSession => (
                vsapi::ErrorCode::AuthRequired,
                "node is no longer connected; re-authenticate",
            ),
            Refusal::NotRelay => (
                vsapi::ErrorCode::InvalidOperation,
                "only the relay may request bootstrap visas",
            ),
            Refusal::UnknownPeer => (
                vsapi::ErrorCode::NotFound,
                "peerCn is not a peer in the caller's topology",
            ),
            Refusal::UndialableAddr(e) => {
                warn!(target: API, "request_bootstrap_visas from {relay} for {peer_cn_for_log:?}: {e}");
                (
                    vsapi::ErrorCode::ParamError,
                    "observedAddr names no place to dial",
                )
            }
            Refusal::Failed(e) => {
                error!(target: API, "request_bootstrap_visas from {relay} for {peer_cn_for_log:?}: {e}");
                (vsapi::ErrorCode::Internal, "failed to mint bootstrap visas")
            }
        };
        warn!(target: API, "request_bootstrap_visas from {relay} for {peer_cn_for_log:?}: refused ({code:?})");
        refuse(&mut results, code, message);
        Ok(())
    }

    async fn visa_ids_request(
        self: Rc<Self>,
        _req: vsapi::v_s_handle::VisaIdsRequestParams,
        mut res: vsapi::v_s_handle::VisaIdsRequestResults,
    ) -> Result<(), capnp::Error> {
        debug!(target: API, "visa_ids_request from {:?}", self.node.get_cn());
        if !self.node_is_live() {
            warn!(target: API, "visa_ids_request from disconnected node {:?}: refused", self.node.get_cn());
            let res_builder = res.get().init_res();
            let mut err_builder = res_builder.init_error();
            write_error(
                &mut err_builder,
                vsapi::ErrorCode::AuthRequired,
                "node is no longer connected; re-authenticate",
            );
            return Ok(());
        }

        let requestor_addr = self
            .node
            .get_zpr_addr()
            .expect("programming error - node must have an address");
        self.update_last_seen_time(requestor_addr).await;

        let installed_visas_res = self
            .asm
            .visa_mgr
            .get_installed_visa_ids_for_node(requestor_addr)
            .await;

        let res_builder = res.get().init_res();

        match installed_visas_res {
            Ok(installed_visas) => {
                let mut ok_builder = res_builder.initn_ok(installed_visas.len() as u32);

                for (i, id) in installed_visas.iter().enumerate() {
                    ok_builder.set(i as u32, *id);
                }
            }
            Err(_) => {
                let mut err_builder = res_builder.init_error();
                write_error(
                    &mut err_builder,
                    vsapi::ErrorCode::Internal,
                    "failed to retrieve visa ids",
                );
            }
        }

        Ok(())
    }

    /// `visaRequestById`: hand a live node its own copies of the requested visas. A node
    /// asks only for visas it does not hold, usually on a Stream ID Request, and the VSS
    /// push may not reach it yet, so every copy the push would deliver now (or already
    /// has) is returned (zl-zipline#262, see
    /// [crate::visa_mgr::VisaMgr::visas_for_node_by_ids]). Read-only: no copy is marked
    /// installed here. This handler only checks liveness, caps the request and shapes
    /// the reply.
    async fn visa_request_by_id(
        self: Rc<Self>,
        req: vsapi::v_s_handle::VisaRequestByIdParams,
        mut res: vsapi::v_s_handle::VisaRequestByIdResults,
    ) -> Result<(), capnp::Error> {
        debug!(target: API, "visa_request_by_id from {:?}", self.node.get_cn());
        if !self.node_is_live() {
            warn!(target: API, "visa_request_by_id from disconnected node {:?}: refused", self.node.get_cn());
            let res_builder = res.get().init_res();
            let mut err_builder = res_builder.init_error();
            write_error(
                &mut err_builder,
                vsapi::ErrorCode::AuthRequired,
                "node is no longer connected; re-authenticate",
            );
            return Ok(());
        }

        let requestor_addr = self
            .node
            .get_zpr_addr()
            .expect("programming error - node must have an address");
        self.update_last_seen_time(requestor_addr).await;

        let ids_list_rdr = req.get()?.get_req()?;
        let ids: Vec<u64> = ids_list_rdr.iter().collect();

        let res_builder = res.get().init_res();

        if ids.len() > config::MAX_NUM_VISA_REQUEST {
            let mut err_builder = res_builder.init_error();
            write_error(
                &mut err_builder,
                vsapi::ErrorCode::Internal,
                format!(
                    "Node can only request {} visas at a time",
                    config::MAX_NUM_VISA_REQUEST
                )
                .as_str(),
            );

            return Ok(());
        }

        // Which of the requested visas the node may have, actualized for it: the rule
        // lives in the visa manager, next to the VSS push it mirrors.
        match self
            .asm
            .visa_mgr
            .visas_for_node_by_ids(requestor_addr, &ids)
            .await
        {
            Ok(visas) => {
                let mut ok_builder = res_builder.initn_ok(visas.len() as u32);

                for (i, v) in visas.iter().enumerate() {
                    let mut visa_bldr = ok_builder.reborrow().get(i as u32);
                    v.write_to(&mut visa_bldr);
                }
            }
            Err(_) => {
                let mut err_builder = res_builder.init_error();
                write_error(
                    &mut err_builder,
                    vsapi::ErrorCode::Internal,
                    "failed to retrieve visas",
                );
            }
        }

        Ok(())
    }
}

/// The `authExpires` for a `Connection` response (zipline#86): the actor's
/// authentication expiry — the minimum over its authority and identity
/// attributes — falling back to the ZPR-address attribute's expiry only when
/// the actor carries no authentication expiry at all. Returning the address
/// lease here (previous behaviour of `authorize_connect`) told the node its
/// authentication lasted ~100 years, so it never scheduled silent OIDC
/// renewal.
pub(crate) fn connect_auth_expires(actor: &Actor) -> SystemTime {
    actor.get_authentication_expiration().unwrap_or_else(|| {
        actor
            .get_attribute(key::ZPR_ADDR)
            .expect("connected actor must carry a zpr.addr attribute")
            .get_expires()
    })
}

/// [connect_auth_expires] in Unix seconds, as a `Connection` carries it.
pub(crate) fn connect_auth_expires_secs(actor: &Actor) -> u64 {
    connect_auth_expires(actor)
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;
    use capnp::message::Builder;

    /// zl-zipline#248 window 1: a visa revoked between its commit and the grant is
    /// not handed out. The `visaRequest` reply carries no visa: it is the internal
    /// error a visa revoked at commit gets (operator decision, 2026-11-20), and the node re-requests.
    #[tokio::test]
    async fn visa_request_revoked_before_the_grant_carries_no_visa() {
        use crate::connection_control::tests::{
            FILES_ADDR, FILES_PORT, zode_fixture_on, zode_login,
        };
        use crate::visareq_worker::race_gate;
        tokio::task::LocalSet::new()
            .run_until(async {
                let cn = "zode-248-w1.zpr";
                let (vreq_tx, vreq_rx) = tokio::sync::mpsc::channel(8);
                let asm =
                    Arc::new(crate::assembly::tests::new_assembly_for_tests(Some(vreq_tx)).await);
                tokio::spawn(crate::visareq_worker::launch_arena(asm.clone(), vreq_rx, 1));
                let (asm, cc, addr, privkey) = zode_fixture_on(asm, cn).await;
                zode_login(&asm, &cc, addr, &privkey, cn).await;
                let actor = asm
                    .actor_mgr
                    .get_actor_by_zpr_addr(&addr)
                    .await
                    .unwrap()
                    .unwrap();
                let handle: vsapi::v_s_handle::Client =
                    capnp_rpc::new_client(VSHandleImpl::new(asm.clone(), actor));
                let pdesc =
                    PacketDesc::new_tcp(&addr.to_string(), FILES_ADDR, 40000, FILES_PORT).unwrap();
                let mut req = handle.visa_request_request();
                pdesc.write_to(&mut req.get().init_req().init_packet());

                let (parked, resume) = race_gate::arm(addr, race_gate::Point::BeforeGrant);
                let call = tokio::task::spawn_local(async move {
                    let resp = req.send().promise.await.unwrap();
                    match resp.get().unwrap().get_resp().unwrap().which().unwrap() {
                        vsapi::visa_response::Which::Allow(_) => "allow".to_string(),
                        vsapi::visa_response::Which::Deny(_) => "deny".to_string(),
                        vsapi::visa_response::Which::Error(e) => {
                            format!("error {:?}", e.unwrap().get_code().unwrap())
                        }
                    }
                });
                tokio::time::timeout(Duration::from_secs(5), parked.notified())
                    .await
                    .expect("the request must reach the grant");
                race_gate::disarm(&addr);
                let ids = asm.visa_mgr.list_all_visa_ids().await.unwrap();
                assert_eq!(ids.len(), 1, "the request committed one visa");
                assert!(asm.visa_mgr.mark_visa_revoked(ids[0]).await.unwrap());
                resume.notify_one();

                assert_eq!(call.await.unwrap(), "error Internal");
            })
            .await;
    }

    /// Behaviour 15 (zl-zipline#322): a node reconnecting at its live address
    /// through `authorize_connect` only gains a link. Its stored actor --
    /// OIDC claims and the session anchors included -- is left exactly as it
    /// was, and so is what the visa service holds of its freshness.
    #[tokio::test]
    async fn link_only_reconnect_changes_no_claims_or_anchors() {
        use crate::connection_control::tests::{
            oidc_base_claims, pinned_node_connect_request, pinned_oidc_node_fixture,
        };
        use crate::test_helpers::make_node_actor_defexp;
        tokio::task::LocalSet::new()
            .run_until(async {
                let cn = "zode-322o.zpr";
                let via = "fd5a:5052::3215";
                let pinned = "fd5a:5052:90de::3215";
                let (asm, _cc, privkey, addr) =
                    pinned_oidc_node_fixture(cn, pinned, via.parse().unwrap()).await;
                // Both nodes are live in the topology: a connect at the
                // pinned address only adds the link between them.
                asm.topo_mgr.add_node(addr).unwrap();
                asm.topo_mgr.add_node(via.parse().unwrap()).unwrap();
                let stored = || async {
                    asm.actor_mgr
                        .get_actor_by_zpr_addr(&addr)
                        .await
                        .unwrap()
                        .unwrap()
                };
                let before = stored().await;
                let fetched_before = asm.freshness.fetched_at(&addr);
                assert!(
                    before
                        .get_attribute(&crate::trusted_services::session_iat_key("google"))
                        .is_some(),
                    "the node carries its session anchors"
                );

                // The calling node, live under its current session.
                let mut caller = make_node_actor_defexp(via, "via.zpr", "[fd5a:5052::1215]:1234");
                crate::test_helpers::stamp_test_session(&mut caller);
                asm.actor_mgr
                    .add_node(&caller, false, &Default::default())
                    .await
                    .unwrap();
                let handle: vsapi::v_s_handle::Client =
                    capnp_rpc::new_client(VSHandleImpl::new(asm.clone(), caller));
                let mut claims = oidc_base_claims();
                claims["email"] = serde_json::json!("other@example.com");
                let mut req = handle.authorize_connect_request();
                pinned_node_connect_request(&privkey, cn, pinned, claims)
                    .write_to(&mut req.get().init_req());
                let resp = req.send().promise.await.unwrap();
                match resp.get().unwrap().get_resp().unwrap().which().unwrap() {
                    vsapi::result::Which::Ok(_) => {}
                    vsapi::result::Which::Error(e) => {
                        let e = e.unwrap();
                        panic!(
                            "the reconnect must be authorized and its link installed: {:?} {:?}",
                            e.get_code(),
                            e.get_message().unwrap().to_str()
                        );
                    }
                }

                assert_eq!(
                    stored().await,
                    before,
                    "the stored node, its claims and anchors included, is unchanged"
                );
                assert_eq!(
                    asm.freshness.fetched_at(&addr),
                    fetched_before,
                    "a connect that writes no actor records no fetch"
                );
            })
            .await;
    }

    /// zl-zipline#248 window 1 for `registerVss`: a VSS visa revoked between its
    /// preparation and the grant is not handed out (an internal error; the node
    /// calls `registerVss` again and gets a new one, J5b).
    #[tokio::test]
    async fn register_vss_revoked_before_the_grant_carries_no_visa() {
        use crate::visareq_worker::race_gate;
        tokio::task::LocalSet::new()
            .run_until(async {
                let (asm, _relay, zode) = crate::core_visas::tests::build_net().await;
                let actor = asm
                    .actor_mgr
                    .get_actor_by_zpr_addr(&zode)
                    .await
                    .unwrap()
                    .unwrap();
                let handle: vsapi::v_s_handle::Client =
                    capnp_rpc::new_client(VSHandleImpl::new(asm.clone(), actor));
                let mut req = handle.register_vss_request();
                req.get().set_op_id(&crate::test_harness::new_op_id());
                {
                    let mut sa = req.get().init_addr();
                    zode.write_to(&mut sa.reborrow().init_addr());
                    sa.set_port(crate::core_visas::tests::VSS_PORT);
                }

                let (parked, resume) = race_gate::arm(zode, race_gate::Point::BeforeGrant);
                let call = tokio::task::spawn_local(async move {
                    let resp = req.send().promise.await.unwrap();
                    match resp.get().unwrap().get_res().unwrap().which().unwrap() {
                        vsapi::result::Which::Ok(visas) => {
                            format!("ok with {} visa(s)", visas.unwrap().len())
                        }
                        vsapi::result::Which::Error(e) => {
                            format!("error {:?}", e.unwrap().get_code().unwrap())
                        }
                    }
                });
                tokio::time::timeout(Duration::from_secs(5), parked.notified())
                    .await
                    .expect("the call must reach the grant");
                race_gate::disarm(&zode);
                for id in asm
                    .visa_mgr
                    .get_pending_visa_ids_for_node(&zode)
                    .await
                    .unwrap()
                {
                    assert!(asm.visa_mgr.mark_visa_revoked(id).await.unwrap());
                }
                resume.notify_one();

                assert_eq!(call.await.unwrap(), "error Internal");
            })
            .await;
    }

    /// The authExpires an endpoint gets back must be its authentication
    /// expiry, not the ZPR-address lease. With a user authority expiring in
    /// 120 s and a default-expiry (far-future) zpr.addr, the helper returns
    /// the user-authority expiry (zipline#86).
    #[test]
    fn test_connect_auth_expires_uses_user_authority_not_addr_lease() {
        let mut actor = Actor::new();
        actor
            .add_attribute(Attribute::builder(key::ZPR_ADDR).value("fd5a:5052:90de:1::9"))
            .unwrap();
        actor
            .add_attribute(
                Attribute::builder(key::USER_AUTHORITY)
                    .expires_in(Duration::from_secs(120))
                    .value("some-oidc-issuer"),
            )
            .unwrap();

        let user_expiry = actor
            .get_attribute(key::USER_AUTHORITY)
            .unwrap()
            .get_expires();
        let addr_expiry = actor.get_attribute(key::ZPR_ADDR).unwrap().get_expires();

        let got = connect_auth_expires(&actor);
        assert_eq!(
            got, user_expiry,
            "authExpires must be the authentication expiry, not the address lease"
        );
        assert_ne!(
            got, addr_expiry,
            "sanity: the address lease (default far-future) must not be the result"
        );
        // ≈ now + 120 s, well under the far-future address lease.
        let secs_out = got
            .duration_since(SystemTime::now())
            .expect("expiry must be in the future")
            .as_secs();
        assert!(
            (100..=120).contains(&secs_out),
            "expected ~120 s out, got {secs_out} s"
        );
    }

    /// Authentication's policy recheck on the applier (round 13): an
    /// actor approved under the current policy passes; one approved under an older
    /// policy, or carrying no `zpr.vinst`, does not.
    #[tokio::test]
    async fn test_approved_under_current_policy() {
        let asm = crate::assembly::tests::new_assembly_for_tests(None).await;
        let current = asm.policy_mgr.get_current_snapshot().vinst();
        let with_vinst = |v: u64| {
            let mut a = Actor::new();
            a.add_attribute(Attribute::builder(key::VINST).value(v.to_string()))
                .unwrap();
            a
        };
        assert!(approved_under_current_policy(&asm, &with_vinst(current)));
        assert!(!approved_under_current_policy(
            &asm,
            &with_vinst(current + 1)
        ));
        if current > 0 {
            assert!(!approved_under_current_policy(
                &asm,
                &with_vinst(current - 1)
            ));
        }
        assert!(!approved_under_current_policy(&asm, &Actor::new()) || current == 0);
    }

    /// A device-only actor (no user authority) gets its device-authority
    /// expiry as authExpires. Since zipline#119 the bootstrap stamp is
    /// far-future, so a bootstrap-only endpoint's authExpires is far-future
    /// too — it never needs to schedule renewal.
    #[test]
    fn test_connect_auth_expires_device_only_uses_device_authority() {
        let mut actor = Actor::new();
        actor
            .add_attribute(Attribute::builder(key::ZPR_ADDR).value("fd5a:5052:90de:1::9"))
            .unwrap();
        actor
            .add_attribute(
                Attribute::builder(key::DEVICE_AUTHORITY)
                    .expires_in(crate::config::VS_AUTH_EXPIRATION)
                    .value(key::AUTHORITY_METHOD_BOOTSTRAP),
            )
            .unwrap();

        let device_expiry = actor
            .get_attribute(key::DEVICE_AUTHORITY)
            .unwrap()
            .get_expires();
        assert_eq!(connect_auth_expires(&actor), device_expiry);
        // Sanity: the bootstrap window really is far-future (zipline#119).
        assert!(device_expiry > SystemTime::now() + Duration::from_secs(50 * 365 * 24 * 60 * 60));
    }

    /// With no authentication expiry at all, the helper falls back to the
    /// zpr.addr attribute's expiry — the pre-#86 behaviour, now only the
    /// fallback.
    #[test]
    fn test_connect_auth_expires_falls_back_to_addr_expiry() {
        let mut actor = Actor::new();
        actor
            .add_attribute(
                Attribute::builder(key::ZPR_ADDR)
                    .expires_in(Duration::from_secs(500))
                    .value("fd5a:5052:90de:1::9"),
            )
            .unwrap();

        let addr_expiry = actor.get_attribute(key::ZPR_ADDR).unwrap().get_expires();
        assert_eq!(connect_auth_expires(&actor), addr_expiry);
    }

    /// Helper function to create a v_s_connect_request message with the given params
    fn build_connect_request(
        build_fn: impl FnOnce(vsapi::v_s_connect_request::Builder),
    ) -> capnp::message::Reader<capnp::serialize::OwnedSegments> {
        let mut message = Builder::new_default();
        {
            let req = message.init_root::<vsapi::v_s_connect_request::Builder>();
            build_fn(req);
        }
        // Serialize and deserialize to get a Reader
        let mut buf = Vec::new();
        capnp::serialize::write_message(&mut buf, &message).unwrap();
        let reader =
            capnp::serialize::read_message(&mut &buf[..], capnp::message::ReaderOptions::new())
                .unwrap();
        reader
    }

    /// A param whose declared type disagrees with the value union must fail conversion,
    /// which connect()/open() report as ParamError rather than an RPC-level failure.
    #[test]
    fn test_connect_request_mistyped_param_fails_conversion() {
        let message = build_connect_request(|mut req| {
            req.set_cn("node1");
            let mut params = req.init_params(1);
            let mut param = params.reborrow().get(0);
            param.set_name("test_name");
            param.set_ptype(vsapi::ParamT::String);
            param.set_value_u64(42);
        });

        let reader: vsapi::v_s_connect_request::Reader = message.get_root().unwrap();
        assert!(VSConnectRequest::try_from(reader).is_err());
    }

    /// A node joining via `connect` gets router edges for its policy-declared peers that
    /// are already connected, and none for peers that are not.
    #[tokio::test]
    async fn test_install_policy_links_only_for_connected_peers() {
        use crate::assembly::tests::new_assembly_for_tests;
        use crate::db::PolicyRepo;
        use crate::policy_mgr::PolicyMgr;
        use crate::test_helpers::{
            FakeResolver, make_node_actor_defexp, make_peering, policy_with_peerings,
        };
        use crate::trusted_services::TrustedServicesMgr;
        use std::path::PathBuf;

        let a: IpAddr = "fd5a:5052:90de:1::1".parse().unwrap(); // connected peer
        let b: IpAddr = "fd5a:5052:90de:1::2".parse().unwrap(); // the joining node
        let c: IpAddr = "fd5a:5052:90de:1::3".parse().unwrap(); // declared but absent peer

        let mut asm = new_assembly_for_tests(None).await;
        asm.policy_mgr = PolicyMgr::new_with_initial_policy(
            policy_with_peerings(&[
                make_peering(a, b, "link-ab", vec![]),
                make_peering(b, c, "link-bc", vec![]),
            ]),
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

        // Both A and B are authenticated nodes in the router; C is not connected at all.
        for (addr, cn) in [(a, "node-a"), (b, "node-b")] {
            let actor = make_node_actor_defexp(&addr.to_string(), cn, "[fd5a:5052::100]:1234");
            asm.actor_mgr
                .add_node(&actor, false, &Default::default())
                .await
                .unwrap();
            asm.topo_mgr.add_node(addr).unwrap();
        }
        let snapshot = asm.policy_mgr.get_current_snapshot();
        let connected = asm.actor_mgr.list_node_addrs().await.unwrap();
        let (links, undescribed) = asm.topo_mgr.join_links(&snapshot, &b, &connected);
        assert_eq!(undescribed, 0);
        asm.topo_mgr.install_join_links(&snapshot, b, links);

        assert_eq!(
            asm.topo_mgr.get_peers(&b),
            vec![a],
            "expected exactly the link to the connected peer A"
        );
    }

    /// zl-zipline#381: a param `connect` does not know, `substrate_addr` included, is
    /// ignored. The known params after it are still read, and `zpr_addr` is still
    /// required.
    #[tokio::test]
    async fn connect_ignores_unknown_params() {
        let vs = VisaServiceImpl {
            asm: Arc::new(crate::assembly::tests::new_assembly_for_tests(None).await),
            remote: "[fd5a:5052::1]:1234".parse().unwrap(),
        };
        let zpr_addr: IpAddr = "fd5a:5052::1".parse().unwrap();
        let pubkey = [7u8; 32];
        for name in ["substrate_addr", pname::AAA_PREFIX, "no_such_param"] {
            let unknown = || Param::new_str(name.into(), "192.0.2.66:7000".into());
            let params = [
                unknown(),
                Param::new_ip(pname::ZPR_ADDR.into(), zpr_addr),
                Param::new_x25519_pubkey(pname::A2A_DH_PUBKEY.into(), pubkey.into()),
                Param::new_str(pname::LAN_ADDR.into(), "10.1.0.5:5001".into()),
            ];
            let (addr, key, candidate) = vs
                .parse_my_connect_params(&params, "zode")
                .unwrap_or_else(|e| panic!("connect with {name}: {e}"));
            assert_eq!(addr, zpr_addr, "{name}");
            assert_eq!(
                key.expect("the A2A key is read").public_key,
                pubkey,
                "{name}"
            );
            assert_eq!(candidate, Some("10.1.0.5:5001".parse().unwrap()), "{name}");

            let err = vs
                .parse_my_connect_params(&[unknown()], "zode")
                .expect_err("zpr_addr is required");
            assert!(
                matches!(&err, ServiceError::Param(why) if why == "ZPR_ADDR param missing"),
                "{name}: {err}"
            );
        }
    }

    /// A param `connect` knows is still refused when its type is wrong: only unknown
    /// names are ignored (zl-zipline#381).
    #[tokio::test]
    async fn connect_refuses_a_known_param_of_the_wrong_type() {
        let vs = VisaServiceImpl {
            asm: Arc::new(crate::assembly::tests::new_assembly_for_tests(None).await),
            remote: "[fd5a:5052::1]:1234".parse().unwrap(),
        };
        for name in [pname::ZPR_ADDR, pname::A2A_DH_PUBKEY] {
            let params = [
                Param::new_ip(pname::ZPR_ADDR.into(), "fd5a:5052::1".parse().unwrap()),
                Param::new_str(name.into(), "fd5a:5052::1".into()),
            ];
            assert!(
                matches!(
                    vs.parse_my_connect_params(&params, "zode"),
                    Err(ServiceError::Param(_))
                ),
                "{name}"
            );
        }
    }

    /// zl-zipline#264, zl-zipline#381: a node that sends `substrate_addr` on `connect`
    /// joins, and the address it sent goes nowhere: its stored claim stays the one the
    /// relay's observation gave it. The node has no policy address (its network has no
    /// links) and no observation at the second join, so nothing else could hide a
    /// param that was read.
    #[tokio::test]
    async fn a_join_with_substrate_addr_leaves_the_stored_claim() {
        use crate::test_harness::{Harness, Net, local};
        local(async {
            let net = Net::new().node("zode", "fd5a:5052:3000::101");
            let h = Harness::start(&net).await;
            let zode = net.n("zode");
            let observed: SocketAddr = "192.0.2.7:5000".parse().unwrap();
            h.asm.observed_substrate.insert(zode.addr, observed);
            let _first = h.authenticate(zode, false).await.expect("the node joins");
            h.asm.observed_substrate.remove(&zode.addr);
            assert_eq!(
                h.attr(zode.addr, key::SUBSTRATE_ADDR).await,
                [observed.to_string()]
            );

            let own_word = Param::new_str("substrate_addr".into(), "192.0.2.66:7000".into());
            let _second = h
                .authenticate_with_params(zode, true, &[own_word])
                .await
                .expect("the node joins with a leftover substrate_addr");
            assert_eq!(
                h.attr(zode.addr, key::SUBSTRATE_ADDR).await,
                [observed.to_string()]
            );
        })
        .await;
    }

    /// ZBOLT v1.1 (zl-zipline#340): `connect` accepts one `lan_addr` and returns the
    /// candidate. A value that is not a LAN candidate gives no candidate and no
    /// error: the session opens without one.
    #[tokio::test]
    async fn connect_accepts_lan_addr() {
        let vs = VisaServiceImpl {
            asm: Arc::new(crate::assembly::tests::new_assembly_for_tests(None).await),
            remote: "[fd5a:5052::1]:1234".parse().unwrap(),
        };
        let zpr_addr = || Param::new_ip(pname::ZPR_ADDR.into(), "fd5a:5052::1".parse().unwrap());
        let lan = |text: &str| Param::new_str(pname::LAN_ADDR.into(), text.into());
        let (_, _, candidate) = vs
            .parse_my_connect_params(&[zpr_addr(), lan("10.1.0.5:5001")], "zode")
            .unwrap();
        assert_eq!(candidate, Some("10.1.0.5:5001".parse().unwrap()));
        let (_, _, candidate) = vs
            .parse_my_connect_params(&[zpr_addr(), lan("203.0.113.7:5001")], "zode")
            .unwrap();
        assert_eq!(candidate, None);
        let (_, _, candidate) = vs.parse_my_connect_params(&[zpr_addr()], "zode").unwrap();
        assert_eq!(candidate, None);
    }

    /// The authenticate harness of the `vs_now` tests, with a LAN candidate: after a
    /// successful `authenticate`, the session's candidate is recorded.
    #[tokio::test]
    async fn authenticate_records_the_lan_candidate() {
        use crate::connection_control::tests::{install_zode_policy, sign_node_challenge};
        tokio::task::LocalSet::new()
            .run_until(async {
                let cn = "zode-340-auth.zpr";
                let node: IpAddr = "fd5a:5052::10".parse().unwrap();
                let candidate: SocketAddr = "10.1.0.5:5001".parse().unwrap();
                let asm = Arc::new(crate::assembly::tests::new_assembly_for_tests(None).await);
                let privkey = install_zode_policy(&asm, cn).await;
                let gate: vsapi::v_s_gate::Client = capnp_rpc::new_client(VSGateImpl::new(
                    asm.clone(),
                    "192.0.2.1:4000".parse().unwrap(),
                    cn.to_string(),
                    node,
                    None,
                    false,
                    Some(candidate),
                ));
                let challenge_resp = gate.challenge_request().send().promise.await.unwrap();
                let challenge = challenge_resp
                    .get()
                    .unwrap()
                    .get_challenge()
                    .unwrap()
                    .get_bytes()
                    .unwrap()
                    .to_vec();
                let timestamp = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_secs();
                let mut req = gate.authenticate_request();
                {
                    let mut cresp = req.get().init_cresp();
                    cresp.set_challenge(&challenge);
                    cresp.set_timestamp(timestamp);
                    cresp.set_bytes(&sign_node_challenge(&privkey, timestamp, cn, &challenge));
                }
                let resp = req.send().promise.await.unwrap();
                assert!(
                    matches!(
                        resp.get().unwrap().get_res().unwrap().which().unwrap(),
                        vsapi::result::Which::Ok(_)
                    ),
                    "authenticate succeeds"
                );
                // Policy may grant the node another address than it asked for: the
                // candidate belongs to the address it got.
                let granted = asm.actor_mgr.list_node_addrs().await.unwrap();
                assert_eq!(granted.len(), 1, "{granted:?}");
                assert_eq!(asm.lan_candidates.get(&granted[0]), Some(candidate));
            })
            .await;
    }

    /// J5a on `open` (a session reconnect): the node gets two new VSAPI visas, forward
    /// and reverse, for its own session. `authenticate` calls the same
    /// [start_session_core_visas].
    #[tokio::test]
    async fn open_issues_the_node_new_vsapi_visas() {
        use crate::core_visas::tests::build_net;

        let (asm, _relay, zode) = build_net().await;
        let before = asm.visa_mgr.get_visa_ids_for_actors(&[zode]).await.unwrap();
        assert!(before.is_empty());

        let vs: vsapi::visa_service::Client = capnp_rpc::new_client(VisaServiceImpl {
            asm: asm.clone(),
            remote: SocketAddr::new(zode, 1234),
        });
        let mut req = vs.open_request();
        {
            let mut r = req.get().init_req();
            r.set_cn("zode");
            r.set_ctype(vsapi::VSConnT::Reconnect);
        }
        let resp = req.send().promise.await.unwrap();
        assert!(matches!(
            resp.get().unwrap().get_resp().unwrap().which().unwrap(),
            vsapi::result::Which::Ok(_)
        ));

        let vs_addr = asm.config.get_vs_addr();
        let mut tuples = Vec::new();
        for id in asm.visa_mgr.get_visa_ids_for_actors(&[zode]).await.unwrap() {
            let visa = asm.visa_mgr.get_visa_by_id(id).await.unwrap().unwrap();
            let pep = visa.dock_pep.unwrap();
            tuples.push((pep.source_addr, pep.dest_addr));
        }
        tuples.sort();
        let mut want = vec![(zode, vs_addr), (vs_addr, zode)];
        want.sort();
        assert_eq!(
            tuples, want,
            "one new visa per direction of the VSAPI session"
        );
    }

    /// zl-zipline#281: the `authenticate` and `ping` replies carry
    /// `vsNowMs`, the visa service's wall clock read while it handled the
    /// call, so a Zode can measure its offset from it.
    mod vs_now {
        use super::*;
        use crate::connection_control::tests::{
            install_zode_policy, sign_node_challenge, zode_fixture,
        };

        /// The local wall clock in Unix milliseconds.
        fn unix_ms_now() -> u64 {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_millis() as u64
        }

        /// A `ping` reply carries the visa service's clock, read during the
        /// call.
        #[tokio::test]
        async fn a_ping_reply_carries_vs_now() {
            tokio::task::LocalSet::new()
                .run_until(async {
                    let (asm, _cc, addr, _key) = zode_fixture("zode-281-ping.zpr").await;
                    let node = asm
                        .actor_mgr
                        .get_actor_by_zpr_addr(&addr)
                        .await
                        .unwrap()
                        .unwrap();
                    let handle: vsapi::v_s_handle::Client =
                        capnp_rpc::new_client(VSHandleImpl::new(asm.clone(), node));

                    let before = unix_ms_now();
                    let resp = handle.ping_request().send().promise.await.unwrap();
                    let after = unix_ms_now();

                    let reply = resp.get().unwrap();
                    assert!(matches!(
                        reply.get_res().unwrap().which().unwrap(),
                        vsapi::ok_or_error::Which::Ok(_)
                    ));
                    let vs_now = reply.get_vs_now_ms();
                    assert!(
                        (before..=after).contains(&vs_now),
                        "vsNowMs {vs_now} not in [{before}, {after}]"
                    );
                })
                .await;
        }

        /// A successful `authenticate` reply carries the visa service's
        /// clock, read during the call.
        #[tokio::test]
        async fn a_successful_authenticate_reply_carries_vs_now() {
            tokio::task::LocalSet::new()
                .run_until(async {
                    let cn = "zode-281-auth.zpr";
                    let asm = Arc::new(crate::assembly::tests::new_assembly_for_tests(None).await);
                    let privkey = install_zode_policy(&asm, cn).await;
                    let gate: vsapi::v_s_gate::Client = capnp_rpc::new_client(VSGateImpl::new(
                        asm.clone(),
                        "192.0.2.1:4000".parse().unwrap(),
                        cn.to_string(),
                        "fd5a:5052::10".parse().unwrap(),
                        None,
                        false,
                        None,
                    ));
                    let challenge_resp = gate.challenge_request().send().promise.await.unwrap();
                    let challenge = challenge_resp
                        .get()
                        .unwrap()
                        .get_challenge()
                        .unwrap()
                        .get_bytes()
                        .unwrap()
                        .to_vec();
                    let timestamp = unix_ms_now() / 1000;
                    let mut req = gate.authenticate_request();
                    {
                        let mut cresp = req.get().init_cresp();
                        cresp.set_challenge(&challenge);
                        cresp.set_timestamp(timestamp);
                        cresp.set_bytes(&sign_node_challenge(&privkey, timestamp, cn, &challenge));
                    }

                    let before = unix_ms_now();
                    let resp = req.send().promise.await.unwrap();
                    let after = unix_ms_now();

                    let reply = resp.get().unwrap();
                    assert!(
                        matches!(
                            reply.get_res().unwrap().which().unwrap(),
                            vsapi::result::Which::Ok(_)
                        ),
                        "authenticate succeeds"
                    );
                    let vs_now = reply.get_vs_now_ms();
                    assert!(
                        (before..=after).contains(&vs_now),
                        "vsNowMs {vs_now} not in [{before}, {after}]"
                    );
                })
                .await;
        }
    }

    // ---- K2 VS side (zipline#123) ----

    /// zipline#138: a fresh (`ctype=Reset`) connect must tear down the
    /// adapters docked through the node, not orphan their actor records.
    mod reset_teardown {
        use super::*;
        use crate::test_helpers::{build_sweep_asm, create_sweep_visa, make_adapter_actor_defexp};
        use libeval::actor::Role;
        use zpr::vsapi::v1::DisconnectReason;

        /// A fresh (`ctype=Reset`) join of the node stored at `node`.
        async fn reset(asm: &Arc<Assembly>, node: IpAddr) {
            let actor = asm
                .actor_mgr
                .get_actor_by_zpr_addr(&node)
                .await
                .unwrap()
                .unwrap();
            crate::journal::join::tests::join_actor(asm, &actor, false)
                .await
                .unwrap()
                .unwrap();
        }

        /// Node B resets. Before the fix its adapter actor records survived
        /// `add_node`'s replacement of the node record, so re-docking them was
        /// refused (occupied address), their visas stayed live on node A and
        /// their pool addresses were never released.
        #[tokio::test]
        async fn test_reset_tears_down_docked_adapters() {
            let (asm, node_a) = build_sweep_asm(true).await;
            let node_b: IpAddr = "fd5a:5052:3000::2".parse().unwrap();
            let dst: IpAddr = "fd5a:5052:4000::b".parse().unwrap();

            // A second adapter on node B, on a managed pool address.
            let pooled = asm.net_mgr.get_next_zpr_addr(&Role::Adapter).unwrap();
            let pooled_actor = make_adapter_actor_defexp(&pooled.to_string(), "pooled");
            asm.actor_mgr
                .add_adapter_via_node(&pooled_actor, &node_b, &Default::default())
                .await
                .unwrap();

            // A visa held by node A from its adapter to node B's adapter.
            let visa_id = create_sweep_visa(&asm, &node_a, 0).await;

            // A Reset connect of node B.
            reset(&asm, node_b).await;

            for addr in [dst, pooled] {
                assert!(
                    asm.actor_mgr
                        .get_actor_by_zpr_addr(&addr)
                        .await
                        .unwrap()
                        .is_none(),
                    "adapter {addr} must not survive its node's reset"
                );
            }
            assert!(
                asm.actor_mgr
                    .get_adapters_connected_to_node(&node_b)
                    .await
                    .unwrap()
                    .is_empty(),
                "the reset node must have no docked adapters"
            );
            assert!(
                asm.net_mgr.take_zpr_addr(&pooled).is_ok(),
                "the pooled adapter's address must be released"
            );
            asm.net_mgr.release_zpr_addr(pooled).unwrap();
            assert_eq!(
                asm.visa_mgr
                    .get_pending_revoke_visa_ids_for_node(&node_a)
                    .await
                    .unwrap(),
                vec![visa_id],
                "the visa to the departed adapter must be revoked from node A"
            );

            // The same adapters re-dock cleanly.
            asm.actor_mgr
                .add_adapter_via_node(
                    &make_adapter_actor_defexp("fd5a:5052:4000::b", "dst"),
                    &node_b,
                    &Default::default(),
                )
                .await
                .expect("re-dock of dst after reset");
            asm.actor_mgr
                .add_adapter_via_node(&pooled_actor, &node_b, &Default::default())
                .await
                .expect("re-dock of pooled adapter after reset");
        }

        /// PR #45 review (Codex P1): an adapter that departed node A on its own
        /// and re-docked at node B (same address -- a static claim, or a
        /// recycled pool address) must survive a later Reset of node A.
        #[tokio::test]
        async fn test_reset_spares_adapter_redocked_elsewhere() {
            let (asm, node_a) = build_sweep_asm(false).await;
            let node_b: IpAddr = "fd5a:5052:3000::2".parse().unwrap();
            let src: IpAddr = "fd5a:5052:4000::a".parse().unwrap();

            // The adapter leaves node A alone, then docks at node B.
            crate::journal::disconnect(
                &asm,
                src,
                DisconnectReason::Admin,
                crate::journal::Requester::Service("test"),
            )
            .await
            .unwrap();
            asm.actor_mgr
                .add_adapter_via_node(
                    &make_adapter_actor_defexp("fd5a:5052:4000::a", "src"),
                    &node_b,
                    &Default::default(),
                )
                .await
                .unwrap();

            reset(&asm, node_a).await;

            assert!(
                asm.actor_mgr
                    .get_actor_by_zpr_addr(&src)
                    .await
                    .unwrap()
                    .is_some(),
                "an adapter now docked at another node must survive this node's reset"
            );
            assert_eq!(
                asm.actor_mgr.get_docking_node_for_adapter(&src),
                Some(node_b)
            );
        }

        /// The visa service's own adapter is recorded as docked at its node
        /// (`hack_set_vs_docking_node`). A Reset of that node must not remove
        /// the VS's own actor record: the VS keeps running across the reset.
        #[tokio::test]
        async fn test_reset_spares_vs_own_adapter() {
            let (asm, node_a) = build_sweep_asm(false).await;
            let vs_addr = IpAddr::V6(config::VS_ZPR_ADDR);
            asm.actor_mgr
                .hack_add_adapter_no_node(
                    &make_adapter_actor_defexp(&vs_addr.to_string(), config::VS_CN),
                    &Default::default(),
                )
                .await
                .unwrap();
            asm.actor_mgr
                .hack_set_vs_docking_node(&node_a)
                .await
                .unwrap();

            reset(&asm, node_a).await;

            assert!(
                asm.actor_mgr
                    .get_actor_by_zpr_addr(&vs_addr)
                    .await
                    .unwrap()
                    .is_some(),
                "the VS's own actor record must survive a reset of its docking node"
            );
            assert!(
                asm.actor_mgr
                    .get_actor_by_zpr_addr(&"fd5a:5052:4000::a".parse().unwrap())
                    .await
                    .unwrap()
                    .is_none(),
                "other adapters on the node are still torn down"
            );
        }
    }

    /// `authorizeConnect` (zl-zipline#357): a connect lands whole or not at
    /// all, whichever await its caller goes away at (zl-zipline#350, the
    /// adapter case), and an adapter's session epoch is its connect's log
    /// position.
    mod authorize_connect_op {
        use super::*;
        use crate::assembly::tests::new_assembly_with_event_rx_and_db;
        use crate::connection_control::tests::{
            OIDC_LIFETIME_SECS, gen_rsa_test_keypair, install_bootstrap_policy,
            make_connect_request, make_valid_ss_blob, make_zode_oidc_policy_full, oidc_base_claims,
            pinned_node_connect_request, poll_then_drop,
        };
        use crate::db::FakeDb;
        use crate::test_helpers::make_node_actor_defexp;
        use std::sync::Arc;

        /// The CN of the adapter that connects.
        const ADAPTER_CN: &str = "adapter-357.zpr";

        /// A visa service with the live node `via` and a handle on its
        /// session, before any connect through it.
        async fn with_caller(via: &str) -> (Arc<Assembly>, Arc<FakeDb>, vsapi::v_s_handle::Client) {
            let (asm, event_rx, db) = new_assembly_with_event_rx_and_db(None).await;
            std::mem::forget(event_rx);
            let asm = Arc::new(asm);
            let mut caller = make_node_actor_defexp(via, "via-357.zpr", "[fd5a:5052::1357]:1234");
            crate::test_helpers::stamp_test_session(&mut caller);
            asm.actor_mgr
                .add_node(&caller, false, &Default::default())
                .await
                .unwrap();
            asm.topo_mgr.add_node(via.parse().unwrap()).unwrap();
            let handle = capnp_rpc::new_client(VSHandleImpl::new(asm.clone(), caller));
            (asm, db, handle)
        }

        /// [with_caller], with a policy that admits [ADAPTER_CN] and its
        /// connect request.
        async fn adapter_fixture(
            via: &str,
        ) -> (
            Arc<Assembly>,
            Arc<FakeDb>,
            vsapi::v_s_handle::Client,
            ConnectRequest,
        ) {
            let (asm, db, handle) = with_caller(via).await;
            let (privkey, pubkey_der) = gen_rsa_test_keypair();
            install_bootstrap_policy(&asm, ADAPTER_CN, &pubkey_der).await;
            let request =
                make_connect_request(vec![make_valid_ss_blob(&privkey, ADAPTER_CN)], ADAPTER_CN);
            (asm, db, handle, request)
        }

        /// The `authorizeConnect` of `request` on `handle`, sent.
        fn send(
            handle: &vsapi::v_s_handle::Client,
            request: &ConnectRequest,
        ) -> capnp::capability::RemotePromise<vsapi::v_s_handle::authorize_connect_results::Owned>
        {
            let mut req = handle.authorize_connect_request();
            request.write_to(&mut req.get().init_req());
            req.send()
        }

        /// The address `authorizeConnect` answered with, or the error code.
        async fn connect(
            handle: &vsapi::v_s_handle::Client,
            request: &ConnectRequest,
        ) -> Result<IpAddr, vsapi::ErrorCode> {
            let reply = send(handle, request).promise.await.unwrap();
            match reply.get().unwrap().get_resp().unwrap().which().unwrap() {
                vsapi::result::Which::Ok(conn) => {
                    Ok(ipaddr_from_capnp(conn.unwrap().get_zpr_addr().unwrap()).unwrap())
                }
                vsapi::result::Which::Error(e) => Err(e.unwrap().get_code().unwrap()),
            }
        }

        /// How much of a connected adapter there is, part by part, beyond
        /// what the fixture had (`before`, from [adapter_counts]): its actor
        /// in memory and in the store, its docking in the store and in
        /// memory, and its pool address. A connect leaves all or none.
        fn adapter_parts(
            asm: &Assembly,
            db: &FakeDb,
            via: IpAddr,
            before: [usize; 3],
        ) -> [bool; 5] {
            let now = adapter_counts(asm, db);
            let docked_in_store = db
                .dump(&["node:"])
                .iter()
                .any(|(key, members)| key.ends_with(":connections") && members != "{}");
            [
                now[0] > before[0],
                now[1] > before[1],
                docked_in_store,
                !asm.actor_mgr.adapters_docked_at(&via).is_empty(),
                now[2] > before[2],
            ]
        }

        /// The actors in memory, the actor keys in the store and the adapter
        /// addresses taken from the pool.
        fn adapter_counts(asm: &Assembly, db: &FakeDb) -> [usize; 3] {
            [
                asm.actor_mgr.actor_reader().list_actors(None).len(),
                db.dump(&["actor:"]).len(),
                asm.net_mgr.adapter_addrs_allocated(),
            ]
        }

        /// zl-zipline#350, the adapter case: an adapter connect whose caller
        /// goes away at any await leaves the adapter connected whole or not
        /// at all -- never its actor without its docking, or its address
        /// taken with no actor to hold it.
        #[tokio::test]
        async fn test_a_cancelled_adapter_connect_never_leaves_a_partial_adapter() {
            tokio::task::LocalSet::new()
                .run_until(async {
                    let via = "fd5a:5052:c0::11";
                    let (mut partial, mut connected) = (Vec::new(), 0);
                    for polls in 1..80 {
                        let (asm, db, handle, request) = adapter_fixture(via).await;
                        let before = adapter_counts(&asm, &db);
                        let sent = send(&handle, &request);
                        poll_then_drop(sent.promise, polls).await;
                        drop(sent.pipeline);
                        for _ in 0..100 {
                            tokio::task::yield_now().await;
                        }
                        drop(asm.actor_mgr.actor_reader().hold_writes().await);
                        let parts = adapter_parts(&asm, &db, via.parse().unwrap(), before);
                        if parts.iter().any(|p| *p) && !parts.iter().all(|p| *p) {
                            partial.push(format!("dropped after {polls} poll(s): {parts:?}"));
                        }
                        connected += usize::from(parts.iter().all(|p| *p));
                    }
                    assert!(connected > 0, "a late enough drop leaves the adapter connected");
                    assert!(
                        partial.is_empty(),
                        "[actor in memory, actor in store, docking in store, docking in memory, address]: {partial:#?}"
                    );
                })
                .await;
        }

        /// A connect whose commit lands but whose reply is lost is found
        /// landed: the adapter is connected whole, once, and a restart over
        /// the store loads it docked where memory has it.
        #[tokio::test]
        async fn test_an_adapter_connect_with_a_lost_reply_connects_once() {
            tokio::task::LocalSet::new()
                .run_until(async {
                    let via: IpAddr = "fd5a:5052:c0::12".parse().unwrap();
                    let (asm, db, handle, request) = adapter_fixture(&via.to_string()).await;
                    let before = adapter_counts(&asm, &db);
                    db.set_key_fault("journal:", crate::db::FaultMode::ApplyThenErrorOnce);
                    let addr = connect(&handle, &request)
                        .await
                        .expect("the adapter connects");
                    assert_eq!(adapter_parts(&asm, &db, via, before), [true; 5]);
                    assert_eq!(asm.journal.position(), 1, "one commit");
                    let (restarted, _rx) = crate::assembly::tests::new_assembly_on_db(db).await;
                    assert!(
                        restarted
                            .actor_mgr
                            .get_actor_by_zpr_addr(&addr)
                            .await
                            .unwrap()
                            .is_some(),
                        "a restart loads the connected adapter"
                    );
                })
                .await;
        }

        /// An adapter's session epoch is the log position of its connect, and
        /// its docking is that epoch, before and after a restart: a
        /// `notifyDisconnect` decided against one docking has no authority
        /// over a later one, across a restart too.
        #[tokio::test]
        async fn test_an_adapters_session_and_docking_are_its_connects_position() {
            tokio::task::LocalSet::new()
                .run_until(async {
                    let via: IpAddr = "fd5a:5052:c0::13".parse().unwrap();
                    let (asm, db, handle, request) = adapter_fixture(&via.to_string()).await;
                    let addr = connect(&handle, &request)
                        .await
                        .expect("the adapter connects");
                    let position = asm.journal.position();
                    let actor = asm
                        .actor_mgr
                        .get_actor_by_zpr_addr(&addr)
                        .await
                        .unwrap()
                        .unwrap();
                    assert_eq!(
                        crate::connection_control::actor_session(&actor),
                        Some(position.to_string().as_str())
                    );
                    let docking = asm.actor_mgr.docking_of(&addr).unwrap();
                    assert_eq!((docking.node, docking.epoch), (via, position));

                    let (restarted, _rx) = crate::assembly::tests::new_assembly_on_db(db).await;
                    restarted.actor_mgr.refresh_state().await.unwrap();
                    assert_eq!(restarted.actor_mgr.docking_of(&addr), Some(docking));
                })
                .await;
        }

        /// A visa service with the live node `via`, a policy that pins the
        /// node `cn` to `pinned` with a link to `via`, and the node's connect
        /// request through it. The node has joined if `joined`: its actor,
        /// node record and router node are there, with no link to `via` yet.
        async fn linked_node_fixture(
            via: IpAddr,
            cn: &str,
            pinned: &str,
            joined: bool,
        ) -> (
            Arc<Assembly>,
            Arc<FakeDb>,
            vsapi::v_s_handle::Client,
            ConnectRequest,
        ) {
            let (asm, db, handle) = with_caller(&via.to_string()).await;
            let (privkey, pubkey_der) = gen_rsa_test_keypair();
            asm.policy_mgr
                .update_policy_from_container_bytes(make_zode_oidc_policy_full(
                    cn,
                    &pubkey_der,
                    None,
                    OIDC_LIFETIME_SECS,
                    Some((pinned, via)),
                    None,
                ))
                .await
                .unwrap();
            if joined {
                let node = make_node_actor_defexp(pinned, cn, "[fd5a:5052::2357]:1234");
                asm.actor_mgr
                    .add_node(&node, false, &Default::default())
                    .await
                    .unwrap();
                asm.topo_mgr.add_node(pinned.parse().unwrap()).unwrap();
            }
            let request = pinned_node_connect_request(&privkey, cn, pinned, oidc_base_claims());
            (asm, db, handle, request)
        }

        /// Whether the link between `a` and `b` is in the store.
        fn edge_stored(db: &FakeDb, a: IpAddr, b: IpAddr) -> bool {
            let key = |addr: IpAddr| addr.to_string().replace(':', "-");
            db.dump(&["topology:edges"])
                .values()
                .any(|v| v.contains(&key(a)) && v.contains(&key(b)))
        }

        /// A node that has not joined is refused when it connects over a
        /// link (a node joins through `authenticate`, which records its
        /// dialable substrate address; a connect carries none), and nothing
        /// of it is left behind: no actor, no router node.
        #[tokio::test]
        async fn test_a_node_not_joined_connecting_over_a_link_leaves_nothing() {
            tokio::task::LocalSet::new()
                .run_until(async {
                    let via: IpAddr = "fd5a:5052:c0::16".parse().unwrap();
                    let pinned = "fd5a:5052:90de::3576";
                    let addr: IpAddr = pinned.parse().unwrap();
                    let (asm, db, handle, request) =
                        linked_node_fixture(via, "zode-357n.zpr", pinned, false).await;
                    assert!(connect(&handle, &request).await.is_err());
                    drop(asm.actor_mgr.actor_reader().hold_writes().await);
                    assert!(
                        asm.actor_mgr
                            .get_actor_by_zpr_addr(&addr)
                            .await
                            .unwrap()
                            .is_none()
                    );
                    assert!(!asm.topo_mgr.has_node(&addr));
                    assert!(!edge_stored(&db, via, addr));
                })
                .await;
        }

        /// A node connecting over a link is added with its link, at the
        /// address policy pins for it.
        #[tokio::test]
        async fn test_a_linked_node_connects_with_its_link() {
            tokio::task::LocalSet::new()
                .run_until(async {
                    let via: IpAddr = "fd5a:5052:c0::15".parse().unwrap();
                    let pinned = "fd5a:5052:90de::3575";
                    let (asm, db, handle, request) =
                        linked_node_fixture(via, "zode-357m.zpr", pinned, true).await;
                    let addr = connect(&handle, &request).await.expect("the node connects");
                    assert_eq!(addr, pinned.parse::<IpAddr>().unwrap());
                    assert!(asm.topo_mgr.get_peers(&addr).contains(&via));
                    assert!(edge_stored(&db, via, addr));
                })
                .await;
        }

        /// The node-actor branch: a joined node connecting over a link whose
        /// caller goes away at any await gets the link whole -- in the router
        /// and in the store -- or not at all.
        #[tokio::test]
        async fn test_a_cancelled_linked_node_connect_never_leaves_a_partial_link() {
            tokio::task::LocalSet::new()
                .run_until(async {
                    let via: IpAddr = "fd5a:5052:c0::14".parse().unwrap();
                    let pinned = "fd5a:5052:90de::3574";
                    let addr: IpAddr = pinned.parse().unwrap();
                    let (mut partial, mut connected) = (Vec::new(), 0);
                    for polls in 1..80 {
                        let (asm, db, handle, request) =
                            linked_node_fixture(via, "zode-357l.zpr", pinned, true).await;
                        let sent = send(&handle, &request);
                        poll_then_drop(sent.promise, polls).await;
                        drop(sent.pipeline);
                        for _ in 0..100 {
                            tokio::task::yield_now().await;
                        }
                        let parts = [
                            asm.topo_mgr.get_peers(&addr).contains(&via),
                            edge_stored(&db, via, addr),
                        ];
                        if parts.iter().any(|p| *p) && !parts.iter().all(|p| *p) {
                            partial.push(format!("dropped after {polls} poll(s): {parts:?}"));
                        }
                        connected += usize::from(parts.iter().all(|p| *p));
                    }
                    assert!(connected > 0, "a late enough drop leaves the link up");
                    assert!(
                        partial.is_empty(),
                        "[router link, edge in store]: {partial:#?}"
                    );
                })
                .await;
        }
    }

    mod k2_reconnect {
        use super::*;
        use crate::assembly::tests::new_assembly_for_tests;
        use crate::test_helpers::{make_adapter_actor_defexp, make_node_actor_defexp};
        use std::sync::Arc;
        use zpr::vsapi::v1::DisconnectReason;

        const NODE: &str = "fd5a:5052:3000::1";
        const ADAPTER: &str = "fd5a:5052:4000::a";

        /// A node's `Reconnect` re-approval must not disturb its docked
        /// adapters (K2): `add_node(reconnect = true)` — the store update the
        /// authenticate handler performs for `ctype=Reconnect` — updates the
        /// stored node actor (here its `zpr.vinst`) while the adapter stays
        /// connected to it.
        #[tokio::test]
        async fn test_reconnect_add_node_updates_vinst_and_keeps_adapters() {
            let asm = Arc::new(new_assembly_for_tests(None).await);
            let node_addr: std::net::IpAddr = NODE.parse().unwrap();

            let mut node = make_node_actor_defexp(NODE, "node-k2", "[fd5a:5052:3000::101]:1234");
            node.add_attribute(Attribute::builder(key::VINST).value("1"))
                .unwrap();
            asm.actor_mgr
                .add_node(&node, false, &Default::default())
                .await
                .unwrap();
            asm.actor_mgr
                .add_adapter_via_node(
                    &make_adapter_actor_defexp(ADAPTER, "adapter-k2"),
                    &node_addr,
                    &Default::default(),
                )
                .await
                .unwrap();

            // The reconnect re-approval under the new snapshot: same node,
            // fresh vinst stamp, updated in place.
            let mut renewed = make_node_actor_defexp(NODE, "node-k2", "[fd5a:5052:3000::101]:1234");
            renewed
                .add_attribute(Attribute::builder(key::VINST).value("2"))
                .unwrap();
            asm.actor_mgr
                .add_node(&renewed, true, &Default::default())
                .await
                .unwrap();

            let stored = asm
                .actor_mgr
                .get_actor_by_zpr_addr(&node_addr)
                .await
                .unwrap()
                .expect("node must still exist after reconnect");
            assert_eq!(
                stored
                    .get_attribute(key::VINST)
                    .and_then(|a| a.get_single_value().ok().map(str::to_string)),
                Some("2".to_string()),
                "reconnect must stamp the new zpr.vinst"
            );
            let adapters = asm
                .actor_mgr
                .get_adapters_connected_to_node(&node_addr)
                .await
                .unwrap();
            assert_eq!(
                adapters,
                vec![ADAPTER.parse::<std::net::IpAddr>().unwrap()],
                "docked adapters must be untouched by the reconnect"
            );
        }

        /// A node dropped by a disconnect is refused on its next VS-API
        /// call (K2): the handle's liveness gate goes false, so every
        /// `VSHandleImpl` method answers `authRequired` instead of serving
        /// the stale capability.
        #[tokio::test]
        async fn test_disconnected_node_handle_is_refused() {
            let asm = Arc::new(new_assembly_for_tests(None).await);
            let node_addr: std::net::IpAddr = NODE.parse().unwrap();

            let node = make_node_actor_defexp(NODE, "node-k2", "[fd5a:5052:3000::101]:1234");
            asm.actor_mgr
                .add_node(&node, false, &Default::default())
                .await
                .unwrap();

            // The handle the node held from its authenticate call.
            let handle = VSHandleImpl::new(asm.clone(), node);
            assert!(
                handle.node_is_live(),
                "a connected node's handle must be live"
            );

            crate::journal::disconnect(
                &asm,
                node_addr,
                DisconnectReason::Admin,
                crate::journal::Requester::Service("test"),
            )
            .await
            .unwrap();

            assert!(
                !handle.node_is_live(),
                "a disconnected node's handle must be refused"
            );
        }

        /// PR #41 review (Codex P1, zipline#123): `notify_disconnect` must apply
        /// the same liveness gate as every other `VSHandleImpl` handler. A node
        /// dropped by a disconnect retains its capnp capability; without the
        /// gate that dead handle can still submit a disconnect notice for any
        /// address and remove live actor state.
        #[tokio::test]
        async fn test_disconnected_node_handle_notify_disconnect_refused() {
            const VICTIM: &str = "fd5a:5052:3000::2";
            let local = tokio::task::LocalSet::new();
            local
                .run_until(async {
                    let asm = Arc::new(new_assembly_for_tests(None).await);
                    let node_addr: std::net::IpAddr = NODE.parse().unwrap();
                    let victim_addr: std::net::IpAddr = VICTIM.parse().unwrap();

                    let node =
                        make_node_actor_defexp(NODE, "node-k2", "[fd5a:5052:3000::101]:1234");
                    asm.actor_mgr
                        .add_node(&node, false, &Default::default())
                        .await
                        .unwrap();
                    // An independent second node: disconnecting the first must not
                    // touch it, so any removal below is the dead handle's doing.
                    asm.actor_mgr
                        .add_node(
                            &make_node_actor_defexp(
                                VICTIM,
                                "node-k2b",
                                "[fd5a:5052:3000::102]:1234",
                            ),
                            false,
                            &Default::default(),
                        )
                        .await
                        .unwrap();

                    // The capability the first node held from its authenticate call.
                    let handle: vsapi::v_s_handle::Client =
                        capnp_rpc::new_client(VSHandleImpl::new(asm.clone(), node));

                    // Drop the first node; its retained capability must go dead.
                    crate::journal::disconnect(
                        &asm,
                        node_addr,
                        DisconnectReason::Admin,
                        crate::journal::Requester::Service("test"),
                    )
                    .await
                    .unwrap();

                    let mut req = handle.notify_disconnect_request();
                    {
                        let mut dnotice = req.get().init_req();
                        let mut addr_bldr = dnotice.reborrow().init_zpr_addr();
                        victim_addr.write_to(&mut addr_bldr);
                        dnotice.set_reason_code(DisconnectReason::RemoteDisconnect);
                    }
                    let resp = req.send().promise.await.unwrap();
                    let res = resp.get().unwrap().get_res().unwrap();
                    match res.which().unwrap() {
                        vsapi::ok_or_error::Which::Error(err) => {
                            assert_eq!(
                                err.unwrap().get_code().unwrap(),
                                vsapi::ErrorCode::AuthRequired,
                                "a revoked handle must be told to re-authenticate"
                            );
                        }
                        vsapi::ok_or_error::Which::Ok(_) => {
                            panic!("a revoked handle must not drive notify_disconnect")
                        }
                    }
                    assert!(
                        asm.actor_mgr
                            .get_actor_by_zpr_addr(&victim_addr)
                            .await
                            .unwrap()
                            .is_some(),
                        "live actor state must survive a revoked handle's disconnect notice"
                    );
                })
                .await;
        }

        /// PR #41 review (Codex P1, zipline#123): liveness must be bound to
        /// the authenticated session, not address+role. If a revoked node's
        /// address is reused by a DIFFERENT node, the old retained capability
        /// must stay dead — some node occupying the address is not enough.
        #[tokio::test]
        async fn test_address_reuse_does_not_revive_old_handle() {
            let asm = Arc::new(new_assembly_for_tests(None).await);
            let node_addr: std::net::IpAddr = NODE.parse().unwrap();

            let mut node_a = make_node_actor_defexp(NODE, "node-a", "[fd5a:5052:3000::101]:1234");
            crate::test_helpers::stamp_test_session(&mut node_a);
            asm.actor_mgr
                .add_node(&node_a, false, &Default::default())
                .await
                .unwrap();
            let handle_a = VSHandleImpl::new(asm.clone(), node_a);
            assert!(handle_a.node_is_live(), "precondition: A is live");

            // A is revoked; its address goes back to the pool.
            crate::journal::disconnect(
                &asm,
                node_addr,
                DisconnectReason::Admin,
                crate::journal::Requester::Service("test"),
            )
            .await
            .unwrap();
            assert!(!handle_a.node_is_live());

            // A different node authenticates at the reused address (fresh
            // session stamped, as the authenticate path does).
            let mut node_b = make_node_actor_defexp(NODE, "node-b", "[fd5a:5052:3000::102]:1234");
            crate::test_helpers::stamp_test_session(&mut node_b);
            asm.actor_mgr
                .add_node(&node_b, false, &Default::default())
                .await
                .unwrap();

            assert!(
                !handle_a.node_is_live(),
                "address reuse must not revive a revoked handle"
            );
            let handle_b = VSHandleImpl::new(asm.clone(), node_b);
            assert!(
                handle_b.node_is_live(),
                "the current occupant's own handle must be live"
            );
        }

        /// PR #41 review (Codex P1, zipline#123): a reconnect at the same
        /// pinned address mints a new session generation, so every handle
        /// from before the reconnect goes dead — only the handle returned by
        /// the reconnect is live.
        #[tokio::test]
        async fn test_reconnect_kills_pre_reconnect_handle() {
            let asm = Arc::new(new_assembly_for_tests(None).await);

            let mut node = make_node_actor_defexp(NODE, "node-k2", "[fd5a:5052:3000::101]:1234");
            crate::test_helpers::stamp_test_session(&mut node);
            asm.actor_mgr
                .add_node(&node, false, &Default::default())
                .await
                .unwrap();
            let old_handle = VSHandleImpl::new(asm.clone(), node);
            assert!(old_handle.node_is_live(), "precondition: live");

            // The node reconnects at its pinned address: same CN, fresh
            // session stamped and persisted (what authenticate/open do).
            let mut renewed = make_node_actor_defexp(NODE, "node-k2", "[fd5a:5052:3000::101]:1234");
            crate::test_helpers::stamp_test_session(&mut renewed);
            asm.actor_mgr
                .add_node(&renewed, true, &Default::default())
                .await
                .unwrap();

            assert!(
                !old_handle.node_is_live(),
                "a reconnect must invalidate every pre-reconnect handle"
            );
            let new_handle = VSHandleImpl::new(asm.clone(), renewed);
            assert!(
                new_handle.node_is_live(),
                "the reconnect's own handle must be live"
            );
        }

        /// Round 14 (Codex P1): `authorize_connect` rechecks the calling handle's
        /// session where it commits, in the connect's plan (zl-zipline#357). A
        /// handle superseded by a reconnect while it authenticated the newcomer
        /// is refused (`authRequired` on the wire), so it cannot install the
        /// newcomer through the reconnected node; the live handle is admitted.
        #[tokio::test]
        async fn test_admission_under_guard_rejects_a_superseded_handle() {
            let asm = Arc::new(new_assembly_for_tests(None).await);
            let mut node = make_node_actor_defexp(NODE, "node-k3", "[fd5a:5052:3000::101]:1234");
            crate::test_helpers::stamp_test_session(&mut node);
            asm.actor_mgr
                .add_node(&node, false, &Default::default())
                .await
                .unwrap();
            let old_handle = VSHandleImpl::new(asm.clone(), node);

            // An adapter the old handle has just authenticated (policy-current).
            let vinst = asm.policy_mgr.get_current_snapshot().vinst();
            let mut newcomer = Actor::new();
            newcomer
                .add_attribute(Attribute::builder(key::VINST).value(vinst.to_string()))
                .unwrap();
            let approved = crate::connection_control::Approved {
                actor: newcomer,
                addr_source: "static",
                enrichment: Default::default(),
            };

            let mut renewed = make_node_actor_defexp(NODE, "node-k3", "[fd5a:5052:3000::101]:1234");
            crate::test_helpers::stamp_test_session(&mut renewed);
            asm.actor_mgr
                .add_node(&renewed, true, &Default::default())
                .await
                .unwrap();
            let new_handle = VSHandleImpl::new(asm.clone(), renewed);

            let node_addr: IpAddr = NODE.parse().unwrap();
            let connect = |handle: &VSHandleImpl| {
                crate::journal::Connect::new(approved.clone(), node_addr, handle.session.clone())
            };
            let from_old = crate::journal::connect(&asm, connect(&old_handle))
                .await
                .unwrap();
            assert_eq!(
                from_old.err(),
                Some(crate::journal::Outcome::Superseded(
                    crate::journal::connect::CALLER_GONE.into()
                ))
            );
            let from_new = crate::journal::connect(&asm, connect(&new_handle))
                .await
                .unwrap();
            assert!(from_new.is_ok(), "{:?}", from_new.err());
        }
    }

    /// zipline#182: `notifyDisconnect` must be scoped to the calling node.
    /// A live node may disconnect only itself, an adapter docked to it, or
    /// an AAA actor whose registered docking node is the caller — anything
    /// else is refused with `invalidOperation`, state untouched, no
    /// `ActorLeaves` event.
    mod disconnect_scope {
        use super::*;
        use crate::assembly::tests::new_assembly_with_event_rx;
        use crate::test_helpers::{make_adapter_actor_defexp, make_node_actor_defexp};
        use std::sync::Arc;
        use zpr::vsapi::v1::DisconnectReason;

        const NODE_A: &str = "fd5a:5052:3000::1";
        const NODE_B: &str = "fd5a:5052:3000::2";
        const ADAPTER: &str = "fd5a:5052:4000::a";
        const AAA: &str = "fd5a:5052:5000::1";

        /// Assembly with event receiver, nodes A and B in the actor db, and
        /// the capnp handle node A holds from its authenticate call.
        async fn build_two_node_asm() -> (
            Arc<Assembly>,
            tokio::sync::mpsc::Receiver<VsEvent>,
            vsapi::v_s_handle::Client,
        ) {
            let (asm, event_rx) = new_assembly_with_event_rx(None).await;
            let asm = Arc::new(asm);
            let node_a = make_node_actor_defexp(NODE_A, "node-a", "[fd5a:5052:3000::101]:1234");
            asm.actor_mgr
                .add_node(&node_a, false, &Default::default())
                .await
                .unwrap();
            asm.actor_mgr
                .add_node(
                    &make_node_actor_defexp(NODE_B, "node-b", "[fd5a:5052:3000::102]:1234"),
                    false,
                    &Default::default(),
                )
                .await
                .unwrap();
            let handle: vsapi::v_s_handle::Client =
                capnp_rpc::new_client(VSHandleImpl::new(asm.clone(), node_a));
            (asm, event_rx, handle)
        }

        /// Send a `notifyDisconnect` for `target` (None = no address, the
        /// node-disconnecting-itself fallback) and return Ok(()) or the
        /// error code the VS answered with.
        async fn send_notify_disconnect(
            handle: &vsapi::v_s_handle::Client,
            target: Option<std::net::IpAddr>,
        ) -> Result<(), vsapi::ErrorCode> {
            let mut req = handle.notify_disconnect_request();
            {
                let mut dnotice = req.get().init_req();
                if let Some(addr) = target {
                    let mut addr_bldr = dnotice.reborrow().init_zpr_addr();
                    addr.write_to(&mut addr_bldr);
                }
                dnotice.set_reason_code(DisconnectReason::RemoteDisconnect);
            }
            let resp = req.send().promise.await.unwrap();
            let res = resp.get().unwrap().get_res().unwrap();
            match res.which().unwrap() {
                vsapi::ok_or_error::Which::Ok(_) => Ok(()),
                vsapi::ok_or_error::Which::Error(err) => Err(err.unwrap().get_code().unwrap()),
            }
        }

        /// Round 14: `registerVss` rechecks the caller's session when its operation
        /// is planned: a handle whose node reconnected after its VSS visa was
        /// prepared is refused with `authRequired`.
        #[tokio::test]
        async fn register_vss_from_a_superseded_handle_is_refused() {
            use crate::visareq_worker::race_gate;
            tokio::task::LocalSet::new()
                .run_until(async {
                    let (asm, _relay, zode) = crate::core_visas::tests::build_net().await;
                    let actor = asm
                        .actor_mgr
                        .get_actor_by_zpr_addr(&zode)
                        .await
                        .unwrap()
                        .unwrap();
                    let handle: vsapi::v_s_handle::Client =
                        capnp_rpc::new_client(VSHandleImpl::new(asm.clone(), actor.clone()));
                    let mut req = handle.register_vss_request();
                    req.get().set_op_id(&crate::test_harness::new_op_id());
                    {
                        let mut sa = req.get().init_addr();
                        zode.write_to(&mut sa.reborrow().init_addr());
                        sa.set_port(crate::core_visas::tests::VSS_PORT);
                    }

                    let (parked, resume) = race_gate::arm(zode, race_gate::Point::BeforeGrant);
                    let call = tokio::task::spawn_local(async move {
                        let resp = req.send().promise.await.unwrap();
                        let res = resp.get().unwrap().get_res().unwrap();
                        match res.which().unwrap() {
                            vsapi::result::Which::Ok(_) => Ok(()),
                            vsapi::result::Which::Error(err) => {
                                Err(err.unwrap().get_code().unwrap())
                            }
                        }
                    });
                    tokio::time::timeout(Duration::from_secs(5), parked.notified())
                        .await
                        .expect("the call must reach the grant");
                    race_gate::disarm(&zode);
                    let mut renewed = actor;
                    crate::test_helpers::stamp_test_session(&mut renewed);
                    asm.actor_mgr
                        .add_node(&renewed, true, &Default::default())
                        .await
                        .unwrap();
                    resume.notify_one();

                    assert_eq!(call.await.unwrap(), Err(vsapi::ErrorCode::AuthRequired));
                })
                .await;
        }

        /// A VSS visa that cannot be issued (here: the node is docked nowhere) fails a
        /// live handle's `registerVss` with `internal` and records no registration.
        #[tokio::test]
        async fn register_vss_whose_visa_cannot_be_issued_registers_nothing() {
            tokio::task::LocalSet::new()
                .run_until(async {
                    let (asm, _rx) = new_assembly_with_event_rx(None).await;
                    let asm = Arc::new(asm);
                    let node_addr: std::net::IpAddr = NODE_A.parse().unwrap();
                    let mut node_a =
                        make_node_actor_defexp(NODE_A, "node-a", "[fd5a:5052:3000::101]:1234");
                    crate::test_helpers::stamp_test_session(&mut node_a);
                    asm.actor_mgr
                        .add_node(&node_a, false, &Default::default())
                        .await
                        .unwrap();
                    let handle: vsapi::v_s_handle::Client =
                        capnp_rpc::new_client(VSHandleImpl::new(asm.clone(), node_a));
                    let mut req = handle.register_vss_request();
                    req.get().set_op_id(&crate::test_harness::new_op_id());
                    {
                        let mut sa = req.get().init_addr();
                        node_addr.write_to(&mut sa.reborrow().init_addr());
                        sa.set_port(8183);
                    }

                    let resp = req.send().promise.await.unwrap();
                    let res = resp.get().unwrap().get_res().unwrap();
                    let code = match res.which().unwrap() {
                        vsapi::result::Which::Ok(_) => None,
                        vsapi::result::Which::Error(err) => Some(err.unwrap().get_code().unwrap()),
                    };
                    assert_eq!(code, Some(vsapi::ErrorCode::Internal));
                    assert_eq!(asm.actor_mgr.get_node_vss(&node_addr).await.unwrap(), None);
                })
                .await;
        }

        /// Round 14, on the journal (J6): a handle whose node reconnected after
        /// the `notifyDisconnect` handler's liveness gate, before it reads the
        /// caller's authority, is refused with `authRequired`: the disconnect
        /// names the session the handle is bound to, not the one stored when
        /// the handler reads, so the plan finds that session ended and
        /// supersedes the disconnect, and nothing of the new session is torn
        /// down.
        #[tokio::test]
        async fn notify_disconnect_from_a_superseded_handle_is_refused() {
            // Race gates are process-global and keyed by address, so this test needs
            // a node address that no other test disconnects.
            const GATED_NODE: &str = "fd5a:5052:3000::dc1";
            tokio::task::LocalSet::new()
                .run_until(async {
                    let (asm, _rx) = new_assembly_with_event_rx(None).await;
                    let asm = Arc::new(asm);
                    let node_addr: std::net::IpAddr = GATED_NODE.parse().unwrap();
                    let mut node_a =
                        make_node_actor_defexp(GATED_NODE, "node-a", "[fd5a:5052:3000::101]:1234");
                    crate::test_helpers::stamp_test_session(&mut node_a);
                    asm.actor_mgr
                        .add_node(&node_a, false, &Default::default())
                        .await
                        .unwrap();
                    let handle: vsapi::v_s_handle::Client =
                        capnp_rpc::new_client(VSHandleImpl::new(asm.clone(), node_a));

                    let (parked, resume) = crate::visareq_worker::race_gate::arm(
                        node_addr,
                        crate::visareq_worker::race_gate::Point::BeforeDisconnectQueued,
                    );
                    let call = tokio::task::spawn_local({
                        let handle = handle.clone();
                        async move { send_notify_disconnect(&handle, None).await }
                    });
                    tokio::time::timeout(std::time::Duration::from_secs(5), parked.notified())
                        .await
                        .expect("the handler must read the session it names");
                    crate::visareq_worker::race_gate::disarm(&node_addr);
                    // The node reconnects meanwhile: a new session is persisted.
                    let mut renewed =
                        make_node_actor_defexp(GATED_NODE, "node-a", "[fd5a:5052:3000::101]:1234");
                    crate::test_helpers::stamp_test_session(&mut renewed);
                    asm.actor_mgr
                        .add_node(&renewed, true, &Default::default())
                        .await
                        .unwrap();
                    resume.notify_one();

                    assert_eq!(call.await.unwrap(), Err(vsapi::ErrorCode::AuthRequired));
                    assert!(
                        asm.actor_mgr
                            .get_actor_by_zpr_addr(&node_addr)
                            .await
                            .unwrap()
                            .is_some(),
                        "the new session's node must survive"
                    );
                })
                .await;
        }

        /// Node A names an adapter docked at node B: refused, the adapter's
        /// actor record and docking entry unchanged, no event recorded.
        #[tokio::test]
        async fn notify_disconnect_refuses_adapter_docked_elsewhere() {
            let local = tokio::task::LocalSet::new();
            local
                .run_until(async {
                    let (asm, mut event_rx, handle) = build_two_node_asm().await;
                    let node_b_addr: std::net::IpAddr = NODE_B.parse().unwrap();
                    let adapter_addr: std::net::IpAddr = ADAPTER.parse().unwrap();
                    asm.actor_mgr
                        .add_adapter_via_node(
                            &make_adapter_actor_defexp(ADAPTER, "adapter-b"),
                            &node_b_addr,
                            &Default::default(),
                        )
                        .await
                        .unwrap();

                    assert_eq!(
                        send_notify_disconnect(&handle, Some(adapter_addr)).await,
                        Err(vsapi::ErrorCode::InvalidOperation),
                        "a node must not disconnect an adapter docked at another node"
                    );
                    assert!(
                        asm.actor_mgr
                            .get_actor_by_zpr_addr(&adapter_addr)
                            .await
                            .unwrap()
                            .is_some(),
                        "the refused target's actor record must be unchanged"
                    );
                    assert_eq!(
                        asm.actor_mgr.get_docking_node_for_adapter(&adapter_addr),
                        Some(node_b_addr),
                        "the refused target's docking entry must be unchanged"
                    );
                    assert!(
                        event_rx.try_recv().is_err(),
                        "no ActorLeaves event may be recorded for a refused disconnect"
                    );
                })
                .await;
        }

        /// Node A names node B's own address: refused, node B stays in the
        /// topology and its docked adapters are untouched.
        #[tokio::test]
        async fn notify_disconnect_refuses_other_node_target() {
            let local = tokio::task::LocalSet::new();
            local
                .run_until(async {
                    let (asm, mut event_rx, handle) = build_two_node_asm().await;
                    let node_b_addr: std::net::IpAddr = NODE_B.parse().unwrap();
                    let adapter_addr: std::net::IpAddr = ADAPTER.parse().unwrap();
                    asm.actor_mgr
                        .add_adapter_via_node(
                            &make_adapter_actor_defexp(ADAPTER, "adapter-b"),
                            &node_b_addr,
                            &Default::default(),
                        )
                        .await
                        .unwrap();

                    assert_eq!(
                        send_notify_disconnect(&handle, Some(node_b_addr)).await,
                        Err(vsapi::ErrorCode::InvalidOperation),
                        "a node must not disconnect another node"
                    );
                    assert!(
                        asm.actor_mgr
                            .get_actor_by_zpr_addr(&node_b_addr)
                            .await
                            .unwrap()
                            .is_some(),
                        "the refused node must stay in the actor db"
                    );
                    assert_eq!(
                        asm.actor_mgr
                            .get_adapters_connected_to_node(&node_b_addr)
                            .await
                            .unwrap(),
                        vec![adapter_addr],
                        "the refused node's docked adapters must be untouched"
                    );
                    assert!(
                        event_rx.try_recv().is_err(),
                        "no ActorLeaves event may be recorded for a refused disconnect"
                    );
                })
                .await;
        }

        /// The no-address fallback — the node disconnecting itself — still
        /// works: self-disconnect is in scope by definition.
        #[tokio::test]
        async fn notify_disconnect_allows_self_fallback_no_address() {
            let local = tokio::task::LocalSet::new();
            local
                .run_until(async {
                    let (asm, mut event_rx, handle) = build_two_node_asm().await;
                    let node_a_addr: std::net::IpAddr = NODE_A.parse().unwrap();
                    asm.observed_substrate
                        .insert(node_a_addr, "192.0.2.20:5000".parse().unwrap());

                    assert_eq!(
                        send_notify_disconnect(&handle, None).await,
                        Ok(()),
                        "a node must be able to disconnect itself (fallback path)"
                    );
                    // zl-zipline#264 with #284: a gone node's observation is forgotten;
                    // only its next join through the relay records a new one.
                    assert!(!asm.observed_substrate.contains_key(&node_a_addr));
                    assert!(
                        asm.actor_mgr
                            .get_actor_by_zpr_addr(&node_a_addr)
                            .await
                            .unwrap()
                            .is_none(),
                        "the self-disconnected node must be removed"
                    );
                    match event_rx.try_recv() {
                        Ok(VsEvent::ActorLeaves(addr, _)) => assert_eq!(addr, node_a_addr),
                        other => panic!("expected ActorLeaves for the node, got {other:?}"),
                    }
                })
                .await;
        }

        /// A node naming its own address explicitly is the same
        /// self-disconnect and still works.
        #[tokio::test]
        async fn notify_disconnect_allows_explicit_self_address() {
            let local = tokio::task::LocalSet::new();
            local
                .run_until(async {
                    let (asm, mut event_rx, handle) = build_two_node_asm().await;
                    let node_a_addr: std::net::IpAddr = NODE_A.parse().unwrap();

                    assert_eq!(
                        send_notify_disconnect(&handle, Some(node_a_addr)).await,
                        Ok(()),
                        "a node must be able to disconnect itself (explicit address)"
                    );
                    assert!(
                        asm.actor_mgr
                            .get_actor_by_zpr_addr(&node_a_addr)
                            .await
                            .unwrap()
                            .is_none(),
                        "the self-disconnected node must be removed"
                    );
                    match event_rx.try_recv() {
                        Ok(VsEvent::ActorLeaves(addr, _)) => assert_eq!(addr, node_a_addr),
                        other => panic!("expected ActorLeaves for the node, got {other:?}"),
                    }
                })
                .await;
        }

        /// A node can still disconnect an adapter docked to itself.
        #[tokio::test]
        async fn notify_disconnect_allows_adapter_docked_to_caller() {
            let local = tokio::task::LocalSet::new();
            local
                .run_until(async {
                    let (asm, mut event_rx, handle) = build_two_node_asm().await;
                    let node_a_addr: std::net::IpAddr = NODE_A.parse().unwrap();
                    let adapter_addr: std::net::IpAddr = ADAPTER.parse().unwrap();
                    asm.actor_mgr
                        .add_adapter_via_node(
                            &make_adapter_actor_defexp(ADAPTER, "adapter-a"),
                            &node_a_addr,
                            &Default::default(),
                        )
                        .await
                        .unwrap();

                    assert_eq!(
                        send_notify_disconnect(&handle, Some(adapter_addr)).await,
                        Ok(()),
                        "a node must be able to disconnect an adapter docked to it"
                    );
                    assert!(
                        asm.actor_mgr
                            .get_actor_by_zpr_addr(&adapter_addr)
                            .await
                            .unwrap()
                            .is_none(),
                        "the adapter must be removed"
                    );
                    assert_eq!(
                        asm.actor_mgr.get_docking_node_for_adapter(&adapter_addr),
                        None,
                        "the adapter's docking entry must be gone"
                    );
                    match event_rx.try_recv() {
                        Ok(VsEvent::ActorLeaves(addr, _)) => assert_eq!(addr, adapter_addr),
                        other => panic!("expected ActorLeaves for the adapter, got {other:?}"),
                    }
                })
                .await;
        }

        /// zipline#182 Q2: an AAA actor whose registered docking node is the
        /// caller IS disconnectable by that caller.
        #[tokio::test]
        async fn notify_disconnect_allows_aaa_registered_to_caller() {
            let local = tokio::task::LocalSet::new();
            local
                .run_until(async {
                    let (asm, _event_rx, handle) = build_two_node_asm().await;
                    let node_a_addr: std::net::IpAddr = NODE_A.parse().unwrap();
                    let aaa_addr: std::net::IpAddr = AAA.parse().unwrap();
                    asm.actor_mgr.register_aaa(
                        aaa_addr,
                        node_a_addr,
                        SystemTime::now() + Duration::from_secs(600),
                    );

                    assert_eq!(
                        send_notify_disconnect(&handle, Some(aaa_addr)).await,
                        Ok(()),
                        "an AAA actor registered to the caller must be disconnectable"
                    );
                })
                .await;
        }

        /// zipline#182 Q2, the other half: an AAA actor registered to a
        /// DIFFERENT node is refused like any other out-of-scope target.
        #[tokio::test]
        async fn notify_disconnect_refuses_aaa_registered_elsewhere() {
            let local = tokio::task::LocalSet::new();
            local
                .run_until(async {
                    let (asm, mut event_rx, handle) = build_two_node_asm().await;
                    let node_b_addr: std::net::IpAddr = NODE_B.parse().unwrap();
                    let aaa_addr: std::net::IpAddr = AAA.parse().unwrap();
                    asm.actor_mgr.register_aaa(
                        aaa_addr,
                        node_b_addr,
                        SystemTime::now() + Duration::from_secs(600),
                    );

                    assert_eq!(
                        send_notify_disconnect(&handle, Some(aaa_addr)).await,
                        Err(vsapi::ErrorCode::InvalidOperation),
                        "an AAA actor registered to another node must be refused"
                    );
                    assert_eq!(
                        asm.actor_mgr.get_docking_node_for_aaa(&aaa_addr),
                        Some(node_b_addr),
                        "the refused AAA registration must be unchanged"
                    );
                    assert!(
                        event_rx.try_recv().is_err(),
                        "no ActorLeaves event may be recorded for a refused disconnect"
                    );
                })
                .await;
        }
    }

    /// zl-zipline#224: `reportLinkStates` validates the snapshot, refuses a dead
    /// handle, and drives the router's link flag.
    /// The delayed half of the departure check ([remove_if_departed]).
    mod departure_removal {
        use super::*;
        use crate::assembly::tests::new_assembly_with_event_rx_and_db;
        use crate::db::DbConnection;
        use crate::test_helpers::{make_adapter_actor_defexp, make_node_actor_defexp};

        /// A departure removal the applier rejects (here: the node's docking set
        /// does not decode) drops its check, so a later outage can schedule
        /// another; a token left pending kept every later check of the session
        /// off (PR review).
        #[tokio::test]
        async fn a_rejected_removal_drops_its_check() {
            let (asm, event_rx, db) = new_assembly_with_event_rx_and_db(None).await;
            std::mem::forget(event_rx);
            let asm = Arc::new(asm);
            let node: IpAddr = "fd5a:5052:3561::1".parse().unwrap();
            asm.actor_mgr
                .add_node(
                    &make_node_actor_defexp(
                        "fd5a:5052:3561::1",
                        "node-d",
                        "[fd5a:5052::3611]:1234",
                    ),
                    false,
                    &Default::default(),
                )
                .await
                .unwrap();
            asm.topo_mgr.add_node(node).unwrap();
            asm.actor_mgr
                .add_adapter_via_node(
                    &make_adapter_actor_defexp("fd5a:5052:3561::2", "adapter-d"),
                    &node,
                    &Default::default(),
                )
                .await
                .unwrap();
            let docking_key = db
                .dump(&["node:"])
                .into_keys()
                .find(|key| key.ends_with(":connections"))
                .unwrap();
            db.sadd(&docking_key, "not-an-address").await.unwrap();
            let token = { asm.topo_mgr.mark_departure(&node, None).unwrap() };

            remove_if_departed(asm.clone(), node, None, token, Duration::ZERO).await;

            assert!(!asm.topo_mgr.departure_pending(&node, token));
            assert!(asm.topo_mgr.mark_departure(&node, None).is_some());
        }

        /// A departure removal that never reaches the applier (here: the
        /// journal has stopped) drops its own check too, so a later outage can
        /// schedule another.
        #[tokio::test]
        async fn a_removal_that_is_never_queued_drops_its_check() {
            let (asm, event_rx, _db) = new_assembly_with_event_rx_and_db(None).await;
            std::mem::forget(event_rx);
            let asm = Arc::new(asm);
            let node: IpAddr = "fd5a:5052:3561::5".parse().unwrap();
            let token = asm.topo_mgr.mark_departure(&node, None).unwrap();
            asm.journal.stop().await;

            remove_if_departed(asm.clone(), node, None, token, Duration::ZERO).await;

            assert!(!asm.topo_mgr.departure_pending(&node, token));
        }
    }

    mod link_state_reports {
        use super::*;
        use crate::assembly::tests::new_assembly_for_tests;
        use crate::db::PolicyRepo;
        use crate::policy_mgr::PolicyMgr;
        use crate::test_helpers::{
            FakeResolver, make_node_actor_defexp, make_peering, policy_with_peerings_and_node_cns,
        };
        use crate::trusted_services::TrustedServicesMgr;
        use libeval::route::LinkId;
        use std::path::PathBuf;
        use std::sync::Arc;
        use zpr::vsapi::v1::DisconnectReason;
        use zpr::vsapi_types::LinkState;
        use zpr::write_to::WriteTo;

        const NODE_A: &str = "fd5a:5052:3000::1";
        const NODE_B: &str = "fd5a:5052:3000::2";
        const NODE_C: &str = "fd5a:5052:3000::3";

        /// Policy declares A-B and A-C (C never connects). A and B are connected nodes
        /// with their A-B link in the router. Returns node A's capnp handle.
        async fn build() -> (Arc<Assembly>, vsapi::v_s_handle::Client) {
            build_with_cns(false).await
        }

        /// As [build]; with `cns`, the policy also maps A, B and C to the CNs
        /// "node-a", "node-b" and "node-c", so reports naming them resolve.
        async fn build_with_cns(cns: bool) -> (Arc<Assembly>, vsapi::v_s_handle::Client) {
            build_with(cns, 0).await
        }

        /// As [build_with_cns]; a non-zero `substrate_port` gives every node the substrate
        /// address `[<its ZPR address>]:<substrate_port>` in policy.
        async fn build_with(
            cns: bool,
            substrate_port: u16,
        ) -> (Arc<Assembly>, vsapi::v_s_handle::Client) {
            let (a, b, c): (IpAddr, IpAddr, IpAddr) = (
                NODE_A.parse().unwrap(),
                NODE_B.parse().unwrap(),
                NODE_C.parse().unwrap(),
            );
            let node_cns: &[(IpAddr, &str)] = if cns {
                &[(a, "node-a"), (b, "node-b"), (c, "node-c")]
            } else {
                &[]
            };
            let mut asm = new_assembly_for_tests(None).await;
            asm.policy_mgr = PolicyMgr::new_with_initial_policy(
                policy_with_peerings_and_node_cns(
                    &[
                        make_peering(a, b, "link-ab", vec![]),
                        make_peering(a, c, "link-ac", vec![]),
                    ]
                    .map(|mut p| {
                        if substrate_port != 0 {
                            p.substrate_a = Some(zpr::policy_types::NetAddr::new_for_ip_or_host(
                                &p.node_a.to_string(),
                                substrate_port,
                            ));
                            p.substrate_b = Some(zpr::policy_types::NetAddr::new_for_ip_or_host(
                                &p.node_b.to_string(),
                                substrate_port,
                            ));
                        }
                        p
                    }),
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
            let node_a = make_node_actor_defexp(NODE_A, "node-a", "[fd5a:5052::101]:1234");
            for actor in [
                node_a.clone(),
                make_node_actor_defexp(NODE_B, "node-b", "[fd5a:5052::102]:1234"),
            ] {
                asm.actor_mgr
                    .add_node(&actor, false, &Default::default())
                    .await
                    .unwrap();
            }
            asm.topo_mgr.add_node(a).unwrap();
            asm.topo_mgr.add_node(b).unwrap();
            asm.topo_mgr
                .add_link(a, b, LinkId("link-ab".into()), vec![], 1)
                .unwrap();
            let asm = Arc::new(asm);
            let handle = capnp_rpc::new_client(VSHandleImpl::new(asm.clone(), node_a));
            (asm, handle)
        }

        /// Send a snapshot and return Ok(()) or the error code the VS answered with.
        async fn send_report(
            handle: &vsapi::v_s_handle::Client,
            entries: &[LinkStateReport],
        ) -> Result<(), vsapi::ErrorCode> {
            let mut req = handle.report_link_states_request();
            req.get().set_seq(crate::test_harness::next_report_seq());
            {
                let mut list = req.get().init_links(entries.len() as u32);
                for (i, e) in entries.iter().enumerate() {
                    e.write_to(&mut list.reborrow().get(i as u32));
                }
            }
            let resp = req.send().promise.await.unwrap();
            let res = resp.get().unwrap().get_res().unwrap();
            match res.which().unwrap() {
                vsapi::ok_or_error::Which::Ok(_) => Ok(()),
                vsapi::ok_or_error::Which::Error(err) => Err(err.unwrap().get_code().unwrap()),
            }
        }

        fn entry(cn: &str, state: LinkState) -> LinkStateReport {
            LinkStateReport {
                peer_cn: cn.to_string(),
                state,
                attempt: 0,
                lost: 0,
            }
        }

        fn ab_route_exists(asm: &Assembly) -> bool {
            asm.topo_mgr
                .get_best_route(&NODE_A.parse().unwrap(), &NODE_B.parse().unwrap())
                .is_some()
        }

        /// Round 15 (Codex P1): of reports pipelined on one handle, the latest sent
        /// wins. Each is numbered (`seq`) and the applier supersedes one at or below
        /// the last applied, so a later "down" snapshot cannot be undone by an
        /// earlier "up" one applied after it.
        #[tokio::test]
        async fn pipelined_reports_apply_in_order() {
            tokio::task::LocalSet::new()
                .run_until(async {
                    let (asm, handle) = build_with_cns(true).await;
                    let send = |entries: Vec<LinkStateReport>| {
                        let mut req = handle.report_link_states_request();
                        req.get().set_seq(crate::test_harness::next_report_seq());
                        {
                            let mut list = req.get().init_links(entries.len() as u32);
                            for (i, e) in entries.iter().enumerate() {
                                e.write_to(&mut list.reborrow().get(i as u32));
                            }
                        }
                        req.send().promise
                    };
                    // B reports its end up, so A's snapshots alone decide the link
                    // (R14: both ends must report up).
                    asm.topo_mgr.record_link_states(
                        &NODE_B.parse().unwrap(),
                        None,
                        vec![entry("node-a", LinkState::Up)],
                        &|| asm.policy_mgr.get_current_snapshot(),
                    );
                    // Down, then up: the up snapshot is the node's latest word.
                    let down = send(vec![]);
                    let up = send(vec![entry("node-b", LinkState::Up)]);
                    down.await.unwrap();
                    up.await.unwrap();
                    assert!(ab_route_exists(&asm), "the later (up) snapshot wins");

                    // Up, then down: the down snapshot wins.
                    let up = send(vec![entry("node-b", LinkState::Up)]);
                    let down = send(vec![]);
                    up.await.unwrap();
                    down.await.unwrap();
                    assert!(!ab_route_exists(&asm), "the later (down) snapshot wins");
                })
                .await;
        }

        /// An empty snapshot says "no link is up": A's link to B goes down.
        #[tokio::test]
        async fn empty_snapshot_takes_the_link_down() {
            tokio::task::LocalSet::new()
                .run_until(async {
                    let (asm, handle) = build().await;
                    assert!(ab_route_exists(&asm));
                    assert_eq!(send_report(&handle, &[]).await, Ok(()));
                    assert!(!ab_route_exists(&asm));
                })
                .await;
        }

        /// More entries than the node's declared links: paramError, nothing stored.
        #[tokio::test]
        async fn too_many_entries_is_param_error() {
            tokio::task::LocalSet::new()
                .run_until(async {
                    let (asm, handle) = build().await;
                    let three = [
                        entry("b.zpr", LinkState::Up),
                        entry("c.zpr", LinkState::Up),
                        entry("d.zpr", LinkState::Up),
                    ];
                    assert_eq!(
                        send_report(&handle, &three).await,
                        Err(vsapi::ErrorCode::ParamError)
                    );
                    assert!(ab_route_exists(&asm), "a rejected report changes nothing");
                })
                .await;
        }

        /// A duplicate or empty peerCn: paramError, nothing stored.
        #[tokio::test]
        async fn duplicate_or_empty_cn_is_param_error() {
            tokio::task::LocalSet::new()
                .run_until(async {
                    let (asm, handle) = build().await;
                    let dup = [
                        entry("b.zpr", LinkState::Up),
                        entry("b.zpr", LinkState::Down),
                    ];
                    assert_eq!(
                        send_report(&handle, &dup).await,
                        Err(vsapi::ErrorCode::ParamError)
                    );
                    assert_eq!(
                        send_report(&handle, &[entry("", LinkState::Up)]).await,
                        Err(vsapi::ErrorCode::ParamError)
                    );
                    assert!(ab_route_exists(&asm));
                })
                .await;
        }

        /// A disconnected node's handle is refused with authRequired.
        #[tokio::test]
        async fn dead_handle_is_auth_required() {
            tokio::task::LocalSet::new()
                .run_until(async {
                    let (asm, handle) = build().await;
                    crate::journal::disconnect(
                        &asm,
                        NODE_A.parse().unwrap(),
                        DisconnectReason::Admin,
                        crate::journal::Requester::Service("test"),
                    )
                    .await
                    .unwrap();
                    assert_eq!(
                        send_report(&handle, &[]).await,
                        Err(vsapi::ErrorCode::AuthRequired)
                    );
                })
                .await;
        }

        // --- R13a (ZODE_LINKS.md): failed pairs ---

        /// Substrate port the R13a tests give every node in policy (see [build_with]).
        const R13A_PORT: u16 = 7000;

        /// A capnp `VSSHandle` stand-in for `node`: the returned receiver gets every
        /// command the visa service sends to the node's VSS. The node's VSS is
        /// registered, and holds the topology it is given ([crate::node_topology]).
        fn capture_vss(
            asm: &Assembly,
            node: &str,
        ) -> tokio::sync::mpsc::Receiver<crate::vss::VssCmd> {
            let (tx, rx) = tokio::sync::mpsc::channel(8);
            asm.node_topologies
                .serve_for_test(&asm, node.parse().unwrap(), tx);
            asm.node_topologies.register_acked(
                asm,
                node.parse().unwrap(),
                asm.journal.position() + 1,
            );
            rx
        }

        /// The next command on `rx` that is not a `Stop`. A `Stop` is the departure
        /// teardown (zl-zipline#284) of a node whose every link a test keeps down past
        /// [config::ZODE_DEPARTURE_GRACE]: in these two-node fixtures the A-B link is
        /// each node's only link. These tests look at topology sends, not at that.
        async fn recv_skipping_stops(
            rx: &mut tokio::sync::mpsc::Receiver<crate::vss::VssCmd>,
        ) -> Option<crate::vss::VssCmd> {
            loop {
                match rx.recv().await {
                    Some(crate::vss::VssCmd::Stop()) => continue,
                    other => return other,
                }
            }
        }

        /// True if `rx` receives a `Push` within a second.
        async fn gets_topology(rx: &mut tokio::sync::mpsc::Receiver<crate::vss::VssCmd>) -> bool {
            matches!(
                tokio::time::timeout(Duration::from_secs(1), recv_skipping_stops(rx)).await,
                Ok(Some(crate::vss::VssCmd::Push))
            )
        }

        /// True if nothing reaches `rx` within 100 ms.
        async fn gets_nothing(rx: &mut tokio::sync::mpsc::Receiver<crate::vss::VssCmd>) -> bool {
            tokio::time::timeout(Duration::from_millis(100), rx.recv())
                .await
                .is_err()
        }

        /// `open` (a soft VS-API session reconnect) as `node`, whose CN is `cn`.
        async fn reopen(asm: &Arc<Assembly>, node: &str, cn: &str) {
            let vs: vsapi::visa_service::Client = capnp_rpc::new_client(VisaServiceImpl {
                asm: asm.clone(),
                remote: SocketAddr::new(node.parse().unwrap(), 1234),
            });
            let mut req = vs.open_request();
            {
                let mut r = req.get().init_req();
                r.set_cn(cn);
                r.set_ctype(vsapi::VSConnT::Reconnect);
            }
            let resp = req.send().promise.await.unwrap();
            assert!(
                matches!(
                    resp.get().unwrap().get_resp().unwrap().which().unwrap(),
                    vsapi::result::Which::Ok(_)
                ),
                "open as {node} must succeed"
            );
        }

        /// The A-B link fails with each end dialing: A, which dials first, reports
        /// it `failed` through its handle `a`, then B does through its own, each for
        /// the attempt its current topology opened.
        async fn ab_fails_both_ways(asm: &Arc<Assembly>, a: &vsapi::v_s_handle::Client) {
            let b = b_handle(asm);
            for (node, handle, peer_cn) in [(NODE_A, a, "node-b"), (NODE_B, &b, "node-a")] {
                let failed = LinkStateReport {
                    attempt: asm
                        .node_topologies
                        .desired_version(&node.parse().unwrap())
                        .unwrap_or(0),
                    lost: 0,
                    ..entry(peer_cn, LinkState::Failed)
                };
                assert_eq!(send_report(handle, &[failed]).await, Ok(()));
            }
            assert!(
                asm.topo_mgr
                    .is_failed_pair(&NODE_A.parse().unwrap(), &NODE_B.parse().unwrap())
            );
        }

        /// A `failed` report of each end marks the pair, and the topology either end is given
        /// next leaves the link out (R13a): the owner has already stopped, and a
        /// topology without the link opens no attempt, so nothing loops.
        #[tokio::test]
        async fn failed_report_marks_the_pair_and_leaves_it_out_of_topology() {
            tokio::task::LocalSet::new()
                .run_until(async {
                    let (asm, handle) = build_with(true, R13A_PORT).await;
                    let _a_vss = capture_vss(&asm, NODE_A);
                    let _b_vss = capture_vss(&asm, NODE_B);
                    ab_fails_both_ways(&asm, &handle).await;
                    for (node, peer) in [(NODE_A, NODE_B), (NODE_B, NODE_A)] {
                        let (_, links) =
                            asm.node_topologies.desired(&node.parse().unwrap()).unwrap();
                        let peer: IpAddr = peer.parse().unwrap();
                        assert!(
                            links.iter().all(|link| link.zpr_addr != peer),
                            "{node}'s topology leaves the failed link out"
                        );
                    }
                })
                .await;
        }

        /// A `down` report sets no mark.
        #[tokio::test]
        async fn down_report_sets_no_mark() {
            tokio::task::LocalSet::new()
                .run_until(async {
                    let (asm, handle) = build_with(true, R13A_PORT).await;
                    assert_eq!(
                        send_report(&handle, &[entry("node-b", LinkState::Down)]).await,
                        Ok(())
                    );
                    assert!(
                        !asm.topo_mgr
                            .is_failed_pair(&NODE_A.parse().unwrap(), &NODE_B.parse().unwrap())
                    );
                })
                .await;
        }

        /// A session reconnect of either end clears the mark and sends `setTopology`
        /// to both ends, which now name the link again; R13 then makes the owner
        /// try once more. The reconnecting end keeps its VSS registration (a
        /// reconnect keeps the Zode's state and VSS worker), so it is told too.
        #[tokio::test]
        async fn reconnect_of_either_end_clears_the_pair_and_tells_the_other_end() {
            for (reconnecting, cn, other) in
                [(NODE_A, "node-a", NODE_B), (NODE_B, "node-b", NODE_A)]
            {
                tokio::task::LocalSet::new()
                    .run_until(async {
                        let (asm, handle) = build_with(true, R13A_PORT).await;
                        ab_fails_both_ways(&asm, &handle).await;
                        let mut reconnecting_vss = capture_vss(&asm, reconnecting);
                        let mut other_vss = capture_vss(&asm, other);
                        reopen(&asm, reconnecting, cn).await;
                        assert!(
                            !asm.topo_mgr
                                .is_failed_pair(&NODE_A.parse().unwrap(), &NODE_B.parse().unwrap()),
                            "{reconnecting} reconnected: the pair is cleared"
                        );
                        assert!(
                            gets_topology(&mut other_vss).await,
                            "{other} is sent topology with the link again"
                        );
                        assert!(
                            gets_topology(&mut reconnecting_vss).await,
                            "{reconnecting} is sent topology with the link again"
                        );
                    })
                    .await;
            }
        }

        /// A reconnect of a node outside the pair leaves the mark alone, and changes
        /// nothing either end of the pair is given: A's link to C, which A owns, was
        /// already held back until C holds it, and B is not C's peer.
        #[tokio::test]
        async fn reconnect_of_an_unrelated_node_keeps_the_mark() {
            tokio::task::LocalSet::new()
                .run_until(async {
                    let (asm, handle) = build_with(true, R13A_PORT).await;
                    asm.actor_mgr
                        .add_node(
                            &make_node_actor_defexp(NODE_C, "node-c", "[fd5a:5052::103]:1234"),
                            false,
                            &Default::default(),
                        )
                        .await
                        .unwrap();
                    ab_fails_both_ways(&asm, &handle).await;
                    let mut a_vss = capture_vss(&asm, NODE_A);
                    let mut b_vss = capture_vss(&asm, NODE_B);
                    reopen(&asm, NODE_C, "node-c").await;
                    assert!(
                        asm.topo_mgr
                            .is_failed_pair(&NODE_A.parse().unwrap(), &NODE_B.parse().unwrap())
                    );
                    assert!(gets_nothing(&mut a_vss).await);
                    assert!(gets_nothing(&mut b_vss).await);
                })
                .await;
        }

        // --- zl-zipline#268: a `down` direct link is proposed again, once, after a delay ---
        //
        // These tests run on paused time (`start_paused`): the runtime jumps the clock
        // whenever every task is idle, so the production [config::LINK_REPROPOSE_DELAY]
        // costs no wall time and each wait below is exact.

        /// Node B's capnp handle, as [build_with] makes A's.
        fn b_handle(asm: &Arc<Assembly>) -> vsapi::v_s_handle::Client {
            capnp_rpc::new_client(VSHandleImpl::new(
                asm.clone(),
                make_node_actor_defexp(NODE_B, "node-b", "[fd5a:5052::102]:1234"),
            ))
        }

        /// A and B both report their A-B link up, so the router routes over it.
        async fn ab_reported_up(
            asm: &Assembly,
            a: &vsapi::v_s_handle::Client,
            b: &vsapi::v_s_handle::Client,
        ) {
            assert_eq!(
                send_report(a, &[entry("node-b", LinkState::Up)]).await,
                Ok(())
            );
            assert_eq!(
                send_report(b, &[entry("node-a", LinkState::Up)]).await,
                Ok(())
            );
            assert!(
                asm.topo_mgr
                    .link_up(&NODE_A.parse().unwrap(), &NODE_B.parse().unwrap())
            );
        }

        /// True if `rx` receives nothing for just under [config::LINK_REPROPOSE_DELAY],
        /// then a `Push` within a second after it.
        async fn gets_topology_after_the_delay(
            rx: &mut tokio::sync::mpsc::Receiver<crate::vss::VssCmd>,
        ) -> bool {
            let early = config::LINK_REPROPOSE_DELAY - Duration::from_millis(100);
            if tokio::time::timeout(early, recv_skipping_stops(rx))
                .await
                .is_ok()
            {
                return false;
            }
            gets_topology(rx).await
        }

        /// The number of re-proposals applied once twice [config::LINK_REPROPOSE_DELAY]
        /// has passed. Counted from the journal, since a node may be sent topology for
        /// other reasons meanwhile: its peer's departure, or a failed pair leaving it.
        async fn reproposals_past_the_delay(asm: &Assembly) -> usize {
            tokio::time::sleep(config::LINK_REPROPOSE_DELAY * 2).await;
            asm.journal
                .page(crate::journal::PAGE_MAX, None)
                .operations
                .iter()
                .filter(|entry| entry.kind == "linkRepropose" && entry.outcome == "applied")
                .count()
        }

        /// One end's `down` re-proposes the link to its owner, A, once the delay has
        /// passed, and not before; B, which answers, already holds the link and is
        /// sent nothing. The re-proposal runs on the applier.
        #[tokio::test(start_paused = true)]
        async fn down_report_re_proposes_the_link_to_its_owner_after_the_delay() {
            tokio::task::LocalSet::new()
                .run_until(async {
                    let (asm, a) = build_with(true, R13A_PORT).await;
                    let b = b_handle(&asm);
                    ab_reported_up(&asm, &a, &b).await;
                    let mut a_vss = capture_vss(&asm, NODE_A);
                    let _b_vss = capture_vss(&asm, NODE_B);

                    assert_eq!(
                        send_report(&b, &[entry("node-a", LinkState::Down)]).await,
                        Ok(())
                    );

                    assert!(gets_topology_after_the_delay(&mut a_vss).await, "A is told");
                    assert_eq!(reproposals_past_the_delay(&asm).await, 1, "only once");
                })
                .await;
        }

        /// Repeated `down` snapshots from one end, and the other end's own `down`, give
        /// one re-proposal: the later ones find the link proposed since their report.
        #[tokio::test(start_paused = true)]
        async fn down_reports_during_the_delay_are_coalesced() {
            tokio::task::LocalSet::new()
                .run_until(async {
                    let (asm, a) = build_with(true, R13A_PORT).await;
                    let b = b_handle(&asm);
                    ab_reported_up(&asm, &a, &b).await;
                    let mut a_vss = capture_vss(&asm, NODE_A);

                    assert_eq!(
                        send_report(&a, &[entry("node-b", LinkState::Down)]).await,
                        Ok(())
                    );
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    assert_eq!(
                        send_report(&a, &[entry("node-b", LinkState::Down)]).await,
                        Ok(())
                    );
                    assert_eq!(
                        send_report(&b, &[entry("node-a", LinkState::Down)]).await,
                        Ok(())
                    );

                    // The first report's re-proposal is due 1 s before a full delay from now.
                    assert!(
                        matches!(
                            tokio::time::timeout(
                                config::LINK_REPROPOSE_DELAY,
                                recv_skipping_stops(&mut a_vss)
                            )
                            .await,
                            Ok(Some(crate::vss::VssCmd::Push))
                        ),
                        "A is told"
                    );
                    assert_eq!(reproposals_past_the_delay(&asm).await, 1, "one re-proposal");
                })
                .await;
        }

        /// A link held back from its new dialer stays listed `down` with the loss it
        /// was listed with before (the Zode keeps its record while it waits). That is
        /// no new loss: however often it is repeated, nothing is proposed again.
        #[tokio::test(start_paused = true)]
        async fn a_down_repeated_while_the_link_is_held_back_is_not_re_proposed() {
            tokio::task::LocalSet::new()
                .run_until(async {
                    let (asm, a) = build_with(true, R13A_PORT).await;
                    let b = b_handle(&asm);
                    ab_reported_up(&asm, &a, &b).await;
                    let _a_vss = capture_vss(&asm, NODE_A);
                    let _b_vss = capture_vss(&asm, NODE_B);
                    let (node_a, node_b): (IpAddr, IpAddr) =
                        (NODE_A.parse().unwrap(), NODE_B.parse().unwrap());
                    let down = LinkStateReport {
                        lost: 3,
                        ..entry("node-a", LinkState::Down)
                    };
                    assert_eq!(send_report(&b, &[down.clone()]).await, Ok(()));

                    // Another attempt of A's fails before that loss is answered, so B
                    // dials next, once A acks that. A never does.
                    let failed = LinkStateReport {
                        attempt: asm.node_topologies.proposed(&node_a, &node_b).unwrap(),
                        ..entry("node-b", LinkState::Failed)
                    };
                    assert_eq!(send_report(&a, &[failed]).await, Ok(()));
                    let (_, links) = asm.node_topologies.desired(&node_b).unwrap();
                    let link = links.iter().find(|link| link.zpr_addr == node_a).unwrap();
                    assert!(link.reverse_dial && link.peer.is_none(), "held back");

                    for _ in 0..3 {
                        assert_eq!(send_report(&b, &[down.clone()]).await, Ok(()));
                    }
                    // The first report's re-proposal is superseded, as B dials now. One
                    // made for a repeat would name B, and be applied.
                    assert_eq!(reproposals_past_the_delay(&asm).await, 0);
                })
                .await;
        }

        /// A reporter the visa service holds no snapshot of (it restarted, or forgot the
        /// node's reports) has nothing to compare a `down` with, so its first `down`
        /// counts, whatever loss it names: one re-proposal, and one departure check of
        /// the peer. The same `down` again counts for nothing.
        #[tokio::test(start_paused = true)]
        async fn a_first_down_with_no_stored_snapshot_counts_once() {
            tokio::task::LocalSet::new()
                .run_until(async {
                    let (asm, a) = build_with(true, R13A_PORT).await;
                    let b = b_handle(&asm);
                    ab_reported_up(&asm, &a, &b).await;
                    let _a_vss = capture_vss(&asm, NODE_A);
                    let _b_vss = capture_vss(&asm, NODE_B);
                    asm.topo_mgr
                        .forget_link_states(&NODE_B.parse().unwrap(), &|| {
                            asm.policy_mgr.get_current_snapshot()
                        });
                    let down = LinkStateReport {
                        lost: 3,
                        ..entry("node-a", LinkState::Down)
                    };
                    assert_eq!(send_report(&b, &[down.clone()]).await, Ok(()));

                    // Past the re-proposal, so a repeat that counted would add one.
                    let repeat_after = config::LINK_REPROPOSE_DELAY + EPS;
                    tokio::time::sleep(repeat_after).await;
                    assert_eq!(send_report(&b, &[down]).await, Ok(()));
                    // The first report's grace ends the check, not the repeat's.
                    tokio::time::sleep(config::ZODE_DEPARTURE_GRACE - repeat_after - EPS).await;
                    assert!(has_actor(&asm, NODE_A).await, "kept within the grace");
                    tokio::time::sleep(EPS * 2).await;
                    assert_removed(&asm, NODE_A).await;
                    assert_eq!(reproposals_past_the_delay(&asm).await, 1);
                })
                .await;
        }

        /// The attempts after the re-proposal fail, one with each end dialing: the second
        /// `failed` marks the pair (R13a) and nothing more is proposed. The retry is bounded.
        #[tokio::test(start_paused = true)]
        async fn failed_after_the_re_proposal_sends_nothing_more() {
            tokio::task::LocalSet::new()
                .run_until(async {
                    let (asm, a) = build_with(true, R13A_PORT).await;
                    let b = b_handle(&asm);
                    ab_reported_up(&asm, &a, &b).await;
                    let mut a_vss = capture_vss(&asm, NODE_A);
                    let _b_vss = capture_vss(&asm, NODE_B);
                    assert_eq!(
                        send_report(&a, &[entry("node-b", LinkState::Down)]).await,
                        Ok(())
                    );
                    assert!(gets_topology_after_the_delay(&mut a_vss).await);

                    ab_fails_both_ways(&asm, &a).await;

                    assert_eq!(reproposals_past_the_delay(&asm).await, 1, "no more");
                })
                .await;
        }

        /// A pair marked failed while the re-proposal is pending (the attempts from some
        /// other trigger failed) is not proposed again: rule 13a wins.
        #[tokio::test(start_paused = true)]
        async fn pair_failed_during_the_delay_is_not_re_proposed() {
            tokio::task::LocalSet::new()
                .run_until(async {
                    let (asm, a) = build_with(true, R13A_PORT).await;
                    let b = b_handle(&asm);
                    ab_reported_up(&asm, &a, &b).await;
                    let _a_vss = capture_vss(&asm, NODE_A);
                    assert_eq!(
                        send_report(&a, &[entry("node-b", LinkState::Down)]).await,
                        Ok(())
                    );
                    ab_fails_both_ways(&asm, &a).await;

                    assert_eq!(reproposals_past_the_delay(&asm).await, 0);
                })
                .await;
        }

        /// A link policy no longer declares when the delay ends is not proposed again.
        #[tokio::test(start_paused = true)]
        async fn link_removed_from_policy_during_the_delay_is_not_re_proposed() {
            tokio::task::LocalSet::new()
                .run_until(async {
                    let (asm, a) = build_with(true, R13A_PORT).await;
                    let b = b_handle(&asm);
                    ab_reported_up(&asm, &a, &b).await;
                    let _a_vss = capture_vss(&asm, NODE_A);
                    assert_eq!(
                        send_report(&a, &[entry("node-b", LinkState::Down)]).await,
                        Ok(())
                    );

                    // The new policy keeps only A-C.
                    let (node_a, node_c): (IpAddr, IpAddr) =
                        (NODE_A.parse().unwrap(), NODE_C.parse().unwrap());
                    let without_ab = libeval::policy::Policy::new_from_policy_bytes(
                        bytes::Bytes::from(policy_with_peerings_and_node_cns(
                            &[make_peering(node_a, node_c, "link-ac", vec![])],
                            &[(node_a, "node-a")],
                        )),
                    )
                    .unwrap();
                    asm.policy_mgr.set_current_snapshot_for_tests(
                        &crate::policy_mgr::PolicySnapshot::for_tests(Arc::new(without_ab), vec![]),
                    );

                    assert_eq!(reproposals_past_the_delay(&asm).await, 0);
                })
                .await;
        }

        /// An owner whose VSS is not registered when the delay ends is not proposed
        /// the link: it is rejoining, and the topology its new registration acks
        /// gives it its links.
        #[tokio::test(start_paused = true)]
        async fn an_owner_without_a_registered_vss_gets_no_re_proposal() {
            tokio::task::LocalSet::new()
                .run_until(async {
                    let (asm, a) = build_with(true, R13A_PORT).await;
                    let b = b_handle(&asm);
                    ab_reported_up(&asm, &a, &b).await;
                    let _a_vss = capture_vss(&asm, NODE_A);
                    assert_eq!(
                        send_report(&b, &[entry("node-a", LinkState::Down)]).await,
                        Ok(())
                    );
                    asm.node_topologies.forget(&NODE_A.parse().unwrap());

                    assert_eq!(reproposals_past_the_delay(&asm).await, 0);
                })
                .await;
        }

        /// A link that is up again when the delay ends is left alone.
        #[tokio::test(start_paused = true)]
        async fn link_up_again_before_the_delay_ends_is_not_re_proposed() {
            tokio::task::LocalSet::new()
                .run_until(async {
                    let (asm, a) = build_with(true, R13A_PORT).await;
                    let b = b_handle(&asm);
                    ab_reported_up(&asm, &a, &b).await;
                    let _a_vss = capture_vss(&asm, NODE_A);
                    let _b_vss = capture_vss(&asm, NODE_B);
                    assert_eq!(
                        send_report(&a, &[entry("node-b", LinkState::Down)]).await,
                        Ok(())
                    );
                    ab_reported_up(&asm, &a, &b).await;

                    assert_eq!(reproposals_past_the_delay(&asm).await, 0);
                })
                .await;
        }

        /// A relay link is not re-proposed: the endpoint redials its initial link itself
        /// (rule 11), and its rejoin proposes its links again.
        #[tokio::test(start_paused = true)]
        async fn relay_link_down_is_not_re_proposed() {
            tokio::task::LocalSet::new()
                .run_until(async {
                    let (asm, a) = build_with(true, R13A_PORT).await;
                    let b = b_handle(&asm);
                    ab_reported_up(&asm, &a, &b).await;
                    asm.actor_mgr
                        .hack_set_vs_docking_node(&NODE_A.parse().unwrap())
                        .await
                        .unwrap();
                    assert!(crate::visa_bootstrap::is_relay(
                        &asm,
                        &NODE_A.parse().unwrap()
                    ));
                    let _a_vss = capture_vss(&asm, NODE_A);
                    let _b_vss = capture_vss(&asm, NODE_B);
                    assert_eq!(
                        send_report(&b, &[entry("node-a", LinkState::Down)]).await,
                        Ok(())
                    );

                    assert_eq!(reproposals_past_the_delay(&asm).await, 0);
                })
                .await;
        }

        /// Each time the link comes up and goes down again it earns one more re-proposal.
        #[tokio::test(start_paused = true)]
        async fn down_after_a_recovery_is_re_proposed_again() {
            tokio::task::LocalSet::new()
                .run_until(async {
                    let (asm, a) = build_with(true, R13A_PORT).await;
                    let b = b_handle(&asm);
                    ab_reported_up(&asm, &a, &b).await;
                    let _a_vss = capture_vss(&asm, NODE_A);
                    let _b_vss = capture_vss(&asm, NODE_B);
                    for round in 0..2 {
                        assert_eq!(
                            send_report(&a, &[entry("node-b", LinkState::Down)]).await,
                            Ok(())
                        );
                        assert_eq!(
                            reproposals_past_the_delay(&asm).await,
                            round + 1,
                            "round {round}: A is told"
                        );
                        ab_reported_up(&asm, &a, &b).await;
                    }
                })
                .await;
        }

        // --- zl-zipline#284: a Zode whose every link stays down is removed ---
        //
        // Paused time again, so the production [config::ZODE_DEPARTURE_GRACE] is used as
        // is and each wait is exact.

        /// How far either side of the grace the tests look.
        const EPS: Duration = Duration::from_millis(100);

        /// A capnp handle for the node actor stored at `node`, carrying its current
        /// session, as the handle its latest `authenticate` returned would.
        async fn handle_for(asm: &Arc<Assembly>, node: &str) -> vsapi::v_s_handle::Client {
            let actor = asm
                .actor_mgr
                .get_actor_by_zpr_addr(&node.parse().unwrap())
                .await
                .unwrap()
                .expect("a stored node actor");
            capnp_rpc::new_client(VSHandleImpl::new(asm.clone(), actor))
        }

        /// Give the node actor stored at `node` a new VS-API session, as a rejoin does
        /// (`authenticate`, or the relay's `requestBootstrapVisas`).
        async fn new_session(asm: &Assembly, node: &str) {
            let mut actor = asm
                .actor_mgr
                .get_actor_by_zpr_addr(&node.parse().unwrap())
                .await
                .unwrap()
                .expect("a stored node actor");
            crate::test_helpers::stamp_test_session(&mut actor);
            asm.actor_mgr
                .update_actor(&actor, &Default::default())
                .await
                .unwrap();
        }

        /// Make `node` the relay: the node the visa service docks on.
        async fn make_relay(asm: &Assembly, node: &str) {
            asm.actor_mgr
                .hack_set_vs_docking_node(&node.parse().unwrap())
                .await
                .unwrap();
            assert!(crate::visa_bootstrap::is_relay(asm, &node.parse().unwrap()));
        }

        /// Whether a node actor is stored at `node`.
        async fn has_actor(asm: &Assembly, node: &str) -> bool {
            asm.actor_mgr
                .get_actor_by_zpr_addr(&node.parse().unwrap())
                .await
                .unwrap()
                .is_some()
        }

        /// Assert that `node` was removed: no actor, no service it provided, no router
        /// node.
        async fn assert_removed(asm: &Assembly, node: &str) {
            let addr: IpAddr = node.parse().unwrap();
            assert!(!has_actor(asm, node).await, "{node}: actor removed");
            assert!(
                !asm.actor_mgr
                    .get_services_list()
                    .await
                    .unwrap()
                    .iter()
                    .any(|s| s.zpr_addr == addr),
                "{node}: services removed"
            );
            assert!(!asm.topo_mgr.has_node(&addr), "{node}: router node removed");
        }

        /// B provides the service "web" (as a Zode hosting a service does).
        async fn b_provides_web(asm: &Assembly) {
            let b: IpAddr = NODE_B.parse().unwrap();
            let mut actor = asm
                .actor_mgr
                .get_actor_by_zpr_addr(&b)
                .await
                .unwrap()
                .unwrap();
            actor
                .add_attribute(
                    Attribute::builder(key::SERVICES)
                        .expires_in(Duration::from_secs(3600))
                        .value("web"),
                )
                .unwrap();
            asm.actor_mgr
                .update_actor(&actor, &Default::default())
                .await
                .unwrap();
            assert!(
                asm.actor_mgr
                    .get_services_list()
                    .await
                    .unwrap()
                    .iter()
                    .any(|s| s.zpr_addr == b),
                "precondition: B's service is listed"
            );
        }

        /// As [build_with] with CNs, plus C as a connected node with its A-C link in the
        /// router. A, B and C have sessions, and every link is reported up by both ends.
        /// Returns the handles of A, B and C.
        async fn build_abc() -> (
            Arc<Assembly>,
            vsapi::v_s_handle::Client,
            vsapi::v_s_handle::Client,
            vsapi::v_s_handle::Client,
        ) {
            let (asm, _) = build_with(true, 0).await;
            let (a, b, c): (IpAddr, IpAddr, IpAddr) = (
                NODE_A.parse().unwrap(),
                NODE_B.parse().unwrap(),
                NODE_C.parse().unwrap(),
            );
            asm.actor_mgr
                .add_node(
                    &make_node_actor_defexp(NODE_C, "node-c", "[fd5a:5052::103]:1234"),
                    false,
                    &Default::default(),
                )
                .await
                .unwrap();
            asm.topo_mgr.add_node(c).unwrap();
            asm.topo_mgr
                .add_link(a, c, LinkId("link-ac".into()), vec![], 1)
                .unwrap();
            for node in [NODE_A, NODE_B, NODE_C] {
                new_session(&asm, node).await;
            }
            let (ha, hb, hc) = (
                handle_for(&asm, NODE_A).await,
                handle_for(&asm, NODE_B).await,
                handle_for(&asm, NODE_C).await,
            );
            assert_eq!(
                send_report(
                    &ha,
                    &[
                        entry("node-b", LinkState::Up),
                        entry("node-c", LinkState::Up)
                    ]
                )
                .await,
                Ok(())
            );
            assert_eq!(
                send_report(&hb, &[entry("node-a", LinkState::Up)]).await,
                Ok(())
            );
            assert_eq!(
                send_report(&hc, &[entry("node-a", LinkState::Up)]).await,
                Ok(())
            );
            assert!(asm.topo_mgr.link_up(&a, &b) && asm.topo_mgr.link_up(&a, &c));
            (asm, ha, hb, hc)
        }

        /// The relay reports its link to B down and B never comes back: B is kept for
        /// the grace, then removed with its service and its router node.
        #[tokio::test(start_paused = true)]
        async fn a_zode_whose_every_link_stays_down_is_removed_after_the_grace() {
            tokio::task::LocalSet::new()
                .run_until(async {
                    let (asm, a) = build_with(true, R13A_PORT).await;
                    make_relay(&asm, NODE_A).await;
                    new_session(&asm, NODE_B).await;
                    b_provides_web(&asm).await;
                    let b = handle_for(&asm, NODE_B).await;
                    ab_reported_up(&asm, &a, &b).await;

                    assert_eq!(
                        send_report(&a, &[entry("node-b", LinkState::Down)]).await,
                        Ok(())
                    );

                    tokio::time::sleep(config::ZODE_DEPARTURE_GRACE - EPS).await;
                    assert!(has_actor(&asm, NODE_B).await, "kept within the grace");
                    tokio::time::sleep(EPS * 2).await;
                    assert_removed(&asm, NODE_B).await;
                    assert!(has_actor(&asm, NODE_A).await, "the relay stays");
                })
                .await;
        }

        /// B rejoins (a new session) within the grace, while its link is still down: it
        /// is kept, because the check removes only the session it was scheduled for. A,
        /// whose only link it is too and which did not rejoin, is removed.
        #[tokio::test(start_paused = true)]
        async fn a_zode_that_rejoins_within_the_grace_is_kept() {
            tokio::task::LocalSet::new()
                .run_until(async {
                    let (asm, a) = build_with(true, R13A_PORT).await;
                    new_session(&asm, NODE_B).await;
                    let b = handle_for(&asm, NODE_B).await;
                    ab_reported_up(&asm, &a, &b).await;

                    assert_eq!(
                        send_report(&a, &[entry("node-b", LinkState::Down)]).await,
                        Ok(())
                    );
                    tokio::time::sleep(config::ZODE_DEPARTURE_GRACE / 2).await;
                    new_session(&asm, NODE_B).await;

                    tokio::time::sleep(config::ZODE_DEPARTURE_GRACE * 2).await;
                    assert!(has_actor(&asm, NODE_B).await, "the rejoined B is kept");
                    assert!(asm.topo_mgr.has_node(&NODE_B.parse().unwrap()));
                    assert_removed(&asm, NODE_A).await;
                })
                .await;
        }

        /// A's link to B goes down, its link to C stays up: A is kept, B (whose only
        /// link it was) is removed.
        #[tokio::test(start_paused = true)]
        async fn a_zode_with_a_link_still_up_is_kept() {
            tokio::task::LocalSet::new()
                .run_until(async {
                    let (asm, _a, b, _c) = build_abc().await;

                    assert_eq!(
                        send_report(&b, &[entry("node-a", LinkState::Down)]).await,
                        Ok(())
                    );

                    tokio::time::sleep(config::ZODE_DEPARTURE_GRACE + EPS).await;
                    assert!(has_actor(&asm, NODE_A).await, "A still has its link to C");
                    assert!(has_actor(&asm, NODE_C).await);
                    assert_removed(&asm, NODE_B).await;
                })
                .await;
        }

        /// A's links go down one after the other, the second after the first one's
        /// check: A is removed a grace after its last link went down.
        #[tokio::test(start_paused = true)]
        async fn the_last_link_down_removes_the_zode() {
            tokio::task::LocalSet::new()
                .run_until(async {
                    let (asm, _a, b, c) = build_abc().await;
                    assert_eq!(
                        send_report(&b, &[entry("node-a", LinkState::Down)]).await,
                        Ok(())
                    );
                    tokio::time::sleep(config::ZODE_DEPARTURE_GRACE + EPS).await;
                    assert!(has_actor(&asm, NODE_A).await, "A-C is still up");

                    assert_eq!(
                        send_report(&c, &[entry("node-a", LinkState::Down)]).await,
                        Ok(())
                    );
                    tokio::time::sleep(config::ZODE_DEPARTURE_GRACE - EPS).await;
                    assert!(has_actor(&asm, NODE_A).await, "kept within the grace");
                    tokio::time::sleep(EPS * 2).await;
                    assert_removed(&asm, NODE_A).await;
                })
                .await;
        }

        /// A's links go down one after the other, both within one grace: the grace
        /// starts when the last one goes down, not the first (PR #72 review).
        #[tokio::test(start_paused = true)]
        async fn the_grace_starts_when_the_last_link_goes_down() {
            tokio::task::LocalSet::new()
                .run_until(async {
                    let (asm, _a, b, c) = build_abc().await;
                    assert_eq!(
                        send_report(&b, &[entry("node-a", LinkState::Down)]).await,
                        Ok(())
                    );
                    let second = config::ZODE_DEPARTURE_GRACE - Duration::from_secs(1);
                    tokio::time::sleep(second).await;
                    assert_eq!(
                        send_report(&c, &[entry("node-a", LinkState::Down)]).await,
                        Ok(())
                    );

                    tokio::time::sleep(config::ZODE_DEPARTURE_GRACE - EPS).await;
                    assert!(
                        has_actor(&asm, NODE_A).await,
                        "kept until a grace after A-C"
                    );
                    tokio::time::sleep(EPS * 2).await;
                    assert_removed(&asm, NODE_A).await;
                })
                .await;
        }

        /// B's only link goes down, comes back and goes down again within one grace:
        /// the grace restarts at the second loss.
        #[tokio::test(start_paused = true)]
        async fn a_link_that_recovers_and_drops_again_restarts_the_grace() {
            tokio::task::LocalSet::new()
                .run_until(async {
                    let (asm, a) = build_with(true, R13A_PORT).await;
                    make_relay(&asm, NODE_A).await;
                    let b = b_handle(&asm);
                    ab_reported_up(&asm, &a, &b).await;
                    let down = [entry("node-b", LinkState::Down)];
                    assert_eq!(send_report(&a, &down).await, Ok(()));
                    tokio::time::sleep(config::ZODE_DEPARTURE_GRACE / 2).await;
                    ab_reported_up(&asm, &a, &b).await;
                    assert_eq!(send_report(&a, &down).await, Ok(()));

                    tokio::time::sleep(config::ZODE_DEPARTURE_GRACE - EPS).await;
                    assert!(
                        has_actor(&asm, NODE_B).await,
                        "kept until a grace after the second loss"
                    );
                    tokio::time::sleep(EPS * 2).await;
                    assert_removed(&asm, NODE_B).await;
                })
                .await;
        }

        /// B's link goes down, comes back, then disappears without a down report (its
        /// peer leaves the router, as a rejoin's teardown does): the recovery dropped
        /// the pending check, so B is not removed a moment after its new loss (PR #72
        /// review).
        #[tokio::test(start_paused = true)]
        async fn a_recovery_drops_the_pending_check() {
            tokio::task::LocalSet::new()
                .run_until(async {
                    let (asm, a) = build_with(true, R13A_PORT).await;
                    make_relay(&asm, NODE_A).await;
                    new_session(&asm, NODE_B).await;
                    let b = handle_for(&asm, NODE_B).await;
                    ab_reported_up(&asm, &a, &b).await;
                    assert_eq!(
                        send_report(&a, &[entry("node-b", LinkState::Down)]).await,
                        Ok(())
                    );
                    tokio::time::sleep(Duration::from_secs(3)).await;
                    ab_reported_up(&asm, &a, &b).await;
                    tokio::time::sleep(Duration::from_secs(6)).await;
                    {
                        asm.topo_mgr.remove_node(&NODE_A.parse().unwrap()).await;
                    }

                    tokio::time::sleep(config::ZODE_DEPARTURE_GRACE).await;
                    assert!(has_actor(&asm, NODE_B).await, "no check after the recovery");
                })
                .await;
        }

        /// B authenticated but its link never came up, so the relay's `down` for it is
        /// no up-to-down change of the router link; it still starts B's grace (PR #72
        /// review).
        #[tokio::test(start_paused = true)]
        async fn a_zode_whose_link_never_came_up_is_removed() {
            tokio::task::LocalSet::new()
                .run_until(async {
                    let (asm, a) = build_with(true, R13A_PORT).await;
                    make_relay(&asm, NODE_A).await;
                    // Only A reports, so the A-B link goes down (the fixture installs it
                    // up). The check this schedules is for B's session before it
                    // authenticates, so it keeps the B below.
                    assert_eq!(
                        send_report(&a, &[entry("node-b", LinkState::Up)]).await,
                        Ok(())
                    );
                    new_session(&asm, NODE_B).await;
                    tokio::time::sleep(config::ZODE_DEPARTURE_GRACE * 2).await;
                    assert!(has_actor(&asm, NODE_B).await, "nothing has said B left");

                    assert_eq!(
                        send_report(&a, &[entry("node-b", LinkState::Down)]).await,
                        Ok(())
                    );
                    tokio::time::sleep(config::ZODE_DEPARTURE_GRACE - EPS).await;
                    assert!(has_actor(&asm, NODE_B).await, "kept within the grace");
                    tokio::time::sleep(EPS * 2).await;
                    assert_removed(&asm, NODE_B).await;
                })
                .await;
        }

        /// A link-down report naming the relay never removes it, even with its every
        /// link down; the other end is removed as usual.
        #[tokio::test(start_paused = true)]
        async fn the_relay_is_never_removed() {
            tokio::task::LocalSet::new()
                .run_until(async {
                    let (asm, a) = build_with(true, R13A_PORT).await;
                    make_relay(&asm, NODE_A).await;
                    let b = b_handle(&asm);
                    ab_reported_up(&asm, &a, &b).await;

                    assert_eq!(
                        send_report(&b, &[entry("node-a", LinkState::Down)]).await,
                        Ok(())
                    );

                    tokio::time::sleep(config::ZODE_DEPARTURE_GRACE * 3).await;
                    assert!(has_actor(&asm, NODE_A).await, "the relay stays");
                    assert!(asm.topo_mgr.has_node(&NODE_A.parse().unwrap()));
                    assert_removed(&asm, NODE_B).await;
                })
                .await;
        }

        /// B disconnects itself while its departure check is pending, then comes back
        /// (a new actor, a new session) before it is in the router again: the pending
        /// check leaves the new B alone. A, whose only link it was, is removed as usual.
        #[tokio::test(start_paused = true)]
        async fn a_zode_that_disconnected_is_not_touched_again() {
            tokio::task::LocalSet::new()
                .run_until(async {
                    let (asm, a) = build_with(true, R13A_PORT).await;
                    new_session(&asm, NODE_B).await;
                    let b = handle_for(&asm, NODE_B).await;
                    ab_reported_up(&asm, &a, &b).await;
                    assert_eq!(
                        send_report(&a, &[entry("node-b", LinkState::Down)]).await,
                        Ok(())
                    );

                    let mut req = b.notify_disconnect_request();
                    req.get()
                        .init_req()
                        .set_reason_code(DisconnectReason::NodeShutdown);
                    req.send().promise.await.unwrap();
                    assert_removed(&asm, NODE_B).await;

                    let mut back =
                        make_node_actor_defexp(NODE_B, "node-b", "[fd5a:5052::102]:1234");
                    crate::test_helpers::stamp_test_session(&mut back);
                    asm.actor_mgr
                        .add_node(&back, false, &Default::default())
                        .await
                        .unwrap();

                    tokio::time::sleep(config::ZODE_DEPARTURE_GRACE * 2).await;
                    assert!(has_actor(&asm, NODE_B).await, "the new B is kept");
                    assert_removed(&asm, NODE_A).await;
                })
                .await;
        }

        // --- Session start re-proposes links to the node's peers (zl-zipline#255) ---

        /// `open` sends `setTopology` to every policy peer of the node that has a VSS,
        /// with no failed pair involved: B's peer A is told, C (not B's peer) is not,
        /// and B itself gets its topology from its own sync.
        #[tokio::test]
        async fn open_re_proposes_links_to_the_nodes_policy_peers() {
            tokio::task::LocalSet::new()
                .run_until(async {
                    let (asm, _handle) = build_with(true, R13A_PORT).await;
                    let mut a_vss = capture_vss(&asm, NODE_A);
                    let mut b_vss = capture_vss(&asm, NODE_B);
                    let mut c_vss = capture_vss(&asm, NODE_C);
                    reopen(&asm, NODE_B, "node-b").await;
                    assert!(gets_topology(&mut a_vss).await, "A is B's policy peer");
                    assert!(gets_nothing(&mut c_vss).await, "C is not B's peer");
                    assert!(gets_nothing(&mut b_vss).await);
                })
                .await;
        }

        /// The re-proposal carries what the peer needs to propose the link: here a
        /// policy that declares no address for A or B, so the A-B link is direct and
        /// needs both ends' stored addresses. After the relay observes B at a new address
        /// and B opens, A is sent its topology at once (the link to B is held back
        /// until B holds it), and once B's new VSS registration holds the link, A's
        /// topology names the link to B at that address.
        #[tokio::test]
        async fn a_peer_is_re_proposed_the_link_at_the_new_address_on_open() {
            tokio::task::LocalSet::new()
                .run_until(async {
                    let (asm, _handle) = build_with(true, R13A_PORT).await;
                    let (a, b): (IpAddr, IpAddr) =
                        (NODE_A.parse().unwrap(), NODE_B.parse().unwrap());
                    let mut peering = make_peering(a, b, "link-ab", vec![]);
                    peering.substrate_a = None;
                    peering.substrate_b = None;
                    asm.policy_mgr
                        .update_policy_from_container_bytes(policy_with_peerings_and_node_cns(
                            &[peering],
                            &[(a, "node-a"), (b, "node-b")],
                        ))
                        .await
                        .unwrap();
                    let mut a_vss = capture_vss(&asm, NODE_A);
                    let _b_vss = capture_vss(&asm, NODE_B);
                    let moved = SocketAddr::new("192.0.2.20".parse().unwrap(), R13A_PORT);
                    asm.observed_substrate.insert(b, moved);
                    reopen(&asm, NODE_B, "node-b").await;
                    assert!(gets_topology(&mut a_vss).await, "A is sent topology");
                    let position = asm.journal.position() + 1;
                    asm.node_topologies.register_acked(&asm, b, position);
                    asm.node_topologies.refresh(&asm, position);
                    let (_, links) = asm.node_topologies.desired(&a).unwrap();
                    assert_eq!(links.len(), 1, "{links:?}");
                    assert_eq!(links[0].zpr_addr, b);
                    assert_eq!(
                        links[0].peer.clone().map(SocketAddr::from),
                        Some(moved),
                        "B's address as the relay observed it"
                    );
                })
                .await;
        }

        /// A relay and a Zode with a direct link and no policy address at either end;
        /// the relay observed the Zode at the returned address, and the Zode's session
        /// has started (it has no VSS worker yet, as on a join). Returns the assembly,
        /// the relay's captured VSS queue (holding what the session start sent it) and
        /// the observed address.
        async fn unaddressed_zode_session() -> (
            Arc<Assembly>,
            tokio::sync::mpsc::Receiver<crate::vss::VssCmd>,
            SocketAddr,
        ) {
            use crate::core_visas::tests::{RELAY, VSS_PORT, ZODE, build_net_with_policy};
            use crate::test_helpers::policy_with_peerings_cns_and_tcp_services;
            let (relay, zode): (IpAddr, IpAddr) = (RELAY.parse().unwrap(), ZODE.parse().unwrap());
            let mut peering = make_peering(relay, zode, "link-rz", vec![]);
            peering.substrate_a = None;
            peering.substrate_b = None;
            let (asm, _, _) = build_net_with_policy(policy_with_peerings_cns_and_tcp_services(
                &[peering],
                &[(relay, "relay"), (zode, "zode")],
                &[("vsapi", config::VSAPI_PORT), ("vss", VSS_PORT)],
            ))
            .await;
            let relay_vss = capture_vss(&asm, RELAY);
            let observed = SocketAddr::new("192.0.2.20".parse().unwrap(), R13A_PORT);
            asm.observed_substrate.insert(zode, observed);
            reopen(&asm, ZODE, "zode").await;
            (asm, relay_vss, observed)
        }

        /// The relay's desired links once the next topology nudge reaches `relay_vss`
        /// within a second; skips other commands (the relay is also pushed the
        /// ingress copy of a Zode's VSS visa). Panics with `why` if none arrives.
        async fn next_relay_links(
            asm: &Assembly,
            relay_vss: &mut tokio::sync::mpsc::Receiver<crate::vss::VssCmd>,
            why: &str,
        ) -> Vec<zpr::vsapi_types::Link> {
            let nudged = tokio::time::timeout(Duration::from_secs(1), async {
                loop {
                    match relay_vss.recv().await {
                        Some(crate::vss::VssCmd::Push) => return,
                        Some(_) => continue,
                        None => std::future::pending().await,
                    }
                }
            })
            .await;
            assert!(nudged.is_ok(), "{why}");
            let relay: IpAddr = crate::core_visas::tests::RELAY.parse().unwrap();
            asm.node_topologies.desired(&relay).unwrap().1
        }

        /// zl-zipline#287 (netns zode-link-test): a node with no policy address is known
        /// by the relay's observation while it is registered, whether or not it has a VSS
        /// worker yet. So the topology its session start sends the relay already names
        /// the link to it at the observed address.
        #[tokio::test]
        async fn the_session_start_proposes_the_link_at_the_observed_address() {
            tokio::task::LocalSet::new()
                .run_until(async {
                    let (asm, mut relay_vss, observed) = unaddressed_zode_session().await;
                    let links = next_relay_links(
                        &asm,
                        &mut relay_vss,
                        "the Zode's session start sends the relay topology",
                    )
                    .await;
                    assert_eq!(links.len(), 1, "{links:?}");
                    assert_eq!(links[0].peer.clone().map(SocketAddr::from), Some(observed));
                })
                .await;
        }

        /// Hosted (Copilot) and local (Codex) review: `connect` resolves the substrate
        /// claim before it authenticates. A relay observation recorded meanwhile (a
        /// rejoin from a new address) must not be overwritten by the address read
        /// before, so the commit resolves the claim again, on the applier, where the
        /// relay's bootstrap request records it.
        #[tokio::test]
        async fn the_commit_resolves_the_substrate_claim_again() {
            let (asm, _relay, zode) = crate::core_visas::tests::build_net().await;
            let prepared = asm
                .actor_mgr
                .get_actor_by_zpr_addr(&zode)
                .await
                .unwrap()
                .unwrap();
            let moved: SocketAddr = "192.0.2.20:5000".parse().unwrap();
            asm.observed_substrate.insert(zode, moved);

            crate::journal::join::tests::join_actor(&asm, &prepared, true)
                .await
                .unwrap()
                .unwrap();

            let stored = asm
                .actor_mgr
                .get_actor_by_zpr_addr(&zode)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                crate::connection_control::substrate_claim(&stored),
                Some(moved)
            );
        }

        /// The fresh, device-only node actor the fixture Zode at `addr` gets when it
        /// authenticates again, in a new VS-API session. The fixture policy does not
        /// pin the Zode's address, so its second authentication draws a pool address;
        /// a deployed Zode's address is pinned and comes back unchanged, so put it
        /// back.
        async fn reauthenticate_zode(
            asm: &Arc<Assembly>,
            cc: &crate::connection_control::ConnectionControl,
            privkey: &openssl::pkey::PKey<openssl::pkey::Private>,
            cn: &str,
            addr: IpAddr,
        ) -> Actor {
            let mut fresh = crate::connection_control::tests::authenticate_zode(
                asm,
                cc,
                privkey,
                cn,
                "zode-session-2",
            )
            .await;
            fresh
                .add_attribute(Attribute::builder(key::ZPR_ADDR).value(addr.to_string()))
                .unwrap();
            fresh
        }

        /// zl-zipline#265, gap 1: a logged-in Zode's session is replaced by a fresh,
        /// device-only authentication -- a reconnect (`reconnect`) or a `Reset` (a VS
        /// restart, a J10 rejoin). The stored actor loses the login, and the join
        /// revokes the visa that needed it in its own commit, judged as a
        /// reauthorize judges (zl-zipline#358): no obligation is left for a
        /// reconciler. A `Reset` drops the Zode's own copy of every visa, so for it
        /// the test checks that the visa is no longer live.
        async fn session_replacement_drops_the_login(reconnect: bool) {
            use crate::connection_control::tests::{
                create_zode_files_visa, has_user_attrs, zode_fixture, zode_login,
            };
            let cn = "zode-265.zpr";
            let (asm, cc, addr, privkey) = zode_fixture(cn).await;
            zode_login(&asm, &cc, addr, &privkey, cn).await;
            let id = create_zode_files_visa(&asm, addr).await;

            let fresh = reauthenticate_zode(&asm, &cc, &privkey, cn, addr).await;
            crate::journal::join::tests::join_actor(&asm, &fresh, reconnect)
                .await
                .unwrap()
                .unwrap();

            let stored = asm
                .actor_mgr
                .get_actor_by_zpr_addr(&addr)
                .await
                .unwrap()
                .unwrap();
            assert!(!has_user_attrs(&stored), "the fresh actor has no login");
            if reconnect {
                assert_eq!(
                    asm.visa_mgr
                        .get_pending_revoke_visa_ids_for_node(&addr)
                        .await
                        .unwrap(),
                    vec![id],
                    "the join must revoke the visa that needed the login"
                );
            } else {
                let live = asm.visa_mgr.hold_visa_writes().await.live_visas_of(&addr);
                assert!(
                    live.iter().all(|(live, _)| *live != id),
                    "the visa that needed the login is no longer live"
                );
            }
        }

        #[tokio::test]
        async fn test_session_replacement_revokes_user_visas_on_reconnect() {
            session_replacement_drops_the_login(true).await;
        }

        #[tokio::test]
        async fn test_session_replacement_revokes_user_visas_on_reset() {
            session_replacement_drops_the_login(false).await;
        }

        /// A reconnect that drops the login judges the Zode's visas as a
        /// reauthorize does (zl-zipline#358): it revokes the one that needed
        /// the login, and keeps its core visas -- the VS-API flow, and the VSS
        /// flow at the port it registered -- whatever policy says of them. A
        /// VSS-shaped flow at another port is not a core visa.
        #[tokio::test]
        async fn test_a_join_that_drops_the_login_keeps_the_core_visas() {
            use crate::connection_control::tests::{
                create_zode_files_visa, create_zode_visa_read_at, zode_fixture, zode_login,
            };
            let cn = "zode-358j.zpr";
            let (asm, cc, addr, privkey) = zode_fixture(cn).await;
            zode_login(&asm, &cc, addr, &privkey, cn).await;
            let files = create_zode_files_visa(&asm, addr).await;
            let vss_port = 9877;
            let registered = std::net::SocketAddr::new(addr, vss_port);
            asm.state_db
                .atomic_pipeline(&[crate::db::NodeRepo::vss_op(&addr, &registered).unwrap()])
                .await
                .unwrap();
            let vs_addr = asm.config.get_vs_addr();
            // The visa service's actor is stored, so policy judges the flows
            // to and from it (none is allowed), rather than skipping them.
            asm.actor_mgr
                .add_adapter_via_node(
                    &crate::test_helpers::make_adapter_actor_defexp(&vs_addr.to_string(), "vs"),
                    &addr,
                    &Default::default(),
                )
                .await
                .unwrap();
            let vsapi_port = asm
                .config
                .core
                .vsapi_port
                .unwrap_or(crate::config::VSAPI_PORT);
            let generation = asm.journal.mark.read().start();
            let mut ids = Vec::new();
            for (from, to) in [
                ((addr, 0), (vs_addr, vsapi_port)),
                ((vs_addr, 0), (addr, vss_port)),
                ((vs_addr, 0), (addr, vss_port + 1)),
            ] {
                let stored = create_zode_visa_read_at(&asm, addr, from, to, "", generation)
                    .await
                    .expect("the visa is stored");
                ids.push(stored.visa.issuer_id);
            }
            let [vsapi, vss, not_vss] = ids[..] else {
                unreachable!()
            };

            let fresh = reauthenticate_zode(&asm, &cc, &privkey, cn, addr).await;
            crate::journal::join::tests::join_actor(&asm, &fresh, true)
                .await
                .unwrap()
                .unwrap();

            let revoked = asm
                .visa_mgr
                .get_pending_revoke_visa_ids_for_node(&addr)
                .await
                .unwrap();
            assert!(revoked.contains(&files), "the login's visa is revoked");
            assert!(!revoked.contains(&vsapi), "the VS-API visa is kept");
            assert!(!revoked.contains(&vss), "the VSS visa is kept");
            assert!(revoked.contains(&not_vss), "another port is not the VSS");
        }

        /// A fresh actor with `zpr.vinst` set to a policy generation after the
        /// current one, so its join is refused in the plan.
        fn with_stale_vinst(asm: &Assembly, mut actor: Actor) -> Actor {
            let stale = asm.policy_mgr.get_current_snapshot().vinst() + 1;
            actor
                .add_attribute(Attribute::builder(key::VINST).value(stale.to_string()))
                .unwrap();
            actor
        }

        /// Local review (Codex P1), restated for the join on the applier
        /// (zl-zipline#357): a reconnect that would drop the login but is
        /// refused commits nothing, so the stored actor keeps its login and its
        /// visa stands.
        #[tokio::test]
        async fn test_refused_reconnect_keeps_the_login() {
            use crate::connection_control::tests::{
                create_zode_files_visa, has_user_attrs, zode_fixture, zode_login,
            };
            let cn = "zode-265c.zpr";
            let (asm, cc, addr, privkey) = zode_fixture(cn).await;
            zode_login(&asm, &cc, addr, &privkey, cn).await;
            let id = create_zode_files_visa(&asm, addr).await;

            let fresh = reauthenticate_zode(&asm, &cc, &privkey, cn, addr).await;
            let fresh = with_stale_vinst(&asm, fresh);
            let result = crate::journal::join::tests::join_actor(&asm, &fresh, true)
                .await
                .unwrap();
            assert!(result.is_err(), "the stale admission is refused");
            let stored = asm
                .actor_mgr
                .get_actor_by_zpr_addr(&addr)
                .await
                .unwrap()
                .unwrap();
            assert!(has_user_attrs(&stored), "nothing was committed");
            assert!(
                !asm.visa_mgr
                    .get_pending_revoke_visa_ids_for_node(&addr)
                    .await
                    .unwrap()
                    .contains(&id),
                "the login is still stored, so its visa stands"
            );
        }

        /// zl-zipline#265: a Zode that never logged in authenticates again. The write
        /// drops nothing, so no sweep runs: a visa policy would now deny (it needs the
        /// login) is left alone.
        #[tokio::test]
        async fn test_reauthentication_without_a_drop_runs_no_sweep() {
            use crate::connection_control::tests::{create_zode_files_visa, zode_fixture};
            let cn = "zode-265b.zpr";
            let (asm, cc, addr, privkey) = zode_fixture(cn).await;
            create_zode_files_visa(&asm, addr).await;

            let fresh = reauthenticate_zode(&asm, &cc, &privkey, cn, addr).await;
            crate::journal::join::tests::join_actor(&asm, &fresh, true)
                .await
                .unwrap()
                .unwrap();

            assert!(
                asm.visa_mgr
                    .get_pending_revoke_visa_ids_for_node(&addr)
                    .await
                    .unwrap()
                    .is_empty()
            );
        }

        /// Hosted review (Copilot): if the node was disconnected between preparation and
        /// commit (its actor and observation are gone), nothing vouches for the prepared
        /// claim any more, so the commit drops it rather than persist it.
        #[tokio::test]
        async fn the_commit_drops_a_claim_nothing_vouches_for_any_more() {
            let (asm, _relay, zode) = crate::core_visas::tests::build_net().await;
            let prepared = asm
                .actor_mgr
                .get_actor_by_zpr_addr(&zode)
                .await
                .unwrap()
                .unwrap();
            assert!(crate::connection_control::substrate_claim(&prepared).is_some());
            asm.actor_mgr.remove_actor_by_zpr_addr(&zode).await.unwrap();

            // A fresh (`Reset`) connect: there is no stored actor to update.
            crate::journal::join::tests::join_actor(&asm, &prepared, false)
                .await
                .unwrap()
                .unwrap();

            let stored = asm
                .actor_mgr
                .get_actor_by_zpr_addr(&zode)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(crate::connection_control::substrate_claim(&stored), None);
        }
    }

    /// `getLoginNonce` (zl-zipline#232), driven through a real capnp client.
    mod login_nonce {
        use super::*;
        use crate::assembly::tests::new_assembly_for_tests;
        use crate::test_helpers::make_node_actor_defexp;
        use std::sync::Arc;
        use zpr::vsapi::v1::DisconnectReason;

        const NODE: &str = "fd5a:5052:3000::1";

        /// Persist a live node with a fresh session and return its handle.
        async fn live_node(asm: &Arc<Assembly>) -> vsapi::v_s_handle::Client {
            let mut node = make_node_actor_defexp(NODE, "zode", "[fd5a:5052:3000::101]:1234");
            crate::test_helpers::stamp_test_session(&mut node);
            asm.actor_mgr
                .add_node(&node, false, &Default::default())
                .await
                .unwrap();
            capnp_rpc::new_client(VSHandleImpl::new(asm.clone(), node))
        }

        /// One `getLoginNonce` call: `Ok((nonce, expiresAt))` or the error code.
        async fn get_nonce(
            handle: &vsapi::v_s_handle::Client,
        ) -> Result<(String, u64), vsapi::ErrorCode> {
            let resp = handle
                .get_login_nonce_request()
                .send()
                .promise
                .await
                .unwrap();
            let res = resp.get().unwrap().get_res().unwrap();
            match res.which().unwrap() {
                vsapi::result::Which::Ok(ok) => {
                    let ok = ok.unwrap();
                    Ok((
                        ok.get_nonce().unwrap().to_string().unwrap(),
                        ok.get_expires_at(),
                    ))
                }
                vsapi::result::Which::Error(err) => Err(err.unwrap().get_code().unwrap()),
            }
        }

        /// Test 19: a live node gets a nonce that the store accepts for that
        /// node and session, with `expiresAt` one TTL ahead.
        #[tokio::test]
        async fn test_get_login_nonce_live_node_gets_bound_nonce() {
            tokio::task::LocalSet::new()
                .run_until(async {
                    let asm = Arc::new(new_assembly_for_tests(None).await);
                    let handle = live_node(&asm).await;
                    let before = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .unwrap()
                        .as_secs();
                    let (nonce, expires_at) =
                        get_nonce(&handle).await.expect("live node gets a nonce");
                    assert!(
                        expires_at >= before + config::LOGIN_NONCE_TTL_SECS
                            && expires_at <= before + config::LOGIN_NONCE_TTL_SECS + 2,
                        "expiresAt must be one TTL ahead"
                    );
                    let stored = asm
                        .actor_mgr
                        .get_actor_by_zpr_addr(&NODE.parse().unwrap())
                        .await
                        .unwrap()
                        .unwrap();
                    let session = stored
                        .get_attribute(key::SESSION)
                        .unwrap()
                        .get_single_value()
                        .unwrap()
                        .to_string();
                    assert!(
                        asm.cc
                            .login_nonces
                            .consume(&nonce, NODE.parse().unwrap(), &session, SystemTime::now())
                            .is_some(),
                        "the nonce must be bound to this node and its session"
                    );
                })
                .await;
        }

        /// Test 19: past the per-node limit the call answers `quotaExceeded`.
        #[tokio::test]
        async fn test_get_login_nonce_quota_exceeded() {
            tokio::task::LocalSet::new()
                .run_until(async {
                    let asm = Arc::new(new_assembly_for_tests(None).await);
                    let handle = live_node(&asm).await;
                    for _ in 0..config::LOGIN_NONCE_MAX_PER_ACTOR {
                        get_nonce(&handle).await.expect("within the limit");
                    }
                    assert_eq!(
                        get_nonce(&handle).await,
                        Err(vsapi::ErrorCode::QuotaExceeded)
                    );
                })
                .await;
        }

        /// #63 round 4 (Codex P2): a handle whose session is no longer the
        /// stored one (the node reconnected after its liveness check) mints
        /// nothing and leaves the new session's nonces alone.
        #[tokio::test]
        async fn test_stale_handle_mint_refused_and_keeps_new_nonces() {
            let asm = Arc::new(new_assembly_for_tests(None).await);
            let mut node = make_node_actor_defexp(NODE, "zode", "[fd5a:5052:3000::101]:1234");
            crate::test_helpers::stamp_test_session(&mut node);
            asm.actor_mgr
                .add_node(&node, false, &Default::default())
                .await
                .unwrap();
            let addr: std::net::IpAddr = NODE.parse().unwrap();
            let current = node
                .get_attribute(key::SESSION)
                .unwrap()
                .get_single_value()
                .unwrap()
                .to_string();
            let (fresh, _) = mint_login_nonce_for_handle(&asm, addr, &current)
                .await
                .expect("the current session mints");
            assert!(
                mint_login_nonce_for_handle(&asm, addr, "an-older-session")
                    .await
                    .is_err(),
                "a stale session must not mint"
            );
            assert!(
                asm.cc
                    .login_nonces
                    .consume(&fresh, addr, &current, SystemTime::now())
                    .is_some(),
                "the current session's nonce must survive the stale mint"
            );
        }

        /// #63 audit: a node authenticated under a policy generation that an
        /// install has since replaced is not persisted (the node authenticates
        /// again under the new policy).
        #[tokio::test]
        async fn test_node_persist_refused_when_policy_moved() {
            let asm = Arc::new(new_assembly_for_tests(None).await);
            let mut node = make_node_actor_defexp(NODE, "zode", "[fd5a:5052:3000::101]:1234");
            let stale = asm.policy_mgr.get_current_snapshot().vinst() + 1;
            node.add_attribute(Attribute::builder(key::VINST).value(stale.to_string()))
                .unwrap();
            let outcome = crate::journal::join::tests::join_actor(&asm, &node, false)
                .await
                .unwrap();
            assert!(
                matches!(&outcome, Err(crate::journal::Outcome::Superseded(_))),
                "a stale admission must not persist: {outcome:?}"
            );
            assert!(
                asm.actor_mgr
                    .get_actor_by_zpr_addr(&NODE.parse().unwrap())
                    .await
                    .unwrap()
                    .is_none()
            );

            // The current generation persists.
            let current = asm.policy_mgr.get_current_snapshot().vinst();
            node.add_attribute(Attribute::builder(key::VINST).value(current.to_string()))
                .unwrap();
            crate::journal::join::tests::join_actor(&asm, &node, false)
                .await
                .unwrap()
                .expect("a current admission persists");
        }

        /// `open` applies the same substrate rule as `connect` (zl-zipline#264): with no
        /// policy address for the node, the relay's observation replaces the stored claim;
        /// with none, the stored claim stands; where policy declares one, policy's address
        /// wins over an observation.
        #[tokio::test]
        async fn test_open_applies_the_substrate_rule() {
            let (asm, node, relay) = open_substrate_asm().await;
            let claim = |actor: &Actor| {
                actor
                    .get_attribute(key::SUBSTRATE_ADDR)
                    .unwrap()
                    .get_value()[0]
                    .clone()
            };
            let open = |addr| {
                let asm = asm.clone();
                async move {
                    crate::journal::open(&asm, crate::journal::Open::new(addr, None))
                        .await
                        .unwrap()
                        .expect("open succeeds")
                        .actor
                }
            };

            // Nothing observed: the stored claim stands.
            assert_eq!(claim(&open(node).await), "[fd5a:5052:3000::101]:1234");

            // Observed: the observation replaces it, and is persisted.
            let moved: std::net::SocketAddr = "192.0.2.10:7000".parse().unwrap();
            asm.observed_substrate.insert(node, moved);
            assert_eq!(claim(&open(node).await), moved.to_string());
            let stored = asm
                .actor_mgr
                .get_actor_by_zpr_addr(&node)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(claim(&stored), moved.to_string());

            // The relay's address is declared ([relay]:7001): an observation does not move it.
            asm.observed_substrate.insert(relay, moved);
            assert_eq!(claim(&open(relay).await), "[fd5a:5052:3000::9]:7001");
        }

        /// zl-zipline#264: `open` with no params succeeds, whether the request has no
        /// param list at all (what core sends, `params: None`) or an empty one.
        #[tokio::test]
        async fn test_open_accepts_no_params() {
            tokio::task::LocalSet::new()
                .run_until(async {
                    let (asm, node, _relay) = open_substrate_asm().await;
                    for empty_list in [false, true] {
                        let vs: vsapi::visa_service::Client =
                            capnp_rpc::new_client(VisaServiceImpl {
                                asm: asm.clone(),
                                remote: SocketAddr::new(node, 1234),
                            });
                        let mut req = vs.open_request();
                        {
                            let mut r = req.get().init_req();
                            r.set_cn("zode");
                            r.set_ctype(vsapi::VSConnT::Reconnect);
                            if empty_list {
                                r.init_params(0);
                            }
                        }
                        let resp = req.send().promise.await.unwrap();
                        assert!(
                            matches!(
                                resp.get().unwrap().get_resp().unwrap().which().unwrap(),
                                vsapi::result::Which::Ok(_)
                            ),
                            "open with no params (empty list: {empty_list}) must succeed"
                        );
                    }
                })
                .await;
        }

        /// Send `open` for the node at `node` with the string params `params`, each
        /// `(name, value)`; returns the error code, or `None` on success.
        async fn open_with_str_params(
            asm: &Arc<Assembly>,
            node: std::net::IpAddr,
            params: &[(&str, &str)],
        ) -> Option<vsapi::ErrorCode> {
            let vs: vsapi::visa_service::Client = capnp_rpc::new_client(VisaServiceImpl {
                asm: asm.clone(),
                remote: SocketAddr::new(node, 1234),
            });
            let mut req = vs.open_request();
            {
                let mut r = req.get().init_req();
                r.set_cn("zode");
                r.set_ctype(vsapi::VSConnT::Reconnect);
                let mut list = r.init_params(u32::try_from(params.len()).unwrap());
                for (i, (name, value)) in (0..).zip(params) {
                    let mut p = list.reborrow().get(i);
                    p.set_ptype(vsapi::ParamT::String);
                    p.set_name(name);
                    p.set_value_text(value);
                }
            }
            let resp = req.send().promise.await.unwrap();
            match resp.get().unwrap().get_resp().unwrap().which().unwrap() {
                vsapi::result::Which::Error(err) => Some(err.unwrap().get_code().unwrap()),
                vsapi::result::Which::Ok(_) => None,
            }
        }

        /// zl-zipline#264, zl-zipline#381: a param `open` does not know is ignored. A
        /// leftover `substrate_addr` leaves the stored claim as it was, and an unknown
        /// param does not hide the `lan_addr` after it.
        #[tokio::test]
        async fn test_open_ignores_unknown_params() {
            tokio::task::LocalSet::new()
                .run_until(async {
                    let (asm, node, _relay) = open_substrate_asm().await;
                    let own_word = ("substrate_addr", "192.0.2.66:7000");
                    assert_eq!(
                        open_with_str_params(&asm, node, &[own_word]).await,
                        None,
                        "open with a leftover substrate_addr succeeds"
                    );
                    let stored = asm
                        .actor_mgr
                        .get_actor_by_zpr_addr(&node)
                        .await
                        .unwrap()
                        .unwrap();
                    assert_eq!(
                        stored
                            .get_attribute(key::SUBSTRATE_ADDR)
                            .unwrap()
                            .get_value()[0],
                        "[fd5a:5052:3000::101]:1234"
                    );

                    let params = [("no_such_param", "x"), (pname::LAN_ADDR, "10.1.0.5:5001")];
                    assert_eq!(open_with_str_params(&asm, node, &params).await, None);
                    assert_eq!(
                        asm.lan_candidates.get(&node),
                        Some("10.1.0.5:5001".parse().unwrap())
                    );
                })
                .await;
        }

        /// zl-zipline#381: a `connect` or `open` with unknown params logs one line, with
        /// how many there were and the length of the longest name. Their names and values
        /// are the caller's text, unbounded and sent before the node has authenticated,
        /// so they reach neither the log nor an error.
        #[tokio::test]
        async fn test_unknown_params_are_logged_once_without_their_text() {
            use std::sync::Mutex;
            use tracing_subscriber::filter::targets::Targets;
            use tracing_subscriber::prelude::*;

            /// Collects the formatted log lines.
            #[derive(Clone, Default)]
            struct Capture(Arc<Mutex<Vec<u8>>>);
            impl std::io::Write for Capture {
                fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                    self.0.lock().unwrap().extend_from_slice(buf);
                    Ok(buf.len())
                }
                fn flush(&mut self) -> std::io::Result<()> {
                    Ok(())
                }
            }

            // While only one dispatcher exists, `tracing` lets the first thread to reach a
            // log site decide, for every thread, whether the site is enabled. A test
            // running beside this one, with no subscriber, would turn it off. With a
            // second dispatcher alive, `tracing` asks them all.
            let _second = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::new());

            let capture = Capture::default();
            let writer = capture.clone();
            let subscriber = tracing_subscriber::registry().with(
                tracing_subscriber::fmt::layer()
                    .with_ansi(false)
                    .with_writer(move || writer.clone())
                    .with_filter(Targets::new().with_target(API, tracing::Level::TRACE)),
            );
            let _guard = tracing::subscriber::set_default(subscriber);

            // Each name and value holds "hostile", which nothing else here does.
            let unknown = [
                ("hostile_a", "hostile value 1"),
                ("hostile_longest", "hostile value 2"),
                ("hostile_b", "hostile value 3"),
            ];
            // What was logged since the last call: checks it, and leaves it empty.
            let check_log = |call: &str| {
                let log = String::from_utf8(std::mem::take(&mut *capture.0.lock().unwrap()))
                    .expect("the log is text");
                let lines: Vec<_> = log.lines().filter(|l| l.contains("unknown")).collect();
                let [line] = lines[..] else {
                    panic!("one line for {call}, got: {log}");
                };
                for part in ["WARN", call, "node zode", "3 unknown", "15 bytes"] {
                    assert!(line.contains(part), "no {part:?} in: {line}");
                }
                assert!(!log.contains("hostile"), "the caller's text is in: {log}");
            };

            tokio::task::LocalSet::new()
                .run_until(async {
                    let (asm, node, _relay) = open_substrate_asm().await;
                    let vs = VisaServiceImpl {
                        asm: asm.clone(),
                        remote: SocketAddr::new(node, 1234),
                    };
                    let params =
                        unknown.map(|(name, value)| Param::new_str(name.into(), value.into()));
                    let err = vs
                        .parse_my_connect_params(&params, "zode")
                        .expect_err("zpr_addr is required");
                    assert!(!err.to_string().contains("hostile"), "{err}");
                    check_log("connect");

                    // A known param of the wrong type, ahead of the unknown ones, fails the
                    // call; the unknown ones are logged all the same.
                    for known in [pname::ZPR_ADDR, pname::A2A_DH_PUBKEY] {
                        let mistyped = Param::new_str(known.into(), "x".into());
                        let params: Vec<_> = std::iter::once(mistyped)
                            .chain(unknown.map(|(n, v)| Param::new_str(n.into(), v.into())))
                            .collect();
                        let err = vs
                            .parse_my_connect_params(&params, "zode")
                            .expect_err("the type is wrong");
                        assert!(err.to_string().contains(known), "{err}");
                        assert!(!err.to_string().contains("hostile"), "{err}");
                        check_log("connect");
                    }

                    assert_eq!(open_with_str_params(&asm, node, &unknown).await, None);
                    check_log("open");
                })
                .await;
        }

        /// ZBOLT v1.1 (zl-zipline#340): `open` accepts `lan_addr`, and the session's
        /// candidate is recorded.
        #[tokio::test]
        async fn test_open_accepts_lan_addr() {
            tokio::task::LocalSet::new()
                .run_until(async {
                    let (asm, node, _relay) = open_substrate_asm().await;
                    assert_eq!(
                        open_with_str_params(&asm, node, &[(pname::LAN_ADDR, "10.1.0.5:5001")])
                            .await,
                        None,
                        "open with lan_addr succeeds"
                    );
                    assert_eq!(
                        asm.lan_candidates.get(&node),
                        Some("10.1.0.5:5001".parse().unwrap())
                    );
                })
                .await;
        }

        /// A `lan_addr` that is not a LAN candidate is ignored, never refused: `open`
        /// succeeds and the node has no candidate.
        #[tokio::test]
        async fn test_open_ignores_a_refused_lan_addr() {
            tokio::task::LocalSet::new()
                .run_until(async {
                    let (asm, node, _relay) = open_substrate_asm().await;
                    assert_eq!(
                        open_with_str_params(
                            &asm,
                            node,
                            &[(pname::LAN_ADDR, "[2001:db8::1]:5001")]
                        )
                        .await,
                        None,
                        "open with a refused lan_addr still succeeds"
                    );
                    assert_eq!(asm.lan_candidates.get(&node), None);
                })
                .await;
        }

        /// The LAN candidate is never an actor claim (docs/VISA_SERVICE.md): after
        /// `open` with `lan_addr`, no attribute of the stored node actor carries the
        /// candidate's IP, and its `SUBSTRATE_ADDR` is unchanged.
        #[tokio::test]
        async fn the_lan_candidate_is_never_an_actor_claim() {
            tokio::task::LocalSet::new()
                .run_until(async {
                    let (asm, node, _relay) = open_substrate_asm().await;
                    assert_eq!(
                        open_with_str_params(&asm, node, &[(pname::LAN_ADDR, "10.1.0.5:5001")])
                            .await,
                        None
                    );
                    let stored = asm
                        .actor_mgr
                        .get_actor_by_zpr_addr(&node)
                        .await
                        .unwrap()
                        .unwrap();
                    for attr in stored.attrs_iter() {
                        for value in attr.get_value() {
                            assert!(
                                !value.contains("10.1.0.5"),
                                "attribute {} carries the candidate: {value}",
                                attr.get_key()
                            );
                        }
                    }
                    assert_eq!(
                        stored
                            .get_attribute(key::SUBSTRATE_ADDR)
                            .unwrap()
                            .get_value()[0],
                        "[fd5a:5052:3000::101]:1234"
                    );
                })
                .await;
        }

        /// An assembly for the `open` substrate tests: policy links a relay
        /// (`::9`, declared substrate `[::9]:7001`) to NODE, with no address declared
        /// for NODE. Both are stored node actors. Returns (asm, NODE, relay).
        async fn open_substrate_asm() -> (Arc<Assembly>, std::net::IpAddr, std::net::IpAddr) {
            use crate::test_helpers::{make_peering, policy_with_peerings};
            let asm = Arc::new(new_assembly_for_tests(None).await);
            let node: std::net::IpAddr = NODE.parse().unwrap();
            let relay: std::net::IpAddr = "fd5a:5052:3000::9".parse().unwrap();
            let mut peering = make_peering(relay, node, "link-relay-zode", vec![]);
            peering.substrate_a = Some(zpr::policy_types::NetAddr::new_for_ip_or_host(
                &relay.to_string(),
                7001,
            ));
            peering.substrate_b = None;
            asm.policy_mgr
                .update_policy_from_container_bytes(policy_with_peerings(&[peering]))
                .await
                .unwrap();
            for actor in [
                make_node_actor_defexp(NODE, "zode", "[fd5a:5052:3000::101]:1234"),
                make_node_actor_defexp("fd5a:5052:3000::9", "relay", "[fd5a:5052:3000::9]:7001"),
            ] {
                asm.actor_mgr
                    .add_node(&actor, false, &Default::default())
                    .await
                    .unwrap();
            }
            (asm, node, relay)
        }

        /// #63 review (Codex P1): a Reset authentication tears the node's old
        /// state down only inside the locked commit, after the generation
        /// recheck: refused under a moved generation, the old state (here, a
        /// docked adapter) is untouched; accepted, it is torn down.
        #[tokio::test]
        async fn test_reset_teardown_only_after_generation_recheck() {
            let asm = Arc::new(new_assembly_for_tests(None).await);
            let node_addr: std::net::IpAddr = NODE.parse().unwrap();
            let old = make_node_actor_defexp(NODE, "zode", "[fd5a:5052:3000::101]:1234");
            asm.actor_mgr
                .add_node(&old, false, &Default::default())
                .await
                .unwrap();
            asm.actor_mgr
                .add_adapter_via_node(
                    &crate::test_helpers::make_adapter_actor_defexp("fd5a:5052:4000::a", "dock"),
                    &node_addr,
                    &Default::default(),
                )
                .await
                .unwrap();
            // The docked adapter's actor record: only the Reset teardown removes it.
            let adapter: std::net::IpAddr = "fd5a:5052:4000::a".parse().unwrap();
            let adapter_present = || async {
                asm.actor_mgr
                    .get_actor_by_zpr_addr(&adapter)
                    .await
                    .unwrap()
                    .is_some()
            };

            let mut fresh = make_node_actor_defexp(NODE, "zode", "[fd5a:5052:3000::101]:1234");
            let stale = asm.policy_mgr.get_current_snapshot().vinst() + 1;
            fresh
                .add_attribute(Attribute::builder(key::VINST).value(stale.to_string()))
                .unwrap();
            assert!(
                crate::journal::join::tests::join_actor(&asm, &fresh, false)
                    .await
                    .unwrap()
                    .is_err()
            );
            assert!(
                adapter_present().await,
                "a refused Reset must not tear anything down"
            );

            let current = asm.policy_mgr.get_current_snapshot().vinst();
            fresh
                .add_attribute(Attribute::builder(key::VINST).value(current.to_string()))
                .unwrap();
            crate::journal::join::tests::join_actor(&asm, &fresh, false)
                .await
                .unwrap()
                .expect("a current Reset commits");
            assert!(
                !adapter_present().await,
                "an accepted Reset tears the old state down"
            );
        }

        /// Test 19: a dead handle (node disconnected) gets `authRequired`.
        #[tokio::test]
        async fn test_get_login_nonce_dead_handle_auth_required() {
            tokio::task::LocalSet::new()
                .run_until(async {
                    let asm = Arc::new(new_assembly_for_tests(None).await);
                    let handle = live_node(&asm).await;
                    crate::journal::disconnect(
                        &asm,
                        NODE.parse().unwrap(),
                        DisconnectReason::Admin,
                        crate::journal::Requester::Service("test"),
                    )
                    .await
                    .unwrap();
                    assert_eq!(
                        get_nonce(&handle).await,
                        Err(vsapi::ErrorCode::AuthRequired)
                    );
                })
                .await;
        }
    }

    /// `requestBootstrapVisas` (ZODE_LINKS.md J2, J3, J6), driven through a real capnp
    /// client. The relay docks the visa service; the joiner is its policy peer.
    mod bootstrap_visas {
        use super::*;
        use crate::core_visas::tests::{RELAY, VSS_PORT, ZODE, build_net_with_policy};
        use crate::test_helpers::{
            make_adapter_actor_defexp, make_peering, policy_with_peerings_cns_and_tcp_services,
        };
        use crate::visa_bootstrap::BOOTSTRAP_VISA_LIFETIME;
        use crate::vss::VssCmd;
        use std::sync::Arc;
        use zpr::vsapi_types::{BootstrapVisas, DockPepType, LinkState, Visa};

        /// A node policy names but that is no peer of the relay.
        const OTHER: &str = "fd5a:5052:3000::9";

        /// The relay and the joiner (`ZODE`), linked in policy as `link-rz`, with CNs
        /// `relay.zpr` and `zode.zpr`, plus `other.zpr` for [OTHER], which policy names but
        /// does not peer with the relay. Both nodes are connected, and the built-in VSAPI and
        /// VSS rules hold (see `core_visas::tests::build_net`). Returns (asm, relay, joiner).
        async fn join_net() -> (Arc<Assembly>, IpAddr, IpAddr) {
            join_net_where(|_| {}).await
        }

        /// As [join_net], with policy declaring no substrate address for the joiner, so its
        /// address is the relay's observation (zl-zipline#264).
        async fn join_net_unaddressed_joiner() -> (Arc<Assembly>, IpAddr, IpAddr) {
            join_net_where(|peering| peering.substrate_b = None).await
        }

        /// As [join_net], with `tweak` applied to the relay-joiner peering (the joiner is
        /// its `node_b`).
        async fn join_net_where(
            tweak: impl FnOnce(&mut zpr::policy_types::Peering),
        ) -> (Arc<Assembly>, IpAddr, IpAddr) {
            let relay: IpAddr = RELAY.parse().unwrap();
            let zode: IpAddr = ZODE.parse().unwrap();
            let other: IpAddr = OTHER.parse().unwrap();
            let mut peering = make_peering(relay, zode, "link-rz", vec![]);
            tweak(&mut peering);
            build_net_with_policy(policy_with_peerings_cns_and_tcp_services(
                &[peering],
                &[
                    (relay, "relay.zpr"),
                    (zode, "zode.zpr"),
                    (other, "other.zpr"),
                ],
                &[("vsapi", config::VSAPI_PORT), ("vss", VSS_PORT)],
            ))
            .await
        }

        /// As [join_net], with the joiner not connected: it has no actor, as before its
        /// first join.
        async fn join_net_unconnected_joiner() -> (Arc<Assembly>, IpAddr, IpAddr) {
            let (asm, relay, zode) = join_net().await;
            asm.actor_mgr.remove_node(&zode).await.unwrap();
            asm.actor_mgr.remove_actor_by_zpr_addr(&zode).await.unwrap();
            (asm, relay, zode)
        }

        /// A capnp handle for the node stored at `addr`, bound to its current session.
        async fn handle_for(asm: &Arc<Assembly>, addr: &IpAddr) -> vsapi::v_s_handle::Client {
            let actor = asm.actor_mgr.get_actor_by_zpr_addr(addr).await.unwrap();
            capnp_rpc::new_client(VSHandleImpl::new(asm.clone(), actor.unwrap()))
        }

        /// The joiner's substrate address as the relay observes it, unless a test says
        /// otherwise.
        const OBSERVED: &str = "192.0.2.10:5000";

        /// One `requestBootstrapVisas(peer_cn, OBSERVED)` call: the decoded answer or the
        /// error code.
        async fn request(
            handle: &vsapi::v_s_handle::Client,
            peer_cn: &str,
        ) -> Result<BootstrapVisas, vsapi::ErrorCode> {
            request_raw(handle, peer_cn.as_bytes(), OBSERVED.parse().unwrap()).await
        }

        /// As [request], with `peer_cn` sent as raw bytes, which need not be valid UTF-8,
        /// and the relay's observation `observed`.
        async fn request_raw(
            handle: &vsapi::v_s_handle::Client,
            peer_cn: &[u8],
            observed: SocketAddr,
        ) -> Result<BootstrapVisas, vsapi::ErrorCode> {
            let mut req = handle.request_bootstrap_visas_request();
            req.get().set_peer_cn(capnp::text::Reader::from(peer_cn));
            zpr::vsapi_types::SockAddr {
                addr: observed.ip(),
                port: observed.port(),
            }
            .write_to(&mut req.get().init_observed_addr());
            let resp = req.send().promise.await.unwrap();
            let res = resp.get().unwrap().get_res().unwrap();
            match res.which().unwrap() {
                vsapi::result::Which::Ok(ok) => Ok(BootstrapVisas::try_from(ok.unwrap()).unwrap()),
                vsapi::result::Which::Error(err) => Err(err.unwrap().get_code().unwrap()),
            }
        }

        /// `(source, source port, dest, dest port)` of a visa's TCP dock PEP.
        fn pep_tuple(visa: &Visa) -> (IpAddr, u16, IpAddr, u16) {
            let pep = visa.dock_pep.as_ref().expect("full visa");
            let DockPepType::TCP(tpep) = &pep.pep else {
                panic!("expected a TCP dock PEP, got {:?}", pep.pep)
            };
            (
                pep.source_addr,
                tpep.source_port,
                pep.dest_addr,
                tpep.dest_port,
            )
        }

        /// IDs of a list of visas, in order.
        fn ids(visas: &[Visa]) -> Vec<u64> {
            visas.iter().map(|v| v.issuer_id).collect()
        }

        /// True if `id` is marked `PendingRevoke` on `node`: it has been revoked.
        async fn revoked_on(asm: &Assembly, id: u64, node: &IpAddr) -> bool {
            asm.visa_mgr
                .get_pending_revoke_visa_ids_for_node(node)
                .await
                .unwrap()
                .contains(&id)
        }

        /// The relay gets 2+2 visas: the joiner's copies and its own, of the same two
        /// visas, forward (`joiner:0 -> vs:VSAPI`) then reverse. Each path is stitched from
        /// the peering, `[joiner, relay]`, never routed, even though the joiner is connected
        /// here and the router knows its link (a routed path could revisit the joiner). Both
        /// copies are recorded installed, never pending: the relay delivers them.
        #[tokio::test]
        async fn relay_gets_both_directions_for_its_peer() {
            tokio::task::LocalSet::new()
                .run_until(async {
                    let (asm, relay, zode) = join_net().await;
                    let vs = asm.config.get_vs_addr();
                    let vsapi_port = config::VSAPI_PORT;

                    let bv = request(&handle_for(&asm, &relay).await, "zode.zpr")
                        .await
                        .expect("the relay may ask for its peer");

                    assert_eq!(
                        ids(&bv.peer),
                        ids(&bv.relay),
                        "two copies of the same visas"
                    );
                    let [fwd, rev] = [bv.peer[0].issuer_id, bv.peer[1].issuer_id];
                    assert_ne!(fwd, rev);
                    for copies in [&bv.peer, &bv.relay] {
                        assert_eq!(pep_tuple(&copies[0]), (zode, 0, vs, vsapi_port));
                        assert_eq!(pep_tuple(&copies[1]), (vs, vsapi_port, zode, 0));
                    }
                    // The joiner is the forward visa's ingress and forwards to the relay; the
                    // relay is the reverse visa's ingress and forwards to the joiner.
                    assert_eq!(bv.peer[0].fwd_pep.as_ref().unwrap().next_hop, relay);
                    assert!(bv.relay[0].fwd_pep.is_none());
                    assert_eq!(bv.relay[0].prev_hop, Some(zode));
                    assert_eq!(bv.relay[1].fwd_pep.as_ref().unwrap().next_hop, zode);
                    assert!(bv.peer[1].fwd_pep.is_none());
                    assert_eq!(bv.peer[1].prev_hop, Some(relay));

                    for (id, path) in [(fwd, vec![zode, relay]), (rev, vec![relay, zode])] {
                        let md = asm
                            .visa_mgr
                            .get_visa_metadata_by_id(id)
                            .await
                            .unwrap()
                            .unwrap();
                        assert_eq!(md.path, Some(path), "visa {id}: stitched path");
                        assert_eq!(md.zpl, crate::visa_bootstrap::BOOTSTRAP_VISA_ZPL);
                        for node in [relay, zode] {
                            let installed = asm
                                .visa_mgr
                                .get_installed_visa_ids_for_node(&node)
                                .await
                                .unwrap();
                            assert!(installed.contains(&id), "visa {id} installed on {node}");
                        }
                    }
                })
                .await;
        }

        /// The bootstrap visas are short-lived (operator decision, 2026-11-13): they expire
        /// [BOOTSTRAP_VISA_LIFETIME] after they were minted.
        #[tokio::test]
        async fn bootstrap_visas_expire_at_the_short_lifetime() {
            tokio::task::LocalSet::new()
                .run_until(async {
                    let (asm, relay, _zode) = join_net_unconnected_joiner().await;
                    let before = std::time::SystemTime::now();
                    let bv = request(&handle_for(&asm, &relay).await, "zode.zpr")
                        .await
                        .unwrap();
                    let after = std::time::SystemTime::now();
                    for visa in bv.peer.iter().chain(&bv.relay) {
                        // The wire carries whole milliseconds, so allow one below `before`.
                        let earliest = before + BOOTSTRAP_VISA_LIFETIME - Duration::from_millis(1);
                        assert!(
                            visa.expires >= earliest
                                && visa.expires <= after + BOOTSTRAP_VISA_LIFETIME,
                            "visa {} expires outside the bootstrap lifetime",
                            visa.issuer_id
                        );
                    }
                })
                .await;
        }

        /// A bootstrap visa carries no session keys, even for a joiner whose actor (and DH
        /// public key) is still stored from its previous join: the joiner may have restarted
        /// with a new key, and nothing it holds now has been authenticated yet.
        #[tokio::test]
        async fn bootstrap_visas_carry_no_session_keys() {
            tokio::task::LocalSet::new()
                .run_until(async {
                    use crate::core_visas::tests::register_a2a_dh_keys;
                    let (asm, relay, zode) = join_net().await;
                    register_a2a_dh_keys(&asm, &[zode, asm.config.get_vs_addr()]).await;
                    let bv = request(&handle_for(&asm, &relay).await, "zode.zpr")
                        .await
                        .unwrap();
                    for visa in bv.peer.iter().chain(&bv.relay) {
                        let keys = &visa.dock_pep.as_ref().unwrap().session_key;
                        assert!(
                            keys.ingress_key.is_empty() && keys.egress_key.is_empty(),
                            "visa {} carries a stored DH key",
                            visa.issuer_id
                        );
                    }
                })
                .await;
        }

        /// J5a on a first join: the joiner authenticates before it has reported its link to
        /// the relay, so the link is not routable yet (R14) and its VSAPI pair cannot be
        /// minted. The issue is retried for that session, and succeeds once both ends have
        /// reported the link up.
        #[tokio::test]
        async fn a_vsapi_pair_that_cannot_be_issued_yet_is_retried_until_the_link_is_up() {
            tokio::task::LocalSet::new()
                .run_until(async {
                    let (asm, relay, zode) = join_net().await;
                    let report = |node: IpAddr, peer_cn: &'static str| {
                        let asm = asm.clone();
                        async move {
                            asm.topo_mgr.record_link_states(
                                &node,
                                None,
                                vec![LinkStateReport {
                                    peer_cn: peer_cn.to_string(),
                                    state: LinkState::Up,
                                    attempt: 0,
                                    lost: 0,
                                }],
                                &|| asm.policy_mgr.get_current_snapshot(),
                            );
                        }
                    };
                    // Only the relay has reported: the link is down.
                    report(relay, "zode.zpr").await;
                    assert!(!asm.topo_mgr.link_up(&relay, &zode));
                    let mut actor = asm
                        .actor_mgr
                        .get_actor_by_zpr_addr(&zode)
                        .await
                        .unwrap()
                        .unwrap();
                    crate::test_helpers::stamp_test_session(&mut actor);
                    asm.actor_mgr
                        .update_actor(&actor, &Default::default())
                        .await
                        .unwrap();

                    start_session_core_visas(&asm, &actor).await;
                    let vsapi_visas = || {
                        let asm = asm.clone();
                        async move {
                            let vs = asm.config.get_vs_addr();
                            let mut n = 0;
                            for id in asm.visa_mgr.get_visa_ids_for_actors(&[zode]).await.unwrap() {
                                let visa = asm.visa_mgr.get_visa_by_id(id).await.unwrap().unwrap();
                                let pep = visa.dock_pep.unwrap();
                                if pep.source_addr == vs || pep.dest_addr == vs {
                                    n += 1;
                                }
                            }
                            n
                        }
                    };
                    assert_eq!(
                        vsapi_visas().await,
                        0,
                        "nothing minted while the link is down"
                    );

                    // The joiner reports too: the link comes up, and the retry issues the pair.
                    report(zode, "relay.zpr").await;
                    assert!(asm.topo_mgr.link_up(&relay, &zode));
                    let mut issued = 0;
                    for _ in 0..40 {
                        issued = vsapi_visas().await;
                        if issued == 2 {
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                    assert_eq!(issued, 2, "the VSAPI pair is issued once the link is up");
                })
                .await;
        }

        /// J3: only the node the visa service docks on may ask. A connected node that is
        /// not the relay, asking for its own policy peer (the relay), is refused, and
        /// nothing is minted.
        #[tokio::test]
        async fn a_caller_that_is_not_the_relay_is_invalid_operation() {
            tokio::task::LocalSet::new()
                .run_until(async {
                    let (asm, relay, zode) = join_net().await;
                    assert_eq!(
                        request(&handle_for(&asm, &zode).await, "relay.zpr")
                            .await
                            .unwrap_err(),
                        vsapi::ErrorCode::InvalidOperation
                    );
                    assert!(
                        asm.visa_mgr
                            .get_visa_ids_for_actors(&[relay, zode])
                            .await
                            .unwrap()
                            .is_empty()
                    );
                })
                .await;
        }

        /// J3: the relay check comes before `peerCn` is even decoded. A caller that is not
        /// the relay gets `invalidOperation` whatever its `peerCn` bytes are -- even bytes
        /// that are not valid UTF-8, which the relay itself gets `notFound` for -- so how
        /// its CN parses tells it nothing (operator decision, 2026-11-13).
        #[tokio::test]
        async fn a_caller_that_is_not_the_relay_is_invalid_operation_whatever_its_peer_cn() {
            tokio::task::LocalSet::new()
                .run_until(async {
                    let (asm, relay, zode) = join_net().await;
                    let not_utf8: &[u8] = &[0xff, 0xfe, b'z'];
                    assert_eq!(
                        request_raw(
                            &handle_for(&asm, &zode).await,
                            not_utf8,
                            OBSERVED.parse().unwrap()
                        )
                        .await
                        .unwrap_err(),
                        vsapi::ErrorCode::InvalidOperation,
                        "a non-relay caller is refused before its CN is read"
                    );
                    assert_eq!(
                        request_raw(
                            &handle_for(&asm, &relay).await,
                            not_utf8,
                            OBSERVED.parse().unwrap()
                        )
                        .await
                        .unwrap_err(),
                        vsapi::ErrorCode::NotFound,
                        "the relay's unreadable CN names no peer"
                    );
                })
                .await;
        }

        /// J3: the CN must name a peer in the relay's topology. An unknown CN, a node policy
        /// names that is no peer of the relay, the relay's own CN, and a peer whose link was
        /// reported failed (left out of topology, R13a) are all refused, and nothing is
        /// minted.
        #[tokio::test]
        async fn a_cn_not_in_the_callers_topology_is_not_found() {
            tokio::task::LocalSet::new()
                .run_until(async {
                    let (asm, relay, zode) = join_net_unconnected_joiner().await;
                    let handle = handle_for(&asm, &relay).await;
                    for cn in ["nobody.zpr", "other.zpr", "relay.zpr", ""] {
                        assert_eq!(
                            request(&handle, cn).await.unwrap_err(),
                            vsapi::ErrorCode::NotFound,
                            "CN {cn:?}"
                        );
                    }
                    for attempt in [0, 1] {
                        asm.topo_mgr.record_link_states(
                            &relay,
                            None,
                            vec![LinkStateReport {
                                peer_cn: "zode.zpr".to_string(),
                                state: LinkState::Failed,
                                attempt,
                                lost: 0,
                            }],
                            &|| asm.policy_mgr.get_current_snapshot(),
                        );
                    }
                    assert_eq!(
                        request(&handle, "zode.zpr").await.unwrap_err(),
                        vsapi::ErrorCode::NotFound,
                        "a failed pair is not in the relay's topology"
                    );
                    assert!(
                        asm.visa_mgr
                            .get_visa_ids_for_actors(&[relay, zode])
                            .await
                            .unwrap()
                            .is_empty()
                    );
                })
                .await;
        }

        /// A handle whose session is no longer current gets `authRequired`.
        #[tokio::test]
        async fn a_dead_session_is_auth_required() {
            tokio::task::LocalSet::new()
                .run_until(async {
                    let (asm, relay, zode) = join_net_unconnected_joiner().await;
                    let handle = handle_for(&asm, &relay).await;
                    // The relay re-authenticates: a new session, so the old handle is dead.
                    let mut actor = asm
                        .actor_mgr
                        .get_actor_by_zpr_addr(&relay)
                        .await
                        .unwrap()
                        .unwrap();
                    crate::test_helpers::stamp_test_session(&mut actor);
                    asm.actor_mgr
                        .update_actor(&actor, &Default::default())
                        .await
                        .unwrap();

                    assert_eq!(
                        request(&handle, "zode.zpr").await.unwrap_err(),
                        vsapi::ErrorCode::AuthRequired
                    );
                    assert!(
                        asm.visa_mgr
                            .get_visa_ids_for_actors(&[zode])
                            .await
                            .unwrap()
                            .is_empty()
                    );
                })
                .await;
        }

        /// zl-zipline#327: a cancelled disconnect's actor removal may still be in flight,
        /// and once it commits its post-commit step drops the joiner's observation. So the
        /// request records the new observation only after every actor write in flight has
        /// landed; otherwise that step could erase it.
        #[tokio::test]
        async fn bootstrap_records_the_observation_after_actor_writes_in_flight() {
            tokio::task::LocalSet::new()
                .run_until(async {
                    let (asm, relay, zode) = join_net_unconnected_joiner().await;
                    let handle = handle_for(&asm, &relay).await;
                    let in_flight = asm.actor_mgr.actor_reader().hold_writes().await;
                    let call =
                        tokio::task::spawn_local(async move { request(&handle, "zode.zpr").await });
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                    assert!(
                        !asm.observed_substrate.contains_key(&zode),
                        "no observation is recorded while an actor write is in flight"
                    );
                    drop(in_flight);
                    assert!(call.await.unwrap().is_ok());
                    assert_eq!(
                        asm.observed_substrate.get(&zode).map(|e| *e),
                        Some(OBSERVED.parse().unwrap())
                    );
                })
                .await;
        }

        /// J6: every request is a new join. Two requests mint distinct visas, and the
        /// second revokes the first pair: the relay's new request is the proof that the
        /// link those were for is gone (R5).
        #[tokio::test]
        async fn every_request_mints_new_visas_and_revokes_the_previous_pair() {
            tokio::task::LocalSet::new()
                .run_until(async {
                    let (asm, relay, _zode) = join_net_unconnected_joiner().await;
                    let handle = handle_for(&asm, &relay).await;
                    let first = request(&handle, "zode.zpr").await.unwrap();
                    let second = request(&handle, "zode.zpr").await.unwrap();

                    for id in ids(&first.peer) {
                        assert!(!ids(&second.peer).contains(&id), "new visas every time");
                        assert!(
                            revoked_on(&asm, id, &relay).await,
                            "previous visa {id} revoked"
                        );
                    }
                    for id in ids(&second.peer) {
                        assert!(!revoked_on(&asm, id, &relay).await);
                    }
                })
                .await;
        }

        /// The rejoin rule. A request while the joiner still has a live VS-API session ends
        /// that session (its handle goes dead and its VSS worker is stopped), revokes its
        /// core visas, and marks every other visa installed on it pending, so it is pushed
        /// again after a reconnect. The node actor and its adapters stay, so the joiner may
        /// still `reconnect`. No visa is edited.
        #[tokio::test]
        async fn a_request_for_a_live_peer_ends_its_session_and_keeps_its_actor() {
            tokio::task::LocalSet::new()
                .run_until(async {
                    let (asm, relay, zode) = join_net().await;
                    // The joiner's live session: a session id, an adapter, a registered VSS,
                    // its three core visas, and one other visa (its adapter to its own VSS
                    // port, which crosses no link), all installed on it.
                    let mut actor = asm
                        .actor_mgr
                        .get_actor_by_zpr_addr(&zode)
                        .await
                        .unwrap()
                        .unwrap();
                    crate::test_helpers::stamp_test_session(&mut actor);
                    asm.actor_mgr
                        .update_actor(&actor, &Default::default())
                        .await
                        .unwrap();
                    let session = actor
                        .get_attribute(key::SESSION)
                        .and_then(|a| a.get_single_value().ok())
                        .map(str::to_string);
                    let old_handle = VSHandleImpl::new(asm.clone(), actor.clone());
                    let adapter: IpAddr = "fd5a:5052:3000::70".parse().unwrap();
                    asm.actor_mgr
                        .add_adapter_via_node(
                            &make_adapter_actor_defexp(&adapter.to_string(), "laptop"),
                            &zode,
                            &Default::default(),
                        )
                        .await
                        .unwrap();
                    asm.state_db
                        .atomic_pipeline(&[crate::db::NodeRepo::vss_op(
                            &zode,
                            &SocketAddr::new(zode, VSS_PORT),
                        )
                        .unwrap()])
                        .await
                        .unwrap();
                    let [fwd, rev] =
                        crate::core_visas::issue_vsapi_visas(&asm, &zode, session.as_deref())
                            .await
                            .unwrap();
                    let vss = crate::core_visas::issue_vss_visa(
                        &asm,
                        &zode,
                        VSS_PORT,
                        session.as_deref(),
                    )
                    .await
                    .unwrap();
                    let other = match request_visa_wait_response(
                        &asm,
                        &zode,
                        PacketDesc::new_tcp(
                            &adapter.to_string(),
                            &zode.to_string(),
                            40000,
                            VSS_PORT,
                        )
                        .unwrap(),
                        asm.journal.mark.read(),
                        config::DEFAULT_VISA_REQ_TIMEOUT,
                    )
                    .await
                    .unwrap()
                    {
                        VisaDecision::Allow(visa, _) => visa.issuer_id,
                        VisaDecision::Deny(code) => panic!("other visa denied: {code:?}"),
                    };
                    for id in [fwd, rev, vss, other] {
                        asm.visa_mgr.visa_installed(id, &zode).await.unwrap();
                    }
                    let (vss_tx, mut vss_rx) = tokio::sync::mpsc::channel(8);
                    asm.node_topologies.serve_for_test(&asm, zode, vss_tx);
                    // Both ends have reported their link up.
                    for (node, peer_cn) in [(relay, "zode.zpr"), (zode, "relay.zpr")] {
                        asm.topo_mgr.record_link_states(
                            &node,
                            None,
                            vec![LinkStateReport {
                                peer_cn: peer_cn.to_string(),
                                state: LinkState::Up,
                                attempt: 0,
                                lost: 0,
                            }],
                            &|| asm.policy_mgr.get_current_snapshot(),
                        );
                    }
                    assert!(asm.topo_mgr.link_up(&relay, &zode));

                    let bv = request(&handle_for(&asm, &relay).await, "zode.zpr")
                        .await
                        .expect("a live peer's rejoin is granted");

                    assert!(
                        !old_handle.node_is_live(),
                        "the old session's handle is dead"
                    );
                    assert!(
                        !asm.topo_mgr.link_up(&relay, &zode),
                        "the joiner's link reports are forgotten: down until it reports again"
                    );
                    let stored = asm.actor_mgr.get_actor_by_zpr_addr(&zode).await.unwrap();
                    assert!(stored.is_some_and(|a| a.is_node()), "the node actor stays");
                    assert_eq!(
                        asm.actor_mgr
                            .get_adapters_connected_to_node(&zode)
                            .await
                            .unwrap(),
                        vec![adapter],
                        "its adapters stay"
                    );
                    for id in [fwd, rev, vss] {
                        assert!(revoked_on(&asm, id, &zode).await, "core visa {id} revoked");
                    }
                    assert!(!revoked_on(&asm, other, &zode).await);
                    assert!(
                        asm.visa_mgr
                            .get_pending_visa_ids_for_node(&zode)
                            .await
                            .unwrap()
                            .contains(&other),
                        "the other visa is pending re-push"
                    );
                    let installed = asm
                        .visa_mgr
                        .get_installed_visa_ids_for_node(&zode)
                        .await
                        .unwrap();
                    assert_eq!(
                        {
                            let mut v = installed;
                            v.sort();
                            v
                        },
                        ids(&bv.peer),
                        "only the new bootstrap visas are installed on the joiner"
                    );
                    let stopped = loop {
                        match tokio::time::timeout(Duration::from_secs(2), vss_rx.recv()).await {
                            Ok(Some(VssCmd::Stop())) => break true,
                            Ok(Some(_)) => continue,
                            _ => break false,
                        }
                    };
                    assert!(stopped, "the old session's VSS worker is stopped");
                })
                .await;
        }

        /// A change deadline that passes with the joiner's attributes from a queryable
        /// trusted service unknown revokes its visas unjudged, but a bootstrap pair is
        /// judged by its peering, never revoked unjudged: the peering holds, so the pair
        /// is kept.
        #[tokio::test]
        async fn a_deadline_keeps_a_bootstrap_pair_its_peering_holds() {
            tokio::task::LocalSet::new()
                .run_until(async {
                    let (asm, relay, zode) = join_net().await;
                    let bv = request(&handle_for(&asm, &relay).await, "zode.zpr")
                        .await
                        .expect("the bootstrap visas are granted");
                    crate::test_helpers::register_ts(&asm, &[]);
                    let deadline = std::time::SystemTime::now();
                    asm.freshness.set_deadline(zode, deadline);
                    let stored = asm.actor_mgr.get_actor_by_zpr_addr(&zode).await.unwrap();
                    let session = stored
                        .as_ref()
                        .and_then(|actor| crate::connection_control::actor_session(actor))
                        .map(str::to_string);
                    let outcome = crate::journal::attributes_unknown(
                        &asm,
                        crate::journal::AttributesUnknown {
                            actor: zode,
                            session,
                            deadline,
                        },
                        crate::journal::Requester::Service("test"),
                    )
                    .await
                    .unwrap();
                    assert_eq!(outcome, crate::journal::Outcome::Applied);
                    for id in ids(&bv.peer).into_iter().chain(ids(&bv.relay)) {
                        for node in [&relay, &zode] {
                            assert!(
                                !revoked_on(&asm, id, node).await,
                                "bootstrap visa {id} is kept on {node}: its peering holds"
                            );
                        }
                    }
                })
                .await;
        }

        /// An operation that judges live visas rechecks a bootstrap visa against what
        /// authorised it -- the relay's policy peering with the joiner, and the joiner's
        /// CN -- never against the route (operator decision, 2026-11-13). A live peer's rejoin forgets its link
        /// reports, so the joiner has no route until it reports again: a verdict in that
        /// window must keep the new pair. Once policy drops the peering, or the joiner's
        /// CN, the verdict revokes the pair.
        #[tokio::test]
        async fn a_verdict_keeps_a_bootstrap_pair_while_its_peering_holds() {
            use crate::visa_mgr::VisaRecheck;
            /// The verdict on each live visa among `wanted` under the current
            /// policy, with the actors as held.
            async fn verdicts(asm: &Arc<Assembly>, wanted: &[u64]) -> Vec<(u64, VisaRecheck)> {
                let psnap = asm.policy_mgr.get_current_snapshot();
                let mut verdicts = Vec::new();
                for (id, md) in asm.visa_mgr.list_visa_metadata().await {
                    if wanted.contains(&id) {
                        let verdict = asm.visa_mgr.recheck_visa_allowed(asm, &md, &psnap).await;
                        verdicts.push((id, verdict.unwrap()));
                    }
                }
                assert_eq!(verdicts.len(), wanted.len(), "every visa is live");
                verdicts
            }
            tokio::task::LocalSet::new()
                .run_until(async {
                    let relay: IpAddr = RELAY.parse().unwrap();
                    let zode: IpAddr = ZODE.parse().unwrap();
                    let other: IpAddr = OTHER.parse().unwrap();
                    let cns = [
                        (relay, "relay.zpr"),
                        (zode, "zode.zpr"),
                        (other, "other.zpr"),
                    ];
                    let services = [("vsapi", config::VSAPI_PORT), ("vss", VSS_PORT)];
                    let peering = [make_peering(relay, zode, "link-rz", vec![])];
                    // The two ways policy can withdraw what authorised the pair.
                    let without_peering =
                        policy_with_peerings_cns_and_tcp_services(&[], &cns, &services);
                    let without_joiner_cn = policy_with_peerings_cns_and_tcp_services(
                        &peering,
                        &[cns[0], cns[2]],
                        &services,
                    );
                    for withdrawn in [without_peering, without_joiner_cn] {
                        // The joiner is connected (a node actor), so this is a live peer's
                        // rejoin: its link reports are forgotten and it has no route.
                        let (asm, relay, zode) = join_net().await;
                        let bv = request(&handle_for(&asm, &relay).await, "zode.zpr")
                            .await
                            .expect("a live peer's rejoin is granted");
                        assert!(!asm.topo_mgr.link_up(&relay, &zode));

                        for (id, verdict) in verdicts(&asm, &ids(&bv.peer)).await {
                            assert!(
                                matches!(verdict, VisaRecheck::AllowSameRoute),
                                "bootstrap visa {id} is kept: its peering holds"
                            );
                        }

                        asm.policy_mgr
                            .update_policy_from_container_bytes(withdrawn)
                            .await
                            .unwrap();
                        for (id, verdict) in verdicts(&asm, &ids(&bv.peer)).await {
                            assert!(
                                matches!(verdict, VisaRecheck::Revoke),
                                "bootstrap visa {id} revoked once policy withdrew it"
                            );
                        }
                    }
                })
                .await;
        }

        // --- The relay's observation of the joiner (zl-zipline#264) ---

        /// A granted request records the relay's observation, and it is the joiner's
        /// substrate address when it connects (policy declares none for it).
        #[tokio::test]
        async fn a_granted_request_records_the_observation() {
            tokio::task::LocalSet::new()
                .run_until(async {
                    let (asm, relay, zode) = join_net_unaddressed_joiner().await;
                    asm.actor_mgr.remove_node(&zode).await.unwrap();
                    asm.actor_mgr.remove_actor_by_zpr_addr(&zode).await.unwrap();
                    request(&handle_for(&asm, &relay).await, "zode.zpr")
                        .await
                        .expect("granted");
                    let observed: SocketAddr = OBSERVED.parse().unwrap();
                    assert_eq!(
                        asm.observed_substrate.get(&zode).map(|e| *e),
                        Some(observed)
                    );
                    assert_eq!(
                        crate::connection_control::substrate_addr_for(&asm, &zode)
                            .await
                            .unwrap(),
                        Some(observed)
                    );
                })
                .await;
        }

        /// A rejoin's request brings the joiner's stored claim up to date at once, before
        /// its next `connect` or `open`.
        #[tokio::test]
        async fn a_rejoin_updates_the_stored_claim() {
            tokio::task::LocalSet::new()
                .run_until(async {
                    let (asm, relay, zode) = join_net_unaddressed_joiner().await;
                    let moved: SocketAddr = "198.51.100.7:6000".parse().unwrap();
                    request_raw(&handle_for(&asm, &relay).await, b"zode.zpr", moved)
                        .await
                        .expect("granted");
                    let stored = asm
                        .actor_mgr
                        .get_actor_by_zpr_addr(&zode)
                        .await
                        .unwrap()
                        .unwrap();
                    assert_eq!(
                        stored
                            .get_attribute(key::SUBSTRATE_ADDR)
                            .unwrap()
                            .get_value()[0],
                        moved.to_string()
                    );
                })
                .await;
        }

        /// A rejoin's request ends the joiner's previous VS-API session, and with it the
        /// session's LAN candidate and pair keys (ZBOLT v1.1, zl-zipline#340): a topology built before the
        /// joiner's next session must not pair its new observation with the old candidate.
        /// The change history stays (H5).
        #[tokio::test]
        async fn a_rejoin_forgets_the_previous_lan_candidate_and_pair_keys() {
            tokio::task::LocalSet::new()
                .run_until(async {
                    let (asm, relay, zode) = join_net_unaddressed_joiner().await;
                    let candidate: SocketAddr = "10.1.0.5:5001".parse().unwrap();
                    asm.lan_candidates.start_session(
                        zode,
                        Some(candidate),
                        std::time::Instant::now(),
                    );
                    let key = asm.topo_mgr.zbolt_key(&zode, &relay).unwrap();
                    let moved: SocketAddr = "198.51.100.7:6000".parse().unwrap();
                    request_raw(&handle_for(&asm, &relay).await, b"zode.zpr", moved)
                        .await
                        .expect("granted");
                    assert_eq!(asm.lan_candidates.get(&zode), None);
                    assert_ne!(
                        asm.topo_mgr.zbolt_key(&zode, &relay).unwrap(),
                        key,
                        "the ended session's pair keys are dropped"
                    );
                    let other: SocketAddr = "192.168.7.9:5001".parse().unwrap();
                    assert_eq!(
                        asm.lan_candidates.start_session(
                            zode,
                            Some(other),
                            std::time::Instant::now()
                        ),
                        None,
                        "the change history outlives the ended session"
                    );
                })
                .await;
        }

        /// An IPv4-mapped observation (a dual-stack relay socket) is recorded as plain IPv4,
        /// which an IPv4-only peer can dial.
        #[tokio::test]
        async fn an_ipv4_mapped_observation_is_recorded_as_ipv4() {
            tokio::task::LocalSet::new()
                .run_until(async {
                    let (asm, relay, zode) = join_net_unaddressed_joiner().await;
                    let mapped: SocketAddr = "[::ffff:192.0.2.10]:5000".parse().unwrap();
                    request_raw(&handle_for(&asm, &relay).await, b"zode.zpr", mapped)
                        .await
                        .expect("granted");
                    assert_eq!(
                        asm.observed_substrate.get(&zode).map(|e| *e),
                        Some("192.0.2.10:5000".parse().unwrap())
                    );
                })
                .await;
        }

        /// An observation that names no place to dial is `paramError` (vs.capnp): nothing is
        /// recorded, nothing is minted, and the joiner's session is not ended.
        #[tokio::test]
        async fn an_undialable_observation_is_param_error() {
            tokio::task::LocalSet::new()
                .run_until(async {
                    let (asm, relay, zode) = join_net_unaddressed_joiner().await;
                    let before = asm
                        .actor_mgr
                        .get_actor_by_zpr_addr(&zode)
                        .await
                        .unwrap()
                        .unwrap();
                    for observed in [
                        "0.0.0.0:7000",
                        "[::]:7000",
                        "[::ffff:0.0.0.0]:7000",
                        "192.0.2.10:0",
                    ] {
                        let observed: SocketAddr = observed.parse().unwrap();
                        assert_eq!(
                            request_raw(&handle_for(&asm, &relay).await, b"zode.zpr", observed)
                                .await
                                .unwrap_err(),
                            vsapi::ErrorCode::ParamError,
                            "{observed}"
                        );
                    }
                    assert!(asm.observed_substrate.is_empty());
                    let after = asm
                        .actor_mgr
                        .get_actor_by_zpr_addr(&zode)
                        .await
                        .unwrap()
                        .unwrap();
                    assert_eq!(
                        after.get_attribute(key::SESSION),
                        before.get_attribute(key::SESSION)
                    );
                    assert_eq!(
                        after.get_attribute(key::SUBSTRATE_ADDR),
                        before.get_attribute(key::SUBSTRATE_ADDR)
                    );
                    assert!(
                        asm.visa_mgr
                            .get_visa_ids_for_actors(&[relay, zode])
                            .await
                            .unwrap()
                            .is_empty()
                    );
                })
                .await;
        }

        /// The observation is checked last of the refusals (vs.capnp error order): a caller
        /// that is not the relay gets `invalidOperation`, and the relay naming no peer gets
        /// `notFound`, whatever address they sent.
        #[tokio::test]
        async fn an_undialable_observation_is_checked_after_the_caller_and_the_cn() {
            tokio::task::LocalSet::new()
                .run_until(async {
                    let (asm, relay, zode) = join_net_unaddressed_joiner().await;
                    let undialable: SocketAddr = "0.0.0.0:0".parse().unwrap();
                    assert_eq!(
                        request_raw(&handle_for(&asm, &zode).await, b"relay.zpr", undialable)
                            .await
                            .unwrap_err(),
                        vsapi::ErrorCode::InvalidOperation
                    );
                    assert_eq!(
                        request_raw(&handle_for(&asm, &relay).await, b"other.zpr", undialable)
                            .await
                            .unwrap_err(),
                        vsapi::ErrorCode::NotFound
                    );
                })
                .await;
        }
    }
}

/// zl-zipline#266 (Q2): one bad client must not end or stall the VS-API
/// accept loop. Before the fix the TLS handshake ran inline in the loop and
/// its error was returned with `?`, so one client that failed its handshake
/// (a port scan, a client that aborted mid-handshake) stopped the VS-API for
/// the life of the process, and one client that never finished its handshake
/// blocked `accept` for everyone.
#[cfg(test)]
mod accept_loop_tests {
    use super::*;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// How long a good client gets to finish its TLS handshake.
    const HANDSHAKE_DEADLINE: Duration = Duration::from_secs(5);

    /// Start [launch] on a fresh 127.0.0.1 listener inside the current
    /// LocalSet. Returns the address and the server task.
    async fn start_vsapi() -> (
        SocketAddr,
        tokio::task::JoinHandle<Result<(), ListenerError>>,
    ) {
        let asm = Arc::new(crate::assembly::tests::new_assembly_for_tests(None).await);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::task::spawn_local(launch(asm, listener));
        (addr, server)
    }

    /// Connect to `addr` and complete a TLS handshake, within the deadline.
    async fn tls_handshake(addr: SocketAddr) -> Result<(), String> {
        let attempt = async {
            let sock = tokio::net::TcpStream::connect(addr)
                .await
                .map_err(|e| format!("TCP connect: {e}"))?;
            crate::vss_worker::tls_connect()
                .connect(addr.ip().into(), sock)
                .await
                .map_err(|e| format!("TLS handshake: {e}"))?;
            Ok(())
        };
        tokio::time::timeout(HANDSHAKE_DEADLINE, attempt)
            .await
            .unwrap_or_else(|_| Err(format!("no TLS handshake within {HANDSHAKE_DEADLINE:?}")))
    }

    /// A client that sends garbage instead of a ClientHello fails its
    /// handshake; the next client still completes one, and the server task
    /// is still running.
    #[tokio::test]
    async fn accept_loop_survives_a_failed_tls_handshake() {
        let local = tokio::task::LocalSet::new();
        local
            .run_until(async {
                let (addr, server) = start_vsapi().await;

                let mut bad = tokio::net::TcpStream::connect(addr).await.unwrap();
                bad.write_all(b"GET / HTTP/1.0\r\n\r\nthis is not a TLS ClientHello")
                    .await
                    .unwrap();
                // Wait for the server to give up on this client (EOF or reset).
                let mut buf = [0u8; 256];
                let _ = tokio::time::timeout(HANDSHAKE_DEADLINE, async {
                    while matches!(bad.read(&mut buf).await, Ok(n) if n > 0) {}
                })
                .await;
                drop(bad);

                tls_handshake(addr).await.unwrap_or_else(|e| {
                    panic!("a good client must still be served after a bad handshake: {e}")
                });
                assert!(
                    !server.is_finished(),
                    "the VS-API accept loop must keep running after a bad handshake"
                );
            })
            .await;
    }

    /// A client that connects and never sends a ClientHello does not block
    /// the handshake of the next client.
    #[tokio::test]
    async fn accept_loop_not_blocked_by_a_stalled_handshake() {
        let local = tokio::task::LocalSet::new();
        local
            .run_until(async {
                let (addr, server) = start_vsapi().await;

                let stalled = tokio::net::TcpStream::connect(addr).await.unwrap();
                tls_handshake(addr).await.unwrap_or_else(|e| {
                    panic!("a stalled client must not block the next handshake: {e}")
                });
                assert!(!server.is_finished());
                drop(stalled);
            })
            .await;
    }
}
