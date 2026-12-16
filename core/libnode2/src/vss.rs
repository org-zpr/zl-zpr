//! VSS (Visa Support Service) module implements a Cap'n Proto VSS server.
//! Arriving VSS messages are placed on a channel to be handled by (presumably) the PH.
//!

use rustls::ServerConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::net::{IpAddr, SocketAddr};
use std::rc::Rc;
use std::sync::Arc;
use tokio::sync::{mpsc, oneshot};
use tokio_rustls::TlsAcceptor;
use tokio_util::compat::*;
use tracing::{debug, error, info, trace, warn};
use zpr::vsapi::v1;
use zpr::vsapi_types::{ApiResponseError, ErrorCode, Link, Param, ServiceDescriptor, VisaOp};
use zpr::write_to::WriteTo;

use crate::error::VSApiError;
use crate::logging::targets::VSS_RPC;

// TODO: Move/implement this in the `zpr` crate (common/)
pub struct Ack {
    pub ok: bool,
    pub error: ApiResponseError,
    pub processed: u32,
}

#[derive(Debug)]
pub enum ListProcessingResponse {
    Ack { processed: u32 },                  // All items processed
    Failed { processed: u32, e: ErrorCode }, // Zero or more items processed (but not all), with error
}

pub type SetServicesResponse = Result<(), ApiResponseError>;
pub type ConfigureResponse = Result<(), ApiResponseError>;
pub type SetTopologyResponse = Result<(), ApiResponseError>;

/// The answer to a [VSSMessage::Connect]: the node's VS-API session counter
/// the new handle is stamped with, or why the connect is refused.
pub type ConnectResponse = Result<u64, ApiResponseError>;

/// What the node's handler knows about the handle a call came on: the
/// registration its connect named, and the node's VS-API session counter
/// when that connect was accepted. The node judges every call by it
/// (vs.capnp `VSSConnectRequest`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HandleFence {
    pub registration: u64,
    pub session: u64,
}

/// VSS messages arrive from the visa service, each from one handle: a
/// `connect`, which creates a handle, or a call on a handle. The node's own
/// VS-API worker adds the end of each VS-API session. All go through the
/// one queue, so the handler judges them in the order it reads them.
#[derive(Debug)]
pub enum VSSMessage {
    /// A `connect` naming the registration the visa service's worker serves.
    Connect(u64, oneshot::Sender<ConnectResponse>),
    /// A call on the handle `HandleFence` describes.
    Call(HandleFence, VSSCall),
    /// The VS-API session has ended (sent by the node itself, before it
    /// changes any state on a session transition): every connect and call
    /// queued before it is judged in the old session, every one after it in
    /// the next. The handler answers once it has closed the session, and
    /// the node waits for that answer.
    EndSession(oneshot::Sender<()>),
}

/// The calls on a VSS handle that reach the handler (`ping` is answered
/// by the handle itself and changes nothing on the node).
#[derive(Debug)]
pub enum VSSCall {
    PushVisaOp(Vec<VisaOp>, oneshot::Sender<ListProcessingResponse>),
    RevokeAuth(Vec<IpAddr>, oneshot::Sender<ListProcessingResponse>),
    SetServices(Vec<ServiceDescriptor>, oneshot::Sender<SetServicesResponse>),
    Configure(Vec<Param>, oneshot::Sender<ConfigureResponse>),
    /// The links of a `setTopology`, and its topology version (vs.capnp
    /// `VSSHandle.setTopology`). The answer echoes the version.
    SetTopology(Vec<Link>, u64, oneshot::Sender<SetTopologyResponse>),
    /// The visa service asks the node to re-authenticate the listed actors
    /// (zipline#121, contract K1): the node's own address means "re-prove
    /// yourself to the VS over the existing session"; a docked adapter's
    /// address means "send that adapter an on-demand renewal request". The
    /// ack reports how many addresses the node *started* re-auth for, not
    /// the outcome — outcomes arrive at the VS as `authenticate` /
    /// `reauthorize` calls.
    RequestAuthentication(Vec<IpAddr>, oneshot::Sender<ListProcessingResponse>),
}

/// Launch the VSS on `saddr`. Pings are responded to internally. Other VSS
/// messages are sent over the provided channel.
///
/// Only `allowed_peer`, the visa service's address, may connect: a
/// connection from any other source is closed before the TLS handshake. See
/// [`serve_vss`].
///
/// This needs to run in a LocalSet (uses spawn_local).
pub async fn launch_vss(
    saddr: &SocketAddr,
    allowed_peer: IpAddr,
    from_vs: mpsc::Sender<VSSMessage>,
) -> Result<(), VSApiError> {
    info!(target: VSS_RPC, "VSS starts on {}, accepting only {}", saddr, allowed_peer);

    let acceptor = match tls_acceptor(*saddr) {
        Ok(l) => l,
        Err(e) => return Err(VSApiError::TLSError(format!("TCP Bind failed {}", e))),
    };
    debug!(target: VSS_RPC, "TLS acceptor on {}", saddr);

    let listener = tokio::net::TcpListener::bind(*saddr).await?;
    debug!(target: VSS_RPC, "TCP listener on {}", saddr);

    serve_vss(
        listener,
        acceptor,
        allowed_peer,
        VSS_TLS_HANDSHAKE_TIMEOUT,
        from_vs,
    )
    .await
}

/// How long a VSS connection may take to complete its TLS handshake before
/// it is closed. Without a bound, a connection that never finishes its
/// handshake holds a socket and a task for ever. The visa service needs one
/// round trip plus key exchange; 10 s, as for the visa service's own VS-API
/// listener, leaves a wide margin for a loaded host or a slow link.
const VSS_TLS_HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// Accept VSS connections on `listener` until accepting on the listener
/// itself fails, which is returned as the error.
///
/// A connection whose source address is not `allowed_peer` is logged and
/// closed before the TLS handshake. Each accepted connection then runs its
/// TLS handshake and its Cap'n Proto RPC system in its own local task, so a
/// failed or slow handshake is logged and does not stop the listener. A
/// handshake that does not finish within `handshake_timeout` is closed
/// (production passes [`VSS_TLS_HANDSHAKE_TIMEOUT`]; tests a shorter one).
///
/// This needs to run in a LocalSet (uses spawn_local).
async fn serve_vss(
    listener: tokio::net::TcpListener,
    acceptor: TlsAcceptor,
    allowed_peer: IpAddr,
    handshake_timeout: std::time::Duration,
    from_vs: mpsc::Sender<VSSMessage>,
) -> Result<(), VSApiError> {
    loop {
        let (sock, addr) = listener.accept().await?;
        if addr.ip() != allowed_peer {
            warn!(target: VSS_RPC, "refusing connection from {}: only {} may connect", addr, allowed_peer);
            continue; // `sock` is dropped here, which closes it.
        }
        info!(target: VSS_RPC, "connection from {}", addr);
        if let Err(e) = sock.set_nodelay(true) {
            warn!(target: VSS_RPC, "set_nodelay failed: {}", e);
        }

        let acceptor = acceptor.clone();
        let from_vs = from_vs.clone();
        tokio::task::spawn_local(async move {
            // On timeout the handshake future is dropped, and with it `sock`,
            // which closes the connection.
            let tls = match tokio::time::timeout(handshake_timeout, acceptor.accept(sock)).await {
                Ok(Ok(tls)) => tls,
                Ok(Err(e)) => {
                    warn!(target: VSS_RPC, "TLS handshake with {} failed: {}", addr, e);
                    return;
                }
                Err(_) => {
                    warn!(target: VSS_RPC, "no TLS handshake from {} within {:?}; closed", addr, handshake_timeout);
                    return;
                }
            };
            info!(target: VSS_RPC, "TLS connection from {}", addr);
            serve_vss_connection(tls, addr, from_vs).await;
        });
    }
}

/// Run the VSS Cap'n Proto RPC system on one TLS connection from `remote`
/// until the connection ends. An RPC system error is logged.
async fn serve_vss_connection(
    tls: tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
    remote: SocketAddr,
    from_vs: mpsc::Sender<VSSMessage>,
) {
    let (reader, writer) = tokio::io::split(tls);

    let network = capnp_rpc::twoparty::VatNetwork::new(
        tokio::io::BufReader::new(reader).compat(),
        tokio::io::BufWriter::new(writer).compat_write(),
        capnp_rpc::rpc_twoparty_capnp::Side::Server,
        capnp::message::ReaderOptions::new(),
    );

    let vs_service: v1::visa_support_service::Client =
        capnp_rpc::new_client(VisaSupportServiceImpl {
            msg_tx: from_vs,
            remote,
        });

    let rpc_system = capnp_rpc::RpcSystem::new(Box::new(network), Some(vs_service.client));
    if let Err(e) = rpc_system.await {
        debug!(target: VSS_RPC, "VSS connection from {} ended: {}", remote, e);
    }
}

/// Build the VSS TLS acceptor: a fresh self-signed certificate for `listen`
/// and no client authentication. The visa service does not verify this
/// certificate; [`serve_vss`] decides who may connect by source address.
fn tls_acceptor(listen: SocketAddr) -> Result<TlsAcceptor, Box<dyn std::error::Error>> {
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

struct VisaSupportServiceImpl {
    msg_tx: mpsc::Sender<VSSMessage>,
    remote: SocketAddr,
}

use std::cell::RefCell;

struct VSSHandleImpl {
    msg_tx: mpsc::Sender<VSSMessage>,
    remote: SocketAddr,
    /// The registration and session this handle was connected under; every
    /// call carries it to the handler.
    fence: HandleFence,
    data: RefCell<ClientData>,
}

// Per-connection state that we may need to modify.
struct ClientData {
    last_ping: Option<std::time::Instant>,
}

impl ClientData {
    fn new() -> Self {
        ClientData { last_ping: None }
    }
}

impl VSSHandleImpl {
    /// Queue `call` for the handler, stamped with this handle's fence.
    /// Returns VsApiError::ConnClosed if the message could not be sent.
    async fn send_message(&self, call: VSSCall) -> Result<(), VSApiError> {
        if let Err(e) = self.msg_tx.send(VSSMessage::Call(self.fence, call)).await {
            error!(target: VSS_RPC, "failed to send incoming VSS message to handler: {}", e);
            return Err(VSApiError::ConnClosed);
        }
        Ok(())
    }

    /// This populates the Cap'n Proto ACK results based on the response received for the list operation.
    /// Used for processing responses to pushed visa-ops and auth-revokes.
    async fn handle_list_processing_result(
        &self,
        resp_rx: oneshot::Receiver<ListProcessingResponse>,
        ack_builder: &mut v1::ack::Builder<'_>,
    ) {
        match resp_rx.await {
            Ok(ListProcessingResponse::Ack { processed }) => {
                //let mut res_builder = results.get().init_ack();
                ack_builder.set_ok(true);
                ack_builder.set_processed(processed);
            }
            Ok(ListProcessingResponse::Failed {
                processed,
                e: err_code,
            }) => {
                ack_builder.set_ok(processed > 0);
                ack_builder.set_processed(processed);
                let mut err_builder = ack_builder.reborrow().init_error();
                ApiResponseError::new_code_msg(err_code, "failed to process all elements")
                    .write_to(&mut err_builder);
            }
            Err(e) => {
                warn!(target: VSS_RPC, "failed to receive list processing response from handler: {}", e);
                ack_builder.set_ok(false);
                ack_builder.set_processed(0);
                let mut err_builder = ack_builder.reborrow().init_error();
                ApiResponseError::new_code_msg(
                    ErrorCode::Internal,
                    "failed to receive response from VSS handler",
                )
                .write_to(&mut err_builder);
            }
        }
    }

    /// Populate ACK results with error condition and indicate zero processed.
    fn build_ack_zero_with_error(
        &self,
        ack_builder: &mut v1::ack::Builder<'_>,
        api_error: &ApiResponseError,
    ) {
        ack_builder.set_ok(false);
        ack_builder.set_processed(0);
        let mut err_builder = ack_builder.reborrow().init_error();
        api_error.write_to(&mut err_builder);
    }

    /// Send a message and await a `Result<(), ApiResponseError>` response.
    /// Logs and returns an Internal error if sending or receiving fails.
    async fn dispatch_and_recv_result(
        &self,
        msg: VSSCall,
        resp_rx: oneshot::Receiver<Result<(), ApiResponseError>>,
        op_name: &str,
    ) -> Result<(), ApiResponseError> {
        if let Err(e) = self.send_message(msg).await {
            error!(target: VSS_RPC, "failed to send {op_name} message to handler: {e}");
            return Err(ApiResponseError::new_code_msg(
                ErrorCode::Internal,
                "message processing failed",
            ));
        }
        match resp_rx.await {
            Ok(r) => r,
            Err(e) => {
                error!(target: VSS_RPC, "failed to receive {op_name} response from handler: {e}");
                Err(ApiResponseError::new_code_msg(
                    ErrorCode::Internal,
                    "failed to receive response from VSS handler",
                ))
            }
        }
    }
}

/// Helper to write our channel result into a Capn Proto result.
fn write_api_result(
    result: Result<(), ApiResponseError>,
    mut res_builder: v1::ok_or_error::Builder<'_>,
) {
    match result {
        Ok(()) => res_builder.set_ok(()),
        Err(api_err) => {
            let mut err_builder = res_builder.init_error();
            api_err.write_to(&mut err_builder);
        }
    }
}

impl v1::visa_support_service::Server for VisaSupportServiceImpl {
    /// Open a VSS handle for the worker serving the registration the
    /// request names. The handler decides, in queue order with every call,
    /// whether to accept it (vs.capnp `VSSConnectRequest`); a refused
    /// connect is answered with the handler's error and no handle.
    async fn connect(
        self: Rc<Self>,
        params: v1::visa_support_service::ConnectParams,
        mut results: v1::visa_support_service::ConnectResults,
    ) -> Result<(), capnp::Error> {
        let registration = params.get()?.get_req()?.get_registration();
        debug!(target: VSS_RPC, "connect called by {} under registration {registration}", self.remote);

        let (resp_tx, resp_rx) = oneshot::channel();
        let accepted = match self
            .msg_tx
            .send(VSSMessage::Connect(registration, resp_tx))
            .await
        {
            Ok(()) => resp_rx.await.unwrap_or_else(|e| {
                error!(target: VSS_RPC, "failed to receive connect response from handler: {e}");
                Err(ApiResponseError::new_code_msg(
                    ErrorCode::Internal,
                    "failed to receive response from VSS handler",
                ))
            }),
            Err(e) => {
                error!(target: VSS_RPC, "failed to send connect message to handler: {e}");
                Err(ApiResponseError::new_code_msg(
                    ErrorCode::Internal,
                    "message processing failed",
                ))
            }
        };

        let mut resp_builder = results.get().init_resp();
        match accepted {
            Ok(session) => {
                let vss_handle: v1::v_s_s_handle::Client = capnp_rpc::new_client(VSSHandleImpl {
                    msg_tx: self.msg_tx.clone(),
                    remote: self.remote,
                    fence: HandleFence {
                        registration,
                        session,
                    },
                    data: RefCell::new(ClientData::new()),
                });
                resp_builder.set_ok(vss_handle)?;
            }
            Err(api_err) => {
                let mut err_builder = resp_builder.init_error();
                api_err.write_to(&mut err_builder);
            }
        }
        Ok(())
    }
}

impl v1::v_s_s_handle::Server for VSSHandleImpl {
    async fn push_visa_op(
        self: Rc<Self>,
        params: v1::v_s_s_handle::PushVisaOpParams,
        mut results: v1::v_s_s_handle::PushVisaOpResults,
    ) -> Result<(), capnp::Error> {
        debug!(target: VSS_RPC, "push_visa_op called by {}", self.remote);

        let ops_rdr = params.get()?.get_ops()?;

        let mut ops: Vec<VisaOp> = Vec::new();
        for op_rdr in ops_rdr.iter() {
            match VisaOp::try_from(op_rdr) {
                Ok(vop) => ops.push(vop),
                Err(e) => {
                    warn!(target: VSS_RPC, "received invalid VisaOp from vs: {}", e);
                    let mut ack_builder = results.get().init_ack();
                    self.build_ack_zero_with_error(
                        &mut ack_builder,
                        &ApiResponseError::new_code_msg(
                            ErrorCode::ParamError,
                            "failed to parse a VisaOp",
                        ),
                    );
                    return Ok(()); // Exit early with error
                }
            }
        }

        if ops.is_empty() {
            warn!(target: VSS_RPC, "push_visa_op called with empty ops list from {}", self.remote);
            let mut ack_builder = results.get().init_ack();
            self.build_ack_zero_with_error(
                &mut ack_builder,
                &ApiResponseError::new_code_msg(
                    ErrorCode::InvalidOperation,
                    "empty VisaOp list provided",
                ),
            );
            return Ok(()); // Exit early with error
        }

        let (resp_tx, resp_rx) = oneshot::channel();
        if let Err(e) = self.send_message(VSSCall::PushVisaOp(ops, resp_tx)).await {
            // Probably our handler has gone away.
            // TODO: Shut down this VSS service connection. How?
            error!("failed to send PushVisaOp message to handler: {}", e);
            let mut ack_builder = results.get().init_ack();
            self.build_ack_zero_with_error(
                &mut ack_builder,
                &ApiResponseError::new_code_msg(ErrorCode::Internal, "message processing failed"),
            );
            return Ok(()); // Exit early with error
        }

        let mut ack_builder = results.get().init_ack();
        self.handle_list_processing_result(resp_rx, &mut ack_builder)
            .await;

        Ok(())
    }

    async fn revoke_authentication(
        self: Rc<Self>,
        params: v1::v_s_s_handle::RevokeAuthenticationParams,
        mut results: v1::v_s_s_handle::RevokeAuthenticationResults,
    ) -> Result<(), capnp::Error> {
        debug!(target: VSS_RPC, "revoke_authentication called by {}", self.remote);

        let addrs_rdr = params.get()?.get_addrs()?;

        let mut addrs = Vec::new();
        for addr_rdr in addrs_rdr.iter() {
            match IpAddr::try_from(addr_rdr) {
                Ok(ip) => addrs.push(ip),
                Err(e) => {
                    warn!(target: VSS_RPC, "received invalid IpAddr from vs: {}", e);
                    let mut ack_builder = results.get().init_ack();
                    self.build_ack_zero_with_error(
                        &mut ack_builder,
                        &ApiResponseError::new_code_msg(
                            ErrorCode::ParamError,
                            "failed to parse an IpAddr",
                        ),
                    );
                    return Ok(()); // Exit early with error
                }
            }
        }

        if addrs.is_empty() {
            warn!(target: VSS_RPC, "revoke_authentication called with empty addr list from {}", self.remote);
            let mut ack_builder = results.get().init_ack();
            self.build_ack_zero_with_error(
                &mut ack_builder,
                &ApiResponseError::new_code_msg(
                    ErrorCode::InvalidOperation,
                    "empty IpAddr list provided",
                ),
            );
            return Ok(()); // Exit early with error
        }

        let (resp_tx, resp_rx) = oneshot::channel();
        if let Err(e) = self.send_message(VSSCall::RevokeAuth(addrs, resp_tx)).await {
            // Probably our handler has gone away.
            // TODO: Shut down this VSS service connection. How?
            error!("failed to send RevokeAuth message to handler: {}", e);
            let mut ack_builder = results.get().init_ack();
            self.build_ack_zero_with_error(
                &mut ack_builder,
                &ApiResponseError::new_code_msg(ErrorCode::Internal, "message processing failed"),
            );
            return Ok(()); // Exit early with error
        }

        let mut ack_builder = results.get().init_ack();
        self.handle_list_processing_result(resp_rx, &mut ack_builder)
            .await;

        Ok(())
    }

    /// VSS `requestAuthentication @6` (zipline#121, contract K1): the VS asks
    /// the node to re-authenticate the listed actors. Modeled on
    /// [Self::revoke_authentication]: parse the address list, forward it to
    /// the handler as [VSSCall::RequestAuthentication], and ack with the
    /// count of addresses for which re-auth was *started* — the ack reports
    /// the request, never the outcome.
    async fn request_authentication(
        self: Rc<Self>,
        params: v1::v_s_s_handle::RequestAuthenticationParams,
        mut results: v1::v_s_s_handle::RequestAuthenticationResults,
    ) -> Result<(), capnp::Error> {
        debug!(target: VSS_RPC, "request_authentication called by {}", self.remote);

        let addrs_rdr = params.get()?.get_addrs()?;

        let mut addrs = Vec::new();
        for addr_rdr in addrs_rdr.iter() {
            match IpAddr::try_from(addr_rdr) {
                Ok(ip) => addrs.push(ip),
                Err(e) => {
                    warn!(target: VSS_RPC, "received invalid IpAddr from vs: {}", e);
                    let mut ack_builder = results.get().init_ack();
                    self.build_ack_zero_with_error(
                        &mut ack_builder,
                        &ApiResponseError::new_code_msg(
                            ErrorCode::ParamError,
                            "failed to parse an IpAddr",
                        ),
                    );
                    return Ok(()); // Exit early with error
                }
            }
        }

        if addrs.is_empty() {
            warn!(target: VSS_RPC, "request_authentication called with empty addr list from {}", self.remote);
            let mut ack_builder = results.get().init_ack();
            self.build_ack_zero_with_error(
                &mut ack_builder,
                &ApiResponseError::new_code_msg(
                    ErrorCode::InvalidOperation,
                    "empty IpAddr list provided",
                ),
            );
            return Ok(()); // Exit early with error
        }

        let (resp_tx, resp_rx) = oneshot::channel();
        if let Err(e) = self
            .send_message(VSSCall::RequestAuthentication(addrs, resp_tx))
            .await
        {
            // Probably our handler has gone away.
            // TODO: Shut down this VSS service connection. How?
            error!(
                "failed to send RequestAuthentication message to handler: {}",
                e
            );
            let mut ack_builder = results.get().init_ack();
            self.build_ack_zero_with_error(
                &mut ack_builder,
                &ApiResponseError::new_code_msg(ErrorCode::Internal, "message processing failed"),
            );
            return Ok(()); // Exit early with error
        }

        let mut ack_builder = results.get().init_ack();
        self.handle_list_processing_result(resp_rx, &mut ack_builder)
            .await;

        Ok(())
    }

    async fn set_services(
        self: Rc<Self>,
        params: v1::v_s_s_handle::SetServicesParams,
        mut results: v1::v_s_s_handle::SetServicesResults,
    ) -> Result<(), capnp::Error> {
        debug!(target: VSS_RPC, "set_services called by {}", self.remote);

        let params_rdr = params.get()?;
        let services_rdr = params_rdr.get_svcs()?;

        let mut services = Vec::new();
        for svc_rdr in services_rdr.iter() {
            match ServiceDescriptor::try_from(svc_rdr) {
                Ok(svc) => services.push(svc),
                Err(e) => {
                    warn!(target: VSS_RPC, "received invalid ServiceDescriptor from vs: {}", e);
                    let res_builder = results.get().init_res();
                    let mut err_builder = res_builder.init_error();
                    ApiResponseError::new_code_msg(
                        ErrorCode::ParamError,
                        "failed to parse a ServiceDescriptor",
                    )
                    .write_to(&mut err_builder);
                    return Ok(()); // Exit early with error
                }
            }
        }

        let (resp_tx, resp_rx) = oneshot::channel();
        let result = self
            .dispatch_and_recv_result(
                VSSCall::SetServices(services, resp_tx),
                resp_rx,
                "SetServices",
            )
            .await;
        write_api_result(result, results.get().init_res());
        Ok(())
    }

    async fn configure(
        self: Rc<Self>,
        params: v1::v_s_s_handle::ConfigureParams,
        mut results: v1::v_s_s_handle::ConfigureResults,
    ) -> Result<(), capnp::Error> {
        debug!(target: VSS_RPC, "configure called by {}", self.remote);

        let params_rdr = params.get()?;
        let pargs_rdr = params_rdr.get_params()?;

        let mut cfg_params = Vec::new();
        for parg_rdr in pargs_rdr.iter() {
            match Param::try_from(parg_rdr) {
                Ok(p) => cfg_params.push(p),
                Err(e) => {
                    warn!(target: VSS_RPC, "received invalid Param from vs: {}", e);
                    let res_builder = results.get().init_res();
                    let mut err_builder = res_builder.init_error();
                    ApiResponseError::new_code_msg(
                        ErrorCode::ParamError,
                        "failed to parse a configuration parameter",
                    )
                    .write_to(&mut err_builder);
                    return Ok(()); // Exit early with error
                }
            }
        }

        let (resp_tx, resp_rx) = oneshot::channel();
        let result = self
            .dispatch_and_recv_result(
                VSSCall::Configure(cfg_params, resp_tx),
                resp_rx,
                "Configure",
            )
            .await;
        write_api_result(result, results.get().init_res());
        Ok(())
    }

    async fn ping(
        self: Rc<Self>,
        _params: v1::v_s_s_handle::PingParams,
        mut results: v1::v_s_s_handle::PingResults,
    ) -> Result<(), capnp::Error> {
        trace!(target: VSS_RPC, "ping called by {}", self.remote);
        let mut res_builder = results.get().init_res();
        res_builder.set_ok(());
        self.data.borrow_mut().last_ping = Some(std::time::Instant::now());
        Ok(())
    }

    async fn set_topology(
        self: Rc<Self>,
        params: v1::v_s_s_handle::SetTopologyParams,
        mut results: v1::v_s_s_handle::SetTopologyResults,
    ) -> Result<(), capnp::Error> {
        debug!(target: VSS_RPC, "set_topology called by {}", self.remote);

        let params_rdr = params.get()?;
        let links = decode_topology_links(params_rdr.get_links()?);
        let version = params_rdr.get_version();

        let (resp_tx, resp_rx) = oneshot::channel();
        let result = self
            .dispatch_and_recv_result(
                VSSCall::SetTopology(links, version, resp_tx),
                resp_rx,
                "SetTopology",
            )
            .await;
        // The answer names the version it acknowledges, so the visa service
        // records exactly what this node now holds.
        results.get().set_version(version);
        write_api_result(result, results.get().init_res());
        Ok(())
    }
}

/// Decode the links of a `setTopology` call (zl-zipline#250). A link that
/// fails to decode, for example one without a `zprAddr` or with an empty
/// `peerCn`, is rejected and logged with its `linkId` if readable, and the
/// rest are kept. The call still answers `ok`: the rejection is this node's
/// own decision, and the visa service keeps its view.
fn decode_topology_links(links_rdr: capnp::struct_list::Reader<'_, v1::link::Owned>) -> Vec<Link> {
    let mut links = Vec::with_capacity(links_rdr.len() as usize);
    for link_rdr in links_rdr.iter() {
        match Link::try_from(link_rdr) {
            Ok(link) => links.push(link),
            Err(e) => {
                let link_id = link_rdr
                    .get_link_id()
                    .ok()
                    .and_then(|t| t.to_string().ok())
                    .unwrap_or_else(|| "<unreadable>".to_string());
                warn!(target: VSS_RPC, "rejecting topology link {link_id:?} from the visa service: {e}");
            }
        }
    }
    links
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Write one wire `Link` to `peer_cn` into `b`; `zpr_addr` and
    /// `peer_cn` are left unset or empty when `None`/empty.
    fn write_link(
        mut b: v1::link::Builder<'_>,
        link_id: &str,
        zpr_addr: Option<IpAddr>,
        peer_cn: &str,
    ) {
        b.set_link_id(link_id);
        {
            let mut peer = b.reborrow().init_peer();
            peer.set_port(5000);
            let ip: IpAddr = "10.2.0.9".parse().unwrap();
            ip.write_to(&mut peer.init_addr());
        }
        b.set_role(v1::LinkRole::Active);
        if let Some(addr) = zpr_addr {
            addr.write_to(&mut b.reborrow().init_zpr_addr());
        }
        b.set_peer_cn(peer_cn);
    }

    /// Decode a `setTopology` link list built from (link id, zprAddr, peerCn).
    fn decode(links: &[(&str, Option<&str>, &str)]) -> Vec<Link> {
        let mut msg = capnp::message::Builder::new_default();
        let params = msg.init_root::<v1::v_s_s_handle::set_topology_params::Builder>();
        let mut list = params.init_links(links.len() as u32);
        for (i, (id, addr, cn)) in links.iter().enumerate() {
            write_link(
                list.reborrow().get(i as u32),
                id,
                addr.map(|a| a.parse().unwrap()),
                cn,
            );
        }
        let reader = msg
            .get_root_as_reader::<v1::v_s_s_handle::set_topology_params::Reader>()
            .unwrap();
        decode_topology_links(reader.get_links().unwrap())
    }

    /// zl-zipline#250: a link without a `zprAddr` is rejected and logged,
    /// and the rest of the topology is applied.
    #[test]
    fn set_topology_skips_a_link_without_zpr_addr() {
        let links = decode(&[
            ("l1", Some("fd5a::1"), "a"),
            ("l2", None, "b"),
            ("l3", Some("fd5a::3"), "c"),
        ]);
        let ids: Vec<&str> = links.iter().map(|l| l.link_id.as_str()).collect();
        assert_eq!(ids, vec!["l1", "l3"]);
    }

    /// zl-zipline#250: the same for a link with an empty `peerCn`.
    #[test]
    fn set_topology_skips_a_link_with_empty_peer_cn() {
        let links = decode(&[
            ("l1", Some("fd5a::1"), "a"),
            ("l2", Some("fd5a::2"), ""),
            ("l3", Some("fd5a::3"), "c"),
        ]);
        let ids: Vec<&str> = links.iter().map(|l| l.link_id.as_str()).collect();
        assert_eq!(ids, vec!["l1", "l3"]);
    }

    /// zl-zipline#250: when every link is bad, an empty topology is applied
    /// (which then closes every topology link, rule 12).
    #[test]
    fn set_topology_with_only_bad_links_is_empty() {
        assert!(decode(&[("l1", None, "a"), ("l2", Some("fd5a::2"), "")]).is_empty());
    }

    /// The address every VSS test client connects from.
    const CLIENT_ADDR: IpAddr = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);

    /// A loopback address no test client uses, as an `allowed_peer` that
    /// refuses every test client.
    const OTHER_ADDR: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 2));

    /// How long a test waits for a handshake before failing.
    const TEST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

    /// A short VSS handshake deadline, well inside [`TEST_TIMEOUT`], for the
    /// deadline test.
    const SHORT_HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(200);

    /// A VSS handshake deadline well beyond [`TEST_TIMEOUT`], so that a
    /// close the test sees cannot come from the deadline.
    const LONG_HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

    /// Start `serve_vss` on a fresh `127.0.0.1:0` listener that accepts only
    /// `allowed_peer`, with the TLS handshake deadline `handshake_timeout`.
    /// Returns the listener's address and the receiving end
    /// of the channel the VSS writes messages to. Call inside a `LocalSet`.
    async fn start_vss(
        allowed_peer: IpAddr,
        handshake_timeout: std::time::Duration,
    ) -> (SocketAddr, mpsc::Receiver<VSSMessage>) {
        let listener = tokio::net::TcpListener::bind((CLIENT_ADDR, 0))
            .await
            .expect("bind test listener");
        let saddr = listener.local_addr().expect("listener address");
        let acceptor = tls_acceptor(saddr).expect("TLS acceptor");
        let (tx, rx) = mpsc::channel(8);
        tokio::task::spawn_local(serve_vss(
            listener,
            acceptor,
            allowed_peer,
            handshake_timeout,
            tx,
        ));
        (saddr, rx)
    }

    /// Connect to the VSS at `saddr` and run the TLS handshake the way the
    /// visa service does (no server certificate check). Returns the
    /// handshake result.
    async fn tls_handshake(saddr: SocketAddr) -> std::io::Result<()> {
        let sock = tokio::net::TcpStream::connect(saddr).await?;
        let connector = crate::vsconn::tls_connect();
        tokio::time::timeout(TEST_TIMEOUT, connector.connect(saddr.ip().into(), sock))
            .await
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "TLS handshake"))?
            .map(|_| ())
    }

    /// Read from `sock` until the VSS closes it. Fails the test if the
    /// VSS sends anything or keeps the connection open for `wait`.
    async fn assert_closed_by_vss(mut sock: tokio::net::TcpStream, wait: std::time::Duration) {
        use tokio::io::AsyncReadExt;
        let mut buf = [0u8; 64];
        match tokio::time::timeout(wait, sock.read(&mut buf)).await {
            Ok(Ok(0)) => {}
            Ok(Ok(n)) => panic!("the VSS sent {n} bytes instead of closing"),
            Ok(Err(e)) => assert_eq!(e.kind(), std::io::ErrorKind::ConnectionReset),
            Err(_) => panic!("the VSS kept the connection open for {wait:?}"),
        }
    }

    /// A connection from a source other than `allowed_peer` is closed
    /// before the TLS handshake, and nothing reaches the node.
    #[tokio::test]
    async fn vss_refuses_a_connection_from_another_source() {
        tokio::task::LocalSet::new()
            .run_until(async {
                let (saddr, mut rx) = start_vss(OTHER_ADDR, LONG_HANDSHAKE_TIMEOUT).await;
                let sock = tokio::net::TcpStream::connect(saddr)
                    .await
                    .expect("TCP connect");
                assert_closed_by_vss(sock, TEST_TIMEOUT).await;
                assert!(matches!(
                    rx.try_recv(),
                    Err(mpsc::error::TryRecvError::Empty)
                ));
            })
            .await;
    }

    /// A connection from `allowed_peer` that never starts its TLS handshake
    /// is closed once the handshake deadline passes.
    #[tokio::test]
    async fn vss_closes_a_connection_with_no_handshake_in_time() {
        tokio::task::LocalSet::new()
            .run_until(async {
                let (saddr, _rx) = start_vss(CLIENT_ADDR, SHORT_HANDSHAKE_TIMEOUT).await;
                let sock = tokio::net::TcpStream::connect(saddr)
                    .await
                    .expect("TCP connect");
                assert_closed_by_vss(sock, TEST_TIMEOUT).await;
            })
            .await;
    }

    /// A connection from `allowed_peer` completes the TLS handshake.
    #[tokio::test]
    async fn vss_accepts_a_connection_from_the_allowed_peer() {
        tokio::task::LocalSet::new()
            .run_until(async {
                let (saddr, _rx) = start_vss(CLIENT_ADDR, LONG_HANDSHAKE_TIMEOUT).await;
                tls_handshake(saddr).await.expect("TLS handshake");
            })
            .await;
    }

    /// A connection that closes without a TLS handshake does not stop the
    /// listener: the next connection still completes its handshake.
    #[tokio::test]
    async fn vss_keeps_listening_after_a_failed_handshake() {
        tokio::task::LocalSet::new()
            .run_until(async {
                let (saddr, _rx) = start_vss(CLIENT_ADDR, LONG_HANDSHAKE_TIMEOUT).await;
                let plain = tokio::net::TcpStream::connect(saddr)
                    .await
                    .expect("plain TCP connect");
                drop(plain);
                tls_handshake(saddr)
                    .await
                    .expect("TLS handshake after a failed one");
            })
            .await;
    }
}
