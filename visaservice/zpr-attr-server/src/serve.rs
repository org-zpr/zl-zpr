//! TLS serving of the `zpr-attr/1` router.
//!
//! In the library (not the binary) so the visa service's V1 integration
//! test can run the REAL server — router, hyper, rustls and all — on an
//! in-process loopback listener, exactly what the binary serves.

use std::sync::Arc;
use std::time::Duration;

use hyper::Request;
use hyper::body::Incoming;
use hyper_util::rt::{TokioIo, TokioTimer};
use rustls::pki_types::PrivateKeyDer;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tower_service::Service;
use tracing::{error, info, warn};

use crate::router::{AppState, app};

/// Build a TLS acceptor from PEM bytes: a certificate chain and a private
/// key — the same rustls construction the visa service's admin listener
/// uses.
pub fn tls_acceptor_from_pem(cert_pem: &[u8], key_pem: &[u8]) -> Result<TlsAcceptor, String> {
    let certs: Vec<_> = rustls_pemfile::certs(&mut &cert_pem[..])
        .collect::<Result<_, _>>()
        .map_err(|error| format!("failed to parse cert PEM: {error}"))?;
    let key: PrivateKeyDer = rustls_pemfile::private_key(&mut &key_pem[..])
        .map_err(|error| format!("failed to parse key PEM: {error}"))?
        .ok_or("no private key found in key PEM")?;
    let cfg = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|error| format!("failed to build TLS config: {error}"))?;
    Ok(TlsAcceptor::from(Arc::new(cfg)))
}

/// How long an accepted connection may take to finish its TLS handshake
/// before the server drops it (zl-zipline#267).
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// How long the server waits for a request's headers: the first request
/// after the handshake, and every later one on a kept-alive connection. A
/// connection that sends no complete header block within this time is
/// closed (zl-zipline#267). 30 s is hyper's default, set explicitly so the
/// code says what bounds a connection.
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(30);

/// Serve the `zpr-attr/1` router over TLS on an already-bound listener
/// until the task is dropped: accept, handshake, hand the connection to
/// hyper. Each failure is logged and the loop continues — a bad client
/// must not stop the server.
///
/// Each connection is bounded in time: [TLS_HANDSHAKE_TIMEOUT] for the
/// handshake, then [HEADER_READ_TIMEOUT] for each request's headers. There
/// is no cap on the number of connections. The visa service's listeners
/// have the same deadlines plus a cap, in `vs`'s `listeners` module; this
/// crate does not share that code because it is a test tool, and neither
/// may depend on the other's production code.
pub async fn serve_with_listener(listener: TcpListener, acceptor: TlsAcceptor, state: AppState) {
    serve_within(
        listener,
        acceptor,
        state,
        TLS_HANDSHAKE_TIMEOUT,
        HEADER_READ_TIMEOUT,
    )
    .await
}

/// [serve_with_listener] with the two deadlines passed in, so that tests
/// can use short ones.
async fn serve_within(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    state: AppState,
    handshake_timeout: Duration,
    header_read_timeout: Duration,
) {
    let router = app(state);
    if let Ok(addr) = listener.local_addr() {
        info!("zpr-attr/1 reference server listening on {addr} (TLS)");
    }
    loop {
        let (cnx, addr) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(error) => {
                error!("accept failed: {error}");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let acceptor = acceptor.clone();
        let router = router.clone();
        tokio::spawn(async move {
            // On timeout the handshake future is dropped, and with it the
            // socket, which closes the connection.
            let stream = match tokio::time::timeout(handshake_timeout, acceptor.accept(cnx)).await {
                Ok(Ok(stream)) => stream,
                Ok(Err(error)) => {
                    warn!("TLS handshake from {addr} failed: {error}");
                    return;
                }
                Err(_) => {
                    warn!("no TLS handshake from {addr} within {handshake_timeout:?}; dropped");
                    return;
                }
            };
            let stream = TokioIo::new(stream);
            let service = hyper::service::service_fn(move |req: Request<Incoming>| {
                // Clone per request: Router::call needs &mut self.
                router.clone().call(req)
            });
            // HTTP/1 only. `auto::Builder` first reads a few bytes to tell
            // HTTP/1 from HTTP/2, and that read has no timeout, so a client
            // that finishes the handshake and sends nothing would hold the
            // connection for ever. Nothing speaks HTTP/2 to this server: the
            // TLS config advertises no ALPN `h2`.
            if let Err(error) = hyper::server::conn::http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(header_read_timeout)
                .serve_connection(stream, service)
                .await
            {
                warn!("error serving connection from {addr}: {error}");
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::AttrData;
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpStream;

    /// The handshake deadline the tests give the server.
    const HANDSHAKE: Duration = Duration::from_millis(300);
    /// The header-read deadline the tests give the server.
    const HEADER_READ: Duration = Duration::from_millis(300);
    /// Upper bound on any wait in a test: a server that never closes the
    /// connection fails the test instead of hanging it.
    const OUTER: Duration = Duration::from_secs(5);

    /// Start the server on 127.0.0.1:0 with the short test deadlines and a
    /// fresh self-signed certificate. Returns the address and a TLS
    /// connector that trusts that certificate.
    async fn start_server() -> (std::net::SocketAddr, tokio_rustls::TlsConnector) {
        let ck = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_string()]).unwrap();
        let acceptor = tls_acceptor_from_pem(
            ck.cert.pem().as_bytes(),
            ck.signing_key.serialize_pem().as_bytes(),
        )
        .unwrap();
        let state = AppState {
            data: Arc::new(AttrData::from_json_str("{}").unwrap()),
            token: "token".to_string(),
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(serve_within(
            listener,
            acceptor,
            state,
            HANDSHAKE,
            HEADER_READ,
        ));

        let mut roots = rustls::RootCertStore::empty();
        roots.add(ck.cert.der().clone()).unwrap();
        let cfg = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        (addr, tokio_rustls::TlsConnector::from(Arc::new(cfg)))
    }

    /// Wait until the server closes `stream`: the read returns EOF or an
    /// error (a reset, or a TLS stream cut without close_notify). Panics if
    /// the server keeps the connection open past [OUTER], or sends data.
    async fn assert_closed_by_server<S: tokio::io::AsyncRead + Unpin>(mut stream: S) {
        let mut buf = [0u8; 64];
        let read = tokio::time::timeout(OUTER, stream.read(&mut buf))
            .await
            .expect("the server must close a silent connection, not keep it open");
        assert!(
            matches!(read, Ok(0) | Err(_)),
            "expected EOF or an error on the closed connection, got {read:?}"
        );
    }

    /// zl-zipline#267: a client that connects and never starts the TLS
    /// handshake is dropped at the handshake deadline.
    #[tokio::test]
    async fn silent_client_is_dropped_at_the_handshake_deadline() {
        let (addr, _) = start_server().await;
        // Started before the connect, so it is no later than the server's timer.
        let started = std::time::Instant::now();
        let silent = TcpStream::connect(addr).await.unwrap();
        assert_closed_by_server(silent).await;
        assert!(started.elapsed() >= HANDSHAKE, "closed before the deadline");
    }

    /// zl-zipline#267: a client that completes the TLS handshake and then
    /// sends no request is dropped at the header-read deadline.
    #[tokio::test]
    async fn client_silent_after_tls_is_dropped_at_the_header_read_deadline() {
        let (addr, connector) = start_server().await;
        // Started before the connect, so it is no later than the server's timer.
        let started = std::time::Instant::now();
        let tcp = TcpStream::connect(addr).await.unwrap();
        let tls = connector
            .connect("127.0.0.1".try_into().unwrap(), tcp)
            .await
            .expect("the TLS handshake must succeed");
        assert_closed_by_server(tls).await;
        assert!(
            started.elapsed() >= HEADER_READ,
            "closed before the deadline"
        );
    }
}
