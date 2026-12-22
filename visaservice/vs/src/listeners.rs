//! The visa service's TCP listeners -- VS-API and admin -- and the rules for
//! their lifetime (zl-zipline#266).
//!
//! Both listeners bind the service's own ZPR address, `vs_addr`. The service
//! binds them right after it loads its configuration, before it touches
//! ValKey or takes the instance lock, so a `vs_addr` that is not on a local
//! interface stops the process at once with a clear message instead of
//! leaving a visa service that runs with no VS-API. The bound sockets do not
//! listen until the service has hydrated its state and self-authorization
//! has succeeded (zl-zipline#285), so a client gets "connection refused"
//! during startup, and a listening port means the service is ready.
//!
//! Both listeners also share their accept loop ([accept_loop]) and their
//! bounded TLS handshake ([accept_tls_within]) (zl-zipline#267).
//!
//! [supervise] watches the listeners beside the visa service's other
//! critical tasks, the journal's applier and the housekeeper: if one ends,
//! the service stops.
//!
//! Log lines from this module use the `main` target: a `tracing` target must
//! be a constant, and these lines serve both listeners, so they name the
//! listener in the message instead.

use std::any::Any;
use std::fmt;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::time::Duration;
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::task::{AbortHandle, JoinHandle, JoinSet};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;
use tracing::{error, warn};

use crate::logging::targets::MAIN;

/// Backlog for a listening socket; the value `TcpListener::bind` uses.
const LISTEN_BACKLOG: u32 = 1024;

/// Which of the visa service's two listeners a message or error is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListenerRole {
    /// The capnp VS-API that nodes use (`vsapi_port`).
    VsApi,
    /// The HTTPS admin API (`admin_port`).
    Admin,
}

impl fmt::Display for ListenerRole {
    /// The name used in log lines and error messages.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ListenerRole::VsApi => write!(f, "VS-API"),
            ListenerRole::Admin => write!(f, "admin"),
        }
    }
}

/// The step at which a listener failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListenerStage {
    /// Creating the socket or binding it to its address (startup).
    Bind,
    /// Turning the bound socket into a listening socket (end of startup).
    Listen,
    /// Serving: the accept loop ended (runtime).
    Serve,
}

/// A listener failure: which listener, on which address, at which step, and
/// the OS error.
#[derive(Debug)]
pub struct ListenerError {
    pub role: ListenerRole,
    pub addr: SocketAddr,
    pub stage: ListenerStage,
    pub source: io::Error,
}

impl ListenerError {
    /// A listener that was serving on `addr` stopped because of `source`.
    pub fn stopped(role: ListenerRole, addr: SocketAddr, source: io::Error) -> ListenerError {
        ListenerError {
            role,
            addr,
            stage: ListenerStage::Serve,
            source,
        }
    }
}

impl fmt::Display for ListenerError {
    /// One line for the operator. A bind error adds the likely remedy for
    /// the two common causes: an address that is not local, and a port that
    /// another process already holds.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (role, addr, source) = (self.role, self.addr, &self.source);
        match self.stage {
            ListenerStage::Bind => {
                write!(f, "cannot bind {role} listener on {addr}: {source}")?;
                match source.kind() {
                    io::ErrorKind::AddrNotAvailable => {
                        write!(f, "; vs_addr must be an address on a local interface")
                    }
                    io::ErrorKind::AddrInUse => {
                        write!(f, "; another process already listens on this port")
                    }
                    _ => Ok(()),
                }
            }
            ListenerStage::Listen => {
                write!(f, "cannot listen on {role} socket {addr}: {source}")
            }
            ListenerStage::Serve => write!(f, "{role} listener on {addr} stopped: {source}"),
        }
    }
}

impl std::error::Error for ListenerError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.source)
    }
}

/// Create a TCP socket for `addr`, set `SO_REUSEADDR` (as `TcpListener::bind`
/// does) and bind it, but do not listen yet. A bound socket that does not
/// listen answers a connection attempt with a reset, so a client sees
/// "connection refused" until [start_listening] runs.
pub fn bind_reserved(role: ListenerRole, addr: SocketAddr) -> Result<TcpSocket, ListenerError> {
    let fail = |source: io::Error| ListenerError {
        role,
        addr,
        stage: ListenerStage::Bind,
        source,
    };
    let sock = match addr {
        SocketAddr::V4(_) => TcpSocket::new_v4(),
        SocketAddr::V6(_) => TcpSocket::new_v6(),
    }
    .map_err(fail)?;
    // Same as `TcpListener::bind`: a restarted service can re-bind its port
    // while connections of the previous process are still in TIME_WAIT. It
    // does not let two processes listen on the same port.
    sock.set_reuseaddr(true).map_err(fail)?;
    sock.bind(addr).map_err(fail)?;
    Ok(sock)
}

/// Turn a socket from [bind_reserved] into a listening socket.
pub fn start_listening(role: ListenerRole, sock: TcpSocket) -> Result<TcpListener, ListenerError> {
    // Read the address first, for the error message: `listen` consumes the
    // socket. A bound socket always has one; the fallback is never expected.
    let addr = sock.local_addr().unwrap_or_else(|_| unknown_addr());
    sock.listen(LISTEN_BACKLOG).map_err(|source| ListenerError {
        role,
        addr,
        stage: ListenerStage::Listen,
        source,
    })
}

/// Placeholder address for an error on a listener whose address is unknown.
pub(crate) fn unknown_addr() -> SocketAddr {
    SocketAddr::new(std::net::Ipv6Addr::UNSPECIFIED.into(), 0)
}

/// Pause before the next `accept` after a resource shortage.
const ACCEPT_RETRY_PAUSE: Duration = Duration::from_millis(100);

/// What an accept loop does with an error from `accept`.
#[derive(Debug, PartialEq, Eq)]
enum AcceptErrorAction {
    /// The error belongs to one pending connection: go on at once.
    Skip,
    /// A passing resource shortage (file descriptors, memory): pause, retry.
    PauseAndRetry,
    /// Anything else: the listener is broken; end the loop.
    Stop,
}

/// Sort an `accept` error. On Linux, `accept(2)` reports network errors that
/// are pending on the new connection as its own error, and the man page says
/// to treat them like EAGAIN and retry: ENETDOWN, EPROTO, ENOPROTOOPT,
/// EHOSTDOWN, ENONET, EHOSTUNREACH, EOPNOTSUPP and ENETUNREACH. Those, and a
/// connection aborted or reset before it was accepted, are
/// [AcceptErrorAction::Skip]. EMFILE and ENFILE (too many open files, per
/// process or system wide), ENOBUFS (no socket buffer memory), ENOSPC (no
/// epoll watch left for the new socket, see [is_resource_shortage_errno]) and
/// ENOMEM are [AcceptErrorAction::PauseAndRetry]: they clear when
/// connections close, and a busy loop would not help. The errno values come from `libc`,
/// which has the right ones for each platform (zl-zipline#266, review 2).
fn accept_error_action(e: &io::Error) -> AcceptErrorAction {
    use std::io::ErrorKind;
    if let Some(errno) = e.raw_os_error() {
        if is_resource_shortage_errno(errno) {
            return AcceptErrorAction::PauseAndRetry;
        }
        if is_pending_connection_errno(errno) {
            return AcceptErrorAction::Skip;
        }
    }
    if e.kind() == ErrorKind::OutOfMemory {
        return AcceptErrorAction::PauseAndRetry;
    }
    match e.kind() {
        ErrorKind::ConnectionAborted
        | ErrorKind::ConnectionReset
        | ErrorKind::NetworkDown
        | ErrorKind::NetworkUnreachable
        | ErrorKind::HostUnreachable => AcceptErrorAction::Skip,
        _ => AcceptErrorAction::Stop,
    }
}

/// True for an `accept` errno that is a passing shortage of descriptors or
/// buffer memory: EMFILE, ENFILE, ENOBUFS. Also ENOSPC: tokio registers each
/// accepted socket with its reactor inside `accept`, and on Linux
/// `epoll_ctl` fails with ENOSPC once the user's epoll watch limit
/// (`max_user_watches`) is reached; the listener itself is fine.
#[cfg(unix)]
fn is_resource_shortage_errno(errno: i32) -> bool {
    matches!(
        errno,
        libc::EMFILE | libc::ENFILE | libc::ENOBUFS | libc::ENOSPC
    )
}

/// No errno mapping off Unix; `ErrorKind` still covers ENOMEM.
#[cfg(not(unix))]
fn is_resource_shortage_errno(_errno: i32) -> bool {
    false
}

/// True for an `accept` errno that Linux `accept(2)` documents as a network
/// error already pending on the new connection, to be treated like EAGAIN.
/// Other platforms do not pass these through `accept`, so this is Linux
/// only; the `ErrorKind` arms in [accept_error_action] cover the portable
/// subset (ENETDOWN, ENETUNREACH, EHOSTUNREACH).
#[cfg(target_os = "linux")]
fn is_pending_connection_errno(errno: i32) -> bool {
    matches!(
        errno,
        libc::ENETDOWN
            | libc::EPROTO
            | libc::ENOPROTOOPT
            | libc::EHOSTDOWN
            | libc::ENONET
            | libc::EHOSTUNREACH
            | libc::EOPNOTSUPP
            | libc::ENETUNREACH
    )
}

/// Off Linux, `accept` reports no pending-connection errnos.
#[cfg(not(target_os = "linux"))]
fn is_pending_connection_errno(_errno: i32) -> bool {
    false
}

/// Accept connections on `listener` and hand each one to `on_accept`, which
/// starts the task that serves it (zl-zipline#267). `on_accept` must not
/// block: the next `accept` waits for it.
///
/// An `accept` error is sorted by [accept_error_action]: one that belongs to
/// a single pending connection is skipped, a passing resource shortage is
/// retried after [ACCEPT_RETRY_PAUSE], and anything else means the listener
/// is broken, so the loop ends with a [ListenerError] at stage
/// [ListenerStage::Serve]. It never ends otherwise.
pub async fn accept_loop(
    listener: TcpListener,
    role: ListenerRole,
    mut on_accept: impl FnMut(TcpStream, SocketAddr),
) -> Result<(), ListenerError> {
    let listen = listener.local_addr().unwrap_or_else(|_| unknown_addr());
    loop {
        match listener.accept().await {
            Ok((sock, addr)) => on_accept(sock, addr),
            Err(e) => match accept_error_action(&e) {
                AcceptErrorAction::Skip => {
                    warn!(target: MAIN, "{role} accept failed for one connection: {e}");
                }
                AcceptErrorAction::PauseAndRetry => {
                    warn!(
                        target: MAIN,
                        "{role} accept failed, retrying in {ACCEPT_RETRY_PAUSE:?}: {e}"
                    );
                    tokio::time::sleep(ACCEPT_RETRY_PAUSE).await;
                }
                AcceptErrorAction::Stop => return Err(ListenerError::stopped(role, listen, e)),
            },
        }
    }
}

/// How long an accepted connection may take to finish its TLS handshake
/// before the server drops it, on both listeners (zl-zipline#266, review
/// round 1; zl-zipline#267 for the admin listener).
///
/// The handshake runs in the per-connection task, before the peer has
/// authenticated anything, so without a bound a client that connects and
/// never sends a ClientHello holds a socket and a task for ever; enough of
/// them exhaust file descriptors, and the EMFILE pause in the accept loop
/// cannot recover while they stay open. A legitimate client needs one round
/// trip plus key exchange: well under a second on the substrate links ZPR
/// runs over. 10 s leaves a wide margin for a loaded host or a slow link and
/// still caps how long one unauthenticated socket can live.
pub const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Run the TLS handshake for the connection from `addr` on `sock`, for the
/// `role` listener. Returns the TLS stream, or `None` after logging the
/// reason at `warn!` with the peer address, in which case the socket has
/// been dropped. `deadline` bounds the handshake; it is a parameter so that
/// tests can use a short one (production passes [TLS_HANDSHAKE_TIMEOUT]).
pub async fn accept_tls_within(
    acceptor: &TlsAcceptor,
    sock: TcpStream,
    addr: SocketAddr,
    deadline: Duration,
    role: ListenerRole,
) -> Option<TlsStream<TcpStream>> {
    // On timeout the handshake future is dropped, and with it `sock`, which
    // closes the connection.
    match tokio::time::timeout(deadline, acceptor.accept(sock)).await {
        Ok(Ok(tls)) => Some(tls),
        Ok(Err(e)) => {
            warn!(target: MAIN, "{role} connection from {addr}: TLS handshake failed: {e}");
            None
        }
        Err(_) => {
            warn!(
                target: MAIN,
                "{role} connection from {addr}: no TLS handshake within {deadline:?}; dropped"
            );
            None
        }
    }
}

/// The VS-API and admin sockets, bound to `vs_addr` but not yet listening.
pub struct ReservedListeners {
    pub vsapi: TcpSocket,
    pub admin: TcpSocket,
}

impl ReservedListeners {
    /// Bind both listener sockets on `vs_addr`. The first failure is
    /// returned; the caller logs it and exits.
    pub fn bind(
        vs_addr: IpAddr,
        vsapi_port: u16,
        admin_port: u16,
    ) -> Result<ReservedListeners, ListenerError> {
        Ok(ReservedListeners {
            vsapi: bind_reserved(ListenerRole::VsApi, SocketAddr::new(vs_addr, vsapi_port))?,
            admin: bind_reserved(ListenerRole::Admin, SocketAddr::new(vs_addr, admin_port))?,
        })
    }
}

/// One of the visa service's critical tasks: if one ends, other than by a
/// clean shutdown, the service stops ([supervise]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CriticalRole {
    /// The VS-API or the admin listener.
    Listener(ListenerRole),
    /// The control journal's applier (`crate::journal`).
    Applier,
    /// The housekeeper, and the attribute refresher that runs in its task
    /// (`crate::auth_sweep::spawn_housekeeper`).
    Housekeeper,
}

impl fmt::Display for CriticalRole {
    /// The name used in log lines.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CriticalRole::Listener(role) => write!(f, "{role} listener"),
            CriticalRole::Applier => write!(f, "journal applier"),
            CriticalRole::Housekeeper => write!(f, "housekeeper"),
        }
    }
}

/// A critical task, as [supervise] watches it: what it is, a future that
/// resolves with how it ended once it ends, and how to stop it.
pub struct CriticalTask {
    role: CriticalRole,
    ended: Pin<Box<dyn Future<Output = String>>>,
    /// Stops the task. `None` for the applier, which the release
    /// (`Assembly::shutdown`) stops.
    abort: Option<AbortHandle>,
}

impl CriticalTask {
    /// A listener task: it returns only when its listener breaks, with the
    /// error.
    pub fn listener(role: ListenerRole, handle: JoinHandle<Result<(), ListenerError>>) -> Self {
        Self::spawned(
            CriticalRole::Listener(role),
            handle,
            |result| match result {
                Ok(()) => "it returned without an error".to_string(),
                Err(e) => e.to_string(),
            },
        )
    }

    /// The housekeeper's task, which never returns of itself.
    pub fn housekeeper(handle: JoinHandle<()>) -> Self {
        Self::spawned(CriticalRole::Housekeeper, handle, |()| {
            "it returned".to_string()
        })
    }

    /// The journal's applier, watched through its failure signal: `failed`
    /// resolves with the reason once the applier has stopped on a failure
    /// (`crate::journal::Journal::failed`), whether before supervision
    /// started or after. A clean stop never resolves it.
    pub fn applier(failed: impl Future<Output = String> + 'static) -> Self {
        CriticalTask {
            role: CriticalRole::Applier,
            ended: Box::pin(failed),
            abort: None,
        }
    }

    /// A task with a handle: it ends when the handle resolves, by a return
    /// (`describe` says how) or by a panic.
    fn spawned<T: 'static>(
        role: CriticalRole,
        handle: JoinHandle<T>,
        describe: impl FnOnce(T) -> String + 'static,
    ) -> Self {
        let abort = Some(handle.abort_handle());
        let ended = Box::pin(async move {
            match handle.await {
                Ok(returned) => describe(returned),
                Err(e) if e.is_panic() => {
                    format!(
                        "its task panicked: {}",
                        panic_message(e.into_panic().as_ref())
                    )
                }
                Err(_) => "its task was cancelled".to_string(),
            }
        });
        CriticalTask { role, ended, abort }
    }
}

/// The message a panic carried, from its payload.
pub(crate) fn panic_message(payload: &(dyn Any + Send)) -> String {
    payload
        .downcast_ref::<&str>()
        .map(|s| s.to_string())
        .or_else(|| payload.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "no message".to_string())
}

/// Why [supervise] stopped the service: which critical task ended, and how.
#[derive(Debug)]
pub struct CriticalExit {
    pub role: CriticalRole,
    pub reason: String,
}

impl fmt::Display for CriticalExit {
    /// One line for the operator.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ended ({})", self.role, self.reason)
    }
}

/// Drive the visa service's tasks until a critical task ends (zl-zipline#266).
///
/// The critical tasks are the two listeners, the control journal's applier
/// and the housekeeper. One that ends -- with an error, without one, or by a
/// panic; for the applier, a store error it cannot wait out or a panic -- is
/// fatal: a visa service with no VS-API (or no admin API) must not keep
/// running, and one without its applier or housekeeper would still issue
/// visas while it could revoke none. So that a supervisor restarts it, this
/// logs the cause, stops the other critical tasks and every task in
/// `others`, then calls `release` (`Assembly::shutdown`, which stops the
/// applier and releases the ValKey instance lock), and returns the
/// [CriticalExit]. The order matters: the lock renewal task is in `others`,
/// and a renewal after the release would take the lock again.
///
/// A task in `others` that panics panics the caller, as `main` has always
/// done. If `others` runs empty, the critical tasks still govern. Returns
/// `None` only if there are no critical tasks and every task in `others` has
/// finished.
pub async fn supervise<R, Fut>(
    critical: Vec<CriticalTask>,
    others: &mut JoinSet<()>,
    release: R,
) -> Option<CriticalExit>
where
    R: FnOnce() -> Fut,
    Fut: Future<Output = ()>,
{
    if critical.is_empty() {
        while let Some(res) = others.join_next().await {
            res.unwrap();
        }
        return None;
    }

    // Kept so the critical tasks that are still running can be stopped too.
    let aborts: Vec<AbortHandle> = critical.iter().filter_map(|t| t.abort.clone()).collect();
    let mut any_critical = futures::future::select_all(critical.into_iter().map(|task| {
        let role = task.role;
        Box::pin(async move { (role, task.ended.await) })
    }));

    let (role, reason) = loop {
        tokio::select! {
            ((role, reason), _, _) = &mut any_critical => break (role, reason),
            // A finished task is not a reason to stop; a panicked one panics
            // the caller, as `main`'s join loop always has. When `others` is
            // empty this branch is disabled and only the critical tasks
            // govern.
            Some(res) = others.join_next() => res.unwrap(),
        }
    };

    let exit = CriticalExit { role, reason };
    error!(target: MAIN, "{exit}; the visa service stops");
    for abort in aborts {
        abort.abort();
    }
    // Stop the lock renewal (and everything else) BEFORE the release, so no
    // renewal can take the lock again after it was released.
    others.shutdown().await;
    release().await;
    Some(exit)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    /// zl-zipline#266: an address that is on no local interface is refused at
    /// bind time with `AddrNotAvailable`, and the message names the listener,
    /// the address and the remedy. 2001:db8::/32 (RFC 3849) and 192.0.2.0/24
    /// (RFC 5737) are documentation prefixes, never configured on a test host.
    #[tokio::test]
    async fn bind_reserved_rejects_non_local_address() {
        for addr in ["[2001:db8::1]:0", "192.0.2.1:0"] {
            let addr: SocketAddr = addr.parse().unwrap();
            let err = bind_reserved(ListenerRole::VsApi, addr)
                .err()
                .unwrap_or_else(|| panic!("binding {addr} must fail on a test host"));
            assert_eq!(err.source.kind(), io::ErrorKind::AddrNotAvailable, "{err}");
            assert_eq!(err.stage, ListenerStage::Bind);
            let msg = err.to_string();
            assert!(msg.contains("VS-API"), "{msg}");
            assert!(msg.contains(&addr.to_string()), "{msg}");
            assert!(
                msg.contains("vs_addr must be an address on a local interface"),
                "{msg}"
            );
        }
    }

    /// A port that another socket already listens on is refused at bind time,
    /// and the message says so.
    #[tokio::test]
    async fn bind_reserved_rejects_port_in_use() {
        let holder = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = holder.local_addr().unwrap();
        let err = bind_reserved(ListenerRole::Admin, addr)
            .err()
            .expect("binding a port another socket listens on must fail");
        assert_eq!(err.source.kind(), io::ErrorKind::AddrInUse, "{err}");
        let msg = err.to_string();
        assert!(msg.contains("admin"), "{msg}");
        assert!(msg.contains("another process already listens"), "{msg}");
    }

    /// zl-zipline#266: a reserved socket refuses connections until
    /// [start_listening] runs, and accepts them after. This is what keeps the
    /// startup behaviour unchanged for clients: "connection refused" until
    /// the visa service is ready (after self-authorization, zl-zipline#285).
    #[tokio::test]
    async fn bind_reserved_then_listen_accepts() {
        let sock = bind_reserved(ListenerRole::VsApi, "127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = sock.local_addr().unwrap();

        let early = tokio::net::TcpStream::connect(addr).await;
        assert_eq!(
            early.err().map(|e| e.kind()),
            Some(io::ErrorKind::ConnectionRefused),
            "a reserved socket must refuse connections before start_listening"
        );

        let listener = start_listening(ListenerRole::VsApi, sock).unwrap();
        assert_eq!(listener.local_addr().unwrap(), addr);
        let (connected, accepted) =
            tokio::join!(tokio::net::TcpStream::connect(addr), listener.accept());
        connected.expect("connect after start_listening must succeed");
        accepted.expect("the listener must accept the connection");
    }

    /// A task that never ends, and a guard that records when it is dropped
    /// (the task was aborted).
    fn endless_task(
        dropped: &std::sync::Arc<std::sync::atomic::AtomicBool>,
    ) -> impl Future<Output = ()> + Send + 'static {
        struct DropFlag(std::sync::Arc<std::sync::atomic::AtomicBool>);
        impl Drop for DropFlag {
            fn drop(&mut self) {
                self.0.store(true, std::sync::atomic::Ordering::SeqCst);
            }
        }
        let flag = DropFlag(dropped.clone());
        async move {
            let _flag = flag;
            std::future::pending::<()>().await
        }
    }

    /// Run [supervise] over one listener task built from `listener` and one
    /// endless other task. Returns the outcome, whether the release hook ran,
    /// and whether the other task was shut down before the release ran.
    async fn supervise_one<F>(role: ListenerRole, listener: F) -> (Option<CriticalExit>, bool, bool)
    where
        F: Future<Output = Result<(), ListenerError>> + Send + 'static,
    {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        let other_dropped = Arc::new(AtomicBool::new(false));
        let mut others = JoinSet::new();
        others.spawn(endless_task(&other_dropped));

        let released = Arc::new(AtomicBool::new(false));
        let others_down_at_release = Arc::new(AtomicBool::new(false));
        let outcome = {
            let (released, down, dropped) = (
                released.clone(),
                others_down_at_release.clone(),
                other_dropped.clone(),
            );
            tokio::time::timeout(
                std::time::Duration::from_secs(5),
                supervise(
                    vec![CriticalTask::listener(role, tokio::spawn(listener))],
                    &mut others,
                    || async move {
                        down.store(dropped.load(Ordering::SeqCst), Ordering::SeqCst);
                        released.store(true, Ordering::SeqCst);
                    },
                ),
            )
            .await
            .expect("supervise must return when a listener ends")
        };
        (
            outcome,
            released.load(Ordering::SeqCst),
            others_down_at_release.load(Ordering::SeqCst),
        )
    }

    /// zl-zipline#266: a listener that stops with an error ends supervision.
    /// The outcome names the listener and the error, the other tasks are shut
    /// down, and only then the lock release hook runs.
    #[tokio::test]
    async fn supervise_returns_when_a_listener_fails() {
        let addr: SocketAddr = "[fd5a:5052::1]:5002".parse().unwrap();
        let (outcome, released, others_down) = supervise_one(ListenerRole::VsApi, async move {
            Err(ListenerError::stopped(
                ListenerRole::VsApi,
                addr,
                io::Error::other("accept failed"),
            ))
        })
        .await;
        let exit = outcome.expect("a listener ended, so there is an outcome");
        assert_eq!(exit.role, CriticalRole::Listener(ListenerRole::VsApi));
        let msg = exit.to_string();
        assert!(msg.contains("VS-API"), "{msg}");
        assert!(msg.contains("[fd5a:5052::1]:5002"), "{msg}");
        assert!(msg.contains("accept failed"), "{msg}");
        assert!(released, "the lock release hook must run");
        assert!(
            others_down,
            "the other tasks (lock renewal among them) must be shut down before the release"
        );
    }

    /// A listener task that panics (the admin TLS setup `expect`s its cert
    /// files) is the same outcome, not a panic of the caller.
    #[tokio::test]
    async fn supervise_returns_when_a_listener_panics() {
        let (outcome, released, others_down) = supervise_one(ListenerRole::Admin, async move {
            panic!("failed to read admin cert file");
        })
        .await;
        let exit = outcome.expect("a listener ended, so there is an outcome");
        assert_eq!(exit.role, CriticalRole::Listener(ListenerRole::Admin));
        assert!(exit.to_string().contains("panicked"), "{exit}");
        assert!(released && others_down);
    }

    /// A listener that returns without an error has also stopped serving.
    #[tokio::test]
    async fn supervise_returns_when_a_listener_returns_ok() {
        let (outcome, released, _) = supervise_one(ListenerRole::Admin, async { Ok(()) }).await;
        let exit = outcome.expect("a listener ended, so there is an outcome");
        assert_eq!(exit.role, CriticalRole::Listener(ListenerRole::Admin));
        assert!(released);
    }

    /// Other tasks that finish do not end supervision while a listener runs.
    #[tokio::test]
    async fn supervise_keeps_running_while_listeners_run() {
        let mut others = JoinSet::new();
        others.spawn(async {});
        let listener = tokio::spawn(std::future::pending::<Result<(), ListenerError>>());
        let res = tokio::time::timeout(
            std::time::Duration::from_millis(200),
            supervise(
                vec![CriticalTask::listener(ListenerRole::VsApi, listener)],
                &mut others,
                || async {},
            ),
        )
        .await;
        assert!(res.is_err(), "supervise must keep running: {res:?}");
    }

    /// A housekeeper that panics ends supervision as a listener does: the
    /// exit names the housekeeper and the panic, the other tasks are shut
    /// down, and only then the release runs (PR review).
    #[tokio::test]
    async fn supervise_returns_when_the_housekeeper_panics() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        let listener_dropped = Arc::new(AtomicBool::new(false));
        let other_dropped = Arc::new(AtomicBool::new(false));
        let mut others = JoinSet::new();
        others.spawn(endless_task(&other_dropped));
        let listener = tokio::spawn({
            let endless = endless_task(&listener_dropped);
            async move {
                endless.await;
                Ok(())
            }
        });
        let housekeeper = tokio::spawn(async { panic!("a housekeeping pass failed") });

        let others_down_at_release = Arc::new(AtomicBool::new(false));
        let exit = {
            let (down, dropped) = (others_down_at_release.clone(), other_dropped.clone());
            tokio::time::timeout(
                std::time::Duration::from_secs(5),
                supervise(
                    vec![
                        CriticalTask::listener(ListenerRole::VsApi, listener),
                        CriticalTask::housekeeper(housekeeper),
                    ],
                    &mut others,
                    || async move { down.store(dropped.load(Ordering::SeqCst), Ordering::SeqCst) },
                ),
            )
            .await
            .expect("supervise must return when the housekeeper ends")
            .expect("the housekeeper ended, so there is an outcome")
        };
        assert_eq!(exit.role, CriticalRole::Housekeeper);
        let msg = exit.to_string();
        assert!(msg.contains("housekeeper"), "{msg}");
        assert!(msg.contains("a housekeeping pass failed"), "{msg}");
        assert!(others_down_at_release.load(Ordering::SeqCst));
        // The listener was aborted; its task drops its future soon after.
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while !listener_dropped.load(Ordering::SeqCst) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the listener is stopped with the rest");
    }

    /// The housekeeper is stopped with the other tasks when a listener ends.
    #[tokio::test]
    async fn supervise_stops_the_housekeeper_when_a_listener_ends() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        let housekeeper_dropped = Arc::new(AtomicBool::new(false));
        let housekeeper = tokio::spawn(endless_task(&housekeeper_dropped));
        let listener = tokio::spawn(async { Ok(()) });
        let mut others = JoinSet::new();
        let exit = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            supervise(
                vec![
                    CriticalTask::listener(ListenerRole::Admin, listener),
                    CriticalTask::housekeeper(housekeeper),
                ],
                &mut others,
                || async {},
            ),
        )
        .await
        .expect("supervise must return when a listener ends")
        .expect("a listener ended, so there is an outcome");
        assert_eq!(exit.role, CriticalRole::Listener(ListenerRole::Admin));
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while !housekeeper_dropped.load(Ordering::SeqCst) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the housekeeper is stopped with the rest");
    }

    /// The accept-error policy: per-connection errors are skipped, file
    /// descriptor and memory shortages are retried after a pause, and
    /// anything else stops the loop.
    #[test]
    fn accept_error_action_sorts_errors() {
        use std::io::{Error, ErrorKind};
        for kind in [
            ErrorKind::ConnectionAborted,
            ErrorKind::ConnectionReset,
            ErrorKind::NetworkDown,
            ErrorKind::NetworkUnreachable,
            ErrorKind::HostUnreachable,
        ] {
            assert_eq!(
                accept_error_action(&Error::from(kind)),
                AcceptErrorAction::Skip,
                "{kind:?}"
            );
        }
        // EMFILE and ENFILE.
        for errno in [24, 23] {
            assert_eq!(
                accept_error_action(&Error::from_raw_os_error(errno)),
                AcceptErrorAction::PauseAndRetry,
                "errno {errno}"
            );
        }
        assert_eq!(
            accept_error_action(&Error::from(ErrorKind::OutOfMemory)),
            AcceptErrorAction::PauseAndRetry
        );
        for kind in [ErrorKind::InvalidInput, ErrorKind::Other] {
            assert_eq!(
                accept_error_action(&Error::from(kind)),
                AcceptErrorAction::Stop,
                "{kind:?}"
            );
        }
    }

    /// zl-zipline#266, review round 2 (Copilot): Linux `accept(2)` passes
    /// network errors that are already pending on the new connection to the
    /// caller, and its man page says to treat them like EAGAIN and retry.
    /// Each one is skipped; it must not stop the VS-API listener. The values
    /// come from `libc`, so they are right on every Linux architecture (mips,
    /// sparc and alpha number several of them differently).
    #[cfg(target_os = "linux")]
    #[test]
    fn accept_error_action_skips_pending_network_errnos() {
        use std::io::Error;
        for (name, errno) in [
            ("ENETDOWN", libc::ENETDOWN),
            ("EPROTO", libc::EPROTO),
            ("ENOPROTOOPT", libc::ENOPROTOOPT),
            ("EHOSTDOWN", libc::EHOSTDOWN),
            ("ENONET", libc::ENONET),
            ("EHOSTUNREACH", libc::EHOSTUNREACH),
            ("EOPNOTSUPP", libc::EOPNOTSUPP),
            ("ENETUNREACH", libc::ENETUNREACH),
        ] {
            assert_eq!(
                accept_error_action(&Error::from_raw_os_error(errno)),
                AcceptErrorAction::Skip,
                "{name} ({errno})"
            );
        }
    }

    /// zl-zipline#266, review round 2 (Copilot): ENOBUFS from `accept` is a
    /// passing shortage of socket buffer memory, like ENOMEM: pause and
    /// retry, do not stop the listener.
    #[cfg(unix)]
    #[test]
    fn accept_error_action_retries_enobufs() {
        assert_eq!(
            accept_error_action(&io::Error::from_raw_os_error(libc::ENOBUFS)),
            AcceptErrorAction::PauseAndRetry
        );
    }

    /// zl-zipline#267: ENOSPC from tokio's `accept` means the accepted socket
    /// could not be registered with epoll (the user's watch limit), not that
    /// the listener is broken: pause and retry.
    #[cfg(unix)]
    #[test]
    fn accept_error_action_retries_enospc() {
        assert_eq!(
            accept_error_action(&io::Error::from_raw_os_error(libc::ENOSPC)),
            AcceptErrorAction::PauseAndRetry
        );
    }

    /// The errors that mean the listening socket itself is broken still
    /// stop the loop: EBADF (not a socket descriptor), EINVAL (not
    /// listening) and ENOTSOCK.
    #[cfg(unix)]
    #[test]
    fn accept_error_action_stops_on_a_broken_listener() {
        for (name, errno) in [
            ("EBADF", libc::EBADF),
            ("EINVAL", libc::EINVAL),
            ("ENOTSOCK", libc::ENOTSOCK),
        ] {
            assert_eq!(
                accept_error_action(&io::Error::from_raw_os_error(errno)),
                AcceptErrorAction::Stop,
                "{name} ({errno})"
            );
        }
    }

    /// Review round 1 (Codex P1): a client that connects and never sends a
    /// ClientHello is dropped once the handshake deadline passes. Without a
    /// deadline each such socket would hold a file descriptor and a task for
    /// ever. The test uses a short deadline; an outer bound turns a hang into
    /// a failure.
    #[tokio::test]
    async fn stalled_tls_handshake_is_dropped_at_the_deadline() {
        const SHORT: Duration = Duration::from_millis(200);
        const OUTER: Duration = Duration::from_secs(3);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listen = listener.local_addr().unwrap();
        let acceptor = crate::vsapi_worker::tls_acceptor(listen).unwrap();

        // The client connects and then says nothing.
        let mut stalled = tokio::net::TcpStream::connect(listen).await.unwrap();
        let (sock, peer) = listener.accept().await.unwrap();

        let started = std::time::Instant::now();
        let outcome = tokio::time::timeout(
            OUTER,
            accept_tls_within(&acceptor, sock, peer, SHORT, ListenerRole::VsApi),
        )
        .await
        .expect("the handshake of a silent client must end at its deadline, not hang");
        assert!(
            outcome.is_none(),
            "a client that never sent a ClientHello cannot have a TLS stream"
        );
        assert!(
            started.elapsed() >= SHORT,
            "the server must wait for the deadline, not give up at once"
        );

        // The server dropped the socket: the client reads EOF (or a reset).
        let mut buf = [0u8; 16];
        let read = tokio::time::timeout(OUTER, stalled.read(&mut buf))
            .await
            .expect("the server must have closed the stalled socket");
        assert!(
            matches!(read, Ok(0) | Err(_)),
            "expected EOF or reset on the dropped socket, got {read:?}"
        );
    }

    /// The deadline does not get in the way of a client that does its
    /// handshake promptly.
    #[tokio::test]
    async fn prompt_tls_handshake_completes_within_the_deadline() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listen = listener.local_addr().unwrap();
        let acceptor = crate::vsapi_worker::tls_acceptor(listen).unwrap();

        let client = tokio::spawn(async move {
            let sock = tokio::net::TcpStream::connect(listen).await?;
            crate::vss_worker::tls_connect()
                .connect(listen.ip().into(), sock)
                .await
        });
        let (sock, peer) = listener.accept().await.unwrap();
        let outcome = accept_tls_within(
            &acceptor,
            sock,
            peer,
            TLS_HANDSHAKE_TIMEOUT,
            ListenerRole::VsApi,
        )
        .await;
        assert!(outcome.is_some(), "a prompt client must get a TLS stream");
        client
            .await
            .unwrap()
            .expect("the client side of the handshake must succeed");
    }

    /// zl-zipline#267: when `accept` fails in a way that means the listener
    /// is broken, [accept_loop] ends with a [ListenerError] at stage
    /// [ListenerStage::Serve] naming the listener, instead of retrying for
    /// ever. Linux only: shutting down the read side of a listening socket
    /// wakes a pending `accept`, which then fails with EINVAL; there is no
    /// portable way to break a listening socket under tokio.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn accept_loop_stops_on_a_broken_listener() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        socket2::SockRef::from(&listener)
            .shutdown(std::net::Shutdown::Read)
            .unwrap();
        let mut accepted = 0;
        let err = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            accept_loop(listener, ListenerRole::Admin, |_, _| accepted += 1),
        )
        .await
        .expect("accept_loop must stop on a broken listener, not retry for ever")
        .expect_err("a broken listener is an error");
        assert_eq!(accepted, 0);
        assert_eq!(err.role, ListenerRole::Admin);
        assert_eq!(err.addr, addr);
        assert_eq!(err.stage, ListenerStage::Serve);
        assert_eq!(err.source.raw_os_error(), Some(libc::EINVAL), "{err}");
    }
}
