//! Control channel transport to `ph`.
//!
//! The admin RPC runs over whatever [ControlStream] [connect] returns, so
//! the RPC code is transport-agnostic. Unix arm: an AF_UNIX stream socket.
//! Windows arm (zipline#130): a named-pipe client. Mirrors `ph`'s
//! `sys::control` on the server side. [resolve_sockets] picks the path to
//! connect to when the user gives none.

use admin_api::{choose_socket_path, control_socket_candidates};
use std::io;
use std::path::{Path, PathBuf};

/// A connected control channel.
#[cfg(unix)]
pub type ControlStream = tokio::net::UnixStream;

/// A connected control channel.
#[cfg(windows)]
pub type ControlStream = tokio::net::windows::named_pipe::NamedPipeClient;

/// Connect to `ph`'s control socket at `path`.
#[cfg(unix)]
pub async fn connect(path: &Path) -> io::Result<ControlStream> {
    tokio::net::UnixStream::connect(path).await
}

/// Connect to `ph`'s control pipe at `path` (e.g.
/// `\\.\pipe\zpr-control-<sid>`).
///
/// A pipe whose every server instance is momentarily busy answers
/// ERROR_PIPE_BUSY rather than connecting; `ph`'s listener always keeps a
/// spare instance waiting (see its `sys::control`), so a short retry
/// cycle is enough to bridge the gap between an accept and the next
/// instance standing up.
#[cfg(windows)]
pub async fn connect(path: &Path) -> io::Result<ControlStream> {
    use tokio::net::windows::named_pipe::ClientOptions;

    /// winerror.h ERROR_PIPE_BUSY: all pipe instances are busy.
    const ERROR_PIPE_BUSY: i32 = 231;
    let mut attempts = 0;
    loop {
        match ClientOptions::new().open(path) {
            Ok(client) => return Ok(client),
            Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY) && attempts < 50 => {
                attempts += 1;
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
            Err(e) => return Err(e),
        }
    }
}

/// Resolve the control socket path for this invocation (zipline#39). An
/// explicit `-p` short-circuits. Otherwise the control socket is searched:
/// per-uid path for the caller's euid first, then the shared path; when
/// neither answers the error names both. A candidate is selected by a probe
/// connect, not by pathname existence — a stale socket file left by a dead
/// ph must not shadow a live server at the other path.
pub fn resolve_sockets(explicit_control: Option<PathBuf>) -> Result<PathBuf, String> {
    let user_id = admin_api::current_user_id()
        .map_err(|e| format!("cannot determine the current user id: {e}"))?;
    resolve_sockets_with(explicit_control, &user_id, admin_api::socket_is_live)
}

/// Testable core of [resolve_sockets]: the caller's user id (as
/// [admin_api::current_user_id] spells it) and liveness predicate injected.
pub fn resolve_sockets_with<F>(
    explicit_control: Option<PathBuf>,
    user_id: &str,
    exists: F,
) -> Result<PathBuf, String>
where
    F: Fn(&Path) -> bool,
{
    choose_socket_path(
        explicit_control,
        control_socket_candidates(user_id),
        &exists,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use admin_api::control_socket_path;

    /// An explicit `-p` short-circuits the socket search entirely, even
    /// when the path does not exist (zipline#39).
    #[test]
    fn explicit_sockets_short_circuit() {
        let control = resolve_sockets_with(
            Some(PathBuf::from("/x/control.sock")),
            "1000",
            |_: &Path| false,
        )
        .unwrap();
        assert_eq!(control, PathBuf::from("/x/control.sock"));
    }

    /// Default search prefers the per-uid socket for the caller's euid — the
    /// path a sudo-started ph created for us (zipline#39).
    #[test]
    fn per_uid_socket_preferred() {
        let per_uid = control_socket_path(Some("1000"));
        let control =
            resolve_sockets_with(None, "1000", |p: &Path| p == per_uid.as_path()).unwrap();
        assert_eq!(control, per_uid);
    }

    /// When there is no per-uid socket the shared path is used (systemd-run
    /// ph) (zipline#39).
    #[test]
    fn shared_socket_fallback() {
        let shared = control_socket_path(None);
        let control = resolve_sockets_with(None, "1000", |p: &Path| p == shared.as_path()).unwrap();
        assert_eq!(control, shared);
    }

    /// A systemd/launchd-started ph binds `/var/run/zpr/control.sock`; a
    /// non-root user whose data home is `~/.local/share` must still find it
    /// without `-p` (zipline#77).
    #[cfg(unix)]
    #[test]
    fn fixed_shared_socket_fallback() {
        let fixed = Path::new("/var/run/zpr/control.sock");
        let control = resolve_sockets_with(None, "1000", |p: &Path| p == fixed).unwrap();
        assert_eq!(control, fixed);
    }

    /// With no socket anywhere the error names every path tried (zipline#39).
    #[test]
    fn missing_sockets_error_names_paths() {
        let err = resolve_sockets_with(None, "1000", |_: &Path| false)
            .expect_err("no socket exists, resolution must fail");
        for path in control_socket_candidates("1000") {
            let path = path.to_str().unwrap().to_string();
            assert!(err.contains(&path), "error must name {path}: {err}");
        }
    }
}
