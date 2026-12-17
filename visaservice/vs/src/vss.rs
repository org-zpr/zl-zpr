//! Shared VSS related types.

use tokio::sync::oneshot;

use zpr::vsapi_types::Visa;

use crate::error::VssSyncError;

pub type VssPushResponse = Result<usize, VssSyncError>; // usize is number items pushed.

/// A command to a node's VSS worker ([crate::vss_worker]).
///
/// What the node should hold (its configuration, services and topology, and
/// the authentication requests pending for it, [crate::node_auth]) is never
/// carried by a command: the worker builds it from current state when it
/// sends, and sends it again until the node acks it, so only the latest
/// state is ever sent. [VssCmd::Push] asks it to do that now rather than at
/// its next heartbeat. The two authentication commands below are the
/// authentication sweep's (`auth_sweep`), which sends once per sweep.
pub enum VssCmd {
    Stop(),
    /// Push these visa copies now: the copies the visa path hands out of
    /// band (`distribute_visa_on_path`, a core visa's first push).
    PushVisas(Vec<Visa>, oneshot::Sender<VssPushResponse>),
    /// Push the node what it should hold now, if it has not acked it.
    Push,
}
