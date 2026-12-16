#[cfg(test)]
use dashmap::DashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use tokio::runtime::Builder;
use tokio::sync::mpsc;
use tokio::sync::oneshot;
use tokio::task::LocalSet;
use tracing::{debug, info, warn};

use zpr::vsapi_types::Visa;

use crate::assembly::Assembly;
use crate::error::VssSyncError;
use crate::logging::targets::VSS;
use crate::vss::VssCmd;
use crate::vss_worker;

/// Starts the VSS workers: each runs on this manager's thread, as the Cap'n
/// Proto RPC system must run in a local task. Which worker serves a node is
/// recorded with the node's registration, not here
/// ([crate::node_topology::NodeTopologies]).
pub struct VssMgr {
    // Only used to spin up VSS handlers.
    jobs_tx: mpsc::Sender<Job>,

    /// Stub VSS servers by the address a node registered its VSS at: a worker for
    /// such an address talks to the stub instead of dialing (decision-test harness,
    /// `test_harness`).
    #[cfg(test)]
    stubs: DashMap<SocketAddr, crate::test_harness::StubVss>,
}

/// The handle of one VSS worker: where its commands go. The worker stops
/// when told to, when its registration is no longer its node's current one,
/// or on its own (missed pings); its channel is closed once it has exited.
#[derive(Clone)]
pub struct VssHandle {
    // For sending requests to a VSS handler thread (all the API calls)
    cmd_tx: mpsc::Sender<VssCmd>,
}

enum Job {
    // Params for starting a VssHandle thread.
    StartVssWorker {
        asm: Arc<Assembly>,
        node_addr: IpAddr,
        vss_addr: SocketAddr,
        /// The node's VSS registration the worker serves
        /// ([crate::node_topology]).
        registration: u64,
        delay: std::time::Duration,
        cmd_rx: mpsc::Receiver<VssCmd>,
    },
}

/// The Vss Manager manages VSS connections for each node.
impl VssMgr {
    pub fn new() -> Self {
        let (jobs_tx, mut jobs_rx) = mpsc::channel(16);

        let rt = Builder::new_current_thread().enable_all().build().unwrap();

        std::thread::spawn(move || {
            let local = LocalSet::new();
            local.spawn_local(async move {
                while let Some(job) = jobs_rx.recv().await {
                    tokio::task::spawn_local(run_vss_job(job));
                }
            });
            rt.block_on(local);
        });

        VssMgr {
            jobs_tx,
            #[cfg(test)]
            stubs: DashMap::new(),
        }
    }

    /// Answer VSS connections to `vss_addr` with `stub` instead of dialing it.
    #[cfg(test)]
    pub fn register_stub_vss(&self, vss_addr: SocketAddr, stub: crate::test_harness::StubVss) {
        self.stubs.insert(vss_addr, stub);
    }

    /// The stub registered for `vss_addr` by [VssMgr::register_stub_vss], if any.
    #[cfg(test)]
    pub fn stub_vss(&self, vss_addr: &SocketAddr) -> Option<crate::test_harness::StubVss> {
        self.stubs.get(vss_addr).map(|stub| stub.clone())
    }

    /// Queue the start of a worker for `node_addr`'s VSS at `vss_addr`, under
    /// its VSS registration `registration`, after `delay`; returns its handle.
    /// The worker connects, then pushes what the node should hold and keeps
    /// the connection alive ([vss_worker::vss_worker_loop]). Never waits, so
    /// the registration that starts it can hold its lock. A start that cannot
    /// be queued is logged, and its handle is that of a worker that exited:
    /// the node's next `ping` asks for a new registration and worker
    /// ([crate::journal::ResumeVss]).
    pub(crate) fn queue_worker(
        &self,
        asm: Arc<Assembly>,
        node_addr: &IpAddr,
        vss_addr: &SocketAddr,
        registration: u64,
        delay: std::time::Duration,
    ) -> VssHandle {
        let (cmd_tx, cmd_rx) = mpsc::channel::<VssCmd>(16);
        let job = Job::StartVssWorker {
            asm,
            node_addr: *node_addr,
            vss_addr: *vss_addr,
            registration,
            delay,
            cmd_rx,
        };
        // A job that is not queued drops its receiver, which closes the channel.
        if let Err(e) = self.jobs_tx.try_send(job) {
            warn!(target: VSS, "failed to queue the VSS worker of node {node_addr} at {vss_addr}: {e}");
        }
        VssHandle { cmd_tx }
    }
}

/// A node's worker handle is kept with its registration
/// ([crate::node_topology::NodeTopologies]).
impl VssHandle {
    async fn send_command(&self, cmd: VssCmd) -> Result<(), VssSyncError> {
        self.cmd_tx
            .send(cmd)
            .await
            .map_err(|_| VssSyncError::ConnClosed)
    }

    /// A handle whose commands go to `cmd_tx`, which a test reads, instead of
    /// a worker.
    #[cfg(test)]
    pub(crate) fn for_test(cmd_tx: mpsc::Sender<VssCmd>) -> Self {
        VssHandle { cmd_tx }
    }

    /// Whether `other` is a handle of the same worker.
    #[cfg(test)]
    pub(crate) fn same_worker(&self, other: &VssHandle) -> bool {
        self.cmd_tx.same_channel(&other.cmd_tx)
    }

    /// Whether the worker has not exited: its command channel is open. A
    /// worker still in its start delay, or still connecting, is live.
    pub(crate) fn is_live(&self) -> bool {
        !self.cmd_tx.is_closed()
    }

    /// Tell the worker to stop, without waiting: a full queue is dropped
    /// (zl-zipline#252), and the worker then stops at its next look at its
    /// registration, which is no longer current.
    pub(crate) fn tell_stop(&self) {
        let _ = self.cmd_tx.try_send(VssCmd::Stop());
    }

    /// Send visas to the node.
    pub async fn push_visas(&self, visas: Vec<Visa>) -> Result<usize, VssSyncError> {
        let (resp_tx, resp_rx) = oneshot::channel();
        let cmd = VssCmd::PushVisas(visas, resp_tx);
        self.send_command(cmd).await?;
        resp_rx.await.map_err(|_| VssSyncError::ConnClosed)?
    }

    /// Revoke authorizations present on the node for the given zpr addresses.
    pub async fn revoke_auths(&self, addrs: Vec<IpAddr>) -> Result<usize, VssSyncError> {
        let (resp_tx, resp_rx) = oneshot::channel();
        let cmd = VssCmd::RevokeAuthsByZprAddr(addrs, resp_tx);
        self.send_command(cmd).await?;
        resp_rx.await.map_err(|_| VssSyncError::ConnClosed)?
    }

    /// Ask the node to start re-authentication for the given zpr addresses
    /// (contract K1, zipline#123). The node's own address means
    /// "re-authenticate yourself to the VS". Returns the number of addresses
    /// the node accepted the request for; outcomes are judged by `zpr.vinst`.
    pub async fn request_auths(&self, addrs: Vec<IpAddr>) -> Result<usize, VssSyncError> {
        let (resp_tx, resp_rx) = oneshot::channel();
        let cmd = VssCmd::RequestAuthsByZprAddr(addrs, resp_tx);
        self.send_command(cmd).await?;
        resp_rx.await.map_err(|_| VssSyncError::ConnClosed)?
    }

    /// Nudge the worker to push the node what it should hold now
    /// ([VssCmd::Push]) rather than at its next heartbeat. Never waits: a full
    /// queue already holds work that the worker follows with a push of the
    /// newest state anyway.
    pub fn nudge(&self) {
        let _ = self.cmd_tx.try_send(VssCmd::Push);
    }
}

// This rather convoluted pattern for starting a vss worker is here because the capn proto
// rpc system must run in a tokio local task.
//
// See https://docs.rs/tokio/latest/tokio/task/struct.LocalSet.html#use-inside-tokiospawn
//
// There is only ever one "job" implementation -- the job that starts a VSS worker.
//
// This is called in a new thread.
async fn run_vss_job(job: Job) {
    match job {
        Job::StartVssWorker {
            asm,
            node_addr,
            vss_addr,
            registration,
            delay,
            cmd_rx,
        } => {
            debug!(target: VSS, "starting VSS worker for node {} at {}", node_addr, vss_addr);
            tokio::time::sleep(delay).await;
            // The worker's receiver drops when the loop returns, so its handle,
            // kept with the node's registration, reads as exited.
            vss_worker::vss_worker_loop(asm, vss_addr, registration, cmd_rx).await;
            info!(target: VSS, "VSS worker for node {} has exited", node_addr);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A handle is live while its worker's receiver is, and reads as exited
    /// once the receiver drops.
    #[test]
    fn a_handle_is_live_until_its_worker_exits() {
        let (cmd_tx, cmd_rx) = mpsc::channel::<VssCmd>(1);
        let handle = VssHandle::for_test(cmd_tx);
        assert!(handle.is_live());
        drop(cmd_rx);
        assert!(!handle.is_live(), "a closed channel is not a live worker");
    }

    /// zl-zipline#252: telling a worker to stop never waits on it, even when
    /// its command queue is full behind calls waiting out their timeouts over
    /// a dead link.
    #[test]
    fn telling_a_busy_worker_to_stop_never_waits() {
        let (cmd_tx, _cmd_rx) = mpsc::channel::<VssCmd>(1);
        let handle = VssHandle::for_test(cmd_tx.clone());
        // The queue is full: the worker is busy with an earlier command.
        cmd_tx.try_send(VssCmd::Push).unwrap();

        // Returns at once: it is not async, so it cannot wait for room.
        handle.tell_stop();
    }
}
