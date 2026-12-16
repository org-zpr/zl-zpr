use dashmap::DashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use tokio::runtime::Builder;
use tokio::sync::mpsc;
use tokio::sync::oneshot;
use tokio::task::LocalSet;
use tracing::{debug, info};

use zpr::vsapi_types::Visa;

use crate::assembly::Assembly;
use crate::error::VssSyncError;
use crate::logging::targets::VSS;
use crate::vss::VssCmd;
use crate::vss_worker;

pub struct VssMgr {
    // Each node has an entry here, handle is a thread monitoring the nodes VSS.
    workers: DashMap<IpAddr, VssHandle>,

    // Only used to spin up VSS handlers.
    jobs_tx: mpsc::Sender<Job>,

    /// Stub VSS servers by the address a node registered its VSS at: a worker for
    /// such an address talks to the stub instead of dialing (decision-test harness,
    /// `test_harness`).
    #[cfg(test)]
    stubs: DashMap<SocketAddr, crate::test_harness::StubVss>,
}

#[derive(Clone)]
pub struct VssHandle {
    // For sending requests to a VSS handler thread (all the API calls)
    cmd_tx: mpsc::Sender<VssCmd>,
    /// The node's VSS registration the worker serves.
    registration: u64,
    /// The VSS address the worker connects to.
    vss_addr: SocketAddr,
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
            workers: DashMap::new(),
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
    /// the connection alive ([vss_worker::vss_worker_loop]).
    fn queue_worker(
        &self,
        asm: Arc<Assembly>,
        node_addr: &IpAddr,
        vss_addr: &SocketAddr,
        registration: u64,
        delay: std::time::Duration,
    ) -> Result<VssHandle, VssSyncError> {
        let (cmd_tx, cmd_rx) = mpsc::channel::<VssCmd>(16);
        let job = Job::StartVssWorker {
            asm,
            node_addr: *node_addr,
            vss_addr: *vss_addr,
            registration,
            delay,
            cmd_rx,
        };
        self.jobs_tx.try_send(job).map_err(|e| {
            VssSyncError::QueueFull(format!(
                "failed to queue VSS worker start job for {}: {}",
                vss_addr, e
            ))
        })?;
        Ok(VssHandle {
            cmd_tx,
            registration,
            vss_addr: *vss_addr,
        })
    }

    /// Start a worker for `node_addr`'s VSS at `vss_addr` under its VSS
    /// registration `registration`, replacing any worker the node has: a
    /// registration starts the worker that serves it (zipline#123, K2). The
    /// map entry is replaced at once, so nothing reaches the old worker after
    /// this; it is told to stop, and in any case sends nothing more once its
    /// registration is no longer the node's current one
    /// ([crate::node_topology]).
    ///
    /// `registration` is the node's VSS registration
    /// ([crate::node_topology::NodeTopologies::registration]): the worker
    /// sends only while it is current, and its acks are judged against it.
    pub fn replace_worker(
        &self,
        asm: Arc<Assembly>,
        node_addr: &IpAddr,
        vss_addr: &SocketAddr,
        registration: u64,
        delay: std::time::Duration,
    ) -> Result<(), VssSyncError> {
        let worker = self.queue_worker(asm, node_addr, vss_addr, registration, delay)?;
        if let Some(old) = self.workers.insert(*node_addr, worker) {
            info!(target: VSS, "VSS worker of node {node_addr} at {} under registration {} replaced by one at {vss_addr} under registration {registration}", old.vss_addr, old.registration);
            old.tell_stop();
        }
        Ok(())
    }

    /// Start a worker for `node_addr` as [VssMgr::replace_worker] does, but
    /// only if none is in the map. The check and the insert are one step
    /// (the map's entry lock), so a worker a registration installs meanwhile
    /// is kept.
    ///
    /// Returns `true` if a new worker was started, `false` if one was already running.
    pub fn start_vss_worker_if_none(
        &self,
        asm: Arc<Assembly>,
        node_addr: &IpAddr,
        vss_addr: &SocketAddr,
        registration: u64,
        delay: std::time::Duration,
    ) -> Result<bool, VssSyncError> {
        match self.workers.entry(*node_addr) {
            dashmap::Entry::Occupied(_) => Ok(false),
            dashmap::Entry::Vacant(slot) => {
                let worker = self.queue_worker(asm, node_addr, vss_addr, registration, delay)?;
                slot.insert(worker);
                Ok(true)
            }
        }
    }

    /// Stop `node_addr`'s worker, if it has one: its map entry goes at once,
    /// so nothing reaches it after this, and it is told to stop. Never waits:
    /// a worker whose queue is full is busy with calls over a link that may be
    /// gone (zl-zipline#252); it sends nothing more once the node's registration is
    /// forgotten, which every caller does first.
    pub fn stop_worker(&self, node_addr: &IpAddr) {
        if let Some((_, worker)) = self.workers.remove(node_addr) {
            worker.tell_stop();
        }
    }

    /// The VSS registration the worker in the map for `node_addr` serves.
    #[cfg(test)]
    pub fn worker_registration(&self, node_addr: &IpAddr) -> Option<u64> {
        self.workers.get(node_addr).map(|h| h.registration)
    }

    /// The VSS address the worker in the map for `node_addr` connects to.
    #[cfg(test)]
    pub fn worker_vss(&self, node_addr: &IpAddr) -> Option<SocketAddr> {
        self.workers.get(node_addr).map(|h| h.vss_addr)
    }

    /// Obtain a handle to the VSS worker for the given node. Using the handle you can
    /// send VSS API messages.
    pub fn get_handle(&self, naddr: &IpAddr) -> Option<VssHandle> {
        self.workers.get(naddr).map(|h| h.clone())
    }

    /// `true` iff a VSS worker for the node is in the map and its command
    /// channel is still open, i.e. the worker has not exited.
    ///
    /// The entry is inserted when the worker is queued, so a worker still in
    /// its start delay or still connecting counts as live. An exited worker
    /// closes its receiver before [VssMgr::clear_handle] removes the entry, so
    /// the closed-channel check also covers that short window. A replacement
    /// installed by [VssMgr::replace_worker] is live as soon as it is in
    /// the map (zipline#187).
    pub fn has_live_worker(&self, naddr: &IpAddr) -> bool {
        self.workers
            .get(naddr)
            .is_some_and(|h| !h.cmd_tx.is_closed())
    }

    /// Install a handle whose commands go to a test-owned channel instead of a real
    /// VSS worker, so tests can answer `VssCmd`s directly (no capnp needed —
    /// [VssHandle] is just an mpsc sender). Overwrites any existing handle.
    #[cfg(test)]
    pub fn insert_test_handle(&self, node_addr: IpAddr, cmd_tx: mpsc::Sender<VssCmd>) {
        self.workers.insert(
            node_addr,
            VssHandle {
                cmd_tx,
                registration: 0,
                vss_addr: SocketAddr::new(node_addr, 0),
            },
        );
    }

    /// Ask every VSS worker to stop, without waiting. A worker holds the
    /// [Assembly], so the decision-test harness stops them when it is dropped;
    /// once they exit, the assembly and with it this manager's runtime thread go.
    #[cfg(test)]
    pub fn stop_all_for_test(&self) {
        for handle in self.workers.iter() {
            let _ = handle.cmd_tx.try_send(VssCmd::Stop());
        }
    }

    /// Run the worker-exit housekeeping ([VssMgr::clear_handle]) without a real
    /// worker, so tests can model a VSS worker that has exited.
    #[cfg(test)]
    pub fn clear_handle_for_test(&self, naddr: &IpAddr) {
        self.clear_handle(naddr);
    }

    /// Housekeeping function to remove (presumably stale/not-running) worker.
    /// Called when the worker run loop exits.
    ///
    /// Removes the entry only when its command channel is closed — i.e. it
    /// still belongs to the exited worker. If [VssMgr::replace_worker]
    /// already replaced the entry with a live worker's handle, that handle is
    /// left alone (zipline#123): the exiting worker must not tear down its
    /// replacement.
    ///
    /// TODO: May need a way to alert the system when the VSS worker stops unexpectedly.
    fn clear_handle(&self, naddr: &IpAddr) {
        self.workers.remove_if(naddr, |_, h| h.cmd_tx.is_closed());
    }
}

/// Each VSS thread has a handle to it stored in the [VssMgr] `workers` map.
impl VssHandle {
    async fn send_command(&self, cmd: VssCmd) -> Result<(), VssSyncError> {
        self.cmd_tx
            .send(cmd)
            .await
            .map_err(|_| VssSyncError::ConnClosed)
    }

    /// Tell the worker to stop, without waiting: a full queue is dropped,
    /// and the worker then stops at its next look at its registration.
    fn tell_stop(&self) {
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
            vss_worker::vss_worker_loop(asm.clone(), vss_addr, registration, cmd_rx).await;
            // When we exit the worker loop, we are done but the handle is still sitting in
            // the manager. So we clean it out here:
            asm.vss_mgr.clear_handle(&node_addr);
            info!(target: VSS, "VSS worker for node {} has exited", node_addr);
            // TODO: Do we need to track somewhere that we are no longer in communication with this node?
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node() -> IpAddr {
        "fd5a:5052::50".parse().unwrap()
    }

    #[test]
    fn has_live_worker_false_without_entry() {
        let mgr = VssMgr::new();
        assert!(!mgr.has_live_worker(&node()));
    }

    #[test]
    fn has_live_worker_true_with_open_channel() {
        let mgr = VssMgr::new();
        let (cmd_tx, _cmd_rx) = mpsc::channel::<VssCmd>(1);
        mgr.insert_test_handle(node(), cmd_tx);
        assert!(mgr.has_live_worker(&node()));
    }

    #[test]
    fn has_live_worker_false_after_worker_exit() {
        let mgr = VssMgr::new();
        let (cmd_tx, cmd_rx) = mpsc::channel::<VssCmd>(1);
        mgr.insert_test_handle(node(), cmd_tx);
        // The worker exits: its receiver drops before clear_handle runs.
        drop(cmd_rx);
        assert!(
            !mgr.has_live_worker(&node()),
            "a closed channel is not a live worker, even before clear_handle"
        );
        mgr.clear_handle(&node());
        assert!(
            mgr.get_handle(&node()).is_none(),
            "clear_handle drops the entry"
        );
        assert!(!mgr.has_live_worker(&node()));
    }

    /// zl-zipline#252: stopping a worker never waits on it, even when its command queue
    /// is full behind calls waiting out their timeouts over a dead link, and
    /// its map entry is gone at once.
    #[test]
    fn stop_worker_removes_the_entry_without_waiting() {
        let mgr = VssMgr::new();
        let (cmd_tx, _cmd_rx) = mpsc::channel::<VssCmd>(1);
        mgr.insert_test_handle(node(), cmd_tx.clone());
        // The queue is full: the worker is busy with an earlier command.
        cmd_tx.try_send(VssCmd::Push).unwrap();

        // Returns at once: it is not async, so it cannot wait for room.
        mgr.stop_worker(&node());
        assert!(mgr.get_handle(&node()).is_none());
        assert!(!mgr.has_live_worker(&node()));
    }

    /// The `replace_worker` map effect: the old handle is overwritten by
    /// the new one, then the old worker exits and runs `clear_handle`. The
    /// replacement stays live (no false `false` across a restart).
    #[test]
    fn has_live_worker_true_across_restart() {
        let mgr = VssMgr::new();
        let (old_tx, old_rx) = mpsc::channel::<VssCmd>(1);
        mgr.insert_test_handle(node(), old_tx);
        let (new_tx, _new_rx) = mpsc::channel::<VssCmd>(1);
        mgr.insert_test_handle(node(), new_tx);
        drop(old_rx);
        mgr.clear_handle(&node());
        assert!(mgr.has_live_worker(&node()));
    }
}
