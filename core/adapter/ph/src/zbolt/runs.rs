//! A registry of local tasks, at most one per peer CN: the punch runs of
//! the [Puncher](super::puncher::Puncher), and the link layer's probe
//! tasks (docs/ZBOLT.md).
//!
//! Starting a task for a CN replaces (aborts) the CN's earlier one, and
//! dropping the registry aborts every task, so none outlives the Zode that
//! started it.

use std::collections::HashMap;
use std::future::Future;
use std::sync::Mutex;
use tokio::task::AbortHandle;

/// Local tasks by peer CN, at most one per CN.
#[derive(Default)]
pub struct RunSet {
    /// The running (or finished) task of each peer CN. A finished task's
    /// handle stays until the CN's next start or cancel; aborting a
    /// finished task does nothing.
    tasks: Mutex<HashMap<String, AbortHandle>>,
}

impl RunSet {
    /// Spawn `task` on the current `LocalSet` as the task for `peer_cn`,
    /// aborting any earlier one.
    ///
    /// Must be called on the node's `LocalSet`. The tasks are local tasks
    /// on that same thread, so none of them is running while this or
    /// [RunSet::cancel] runs: once either returns, a replaced or cancelled
    /// task does nothing more.
    pub fn start(&self, peer_cn: &str, task: impl Future<Output = ()> + 'static) {
        let handle = tokio::task::spawn_local(task).abort_handle();
        let previous = self
            .tasks
            .lock()
            .unwrap()
            .insert(peer_cn.to_owned(), handle);
        if let Some(previous) = previous {
            previous.abort();
        }
    }

    /// Abort the task for `peer_cn`, if there is one.
    pub fn cancel(&self, peer_cn: &str) {
        if let Some(task) = self.tasks.lock().unwrap().remove(peer_cn) {
            task.abort();
        }
    }
}

impl Drop for RunSet {
    /// Abort every task: none outlives the Zode that started it.
    fn drop(&mut self) {
        for task in self.tasks.lock().unwrap().values() {
            task.abort();
        }
    }
}
