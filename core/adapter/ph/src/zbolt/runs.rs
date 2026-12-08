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

    /// Whether the task for `peer_cn` is still running: started, and not
    /// yet ended, replaced or cancelled.
    pub fn is_running(&self, peer_cn: &str) -> bool {
        self.tasks
            .lock()
            .unwrap()
            .get(peer_cn)
            .is_some_and(|task| !task.is_finished())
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    /// A CN's task is running from its start until it ends or is
    /// cancelled; a CN with no task is not.
    #[tokio::test(start_paused = true)]
    async fn test_is_running_follows_the_task() {
        tokio::task::LocalSet::new()
            .run_until(async {
                let runs = RunSet::default();
                assert!(!runs.is_running("nobody"));
                runs.start("zb", tokio::time::sleep(Duration::from_secs(1)));
                assert!(runs.is_running("zb"));
                tokio::time::sleep(Duration::from_millis(1100)).await;
                assert!(!runs.is_running("zb"), "it ended");

                runs.start("zc", tokio::time::sleep(Duration::from_secs(10)));
                tokio::time::sleep(Duration::from_millis(100)).await;
                assert!(runs.is_running("zc"));
                runs.cancel("zc");
                assert!(!runs.is_running("zc"), "cancelled");
            })
            .await
    }
}
