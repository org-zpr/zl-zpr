//! The Puncher: opens a path through this Zode's NAT toward a peer by
//! sending ZBOLT `Punch` datagrams (docs/ZBOLT.md, "Punching").
//!
//! A punch run sends one punch at once, then one every [PUNCH_INTERVAL],
//! until [LINK_UP_WINDOW] has passed since the run started (P3). There is at
//! most one run per peer CN: starting a run for a CN that already has one
//! replaces it and its window.
//!
//! The Puncher decides only *how* a path is opened. *Whether* one should be
//! opened, and when to stop early, is the link layer's decision
//! (`zode_links::punch_target`, P1, P2 and P4). It sends through a function
//! it is given, so it knows nothing of sockets, queues, links or ZDP.

use crate::zode_link_record::LINK_UP_WINDOW;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::task::AbortHandle;

/// How often a punch run sends a punch (P3).
pub const PUNCH_INTERVAL: Duration = Duration::from_secs(1);

/// The function a [Puncher] sends one punch to a destination with.
pub type SendPunch = Arc<dyn Fn(SocketAddr) + Send + Sync>;

/// Runs punch runs, at most one per peer CN.
pub struct Puncher {
    /// Sends one punch.
    send: SendPunch,
    /// The running (or finished) run of each peer CN, by CN. A finished
    /// run's handle stays until the CN's next run or cancel; aborting a
    /// finished task does nothing.
    runs: Mutex<HashMap<String, AbortHandle>>,
}

impl Puncher {
    /// A Puncher that sends each punch with `send`.
    pub fn new(send: SendPunch) -> Self {
        Self {
            send,
            runs: Mutex::new(HashMap::new()),
        }
    }

    /// Start a punch run toward `dst` for the peer `peer_cn` (P2, P3). A run
    /// already under way for `peer_cn` is replaced: the new one starts its
    /// own window, toward the new `dst`. The window starts now, however late
    /// the run's task first runs.
    ///
    /// Must be called on the node's `LocalSet` (as `apply_topology` is). Runs
    /// are local tasks on that same thread, so none of them can be in the
    /// middle of a send while this or [Puncher::cancel] runs there: once
    /// either returns, a replaced or cancelled run sends nothing more.
    pub fn open_path(&self, peer_cn: &str, dst: SocketAddr) {
        let window_ends = tokio::time::Instant::now() + LINK_UP_WINDOW;
        let task = tokio::task::spawn_local(punch_run(self.send.clone(), dst, window_ends));
        let previous = self
            .runs
            .lock()
            .unwrap()
            .insert(peer_cn.to_owned(), task.abort_handle());
        if let Some(previous) = previous {
            previous.abort();
        }
    }

    /// Stop the punch run for the peer `peer_cn`, if there is one (P4).
    pub fn cancel(&self, peer_cn: &str) {
        if let Some(run) = self.runs.lock().unwrap().remove(peer_cn) {
            run.abort();
        }
    }
}

impl Drop for Puncher {
    /// Stop every run: none outlives the Zode that started it (P4).
    fn drop(&mut self) {
        for run in self.runs.lock().unwrap().values() {
            run.abort();
        }
    }
}

/// One punch run toward `dst`: a punch at once, then one every
/// [PUNCH_INTERVAL], until `window_ends` (P3).
async fn punch_run(send: SendPunch, dst: SocketAddr, window_ends: tokio::time::Instant) {
    let mut ticks = tokio::time::interval(PUNCH_INTERVAL);
    // A late tick (a busy runtime) is not made up with a burst of punches.
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        ticks.tick().await;
        if tokio::time::Instant::now() >= window_ends {
            return;
        }
        send(dst);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::sync::mpsc;
    use tokio::time::Instant;

    /// A Puncher whose punches are sent, with the time each was sent, to
    /// the returned channel.
    fn recording_puncher() -> (Puncher, mpsc::UnboundedReceiver<(Instant, SocketAddr)>) {
        let (tx, rx) = mpsc::unbounded_channel();
        let send: SendPunch = Arc::new(move |dst| {
            tx.send((Instant::now(), dst)).unwrap();
        });
        (Puncher::new(send), rx)
    }

    /// The punches sent so far: (whole seconds since `start`, destination).
    fn sent(
        rx: &mut mpsc::UnboundedReceiver<(Instant, SocketAddr)>,
        start: Instant,
    ) -> Vec<(u64, SocketAddr)> {
        let mut punches = Vec::new();
        while let Ok((at, dst)) = rx.try_recv() {
            punches.push(((at - start).as_secs(), dst));
        }
        punches
    }

    /// Run `test` on a `LocalSet`, where the node runs the Puncher.
    async fn local(test: impl std::future::Future<Output = ()>) {
        tokio::task::LocalSet::new().run_until(test).await
    }

    fn addr(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    /// P3: a run punches at 0, 1, ..., 9 s and then stops.
    #[tokio::test(start_paused = true)]
    async fn test_run_punches_every_second_for_the_window() {
        local(async {
            let (puncher, mut rx) = recording_puncher();
            let dst = addr("192.0.2.7:5000");
            let start = Instant::now();
            puncher.open_path("zb", dst);
            tokio::time::sleep(LINK_UP_WINDOW * 3).await;
            let expected: Vec<_> = (0..10).map(|s| (s, dst)).collect();
            assert_eq!(sent(&mut rx, start), expected);
        })
        .await
    }

    /// P2/P3: opening a path again mid-run replaces the run: its window
    /// starts again, toward the new destination.
    #[tokio::test(start_paused = true)]
    async fn test_restart_replaces_the_run_and_its_window() {
        local(async {
            let (puncher, mut rx) = recording_puncher();
            let (old, new) = (addr("192.0.2.7:5000"), addr("192.0.2.8:6000"));
            let start = Instant::now();
            puncher.open_path("zb", old);
            tokio::time::sleep(Duration::from_millis(4500)).await;
            puncher.open_path("zb", new);
            tokio::time::sleep(LINK_UP_WINDOW * 3).await;
            let mut expected: Vec<_> = (0..5).map(|s| (s, old)).collect();
            // The new run starts at 4.5 s: punches at 4.5, 5.5, ..., 13.5 s.
            expected.extend((4..14).map(|s| (s, new)));
            assert_eq!(sent(&mut rx, start), expected);
        })
        .await
    }

    /// P4: cancel stops a run; cancelling a CN with no run does nothing.
    #[tokio::test(start_paused = true)]
    async fn test_cancel_stops_the_run() {
        local(async {
            let (puncher, mut rx) = recording_puncher();
            let dst = addr("192.0.2.7:5000");
            let start = Instant::now();
            puncher.cancel("nobody");
            puncher.open_path("zb", dst);
            tokio::time::sleep(Duration::from_millis(2500)).await;
            puncher.cancel("zb");
            tokio::time::sleep(LINK_UP_WINDOW * 3).await;
            assert_eq!(sent(&mut rx, start), vec![(0, dst), (1, dst), (2, dst)]);
        })
        .await
    }

    /// Runs for two CNs are independent: cancelling one leaves the other's
    /// cadence alone.
    #[tokio::test(start_paused = true)]
    async fn test_two_peers_run_independently() {
        local(async {
            let (puncher, mut rx) = recording_puncher();
            let (zb, zc) = (addr("192.0.2.7:5000"), addr("192.0.2.9:7000"));
            let start = Instant::now();
            puncher.open_path("zb", zb);
            tokio::time::sleep(Duration::from_millis(500)).await;
            puncher.open_path("zc", zc);
            tokio::time::sleep(Duration::from_secs(2)).await;
            puncher.cancel("zb");
            tokio::time::sleep(LINK_UP_WINDOW * 3).await;
            let punches = sent(&mut rx, start);
            let to = |dst| -> Vec<u64> {
                punches
                    .iter()
                    .filter(|(_, d)| *d == dst)
                    .map(|(s, _)| *s)
                    .collect()
            };
            assert_eq!(to(zb), vec![0, 1, 2]);
            assert_eq!(to(zc), (0..10).collect::<Vec<_>>());
        })
        .await
    }

    /// P3 (p104 codex review): the window is measured from `open_path`,
    /// not from when the run's task first gets to run. A run whose task is
    /// first polled 5.5 s late punches only for what is left of its window.
    #[tokio::test(start_paused = true)]
    async fn test_window_starts_at_open_path() {
        local(async {
            let (puncher, mut rx) = recording_puncher();
            let dst = addr("192.0.2.7:5000");
            let start = Instant::now();
            puncher.open_path("zb", dst);
            // Moves the clock before the spawned run is first polled.
            tokio::time::advance(Duration::from_millis(5500)).await;
            tokio::time::sleep(LINK_UP_WINDOW * 3).await;
            let expected: Vec<_> = (5..10).map(|s| (s, dst)).collect();
            assert_eq!(sent(&mut rx, start), expected);
        })
        .await
    }

    /// Dropping the Puncher (the Zode stops) stops its runs (P4).
    #[tokio::test(start_paused = true)]
    async fn test_drop_stops_every_run() {
        local(async {
            let (puncher, mut rx) = recording_puncher();
            let dst = addr("192.0.2.7:5000");
            let start = Instant::now();
            puncher.open_path("zb", dst);
            tokio::time::sleep(Duration::from_millis(1500)).await;
            drop(puncher);
            tokio::time::sleep(LINK_UP_WINDOW * 3).await;
            assert_eq!(sent(&mut rx, start), vec![(0, dst), (1, dst)]);
        })
        .await
    }
}
