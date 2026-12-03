//! The visa service's clock, as this node estimates it (zl-zipline#281).
//!
//! Every time the visa service issues -- a visa's expiry, an
//! authentication's expiry, a login nonce's expiry -- is an absolute time
//! on the visa service's wall clock. A node that compared those times with
//! its own wall clock would drop traffic early when its clock runs fast,
//! and forward it late when its clock runs slow. So the node learns the
//! visa service's clock over VS-API instead: the `authenticate` and `ping`
//! replies carry `vsNowMs`, the visa service's wall clock read while it
//! handled the call, and [VsClock] keeps the offset between that and the
//! node's own wall clock. Every comparison of a time the visa service
//! issued with "now" uses [VsClock::now].

use std::sync::atomic::{AtomicI64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// The offset value that means "no sample yet". No real offset reaches it:
/// both clocks are non-negative milliseconds that fit an `i64`, so their
/// difference is greater than `i64::MIN`.
const NO_SAMPLE: i64 = i64::MIN;

/// The visa service's wall clock, estimated as this node's wall clock plus
/// an offset measured over VS-API. One instance per process, shared by the
/// VS-API connection, which records the samples, and by everything that
/// compares a time the visa service issued with "now".
///
/// **The error is one-sided, by construction.** A sample pairs `sent_at`,
/// this node's wall clock read just before it sent the request, with
/// `vsNowMs`, which the visa service read while it handled the request, so
/// no earlier than `sent_at`. The offset `vsNowMs - sent_at` is therefore
/// never smaller than the true offset: the estimate is never behind the
/// visa service's clock. It is ahead by at most the request's round trip
/// (plus 1 ms of rounding, below), which for a ping is at most
/// `VSAPI_PING_TIMEOUT` (3 s). A visa can only expire *early* by that much,
/// never late. A delayed reply only makes the estimate run further ahead.
///
/// **The offset is against the wall clock, not a monotonic clock.** A
/// monotonic clock stops while the machine is suspended, so after a resume
/// it would lag, and visas would expire late. The wall clock stays right
/// across a suspend. A step of the wall clock between two samples (an NTP
/// correction, an operator setting the time) skews the estimate until the
/// next ping corrects it, within the 5 s ping interval.
///
/// **The offset is kept when the VS-API session ends.** The visa service's
/// clock did not change; the next `authenticate` refreshes it.
///
/// The offset is an atomic, so the fast path reads it without a lock.
#[derive(Debug)]
pub struct VsClock {
    /// `vsNowMs - sent_at` of the newest sample, in milliseconds, or
    /// [NO_SAMPLE].
    offset_ms: AtomicI64,
}

impl Default for VsClock {
    /// A clock with no sample yet: it reads this node's own wall clock.
    fn default() -> Self {
        VsClock {
            offset_ms: AtomicI64::new(NO_SAMPLE),
        }
    }
}

impl VsClock {
    /// Record a sample: `sent_at` is this node's wall clock read just before
    /// the request went out, `vs_now_ms` the reply's `vsNowMs`. A
    /// `vs_now_ms` of 0 means the visa service did not send it, and is
    /// ignored, as is one too large to be a real time.
    ///
    /// ponytail: newest sample wins; keep the min-RTT sample of a window if
    /// RTT jitter ever matters.
    pub fn record(&self, sent_at: SystemTime, vs_now_ms: u64) {
        let Ok(vs_now_ms) = i64::try_from(vs_now_ms) else {
            return;
        };
        if vs_now_ms == 0 {
            return;
        }
        // `vsNowMs` is truncated to the millisecond, so the visa service
        // read its clock before `vs_now_ms + 1`; `sent_at` truncated only
        // makes the offset larger. Together they keep the estimate from
        // ever falling behind.
        let offset = vs_now_ms + 1 - unix_ms(sent_at);
        self.offset_ms.store(offset, Ordering::Relaxed);
    }

    /// The visa service's wall clock now, as this node estimates it: its
    /// own wall clock plus the offset of the newest sample, or its own wall
    /// clock alone before the first sample.
    pub fn now(&self) -> SystemTime {
        self.now_at(SystemTime::now())
    }

    /// The offset of the newest sample, the visa service's clock minus this
    /// node's, in milliseconds; `None` before the first sample. For display
    /// (`ph-cli visa show`, zl-zipline#321): comparisons use [VsClock::now].
    pub fn offset_ms(&self) -> Option<i64> {
        let offset = self.offset_ms.load(Ordering::Relaxed);
        (offset != NO_SAMPLE).then_some(offset)
    }

    /// [VsClock::now] at the local wall-clock time `local`.
    fn now_at(&self, local: SystemTime) -> SystemTime {
        let offset = self.offset_ms.load(Ordering::Relaxed);
        if offset == NO_SAMPLE {
            return local;
        }
        let shift = Duration::from_millis(offset.unsigned_abs());
        let shifted = if offset >= 0 {
            local.checked_add(shift)
        } else {
            local.checked_sub(shift)
        };
        // Out of `SystemTime`'s range only for an absurd sample; `record`
        // keeps both clocks within `i64` milliseconds, so it cannot happen.
        shifted.unwrap_or(local)
    }
}

/// `t` in whole Unix milliseconds, truncated; 0 before the epoch.
fn unix_ms(t: SystemTime) -> i64 {
    t.duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A local wall-clock time, `ms` Unix milliseconds.
    fn at_ms(ms: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_millis(ms)
    }

    /// Before the first sample, the clock is this node's own wall clock.
    #[test]
    fn no_sample_reads_the_local_clock() {
        let clock = VsClock::default();
        assert_eq!(clock.now_at(at_ms(5_000)), at_ms(5_000));
    }

    /// `offset_ms` is `None` before the first sample, then the newest
    /// sample's offset, 1 ms of rounding included (zl-zipline#321).
    #[test]
    fn offset_ms_is_none_until_the_first_sample() {
        let clock = VsClock::default();
        assert_eq!(clock.offset_ms(), None);
        clock.record(at_ms(100_000), 160_000);
        assert_eq!(clock.offset_ms(), Some(60_001));
        clock.record(at_ms(100_000), 40_000);
        assert_eq!(clock.offset_ms(), Some(-59_999));
    }

    /// The one-sided error: whenever, between the send and the reply, the
    /// visa service read its clock, the estimate is never behind the visa
    /// service's true clock, and ahead of it by at most the round trip plus
    /// the 1 ms of rounding. Both for a visa service ahead of this node and
    /// for one behind it.
    #[test]
    fn the_estimate_is_never_behind_and_at_most_one_round_trip_ahead() {
        let sent = 1_000_000u64;
        let rtt = 300u64;
        // The visa service's clock minus this node's, in ms.
        for true_offset in [60_000i64, -60_000, 0, 7] {
            for read_after_send in [0, 1, 150, rtt] {
                let clock = VsClock::default();
                let vs_read = (sent + read_after_send) as i64 + true_offset;
                clock.record(at_ms(sent), vs_read as u64);
                // Look at the clock some time after the reply came back.
                let local = sent + rtt + 10_000;
                let truth = at_ms((local as i64 + true_offset) as u64);
                let estimate = clock.now_at(at_ms(local));
                assert!(
                    estimate >= truth,
                    "offset {true_offset}, read {read_after_send} ms after send: behind"
                );
                assert!(
                    estimate <= truth + Duration::from_millis(rtt + 1),
                    "offset {true_offset}, read {read_after_send} ms after send: too far ahead"
                );
            }
        }
    }

    /// A visa service 60 s ahead, and one 60 s behind: the estimate moves
    /// this node's clock by the offset.
    #[test]
    fn positive_and_negative_offsets() {
        let clock = VsClock::default();
        clock.record(at_ms(100_000), 160_000);
        assert_eq!(clock.now_at(at_ms(200_000)), at_ms(260_001));
        clock.record(at_ms(100_000), 40_000);
        assert_eq!(clock.now_at(at_ms(200_000)), at_ms(140_001));
    }

    /// The newest sample wins, even when an older one had a shorter round
    /// trip.
    #[test]
    fn the_newest_sample_wins() {
        let clock = VsClock::default();
        clock.record(at_ms(100_000), 100_000);
        clock.record(at_ms(105_000), 165_000);
        assert_eq!(clock.now_at(at_ms(200_000)), at_ms(260_001));
    }

    /// Overlapping samples (a ping in flight while `authenticate` runs): the
    /// reply recorded last wins even if its request went out first, and the
    /// estimate is still never behind the visa service's clock, because
    /// every sample on its own is never behind.
    #[test]
    fn overlapping_samples_keep_the_estimate_from_falling_behind() {
        // The visa service runs 60 s ahead of this node.
        let truth_at = |local: u64| at_ms(local + 60_000);
        let clock = VsClock::default();
        // Request A goes out at 100_000, request B at 100_500. B's reply
        // (the VS read its clock at local 100_600) lands first, A's (read at
        // local 100_900) last.
        clock.record(at_ms(100_500), 160_600);
        clock.record(at_ms(100_000), 160_900);
        let estimate = clock.now_at(at_ms(200_000));
        assert_eq!(estimate, at_ms(260_901), "the last recorded sample wins");
        assert!(estimate >= truth_at(200_000));
        assert!(estimate <= truth_at(200_000) + Duration::from_millis(900 + 1));
    }

    /// A step of the local wall clock moves the estimate with it until the
    /// next sample, which corrects it: after the step, the visa service's
    /// clock is 60 s ahead of a local clock that jumped back 30 s, so 90 s.
    #[test]
    fn a_wall_clock_step_is_corrected_by_the_next_sample() {
        let clock = VsClock::default();
        clock.record(at_ms(100_000), 160_000);
        // The local clock steps back 30 s: when it reads 160_000, the visa
        // service reads 250_000. Until the next sample the estimate is 30 s
        // behind (220_001), so visas expire late for up to one ping interval.
        assert_eq!(clock.now_at(at_ms(160_000)), at_ms(220_001));
        // The next ping, sent at local 165_000, read by the VS at 255_000.
        clock.record(at_ms(165_000), 255_000);
        assert_eq!(clock.now_at(at_ms(170_000)), at_ms(260_001));
    }

    /// A `vsNowMs` of 0 means the visa service did not send one: no sample,
    /// and an earlier sample stands.
    #[test]
    fn a_zero_vs_now_is_ignored() {
        let clock = VsClock::default();
        clock.record(at_ms(100_000), 0);
        assert_eq!(clock.now_at(at_ms(200_000)), at_ms(200_000));
        clock.record(at_ms(100_000), 160_000);
        clock.record(at_ms(100_000), 0);
        assert_eq!(clock.now_at(at_ms(200_000)), at_ms(260_001));
    }
}
