//! The probe budget (docs/ZBOLT.md, "Sending"; hard requirement H1 in
//! "LAN candidates"): every Probe and ProbeReply a Zode sends counts against a
//! per-Zode token bucket and a per-destination limit, both compiled-in.
//!
//! [ProbeBudget::admit_at] is called from one place only, the ZBOLT egress
//! guard (`zbolt::check_egress`), which every ZBOLT datagram that leaves a
//! Zode passes. Nothing can raise or reset the limits: there is no setter, no
//! configuration path, and the budget lives on the `Assembly`, which lives
//! as long as the process.
//!
//! The budget meters wall-clock time with `std::time::Instant`: the
//! fastpath that calls it runs on plain OS threads, not in a tokio runtime.

use std::collections::VecDeque;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Probes and replies a Zode may send per second, sustained.
pub const PROBE_BUDGET_RATE: u32 = 20;

/// Probes and replies a Zode may send at once after a quiet period.
pub const PROBE_BUDGET_BURST: u32 = 120;

/// Probes and replies a Zode may send to one destination IP in any
/// [PROBE_DEST_WINDOW].
pub const PROBE_DEST_MAX: usize = 24;

/// The sliding window [PROBE_DEST_MAX] is counted over.
pub const PROBE_DEST_WINDOW: Duration = Duration::from_secs(60);

/// Nanoseconds in a second: the bucket's unit of one token.
const NANOS_PER_SEC: u128 = 1_000_000_000;

/// Why [ProbeBudget::admit_at] refused a datagram.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BudgetExceeded {
    /// The per-Zode token bucket is empty.
    Zode,
    /// The destination has had [PROBE_DEST_MAX] datagrams in the last
    /// [PROBE_DEST_WINDOW].
    Destination,
}

/// The limits a [ProbeBudget] enforces. Outside tests they are always the
/// constants above ([Limits::default]).
#[derive(Debug, Clone, Copy)]
struct Limits {
    /// Tokens added per second.
    rate: u32,
    /// The bucket's capacity, and its content when the budget is created.
    burst: u32,
    /// Datagrams per destination per [PROBE_DEST_WINDOW].
    dest_max: usize,
}

impl Default for Limits {
    /// The compiled-in limits.
    fn default() -> Self {
        Limits {
            rate: PROBE_BUDGET_RATE,
            burst: PROBE_BUDGET_BURST,
            dest_max: PROBE_DEST_MAX,
        }
    }
}

impl Limits {
    /// The most sends the bucket can admit in one [PROBE_DEST_WINDOW], so
    /// the most entries the send log can hold: `BURST + RATE * 60` = 1320
    /// for the compiled-in limits (about 50 KiB).
    fn log_max(&self) -> usize {
        let per_window = u64::from(self.rate) * PROBE_DEST_WINDOW.as_secs();
        usize::try_from(u64::from(self.burst).saturating_add(per_window)).unwrap_or(usize::MAX)
    }
}

/// The per-Zode token bucket, in integer arithmetic: one token is
/// [NANOS_PER_SEC] units and each nanosecond adds `rate` units, so over any
/// interval `[a, b]` it admits at most `burst + floor((b - a) * rate)`.
#[derive(Debug, Default)]
struct Bucket {
    /// The bucket's content, in units of 1/[NANOS_PER_SEC] token.
    units: u128,
    /// When `units` was last brought up to date. `None` until the first
    /// call: a new bucket is full.
    updated: Option<Instant>,
}

impl Bucket {
    /// Bring the bucket's content up to `now`: add the tokens earned since
    /// the last update, up to the capacity. Takes nothing.
    fn refill(&mut self, now: Instant, limits: &Limits) {
        let capacity = u128::from(limits.burst) * NANOS_PER_SEC;
        self.units = match self.updated {
            None => capacity,
            Some(updated) => {
                let elapsed = now.saturating_duration_since(updated).as_nanos();
                let earned = elapsed.saturating_mul(u128::from(limits.rate));
                self.units.saturating_add(earned).min(capacity)
            }
        };
        self.updated = Some(now);
    }

    /// Whether the bucket holds at least one whole token.
    fn has_token(&self) -> bool {
        self.units >= NANOS_PER_SEC
    }

    /// Take one token. The caller has checked [Self::has_token]; the
    /// subtraction saturates so this path cannot panic regardless.
    fn take_token(&mut self) {
        self.units = self.units.saturating_sub(NANOS_PER_SEC);
    }
}

/// What a [ProbeBudget] remembers.
#[derive(Debug, Default)]
struct BudgetState {
    /// The per-Zode token bucket.
    bucket: Bucket,
    /// Every send admitted in the last [PROBE_DEST_WINDOW], oldest first,
    /// with its destination in canonical form.
    log: VecDeque<(Instant, IpAddr)>,
    /// The latest instant seen. A caller's clock is monotonic, but two
    /// threads may reach the lock out of order; time here never goes back.
    latest: Option<Instant>,
}

/// The probe budget: the per-Zode and per-destination limits of H1, shared
/// by every fastpath worker through the `Assembly`.
#[derive(Debug, Default)]
pub struct ProbeBudget {
    /// The bucket and the send log, behind one lock so a send is admitted
    /// by both limits or by neither.
    state: Mutex<BudgetState>,
    /// The limits; the compiled-in constants outside tests.
    limits: Limits,
}

impl ProbeBudget {
    /// Admit one Probe or ProbeReply to `dst` at `now`. Both limits are
    /// checked first: the per-Zode bucket must have a token (else
    /// [BudgetExceeded::Zode]), and fewer than `dest_max` sends may have
    /// gone to `dst.to_canonical()` in the last [PROBE_DEST_WINDOW] (else
    /// [BudgetExceeded::Destination]). Only if both pass is anything
    /// consumed: the token is taken and the send logged. A refused datagram
    /// changes neither limit.
    pub(crate) fn admit_at(&self, dst: IpAddr, now: Instant) -> Result<(), BudgetExceeded> {
        let dst = dst.to_canonical();
        let limits = &self.limits;
        // A poisoned lock means a thread panicked mid-update; refuse rather
        // than trust the state (fail closed).
        let Ok(mut state) = self.state.lock() else {
            return Err(BudgetExceeded::Zode);
        };
        let now = state.latest.map_or(now, |latest| latest.max(now));
        state.latest = Some(now);

        // Forget sends that left the window.
        while let Some(&(sent, _)) = state.log.front() {
            if now.duration_since(sent) < PROBE_DEST_WINDOW {
                break;
            }
            state.log.pop_front();
        }
        state.bucket.refill(now, limits);

        // Check both limits before consuming either. The log never holds
        // more than the bucket can admit in one window; a full log would
        // mean the bucket is broken, so it denies (fail closed).
        debug_assert!(state.log.len() <= limits.log_max());
        if !state.bucket.has_token() || state.log.len() >= limits.log_max() {
            return Err(BudgetExceeded::Zode);
        }
        let to_dst = state.log.iter().filter(|(_, ip)| *ip == dst).count();
        if to_dst >= limits.dest_max {
            return Err(BudgetExceeded::Destination);
        }

        state.bucket.take_token();
        state.log.push_back((now, dst));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::zbolt::wire;
    use std::cmp::Reverse;
    use std::collections::{BinaryHeap, HashMap};
    use std::net::{Ipv4Addr, Ipv6Addr};

    impl ProbeBudget {
        /// A budget with other limits than the compiled-in ones: only the
        /// tests that show the H1 check fails without a limit use it.
        fn with_limits(limits: Limits) -> Self {
            ProbeBudget {
                state: Mutex::default(),
                limits,
            }
        }

        /// How many sends the log holds now.
        fn log_len(&self) -> usize {
            self.state.lock().unwrap().log.len()
        }
    }

    /// The IPv4 address `10.0.x.y` for `n = x * 256 + y`.
    fn ip(n: u32) -> IpAddr {
        IpAddr::V4(Ipv4Addr::from(0x0A00_0000 | n))
    }

    /// The first 120 sends at one instant pass (to distinct IPs), the 121st
    /// is refused by the Zode limit; 50 ms later one more token has been
    /// earned; over the next second exactly 20 more pass.
    #[test]
    fn test_burst_then_rate() {
        let budget = ProbeBudget::default();
        let t0 = Instant::now();
        for n in 0..PROBE_BUDGET_BURST {
            assert_eq!(budget.admit_at(ip(n), t0), Ok(()), "send {n}");
        }
        assert_eq!(budget.admit_at(ip(1000), t0), Err(BudgetExceeded::Zode));
        let t1 = t0 + Duration::from_millis(50);
        assert_eq!(budget.admit_at(ip(1001), t1), Ok(()));
        assert_eq!(budget.admit_at(ip(1002), t1), Err(BudgetExceeded::Zode));
        let mut admitted = 0;
        for ms in 1..=1000 {
            if budget
                .admit_at(ip(2000 + ms), t1 + Duration::from_millis(ms.into()))
                .is_ok()
            {
                admitted += 1;
            }
        }
        assert_eq!(admitted, PROBE_BUDGET_RATE);
    }

    /// 24 sends to one destination pass and the 25th is refused by the
    /// destination limit; it is still refused just before the first send
    /// leaves the 60 s window, and passes when it has.
    #[test]
    fn test_destination_limit_slides() {
        let budget = ProbeBudget::default();
        let t0 = Instant::now();
        for _ in 0..PROBE_DEST_MAX {
            assert_eq!(budget.admit_at(ip(1), t0), Ok(()));
        }
        assert_eq!(budget.admit_at(ip(1), t0), Err(BudgetExceeded::Destination));
        let almost = t0 + PROBE_DEST_WINDOW - Duration::from_millis(1);
        assert_eq!(
            budget.admit_at(ip(1), almost),
            Err(BudgetExceeded::Destination)
        );
        assert_eq!(budget.admit_at(ip(1), t0 + PROBE_DEST_WINDOW), Ok(()));
    }

    /// An IPv4-mapped IPv6 destination is the same destination as its IPv4
    /// address: the two forms share one allowance.
    #[test]
    fn test_v4_mapped_destination_counts_as_its_v4_address() {
        let budget = ProbeBudget::default();
        let t0 = Instant::now();
        let v4 = Ipv4Addr::new(10, 0, 0, 1);
        let mapped = IpAddr::V6(v4.to_ipv6_mapped());
        for n in 0..PROBE_DEST_MAX {
            let dst = if n % 2 == 0 { IpAddr::V4(v4) } else { mapped };
            assert_eq!(budget.admit_at(dst, t0), Ok(()));
        }
        assert_eq!(
            budget.admit_at(mapped, t0),
            Err(BudgetExceeded::Destination)
        );
        assert_eq!(
            budget.admit_at(IpAddr::V4(v4), t0),
            Err(BudgetExceeded::Destination)
        );
    }

    /// A datagram refused by either limit takes no token and adds no log
    /// entry.
    #[test]
    fn test_a_refused_datagram_consumes_nothing() {
        // Refused by the destination limit: the bucket keeps its tokens.
        let budget = ProbeBudget::default();
        let t0 = Instant::now();
        for _ in 0..PROBE_DEST_MAX {
            budget.admit_at(ip(1), t0).unwrap();
        }
        assert_eq!(budget.admit_at(ip(1), t0), Err(BudgetExceeded::Destination));
        assert_eq!(budget.log_len(), PROBE_DEST_MAX);
        let left = PROBE_BUDGET_BURST as usize - PROBE_DEST_MAX;
        for n in 0..left {
            assert_eq!(budget.admit_at(ip(100 + n as u32), t0), Ok(()), "send {n}");
        }
        assert_eq!(budget.admit_at(ip(999), t0), Err(BudgetExceeded::Zode));

        // Refused by the Zode limit: no log entry, so the destination keeps
        // its allowance once tokens return.
        assert_eq!(budget.log_len(), PROBE_BUDGET_BURST as usize);
        for _ in 0..10 {
            assert_eq!(budget.admit_at(ip(7), t0), Err(BudgetExceeded::Zode));
        }
        assert_eq!(budget.log_len(), PROBE_BUDGET_BURST as usize);
        let later = t0 + Duration::from_secs(2);
        for n in 0..PROBE_DEST_MAX {
            assert_eq!(budget.admit_at(ip(7), later), Ok(()), "send {n}");
        }
    }

    /// Hammering one destination cannot drain the per-Zode bucket: after 24
    /// sends to X, 1 000 more attempts to X are all refused by the
    /// destination limit, and the remaining 96 tokens still go to 96 other
    /// destinations at the same instant.
    #[test]
    fn test_hammering_one_destination_leaves_the_zode_bucket_untouched() {
        let budget = ProbeBudget::default();
        let t0 = Instant::now();
        for _ in 0..PROBE_DEST_MAX {
            budget.admit_at(ip(1), t0).unwrap();
        }
        for _ in 0..1000 {
            assert_eq!(budget.admit_at(ip(1), t0), Err(BudgetExceeded::Destination));
        }
        for n in 0..(PROBE_BUDGET_BURST as usize - PROBE_DEST_MAX) {
            assert_eq!(budget.admit_at(ip(100 + n as u32), t0), Ok(()), "send {n}");
        }
        assert_eq!(budget.admit_at(ip(999), t0), Err(BudgetExceeded::Zode));
    }

    /// The send log's bound for the compiled-in limits: `BURST + RATE * 60`.
    const PROBE_LOG_MAX: usize = 1320;

    /// SplitMix64: a small, seedable PRNG for the property test (no `rand`
    /// in the tree).
    struct SplitMix64(u64);

    impl SplitMix64 {
        /// The next 64 random bits.
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        }

        /// A number in `lo..=hi`.
        fn range(&mut self, lo: u64, hi: u64) -> u64 {
            lo + self.next() % (hi - lo + 1)
        }
    }

    /// The four "hot" destinations every seed keeps returning to, so the
    /// destination limit is exercised; the first is also used in its
    /// IPv4-mapped IPv6 form.
    const HOT: [Ipv4Addr; 4] = [
        Ipv4Addr::new(192, 168, 1, 10),
        Ipv4Addr::new(192, 168, 1, 11),
        Ipv4Addr::new(10, 1, 0, 5),
        Ipv4Addr::new(172, 16, 0, 9),
    ];

    /// A destination for one attempt: usually a hot one (sometimes the
    /// first in its mapped form), else one of 5 000 cold ones.
    fn destination(rng: &mut SplitMix64) -> IpAddr {
        match rng.range(0, 9) {
            0 => IpAddr::V6(HOT[0].to_ipv6_mapped()),
            1..=5 => IpAddr::V4(HOT[rng.range(0, 3) as usize]),
            _ => IpAddr::V6(Ipv6Addr::new(
                0xfd00,
                0,
                0,
                0,
                0,
                0,
                0,
                rng.range(0, 4999) as u16,
            )),
        }
    }

    /// What one seed's run of the generator produced.
    struct Run {
        /// Every admitted send: its offset from the start and its
        /// destination in canonical form.
        admitted: Vec<(Duration, IpAddr)>,
        /// Whether any attempt was refused by the Zode limit.
        hit_zode: bool,
        /// Whether any attempt was refused by the destination limit.
        hit_destination: bool,
    }

    /// Drive `budget` with seed `seed`: 2 000 steps, each advancing time by
    /// 0 (often), 1-2 000 ms, or 61-120 s (rarely), then starting or
    /// restarting a probe run (`PROBES_PER_RUN` = 3 attempts at `t`,
    /// `t + 500 ms` and `t + 1 s`, interleaved with later steps), answering
    /// a received probe (one attempt), or a reconnect storm (1-200 attempts
    /// at one instant to one or many destinations). Every attempt goes
    /// through `admit_at`. Also checks after every admitted send that the
    /// log stays within `log_max`.
    fn drive(budget: &ProbeBudget, seed: u64) -> Run {
        let mut rng = SplitMix64(seed);
        let start = Instant::now();
        let mut now = Duration::ZERO;
        // Scheduled run attempts: (when, sequence number, destination).
        let mut scheduled: BinaryHeap<Reverse<(Duration, u64, IpAddr)>> = BinaryHeap::new();
        let mut seq = 0u64;
        let mut run = Run {
            admitted: Vec::new(),
            hit_zode: false,
            hit_destination: false,
        };
        // Every attempt is an encoded Probe or ProbeReply driven through
        // the egress guard itself, alternating between the two.
        let fields = wire::ProbeFields {
            key_id: [1; wire::KEY_ID_LEN],
            nonce: [2; wire::NONCE_LEN],
            tag: [3; wire::TAG_LEN],
        };
        let datagrams = [
            wire::encode(wire::Message::Probe(fields)),
            wire::encode(wire::Message::ProbeReply(fields)),
        ];
        let counters = crate::counters::FastpathCounters::default();
        let mut attempts = 0usize;
        let mut attempt = |at: Duration, dst: IpAddr, run: &mut Run| {
            attempts += 1;
            let datagram = &datagrams[attempts % 2];
            if super::super::check_egress_at(datagram, dst, budget, &counters, start + at) {
                run.admitted.push((at, dst.to_canonical()));
            } else if budget.state.lock().unwrap().bucket.has_token() {
                // A refusal consumes nothing and the bucket was brought up
                // to this instant: with a token left, the destination
                // limit refused it.
                run.hit_destination = true;
            } else {
                run.hit_zode = true;
            }
            assert!(
                budget.log_len() <= budget.limits.log_max(),
                "seed {seed}: log overflow"
            );
        };
        for _ in 0..2000 {
            now += match rng.range(0, 99) {
                0..=59 => Duration::ZERO,
                60..=97 => Duration::from_millis(rng.range(1, 2000)),
                _ => Duration::from_secs(rng.range(61, 120)),
            };
            while let Some(Reverse((at, _, dst))) = scheduled.peek().copied() {
                if at > now {
                    break;
                }
                scheduled.pop();
                attempt(at, dst, &mut run);
            }
            match rng.range(0, 9) {
                0..=4 => {
                    let dst = destination(&mut rng);
                    for offset_ms in [0, 500, 1000] {
                        seq += 1;
                        scheduled.push(Reverse((now + Duration::from_millis(offset_ms), seq, dst)));
                    }
                }
                5..=7 => attempt(now, destination(&mut rng), &mut run),
                _ => {
                    let one = destination(&mut rng);
                    let many = rng.next() % 2 == 0;
                    for _ in 0..rng.range(1, 200) {
                        let dst = if many { destination(&mut rng) } else { one };
                        attempt(now, dst, &mut run);
                    }
                }
            }
            // A run's first attempt is due at once.
            while let Some(Reverse((at, _, dst))) = scheduled.peek().copied() {
                if at > now {
                    break;
                }
                scheduled.pop();
                attempt(at, dst, &mut run);
            }
        }
        run
    }

    /// Check H1 on a log of admitted sends, in time order, against `limits`:
    /// for every admitted pair `i <= j`, `j - i + 1 <= burst +
    /// floor((t_j - t_i) * rate)` (the per-Zode bound); and for every IP,
    /// at most `dest_max` sends in any `[t_k, t_k + 60 s)` starting at an
    /// admitted `t_k` (the per-destination bound).
    fn check_h1(admitted: &[(Duration, IpAddr)], limits: &Limits) -> Result<(), String> {
        // Per-Zode. In units of 1/NANOS_PER_SEC token the bound reads
        // (j + 1 - burst) * G - t_j * rate <= i * G - t_i * rate with
        // G = NANOS_PER_SEC, so it is enough to compare each j with the
        // smallest right-hand side over i <= j.
        let g = NANOS_PER_SEC as i128;
        let rate = i128::from(limits.rate);
        let burst = i128::from(limits.burst);
        let mut min_rhs = i128::MAX;
        for (j, (t_j, _)) in admitted.iter().enumerate() {
            let t_j = t_j.as_nanos() as i128;
            let j = j as i128;
            min_rhs = min_rhs.min(j * g - t_j * rate);
            if (j + 1 - burst) * g - t_j * rate > min_rhs {
                return Err(format!(
                    "per-Zode bound exceeded at send {j} (t = {t_j} ns)"
                ));
            }
        }
        // Per-destination: a two-pointer sweep over each IP's send times.
        let mut by_ip: HashMap<IpAddr, Vec<Duration>> = HashMap::new();
        for (t, ip) in admitted {
            by_ip.entry(*ip).or_default().push(*t);
        }
        for (ip, times) in by_ip {
            let mut end = 0;
            for (k, t_k) in times.iter().enumerate() {
                while end < times.len() && times[end] < *t_k + PROBE_DEST_WINDOW {
                    end += 1;
                }
                if end - k > limits.dest_max {
                    return Err(format!(
                        "per-destination bound exceeded: {} sends to {ip} within 60 s of {t_k:?}",
                        end - k
                    ));
                }
            }
        }
        Ok(())
    }

    /// H1, as a property: whatever sequence of probe runs, restarts,
    /// received probes and reconnect storms is driven through the budget,
    /// what it admits never exceeds the per-Zode or the per-destination
    /// limit over any window, and its log stays bounded. Every seed must
    /// hit both limits, so the test is not vacuous.
    #[test]
    fn test_h1_budget_is_never_exceeded() {
        for seed in 0..64 {
            let budget = ProbeBudget::default();
            let run = drive(&budget, seed);
            assert_eq!(budget.limits.log_max(), PROBE_LOG_MAX);
            if let Err(e) = check_h1(&run.admitted, &Limits::default()) {
                panic!("seed {seed}: {e}");
            }
            assert!(run.hit_zode, "seed {seed} never hit the Zode limit");
            assert!(
                run.hit_destination,
                "seed {seed} never hit the destination limit"
            );
        }
    }

    /// Run the generator against a budget with `limits` and return whether
    /// `check_h1` against the compiled-in limits failed for some seed with
    /// an error containing `bound`.
    fn h1_fails_with(limits: Limits, bound: &str) -> bool {
        (0..64).any(|seed| {
            let budget = ProbeBudget::with_limits(limits);
            let run = drive(&budget, seed);
            matches!(check_h1(&run.admitted, &Limits::default()), Err(e) if e.contains(bound))
        })
    }

    /// The H1 check catches a budget without the per-Zode limit.
    #[test]
    fn test_h1_check_fails_without_the_zode_limit() {
        let limits = Limits {
            rate: u32::MAX,
            burst: u32::MAX,
            ..Limits::default()
        };
        assert!(h1_fails_with(limits, "per-Zode"));
    }

    /// The H1 check catches a budget without the per-destination limit.
    #[test]
    fn test_h1_check_fails_without_the_destination_limit() {
        let limits = Limits {
            dest_max: usize::MAX,
            ..Limits::default()
        };
        assert!(h1_fails_with(limits, "per-destination"));
    }
}
