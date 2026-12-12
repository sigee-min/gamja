//! Randomized initial phase and per-tick jitter schedule SSOT for periodic timers.
//!
//! Prevents N-node thundering-herd synchronization by combining a uniform initial
//! start phase in `[0, base)` with uniform per-tick jitter in
//! `[base * (1 - bps/10_000), base * (1 + bps/10_000)]`.
#![forbid(unsafe_code)]

use crate::hash::{SPLITMIX_GAMMA, splitmix64};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

/// Default per-tick jitter amplitude (`±20%` = 2,000 basis points).
pub const DEFAULT_JITTER_BPS: u16 = 2_000;

/// Maximum supported per-tick jitter amplitude (`±50%` = 5,000 basis points).
const MAX_JITTER_BPS: u16 = 5_000;
const BPS_DENOM: u128 = 10_000;
const NANOS_PER_SEC: u128 = 1_000_000_000;
const MIN_NONZERO_INTERVAL: Duration = Duration::from_millis(1);

static FALLBACK_SEED_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Stateful periodic timer schedule with randomized initial phase and per-tick jitter.
///
/// Backed by a lightweight SplitMix64 PRNG seeded from OS entropy via `getrandom`
/// in production ([`Self::new_random`], [`Self::new_default`]) or an explicit
/// seed in deterministic unit tests ([`Self::from_seed`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JitterSchedule {
    base: Duration,
    jitter_bps: u16,
    state: u64,
}

impl JitterSchedule {
    /// Create a schedule seeded from OS entropy with `jitter_bps` clamped to `0..=5_000`.
    pub fn new_random(base: Duration, jitter_bps: u16) -> Self {
        Self::from_seed(base, jitter_bps, os_entropy_seed())
    }

    /// Create an OS-seeded schedule using [`DEFAULT_JITTER_BPS`] (`±20%`).
    pub fn new_default(base: Duration) -> Self {
        Self::new_random(base, DEFAULT_JITTER_BPS)
    }

    /// Create a deterministic schedule from an explicit `seed` (`jitter_bps` clamped to `0..=5_000`).
    pub const fn from_seed(base: Duration, jitter_bps: u16, seed: u64) -> Self {
        let clamped_bps = if jitter_bps > MAX_JITTER_BPS {
            MAX_JITTER_BPS
        } else {
            jitter_bps
        };
        Self {
            base,
            jitter_bps: clamped_bps,
            state: seed,
        }
    }

    /// Configured nominal base interval.
    pub const fn base(&self) -> Duration {
        self.base
    }

    /// Effective per-tick jitter amplitude in basis points (`0..=5_000`).
    pub const fn jitter_bps(&self) -> u16 {
        self.jitter_bps
    }

    /// Sample a uniform initial phase offset in `[Duration::ZERO, base)`.
    ///
    /// Returns [`Duration::ZERO`] when `base` is zero.
    pub fn initial_phase(&mut self) -> Duration {
        if self.base.is_zero() {
            return Duration::ZERO;
        }
        let base_ns = self.base.as_nanos();
        duration_from_nanos_u128(self.next_u128() % base_ns)
    }

    /// Sample the next periodic interval uniformly in
    /// `[base * (10_000 - jitter_bps) / 10_000, base * (10_000 + jitter_bps) / 10_000]`.
    ///
    /// Clamped to `>= 1ms` whenever `base > Duration::ZERO`; returns
    /// [`Duration::ZERO`] when `base` is zero.
    pub fn next_interval(&mut self) -> Duration {
        self.sample_interval(self.jitter_bps, MIN_NONZERO_INTERVAL)
    }

    /// Sample the next deadline-bounded periodic interval uniformly in
    /// `[base * (10_000 - jitter_bps) / 10_000, base]`.
    ///
    /// Unlike [`Self::next_interval`], the returned delay never exceeds `base`,
    /// preserving liveness and freshness deadlines while still desynchronizing
    /// peers. Clamped to `>= min(1ms, base)` whenever `base > Duration::ZERO`;
    /// returns [`Duration::ZERO`] when `base` is zero.
    pub fn next_bounded_interval(&mut self) -> Duration {
        self.sample_interval(0, MIN_NONZERO_INTERVAL.min(self.base))
    }

    fn sample_interval(&mut self, upper_bps: u16, floor: Duration) -> Duration {
        if self.base.is_zero() {
            return Duration::ZERO;
        }
        let base_ns = self.base.as_nanos();
        let bps = u128::from(self.jitter_bps);
        let min_ns = base_ns * (BPS_DENOM - bps) / BPS_DENOM;
        let max_ns = base_ns * (BPS_DENOM + u128::from(upper_bps)) / BPS_DENOM;
        let span = max_ns - min_ns;
        let offset = if span == 0 {
            0
        } else {
            self.next_u128() % (span + 1)
        };
        duration_from_nanos_u128(min_ns + offset).max(floor)
    }

    #[inline]
    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(SPLITMIX_GAMMA);
        splitmix64(self.state)
    }

    #[inline]
    fn next_u128(&mut self) -> u128 {
        (u128::from(self.next_u64()) << 64) | u128::from(self.next_u64())
    }
}

fn os_entropy_seed() -> u64 {
    let mut bytes = [0u8; 8];
    if getrandom::fill(&mut bytes).is_ok() {
        u64::from_le_bytes(bytes)
    } else {
        let seq = FALLBACK_SEED_COUNTER.fetch_add(1, Ordering::Relaxed);
        splitmix64(crate::time::now_ms() ^ seq.rotate_left(17))
    }
}

fn duration_from_nanos_u128(nanos: u128) -> Duration {
    let secs = nanos / NANOS_PER_SEC;
    if secs > u128::from(u64::MAX) {
        return Duration::MAX;
    }
    Duration::new(secs as u64, (nanos % NANOS_PER_SEC) as u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seeded_intervals_preserve_both_splitmix_advances() {
        let mut symmetric = JitterSchedule::from_seed(Duration::from_secs(5), 2_000, 42);
        let mut bounded = symmetric.clone();
        assert_eq!(symmetric.clone().next_u64(), 0x28ef_e333_b266_f103);
        for (wide, short) in [
            (4_331_546_150, 4_960_099_101),
            (4_635_048_791, 4_037_676_096),
            (4_556_221_664, 4_654_254_268),
        ] {
            assert_eq!(symmetric.next_interval(), Duration::from_nanos(wide));
            assert_eq!(bounded.next_bounded_interval(), Duration::from_nanos(short));
            assert_eq!(symmetric.state, bounded.state);
        }
    }

    #[test]
    fn interval_floors_and_zero_span_draws() {
        for base in [
            Duration::ZERO,
            Duration::from_micros(500),
            Duration::from_millis(1),
            Duration::MAX,
        ] {
            let mut fixed = JitterSchedule::from_seed(base, 0, 42);
            let floor = if base.is_zero() {
                base
            } else {
                MIN_NONZERO_INTERVAL
            };
            assert_eq!(fixed.next_interval(), base.max(floor));
            assert_eq!(fixed.next_bounded_interval(), base);
            assert_eq!(fixed.state, 42);
            let mut heartbeat = JitterSchedule::from_seed(base, u16::MAX, 42);
            for _ in 0..64 {
                assert!((floor.min(base)..=base).contains(&heartbeat.next_bounded_interval()));
            }
        }
    }

    #[test]
    fn same_seed_is_identical_and_distinct_seeds_diverge() {
        let base = Duration::from_secs(5);
        let mut a = JitterSchedule::from_seed(base, DEFAULT_JITTER_BPS, 42);
        let mut b = JitterSchedule::from_seed(base, DEFAULT_JITTER_BPS, 42);
        let mut c = JitterSchedule::from_seed(base, DEFAULT_JITTER_BPS, 43);

        let phase_a = a.initial_phase();
        let phase_b = b.initial_phase();
        let phase_c = c.initial_phase();
        assert_eq!(phase_a, phase_b);
        assert_ne!(phase_a, phase_c);

        let seq_a: Vec<Duration> = (0..16).map(|_| a.next_interval()).collect();
        let seq_b: Vec<Duration> = (0..16).map(|_| b.next_interval()).collect();
        let seq_c: Vec<Duration> = (0..16).map(|_| c.next_interval()).collect();
        assert_eq!(seq_a, seq_b);
        assert_ne!(seq_a, seq_c);
    }

    #[test]
    fn initial_phase_statistical_bounds_and_spread() {
        let base = Duration::from_secs(10);
        let mut sched = JitterSchedule::from_seed(base, DEFAULT_JITTER_BPS, 0x1234_5678);
        let (mut sum_ns, mut buckets) = (0u128, [0usize; 10]);
        const SAMPLES: usize = 10_000;

        for _ in 0..SAMPLES {
            let phase = sched.initial_phase();
            assert!(phase < base, "phase {phase:?} must be < {base:?}");
            sum_ns += phase.as_nanos();
            let bucket = ((phase.as_nanos() * 10) / base.as_nanos()) as usize;
            buckets[bucket.min(9)] += 1;
        }
        let mean_ms = (sum_ns / SAMPLES as u128) as f64 / 1_000_000.0;
        assert!(
            (4_750.0..=5_250.0).contains(&mean_ms),
            "mean={mean_ms:.2}ms"
        );
        for (idx, &count) in buckets.iter().enumerate() {
            assert!(count >= 750, "bucket {idx} under-populated ({count})");
        }
    }

    #[test]
    fn next_interval_statistical_bounds_and_spread() {
        let (base, lo, hi) = (
            Duration::from_secs(5),
            Duration::from_secs(4),
            Duration::from_secs(6),
        );
        let mut sched = JitterSchedule::from_seed(base, DEFAULT_JITTER_BPS, 0xdead_beef);
        let (mut sum_ns, mut lower_half, mut upper_half) = (0u128, 0usize, 0usize);
        const SAMPLES: usize = 10_000;

        for _ in 0..SAMPLES {
            let iv = sched.next_interval();
            assert!((lo..=hi).contains(&iv), "interval {iv:?} out of bounds");
            sum_ns += iv.as_nanos();
            if iv < base {
                lower_half += 1;
            } else {
                upper_half += 1;
            }
        }
        let mean_ms = (sum_ns / SAMPLES as u128) as f64 / 1_000_000.0;
        assert!(
            (4_900.0..=5_100.0).contains(&mean_ms),
            "mean={mean_ms:.2}ms"
        );
        assert!(lower_half > 4_500 && upper_half > 4_500);
    }

    #[test]
    fn boundary_inputs_and_clamping_never_overflow() {
        let mut zero = JitterSchedule::from_seed(Duration::ZERO, DEFAULT_JITTER_BPS, 1);
        assert_eq!(zero.initial_phase(), Duration::ZERO);
        assert_eq!(zero.next_interval(), Duration::ZERO);

        let mut one_ms = JitterSchedule::from_seed(Duration::from_millis(1), DEFAULT_JITTER_BPS, 2);
        for _ in 0..256 {
            assert!(one_ms.initial_phase() < Duration::from_millis(1));
            let iv = one_ms.next_interval();
            assert!(iv >= Duration::from_millis(1));
            assert!(iv <= Duration::from_micros(1_200));
        }

        let mut no_jitter = JitterSchedule::from_seed(Duration::from_secs(3), 0, 3);
        assert_eq!(no_jitter.jitter_bps(), 0);
        for _ in 0..32 {
            assert_eq!(no_jitter.next_interval(), Duration::from_secs(3));
        }

        let clamped = JitterSchedule::from_seed(Duration::from_secs(10), 9_999, 4);
        assert_eq!(clamped.jitter_bps(), MAX_JITTER_BPS);

        let mut huge = JitterSchedule::from_seed(Duration::MAX, DEFAULT_JITTER_BPS, 5);
        assert!(huge.initial_phase() < Duration::MAX);
        assert!(huge.next_interval() >= Duration::from_millis(1));

        let mut os = JitterSchedule::new_default(Duration::from_secs(2));
        assert_eq!(os.base(), Duration::from_secs(2));
        assert_eq!(os.jitter_bps(), DEFAULT_JITTER_BPS);
        assert!(os.initial_phase() < Duration::from_secs(2));
        let iv = os.next_interval();
        assert!((Duration::from_millis(1_600)..=Duration::from_millis(2_400)).contains(&iv));
    }

    #[test]
    fn final_representable_second_preserves_nanosecond_precision_and_saturates_overflow() {
        let last_sec_values = [
            Duration::from_secs(u64::MAX),
            Duration::new(u64::MAX, 1),
            Duration::new(u64::MAX, 123_456_789),
            Duration::new(u64::MAX, 999_999_998),
            Duration::MAX,
        ];
        for expected in last_sec_values {
            assert_eq!(duration_from_nanos_u128(expected.as_nanos()), expected);
        }
        assert_eq!(
            duration_from_nanos_u128(Duration::MAX.as_nanos() + 1),
            Duration::MAX
        );
        assert_eq!(duration_from_nanos_u128(u128::MAX), Duration::MAX);

        let mut exact_last_sec = JitterSchedule::from_seed(Duration::from_secs(u64::MAX), 0, 17);
        assert_eq!(
            exact_last_sec.next_interval(),
            Duration::from_secs(u64::MAX)
        );
        assert_eq!(
            exact_last_sec.next_bounded_interval(),
            Duration::from_secs(u64::MAX)
        );
        assert!(exact_last_sec.initial_phase() < Duration::from_secs(u64::MAX));

        // Phase sampling against Duration::MAX must remain strictly below Duration::MAX.
        assert!(duration_from_nanos_u128(Duration::MAX.as_nanos() - 1) < Duration::MAX);
    }

    #[test]
    fn next_bounded_interval_never_exceeds_base_and_spreads_samples() {
        let base = Duration::from_secs(5);
        let mut sched = JitterSchedule::from_seed(base, DEFAULT_JITTER_BPS, 42);
        let min_bound = Duration::from_secs(4);
        let mut distinct = std::collections::BTreeSet::new();
        for _ in 0..256 {
            let iv = sched.next_bounded_interval();
            assert!((min_bound..=base).contains(&iv));
            distinct.insert(iv);
        }
        assert!(distinct.len() > 32);

        let mut zero = JitterSchedule::from_seed(Duration::ZERO, DEFAULT_JITTER_BPS, 7);
        assert_eq!(zero.next_bounded_interval(), Duration::ZERO);

        let mut sub_ms =
            JitterSchedule::from_seed(Duration::from_micros(500), DEFAULT_JITTER_BPS, 9);
        assert!(sub_ms.next_bounded_interval() <= Duration::from_micros(500));
        assert!(sub_ms.next_bounded_interval() > Duration::ZERO);
    }
}
