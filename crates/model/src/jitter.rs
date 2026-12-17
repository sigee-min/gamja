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

