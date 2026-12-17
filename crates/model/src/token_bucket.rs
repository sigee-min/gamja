//! Lock-free atomic token bucket with milli-token precision (`1 token = 1,000 milli-tokens`).
//!
//! Unifies rate-limiting across tenant quota enforcement (`pool::quota_ilm`) and background
//! bandwidth throttling (`model::bandwidth`). Supports both explicit millisecond timestamps and
//! injectable [`Clock`] ports (including [`MonotonicClock`]).

use crate::{
    Error, Result,
    time::{Clock, now_ms},
};
use std::{
    fmt,
    sync::{
        Arc,
        atomic::{AtomicI64, AtomicU64, Ordering},
    },
    time::Instant,
};

const MILLI_PER_TOKEN: u64 = 1_000;

/// Rate-limiter admission decision returned by [`AtomicTokenBucket::try_consume`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RateLimitDecision {
    Allow,
    Throttled { retry_after_ms: u64 },
}

/// Monotonic [`Clock`] returning elapsed milliseconds since construction.
#[derive(Debug, Clone, Copy)]
pub struct MonotonicClock {
    origin: Instant,
}

impl MonotonicClock {
    /// Creates a new monotonic clock anchored at [`Instant::now`].
    pub fn new() -> Self {
        Self {
            origin: Instant::now(),
        }
    }
}

impl Default for MonotonicClock {
    fn default() -> Self {
        Self::new()
    }
}

impl Clock for MonotonicClock {
    fn now_ms(&self) -> u64 {
        u64::try_from(self.origin.elapsed().as_millis()).unwrap_or(u64::MAX)
    }
}

/// Lock-free atomic token bucket using milli-token precision (`1 token = 1,000 milli-tokens`)
/// so `elapsed_ms * rate_per_sec` refills with zero millisecond rounding error.
///
/// Signed milli-tokens (`AtomicI64`) natively represent both positive available balance and
/// negative overshoot debt (used by bandwidth throttlers when admitting a single item larger
/// than the burst ceiling).
pub struct AtomicTokenBucket {
    rate_per_sec: u64,
    burst: u64,
    max_milli_tokens: i64,
    milli_tokens: AtomicI64,
    last_refill_ms: AtomicU64,
    clock: Option<Arc<dyn Clock>>,
}

impl fmt::Debug for AtomicTokenBucket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AtomicTokenBucket")
            .field("rate_per_sec", &self.rate_per_sec)
            .field("burst", &self.burst)
            .field("available_tokens", &self.available_tokens())
            .field("debt_tokens", &self.debt_tokens())
            .finish()
    }
}

impl AtomicTokenBucket {
    /// Creates a lock-free token bucket starting full at a 1-second burst (`burst = rate_per_sec`).
    ///
    /// Use [`Self::try_consume_with_debt`] when single supported charges larger than `burst` must
    /// still make finite progress via refill debt instead of failing permanently.
    pub fn new(rate_per_sec: u64, initial_now_ms: u64) -> Result<Self> {
        Self::with_burst(rate_per_sec, rate_per_sec, initial_now_ms)
    }

    /// Creates a lock-free token bucket with explicit `rate_per_sec` and `burst` capacity,
    /// starting full at `burst` tokens.
    pub fn with_burst(rate_per_sec: u64, burst: u64, initial_now_ms: u64) -> Result<Self> {
        Self::build(rate_per_sec, burst, initial_now_ms, None)
    }

    /// Creates a lock-free token bucket driven by an injected [`Clock`], starting full at `burst`.
    pub fn with_clock(rate_per_sec: u64, burst: u64, clock: Arc<dyn Clock>) -> Result<Self> {
        let initial_now_ms = clock.now_ms();
        Self::build(rate_per_sec, burst, initial_now_ms, Some(clock))
    }

    /// Creates a lock-free token bucket driven by an injected [`Clock`], clamping
    /// `rate_per_sec` and `burst` to at least `1`.
    pub fn with_clock_clamped(rate_per_sec: u64, burst: u64, clock: Arc<dyn Clock>) -> Self {
        let initial_now_ms = clock.now_ms();
        Self::build_unchecked(
            rate_per_sec.max(1),
            burst.max(1),
            initial_now_ms,
            Some(clock),
        )
    }

    fn build(
        rate_per_sec: u64,
        burst: u64,
        initial_now_ms: u64,
        clock: Option<Arc<dyn Clock>>,
    ) -> Result<Self> {
        if rate_per_sec == 0 {
            return Err(Error::InvalidArgument(
                "token bucket rate_per_sec must be >= 1".into(),
            ));
        }
        if burst == 0 {
            return Err(Error::InvalidArgument(
                "token bucket burst must be >= 1".into(),
            ));
        }
        Ok(Self::build_unchecked(
            rate_per_sec,
            burst,
            initial_now_ms,
            clock,
        ))
    }

    fn build_unchecked(
        rate_per_sec: u64,
        burst: u64,
        initial_now_ms: u64,
        clock: Option<Arc<dyn Clock>>,
    ) -> Self {
        let max_milli_tokens =
            i64::try_from(u128::from(burst).saturating_mul(u128::from(MILLI_PER_TOKEN)))
                .unwrap_or(i64::MAX);
        Self {
            rate_per_sec,
            burst,
            max_milli_tokens,
            milli_tokens: AtomicI64::new(max_milli_tokens),
            last_refill_ms: AtomicU64::new(initial_now_ms),
            clock,
        }
    }

    #[inline]
    const fn milli_to_whole_tokens(cur: i64) -> u64 {
        if cur <= 0 {
            0
        } else {
            (cur as u64) / MILLI_PER_TOKEN
        }
    }

    /// Configured refill rate in whole tokens per second.
    #[inline]
    pub const fn rate_per_sec(&self) -> u64 {
        self.rate_per_sec
    }

    /// Configured burst ceiling in whole tokens.
    #[inline]
    pub const fn burst(&self) -> u64 {
        self.burst
    }

    /// Whole tokens currently available without triggering a refill.
    #[inline]
    pub fn available_tokens(&self) -> u64 {
        Self::milli_to_whole_tokens(self.milli_tokens.load(Ordering::Acquire))
    }

    /// Whole tokens currently owed as overshoot debt (zero unless [`Self::spend`] or
    /// [`Self::try_acquire_with_debt`] overshot available tokens).
    #[inline]
    pub fn debt_tokens(&self) -> u64 {
        let cur = self.milli_tokens.load(Ordering::Acquire);
        if cur >= 0 {
            0
        } else {
            cur.unsigned_abs() / MILLI_PER_TOKEN
        }
    }

    #[inline]
    fn current_ms(&self) -> u64 {
        match &self.clock {
            Some(clock) => clock.now_ms(),
            None => now_ms(),
        }
    }

    /// Refills tokens up to `now_ms` using a single winning CAS on `last_refill_ms`
    /// so concurrent callers never double-credit elapsed time.
    pub fn refill_at(&self, now_ms: u64) {
        loop {
            let prev_ms = self.last_refill_ms.load(Ordering::Acquire);
            if now_ms <= prev_ms {
                return;
            }
            if self
                .last_refill_ms
                .compare_exchange_weak(prev_ms, now_ms, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                let elapsed_ms = now_ms - prev_ms;
                let refill_milli =
                    u128::from(elapsed_ms).saturating_mul(u128::from(self.rate_per_sec));
                if refill_milli > 0 {
                    let add_i128 = refill_milli.min(i128::MAX as u128) as i128;
                    let max_i128 = i128::from(self.max_milli_tokens);
                    let _ =
                        self.milli_tokens
                            .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                                let next =
                                    i128::from(cur).saturating_add(add_i128).min(max_i128) as i64;
                                Some(next)
                            });
                }
                return;
            }
        }
    }

    /// Refills tokens using the configured [`Clock`] (or system UNIX milliseconds if none).
    pub fn refill(&self) {
        self.refill_at(self.current_ms());
    }

    #[inline]
    fn retry_after_for_deficit(&self, required_milli: i128, cur_milli: i64) -> u64 {
        let deficit_milli = (required_milli - i128::from(cur_milli)) as u128;
        u64::try_from(deficit_milli.div_ceil(u128::from(self.rate_per_sec)))
            .unwrap_or(u64::MAX)
            .max(1)
    }

    /// Refills up to `now_ms`, then atomically attempts to consume `units` tokens without debt.
    pub fn try_consume(&self, units: u64, now_ms: u64) -> RateLimitDecision {
        if units == 0 {
            return RateLimitDecision::Allow;
        }
        let cost_milli = i128::from(units).saturating_mul(i128::from(MILLI_PER_TOKEN));
        if cost_milli > i128::from(self.max_milli_tokens) {
            return RateLimitDecision::Throttled {
                retry_after_ms: u64::MAX,
            };
        }

        self.refill_at(now_ms);

        let mut cur = self.milli_tokens.load(Ordering::Acquire);
        loop {
            if i128::from(cur) < cost_milli {
                return RateLimitDecision::Throttled {
                    retry_after_ms: self.retry_after_for_deficit(cost_milli, cur),
                };
            }
            let next = (i128::from(cur) - cost_milli) as i64;
            match self.milli_tokens.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return RateLimitDecision::Allow,
                Err(observed) => cur = observed,
            }
        }
    }

    /// Refills up to `now_ms`, then atomically attempts to consume `units` tokens, permitting a
    /// single charge larger than `burst` once the bucket has refilled to full burst and recording
    /// any overshoot as negative refill debt.
    ///
    /// Unlike [`Self::try_consume`], `retry_after_ms` is always finite for supported charges so
    /// writes larger than `burst` make finite progress at `rate_per_sec`.
    pub fn try_consume_with_debt(&self, units: u64, now_ms: u64) -> RateLimitDecision {
        self.refill_at(now_ms);
        if units == 0 {
            return RateLimitDecision::Allow;
        }
        let cost_milli = i128::from(units).saturating_mul(i128::from(MILLI_PER_TOKEN));
        let max_i128 = i128::from(self.max_milli_tokens);
        let required_milli = cost_milli.min(max_i128);
        let min_i128 = i128::from(i64::MIN);
        let mut cur = self.milli_tokens.load(Ordering::Acquire);
        loop {
            if i128::from(cur) < required_milli {
                return RateLimitDecision::Throttled {
                    retry_after_ms: self.retry_after_for_deficit(required_milli, cur),
                };
            }
            let next = i128::from(cur)
                .saturating_sub(cost_milli)
                .clamp(min_i128, max_i128) as i64;
            match self.milli_tokens.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return RateLimitDecision::Allow,
                Err(observed) => cur = observed,
            }
        }
    }

    /// Refills up to `now_ms` and returns the [`Self::try_consume_with_debt`] decision for `units`
    /// without debiting any tokens.
    pub fn peek_with_debt(&self, units: u64, now_ms: u64) -> RateLimitDecision {
        self.refill_at(now_ms);
        if units == 0 {
            return RateLimitDecision::Allow;
        }
        let cost_milli = i128::from(units).saturating_mul(i128::from(MILLI_PER_TOKEN));
        let required_milli = cost_milli.min(i128::from(self.max_milli_tokens));
        let cur = self.milli_tokens.load(Ordering::Acquire);
        if i128::from(cur) < required_milli {
            RateLimitDecision::Throttled {
                retry_after_ms: self.retry_after_for_deficit(required_milli, cur),
            }
        } else {
            RateLimitDecision::Allow
        }
    }

    /// Refills using the configured [`Clock`] (or system time) and attempts to consume `units`.
    pub fn try_consume_now(&self, units: u64) -> RateLimitDecision {
        self.try_consume(units, self.current_ms())
    }

    /// Returns whether `units` can be spent right now without blocking.
    ///
    /// Single requests larger than `burst` are admitted once the bucket has refilled
    /// to a full burst, with the excess tracked as future refill debt via [`Self::spend`].
    pub fn can_spend(&self, units: u64) -> bool {
        if units == 0 {
            return true;
        }
        let available = self.available_tokens();
        available >= units || (units > self.burst && available >= self.burst)
    }

    /// Atomically deducts `units` from the bucket, recording any overshoot as negative debt.
    pub fn spend(&self, units: u64) {
        if units == 0 {
            return;
        }
        let cost_milli = i128::from(units).saturating_mul(i128::from(MILLI_PER_TOKEN));
        let min_i128 = i128::from(i64::MIN);
        let max_i128 = i128::from(self.max_milli_tokens);
        let _ = self
            .milli_tokens
            .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                let next = i128::from(cur)
                    .saturating_sub(cost_milli)
                    .clamp(min_i128, max_i128) as i64;
                Some(next)
            });
    }

    /// Refills up to `now_ms` and atomically reserves `units` if permitted under [`Self::can_spend`],
    /// recording overshoot debt when `units > burst` and the bucket is full.
    pub fn try_acquire_with_debt(&self, units: u64, now_ms: u64) -> bool {
        matches!(
            self.try_consume_with_debt(units, now_ms),
            RateLimitDecision::Allow
        )
    }

    /// Refills using the configured [`Clock`] (or system time) and calls
    /// [`Self::try_acquire_with_debt`].
    pub fn try_acquire_with_debt_now(&self, units: u64) -> bool {
        self.try_acquire_with_debt(units, self.current_ms())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{
        Barrier,
        atomic::{AtomicUsize, Ordering as AtomicOrdering},
    };

    use crate::time::ManualClock;

    #[test]
    fn token_bucket_validation_exact_refill_and_retry_after() {
        assert!(AtomicTokenBucket::new(0, 0).is_err());
        assert!(AtomicTokenBucket::with_burst(10, 0, 0).is_err());

        let bucket = AtomicTokenBucket::new(100, 1_000).unwrap();
        assert_eq!(
            (
                bucket.rate_per_sec(),
                bucket.burst(),
                bucket.available_tokens()
            ),
            (100, 100, 100)
        );
        assert_eq!(bucket.try_consume(0, 1_000), RateLimitDecision::Allow);
        assert_eq!(bucket.try_consume(60, 1_000), RateLimitDecision::Allow);
        assert_eq!(bucket.available_tokens(), 40);
        assert_eq!(
            bucket.try_consume(60, 1_000),
            RateLimitDecision::Throttled {
                retry_after_ms: 200
            }
        );
        assert_eq!(
            bucket.try_consume(101, 1_000),
            RateLimitDecision::Throttled {
                retry_after_ms: u64::MAX
            }
        );

        // Advance 200ms -> +20 tokens (40 + 20 = 60), exact admission.
        assert_eq!(bucket.try_consume(60, 1_200), RateLimitDecision::Allow);
        assert_eq!(bucket.available_tokens(), 0);
    }

    #[test]
    fn token_bucket_clock_debt_fractional_refill_and_rewind() {
        let clock = ManualClock::arc(1_000);
        let bucket = AtomicTokenBucket::with_clock(1_000, 1_000, clock.clone()).unwrap();
        assert!(bucket.can_spend(2_500));
        assert!(bucket.try_acquire_with_debt_now(2_500));
        assert_eq!(
            (bucket.available_tokens(), bucket.debt_tokens()),
            (0, 1_500)
        );

        // Debt pays down linearly before positive tokens appear.
        clock.advance_ms(1_000);
        bucket.refill();
        assert_eq!(
            (
                bucket.available_tokens(),
                bucket.debt_tokens(),
                bucket.can_spend(1)
            ),
            (0, 500, false)
        );
        clock.advance_ms(500);
        bucket.refill();
        assert_eq!(
            (
                bucket.available_tokens(),
                bucket.debt_tokens(),
                bucket.can_spend(1)
            ),
            (0, 0, false)
        );
        clock.advance_ms(1_000);
        bucket.refill();
        assert_eq!(
            (
                bucket.available_tokens(),
                bucket.debt_tokens(),
                bucket.can_spend(2_500)
            ),
            (1_000, 0, true)
        );

        // Large single jump pays off debt AND fills burst without premature capping.
        assert!(bucket.try_acquire_with_debt_now(2_500));
        clock.advance_ms(2_500);
        bucket.refill();
        assert_eq!(
            (bucket.available_tokens(), bucket.debt_tokens()),
            (1_000, 0)
        );

        // Clock rewind never corrupts balance.
        clock.set_ms(clock.now_ms().saturating_sub(500));
        assert_eq!(bucket.try_consume_now(250), RateLimitDecision::Allow);
        bucket.refill();
        assert_eq!(bucket.available_tokens(), 750);

        // Fractional sub-token accumulation: 500 tokens/sec -> 0.5 token/ms * 1000ms = 500.
        let frac_clock = ManualClock::arc(0);
        let frac = AtomicTokenBucket::with_clock(500, 500, frac_clock.clone()).unwrap();
        assert_eq!(frac.try_consume_now(500), RateLimitDecision::Allow);
        for _ in 0..1_000 {
            frac_clock.advance_ms(1);
            frac.refill();
        }
        assert_eq!(frac.available_tokens(), 500);
    }

    #[test]
    fn concurrent_try_consume_never_exceeds_single_burst_and_single_refill() {
        let bucket = AtomicTokenBucket::new(100, 1_000).unwrap();
        let barrier = Barrier::new(8);
        let admitted = AtomicUsize::new(0);

        std::thread::scope(|s| {
            for _ in 0..8 {
                let (b, bar, ok) = (&bucket, &barrier, &admitted);
                s.spawn(move || {
                    bar.wait();
                    for _ in 0..40 {
                        if b.try_consume(1, 1_000) == RateLimitDecision::Allow {
                            ok.fetch_add(1, AtomicOrdering::Relaxed);
                        }
                    }
                });
            }
        });
        assert_eq!(admitted.load(AtomicOrdering::Relaxed), 100);

        // Single-winner refill across 8 racing threads at t=1500ms grants exactly 50 tokens.
        admitted.store(0, AtomicOrdering::Relaxed);
        std::thread::scope(|s| {
            for _ in 0..8 {
                let (b, bar, ok) = (&bucket, &barrier, &admitted);
                s.spawn(move || {
                    bar.wait();
                    for _ in 0..20 {
                        if b.try_consume(1, 1_500) == RateLimitDecision::Allow {
                            ok.fetch_add(1, AtomicOrdering::Relaxed);
                        }
                    }
                });
            }
        });
        assert_eq!(admitted.load(AtomicOrdering::Relaxed), 50);
    }

    #[test]
    fn try_consume_with_debt_paces_oversized_charges() {
        let bucket = AtomicTokenBucket::new(1_000, 0).unwrap();
        // Oversized charge (> 1s burst) succeeds when full and records overshoot debt.
        assert_eq!(
            bucket.try_consume_with_debt(2_500, 0),
            RateLimitDecision::Allow
        );
        assert_eq!(
            (bucket.available_tokens(), bucket.debt_tokens()),
            (0, 1_500)
        );

        // While in debt, retry_after_ms is finite and matches exact refill time.
        assert_eq!(
            bucket.peek_with_debt(2_500, 1_000),
            RateLimitDecision::Throttled {
                retry_after_ms: 1_500
            }
        );
        assert_eq!(
            bucket.try_consume_with_debt(2_500, 1_000),
            RateLimitDecision::Throttled {
                retry_after_ms: 1_500
            }
        );
        // Advancing by retry_after_ms refills to full burst and admits the next oversized charge.
        assert_eq!(
            bucket.try_consume_with_debt(2_500, 2_500),
            RateLimitDecision::Allow
        );
        assert_eq!(
            (bucket.available_tokens(), bucket.debt_tokens()),
            (0, 1_500)
        );

        // A non-debiting check leaves the debt unchanged until the next refill.
        assert_eq!(
            bucket.peek_with_debt(400, 2_500),
            RateLimitDecision::Throttled {
                retry_after_ms: 1_900
            }
        );
        assert_eq!(
            (bucket.available_tokens(), bucket.debt_tokens()),
            (0, 1_500)
        );
    }
}
