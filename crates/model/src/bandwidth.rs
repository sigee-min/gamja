//! Shared token-bucket bandwidth throttler for background storage and replication engines.
//!
//! Unifies rate limiting across Tier 2 self-healing (`SelfHealer`), Tier 2 auto-sealing
//! (`AutoSealer`), and Online GC compaction (`OnlineGcEngine`). Supports both injected
//! deterministic [`Clock`]s for unit/integration tests and monotonic [`Instant`] clocks with
//! interruptible bounded sleep slices for production background worker threads.

use crate::{
    Error, Result,
    time::Clock,
    token_bucket::{AtomicTokenBucket, MonotonicClock, RateLimitDecision},
};
#[cfg(test)]
use parking_lot::Mutex;
use std::{
    fmt,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

const MAX_SLEEP_MILLIS: u64 = 20;

/// Deterministic byte-rate token-bucket throttler backed by [`AtomicTokenBucket`],
/// supporting optional overshoot debt tracking and interruptible blocking acquisition.
pub struct BandwidthBucket {
    bucket: AtomicTokenBucket,
}

impl fmt::Debug for BandwidthBucket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BandwidthBucket")
            .field("rate_bytes_per_sec", &self.rate_bytes_per_sec())
            .field("burst_bytes", &self.burst_bytes())
            .field("available_bytes", &self.available_bytes())
            .field("debt_bytes", &self.bucket.debt_tokens())
            .finish()
    }
}

impl BandwidthBucket {
    /// Construct a monotonic-clock [`BandwidthBucket`] starting full at `burst_bytes`.
    pub fn new(rate_bytes_per_sec: u64, burst_bytes: u64) -> Self {
        Self::with_clock(
            rate_bytes_per_sec,
            burst_bytes,
            Arc::new(MonotonicClock::new()),
        )
    }

    /// Construct a [`BandwidthBucket`] driven by an injected deterministic [`Clock`].
    pub fn with_clock(rate_bytes_per_sec: u64, burst_bytes: u64, clock: Arc<dyn Clock>) -> Self {
        Self {
            bucket: AtomicTokenBucket::with_clock_clamped(rate_bytes_per_sec, burst_bytes, clock),
        }
    }

    pub const fn rate_bytes_per_sec(&self) -> u64 {
        self.bucket.rate_per_sec()
    }

    pub const fn burst_bytes(&self) -> u64 {
        self.bucket.burst()
    }

    /// Whole bytes currently available in the bucket without refilling.
    pub fn available_bytes(&self) -> u64 {
        self.bucket.available_tokens()
    }

    /// Refill tokens using the elapsed time from the configured clock source.
    pub fn refill(&mut self) {
        self.bucket.refill();
    }

    /// Return whether `needed_bytes` can be spent right now without blocking.
    ///
    /// Single items larger than `burst_bytes` are admitted once the bucket has refilled
    /// to a full burst, with the excess tracked as future refill debt in [`Self::spend`].
    pub fn can_spend(&self, needed_bytes: u64) -> bool {
        self.bucket.can_spend(needed_bytes)
    }

    /// Deduct `spent_bytes` from the bucket, recording any overshoot as future refill debt.
    pub fn spend(&mut self, spent_bytes: u64) {
        self.bucket.spend(spent_bytes);
    }

    /// Refill and atomically reserve `needed_bytes` if permitted without sleeping.
    pub fn try_acquire(&mut self, needed_bytes: u64) -> bool {
        self.bucket.try_acquire_with_debt_now(needed_bytes)
    }

    /// Refill and consume `step_bytes` (must be `<= burst_bytes`), or return the bounded
    /// sleep slice needed before retrying.
    pub fn try_consume_step(&mut self, step_bytes: u64) -> Option<Duration> {
        if step_bytes == 0 {
            self.bucket.refill();
            return None;
        }
        let step = step_bytes.min(self.burst_bytes());
        match self.bucket.try_consume_now(step) {
            RateLimitDecision::Allow => None,
            RateLimitDecision::Throttled { retry_after_ms } => Some(Duration::from_millis(
                retry_after_ms.clamp(1, MAX_SLEEP_MILLIS),
            )),
        }
    }

    /// Consume `bytes` tokens, sleeping in bounded interruptible slices until `deadline` or `stop`.
    /// Returns the total time spent sleeping for throttling observability and tests.
    pub fn acquire(
        &mut self,
        bytes: u64,
        deadline: Instant,
        stop: &AtomicBool,
    ) -> Result<Duration> {
        let mut remaining = bytes;
        let mut slept = Duration::ZERO;
        while remaining > 0 {
            let step = remaining.min(self.burst_bytes());
            loop {
                if stop.load(Ordering::Acquire) {
                    return Err(Error::ResourceExhausted(
                        "bandwidth throttle stopped".into(),
                    ));
                }
                let Some(wait) = self.try_consume_step(step) else {
                    remaining -= step;
                    break;
                };
                let now = Instant::now();
                if now >= deadline {
                    return Err(Error::ResourceExhausted(
                        "bandwidth throttle deadline exceeded".into(),
                    ));
                }
                let wait = wait.min(deadline.saturating_duration_since(now));
                if wait.is_zero() {
                    return Err(Error::ResourceExhausted(
                        "bandwidth throttle deadline exceeded".into(),
                    ));
                }
                let before = Instant::now();
                // Sync rate-limiter sleep inside dedicated background worker thread.
                #[allow(clippy::disallowed_methods)]
                thread::sleep(wait);
                slept = slept.saturating_add(before.elapsed());
            }
        }
        Ok(slept)
    }

    /// Refill and consume up to `remaining_bytes` (clamped to `burst_bytes()`), returning
    /// `(step_bytes, retry_delay)`.
    pub fn try_consume_bounded(&mut self, remaining_bytes: u64) -> (u64, Option<Duration>) {
        let step = remaining_bytes.min(self.burst_bytes());
        (step, self.try_consume_step(step))
    }

    /// Acquire `bytes` from a caller-synchronized [`BandwidthBucket`], releasing the lock
    /// between interruptible sleep slices and returning `Ok(false)` cleanly if `stop` is signalled.
    pub fn acquire_interruptible_with(
        bytes: u64,
        stop: &AtomicBool,
        mut try_step: impl FnMut(u64) -> Result<(u64, Option<Duration>)>,
    ) -> Result<bool> {
        let mut remaining = bytes;
        while remaining > 0 {
            if stop.load(Ordering::Acquire) {
                return Ok(false);
            }
            let (step, wait) = try_step(remaining)?;
            match wait {
                None => remaining = remaining.saturating_sub(step.max(1)),
                Some(delay) => {
                    // Sync rate-limiter sleep inside dedicated background worker thread.
                    #[allow(clippy::disallowed_methods)]
                    thread::sleep(delay);
                }
            }
        }
        Ok(true)
    }

    /// Acquire `bytes` from a `Mutex`-guarded [`BandwidthBucket`], dropping the lock between
    /// interruptible sleep slices and returning `Ok(false)` cleanly if `stop` is signalled.
    #[cfg(test)]
    pub fn acquire_mutex_interruptible(
        bucket: &Mutex<Self>,
        bytes: u64,
        stop: &AtomicBool,
    ) -> Result<bool> {
        Self::acquire_interruptible_with(bytes, stop, |rem| {
            Ok(bucket.lock().try_consume_bounded(rem))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::time::ManualClock;

    #[test]
    fn clock_bucket_deterministic_refill_debt_fractional_and_clamping() {
        let clock = ManualClock::arc(10_000);
        let mut bucket = BandwidthBucket::with_clock(64 * 1024, 64 * 1024, clock.clone());
        assert_eq!(bucket.available_bytes(), 64 * 1024);
        assert!(
            bucket.can_spend(0)
                && bucket.try_acquire(64 * 1024)
                && !bucket.try_acquire(1)
                && bucket.available_bytes() == 0
        );
        clock.advance_ms(500);
        bucket.refill();
        assert_eq!(bucket.available_bytes(), 32 * 1024);
        assert!(
            !bucket.try_acquire(64 * 1024)
                && bucket.try_acquire(32 * 1024)
                && bucket.available_bytes() == 0
        );
        clock.advance_ms(60_000);
        bucket.refill();
        assert_eq!(bucket.available_bytes(), 64 * 1024);
        clock.set_ms(1_000);
        assert!(bucket.try_acquire(16 * 1024));
        bucket.refill();
        assert_eq!(bucket.available_bytes(), 48 * 1024);

        // Overshoot debt tracking.
        let clock = ManualClock::arc(1_000);
        let mut debt = BandwidthBucket::with_clock(1000, 1000, clock.clone());
        assert!(debt.can_spend(2500) && debt.try_acquire(2500) && debt.available_bytes() == 0);
        for (dt, avail, spend) in [(1000, 0, false), (500, 0, false), (1000, 1000, true)] {
            clock.advance_ms(dt);
            debt.refill();
            assert_eq!((debt.available_bytes(), debt.can_spend(1)), (avail, spend));
        }
        assert!(debt.can_spend(2500));

        // Sub-millisecond fractional token accumulation + zero rate/burst clamping.
        let clock = ManualClock::arc(0);
        let mut frac = BandwidthBucket::with_clock(500, 500, clock.clone());
        assert!(frac.try_acquire(500));
        for _ in 0..1000 {
            clock.advance_ms(1);
            frac.refill();
        }
        assert_eq!(frac.available_bytes(), 500);

        let mut zero = BandwidthBucket::with_clock(0, 0, clock);
        assert_eq!((zero.rate_bytes_per_sec(), zero.burst_bytes()), (1, 1));
        assert!(zero.try_acquire(1) && !zero.try_acquire(1));
    }

    #[test]
    fn monotonic_and_interruptible_acquire_enforce_rate_stop_and_deadline() -> Result<()> {
        let stop = AtomicBool::new(false);
        let mut bucket = BandwidthBucket::new(1024 * 1024, 64 * 1024);
        let deadline = Instant::now() + Duration::from_secs(5);
        assert_eq!(
            (
                bucket.acquire(0, deadline, &stop)?,
                bucket.acquire(64 * 1024, deadline, &stop)?
            ),
            (Duration::ZERO, Duration::ZERO)
        );
        let slept = bucket.acquire(128 * 1024, deadline, &stop)?;
        assert!(slept >= Duration::from_millis(80), "got {slept:?}");
        assert!(matches!(
            bucket.acquire(64 * 1024, Instant::now(), &stop),
            Err(Error::ResourceExhausted(_))
        ));
        stop.store(true, Ordering::Release);
        assert!(matches!(
            bucket.acquire(4096, Instant::now() + Duration::from_secs(5), &stop),
            Err(Error::ResourceExhausted(_))
        ));

        let clock = ManualClock::arc(1_000);
        let mbucket = Arc::new(Mutex::new(BandwidthBucket::with_clock(
            1000,
            1000,
            clock.clone(),
        )));
        let mstop = Arc::new(AtomicBool::new(false));
        assert!(BandwidthBucket::acquire_mutex_interruptible(
            &mbucket, 0, &mstop
        )?);
        assert!(BandwidthBucket::acquire_mutex_interruptible(
            &mbucket, 1000, &mstop
        )?);
        let advancer = thread::spawn({
            let clock = clock.clone();
            move || {
                #[allow(clippy::disallowed_methods)]
                thread::sleep(Duration::from_millis(15));
                clock.advance_ms(500);
            }
        });
        assert!(BandwidthBucket::acquire_mutex_interruptible(
            &mbucket, 500, &mstop
        )?);
        let _ = advancer.join();
        mstop.store(true, Ordering::Release);
        assert!(!BandwidthBucket::acquire_mutex_interruptible(
            &mbucket, 500, &mstop
        )?);
        Ok(())
    }
}
