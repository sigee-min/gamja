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

