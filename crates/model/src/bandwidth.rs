//! Shared token-bucket bandwidth throttler for background storage and replication engines.
//!
//! Unifies rate limiting across Tier 2 self-healing (`SelfHealer`), Tier 2 auto-sealing
//! (`AutoSealer`), and Online GC compaction (`OnlineGcEngine`). Supports both injected
//! deterministic [`Clock`]s for unit/integration tests and monotonic [`MonotonicClock`]s with
//! interruptible bounded sleep slices for production background worker threads.

use crate::{
    Result,
    time::Clock,
    token_bucket::{AtomicTokenBucket, MonotonicClock},
};
use std::{
    fmt,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::Duration,
};

/// Deterministic byte-rate token-bucket throttler backed by [`AtomicTokenBucket`],
/// supporting optional overshoot debt tracking and interruptible blocking acquisition.
pub struct BandwidthBucket {
    bucket: AtomicTokenBucket,
}

impl fmt::Debug for BandwidthBucket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BandwidthBucket")
            .field("bucket", &self.bucket)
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
}
