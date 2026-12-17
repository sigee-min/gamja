//! Dynamic MB/s rebalance bandwidth throttler backed by [`model::token_bucket::AtomicTokenBucket`].

use model::{
    BandwidthBucket, Result,
    time::Clock,
    token_bucket::{AtomicTokenBucket, MonotonicClock, RateLimitDecision},
};
use parking_lot::Mutex;
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU32, Ordering},
    },
    time::Duration,
};

/// Decimal megabytes-per-second byte conversion (`1 MB/s = 1_000_000 bytes/sec`).
pub const REBALANCE_BYTES_PER_MBPS: u64 = 1_000_000;
const MAX_PACE_SLICE_MS: u64 = 20;

/// Live-updatable rebalance bandwidth throttler driven by a shared `Arc<AtomicU32>` MB/s limit.
///
/// A limit of `0` runs uncapped. Any non-zero `mbps` enforces `mbps * 1_000_000` bytes/sec
/// via [`AtomicTokenBucket`], rebuilding the bucket immediately whenever the atomic changes.
pub struct RebalanceThrottle {
    limit_mbps: Arc<AtomicU32>,
    clock: Arc<dyn Clock>,
    bucket: Mutex<Option<(u32, AtomicTokenBucket)>>,
}

impl RebalanceThrottle {
    /// Construct a throttle driven by `limit_mbps` and an explicit [`Clock`].
    pub fn new(limit_mbps: Arc<AtomicU32>, clock: Arc<dyn Clock>) -> Self {
        Self {
            limit_mbps,
            clock,
            bucket: Mutex::new(None),
        }
    }

    /// Construct a throttle driven by `limit_mbps` using [`MonotonicClock`].
    pub fn with_monotonic_clock(limit_mbps: Arc<AtomicU32>) -> Self {
        Self::new(limit_mbps, Arc::new(MonotonicClock::new()))
    }

    /// Construct an uncapped (`0` MB/s) throttle bound to `clock`.
    pub fn uncapped(clock: Arc<dyn Clock>) -> Self {
        Self::new(Arc::new(AtomicU32::new(0)), clock)
    }

    /// Current live rebalance throttle cap in MB/s (`0` = uncapped).
    pub fn limit_mbps(&self) -> u32 {
        self.limit_mbps.load(Ordering::Acquire)
    }

    /// Effective byte-per-second ceiling, or `None` when uncapped (`0`).
    pub fn rate_bytes_per_sec(&self) -> Option<u64> {
        let mbps = self.limit_mbps();
        (mbps > 0).then(|| u64::from(mbps).saturating_mul(REBALANCE_BYTES_PER_MBPS))
    }

    fn sync_bucket<'a>(
        slot: &'a mut Option<(u32, AtomicTokenBucket)>,
        limit_mbps: &AtomicU32,
        clock: &Arc<dyn Clock>,
    ) -> Option<&'a AtomicTokenBucket> {
        let mbps = limit_mbps.load(Ordering::Acquire);
        if mbps == 0 {
            *slot = None;
            return None;
        }
        let needs_rebuild = !matches!(slot, Some((prev, _)) if *prev == mbps);
        if needs_rebuild {
            let rate = u64::from(mbps).saturating_mul(REBALANCE_BYTES_PER_MBPS);
            *slot = Some((
                mbps,
                AtomicTokenBucket::with_clock_clamped(rate, rate, Arc::clone(clock)),
            ));
        }
        slot.as_ref().map(|(_, bucket)| bucket)
    }

    /// Refill the active token bucket (if capped) to the current clock timestamp.
    pub fn refill(&self) {
        let mut slot = self.bucket.lock();
        if let Some(bucket) = Self::sync_bucket(&mut slot, &self.limit_mbps, &self.clock) {
            bucket.refill();
        }
    }

    /// Return whether `bytes` can be transferred without exceeding the live dynamic cap.
    ///
    /// Always returns `true` when `limit_mbps == 0`.
    pub fn can_spend(&self, bytes: u64) -> bool {
        if bytes == 0 || self.limit_mbps() == 0 {
            return true;
        }
        let mut slot = self.bucket.lock();
        match Self::sync_bucket(&mut slot, &self.limit_mbps, &self.clock) {
            None => true,
            Some(bucket) => {
                bucket.refill();
                bucket.can_spend(bytes)
            }
        }
    }

    /// Deduct `bytes` from the live token bucket (no-op when uncapped).
    pub fn spend(&self, bytes: u64) {
        if bytes == 0 || self.limit_mbps() == 0 {
            return;
        }
        let mut slot = self.bucket.lock();
        if let Some(bucket) = Self::sync_bucket(&mut slot, &self.limit_mbps, &self.clock) {
            bucket.refill();
            bucket.spend(bytes);
        }
    }

    /// Attempt to consume up to `remaining_bytes` (clamped to burst), returning
    /// `(step_bytes, retry_delay)`. Returns `(remaining_bytes, None)` immediately when uncapped.
    pub fn try_consume_step(&self, remaining_bytes: u64) -> (u64, Option<Duration>) {
        if remaining_bytes == 0 || self.limit_mbps() == 0 {
            return (remaining_bytes, None);
        }
        let mut slot = self.bucket.lock();
        let Some(bucket) = Self::sync_bucket(&mut slot, &self.limit_mbps, &self.clock) else {
            return (remaining_bytes, None);
        };
        let step = remaining_bytes.min(bucket.burst());
        match bucket.try_consume_now(step) {
            RateLimitDecision::Allow => (step, None),
            RateLimitDecision::Throttled { retry_after_ms } => (
                step,
                Some(Duration::from_millis(
                    retry_after_ms.clamp(1, MAX_PACE_SLICE_MS),
                )),
            ),
        }
    }

    /// Pace `bytes` of transfer traffic in bounded interruptible slices, returning `Ok(false)` if
    /// `stop` is raised. Runs immediately with zero delay when `limit_mbps == 0`.
    pub fn pace(&self, bytes: u64, stop: &AtomicBool) -> Result<bool> {
        if bytes == 0 || self.limit_mbps() == 0 {
            return Ok(true);
        }
        BandwidthBucket::acquire_interruptible_with(bytes, stop, |rem| {
            Ok(self.try_consume_step(rem))
        })
    }

    /// Pace `bytes` of transfer traffic in bounded slices while invoking `check()` before each
    /// step so callers (such as evacuation progress callbacks) can cancel cleanly.
    pub fn pace_checked(&self, bytes: u64, mut check: impl FnMut() -> Result<()>) -> Result<()> {
        if bytes == 0 || self.limit_mbps() == 0 {
            return Ok(());
        }
        let stop = AtomicBool::new(false);
        BandwidthBucket::acquire_interruptible_with(bytes, &stop, |rem| {
            check()?;
            Ok(self.try_consume_step(rem))
        })?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use model::time::ManualClock;

    #[test]
    fn rebalance_throttle_uncapped_when_zero_and_enforces_mbps_when_nonzero() -> Result<()> {
        let limit = Arc::new(AtomicU32::new(0));
        let clock = ManualClock::arc(1_000);
        let throttle = RebalanceThrottle::new(Arc::clone(&limit), clock.clone());

        assert_eq!(throttle.rate_bytes_per_sec(), None);
        assert!(throttle.can_spend(100_000_000));
        assert_eq!(throttle.try_consume_step(5_000_000), (5_000_000, None));
        let stop = AtomicBool::new(false);
        assert!(throttle.pace(10_000_000, &stop)?);

        // Enable 2 MB/s cap = 2_000_000 bytes/sec.
        limit.store(2, Ordering::Release);
        assert_eq!(throttle.rate_bytes_per_sec(), Some(2_000_000));
        assert_eq!(throttle.try_consume_step(2_000_000), (2_000_000, None));
        let (step, wait) = throttle.try_consume_step(500_000);
        assert_eq!(step, 500_000);
        assert!(wait.is_some(), "exhausted bucket must throttle");

        // Advance 250ms -> +500_000 bytes refilled at 2 MB/s.
        clock.advance_ms(250);
        assert_eq!(throttle.try_consume_step(500_000), (500_000, None));

        // Resetting back to 0 immediately uncapped again.
        limit.store(0, Ordering::Release);
        assert_eq!(throttle.rate_bytes_per_sec(), None);
        assert_eq!(throttle.try_consume_step(5_000_000), (5_000_000, None));
        Ok(())
    }

    #[test]
    fn rebalance_throttle_rebuilds_bucket_on_live_rate_change_and_honors_stop() -> Result<()> {
        let limit = Arc::new(AtomicU32::new(1));
        let clock = ManualClock::arc(5_000);
        let throttle = RebalanceThrottle::new(Arc::clone(&limit), clock.clone());

        assert!(throttle.can_spend(1_000_000));
        throttle.spend(1_000_000);
        assert!(!throttle.can_spend(1));

        // Live rate increase rebuilds bucket cleanly at new 5 MB/s rate.
        limit.store(5, Ordering::Release);
        assert_eq!(throttle.rate_bytes_per_sec(), Some(5_000_000));
        assert!(throttle.can_spend(5_000_000));

        // Stop flag interrupts pace cleanly without sleeping forever.
        throttle.spend(5_000_000);
        let stop = AtomicBool::new(true);
        assert!(!throttle.pace(100_000, &stop)?);
        Ok(())
    }
}
