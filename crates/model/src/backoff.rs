//! Deterministic base-2 exponential backoff schedule capped at a maximum delay.
#![forbid(unsafe_code)]

use std::time::Duration;

/// Deterministic base-2 exponential backoff schedule capped at a maximum delay.
///
/// Supports stateful progression via [`Self::next_delay`] and [`Self::reset`].
/// All scaling uses saturating arithmetic so arbitrarily large attempt counters
/// never overflow.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExponentialBackoff {
    base: Duration,
    max: Duration,
    attempt: u32,
}

impl ExponentialBackoff {
    /// Construct a base-2 exponential backoff starting at `base` and capped at `max`.
    pub const fn new(base: Duration, max: Duration) -> Self {
        Self {
            base,
            max,
            attempt: 0,
        }
    }

    /// Construct a base-2 exponential backoff from millisecond bounds.
    pub const fn from_millis(base_ms: u64, max_ms: u64) -> Self {
        Self::new(
            Duration::from_millis(base_ms),
            Duration::from_millis(max_ms),
        )
    }

    /// Current 0-indexed attempt counter used by [`Self::next_delay`].
    pub const fn attempt(&self) -> u32 {
        self.attempt
    }

    /// Return the delay for the current attempt and advance the attempt counter.
    pub fn next_delay(&mut self) -> Duration {
        let attempt = self.attempt;
        self.attempt = self.attempt.saturating_add(1);
        if self.base.is_zero() || self.max.is_zero() {
            return Duration::ZERO;
        }
        let mut current = self.base;
        if current >= self.max || attempt == 0 {
            return current.min(self.max);
        }
        for _ in 0..attempt {
            current = current.saturating_mul(2);
            if current >= self.max {
                return self.max;
            }
        }
        current
    }

    /// Reset the attempt counter back to `0`.
    pub fn reset(&mut self) {
        self.attempt = 0;
    }
}
