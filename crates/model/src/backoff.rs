//! Deterministic exponential backoff schedule with configurable multiplier and ceiling.
#![forbid(unsafe_code)]

use std::time::Duration;

/// Deterministic exponential backoff schedule capped at a maximum delay.
///
/// Supports both stateless lookup via [`Self::delay_for_attempt`] (0-indexed) and
/// stateful progression via [`Self::next_delay`] and [`Self::reset`]. All scaling
/// uses saturating arithmetic so arbitrarily large attempt counters never overflow.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExponentialBackoff {
    base: Duration,
    max: Duration,
    factor: u32,
    attempt: u32,
}

impl ExponentialBackoff {
    /// Construct a base-2 exponential backoff starting at `base` and capped at `max`.
    pub const fn new(base: Duration, max: Duration) -> Self {
        Self::with_factor(base, max, 2)
    }

    /// Construct a base-2 exponential backoff from millisecond bounds.
    pub const fn from_millis(base_ms: u64, max_ms: u64) -> Self {
        Self::new(
            Duration::from_millis(base_ms),
            Duration::from_millis(max_ms),
        )
    }

    /// Construct an exponential backoff with an explicit integer multiplier `factor`.
    ///
    /// A `factor` of `0` is clamped to `1` (constant backoff at `base.min(max)`).
    pub const fn with_factor(base: Duration, max: Duration, factor: u32) -> Self {
        let factor = if factor == 0 { 1 } else { factor };
        Self {
            base,
            max,
            factor,
            attempt: 0,
        }
    }

    /// Initial (attempt 0) delay before clamping against [`Self::max`].
    pub const fn base(&self) -> Duration {
        self.base
    }

    /// Maximum delay ceiling.
    pub const fn max(&self) -> Duration {
        self.max
    }

    /// Per-attempt growth multiplier (always `>= 1`).
    pub const fn factor(&self) -> u32 {
        self.factor
    }

    /// Current 0-indexed attempt counter used by [`Self::next_delay`].
    pub const fn attempt(&self) -> u32 {
        self.attempt
    }

    /// Compute the deterministic delay for a 0-indexed `attempt` without mutating state.
    pub fn delay_for_attempt(&self, attempt: u32) -> Duration {
        if self.base.is_zero() || self.max.is_zero() {
            return Duration::ZERO;
        }
        let mut current = self.base;
        if self.factor <= 1 || current >= self.max || attempt == 0 {
            return current.min(self.max);
        }
        for _ in 0..attempt {
            current = current.saturating_mul(self.factor);
            if current >= self.max {
                return self.max;
            }
        }
        current
    }

    /// Return the delay for the current attempt and advance the attempt counter.
    pub fn next_delay(&mut self) -> Duration {
        let delay = self.delay_for_attempt(self.attempt);
        self.attempt = self.attempt.saturating_add(1);
        delay
    }

    /// Reset the attempt counter back to `0`.
    pub fn reset(&mut self) {
        self.attempt = 0;
    }
}

