//! Contention-free atomic primitives for hot-path counters and high-water marks.
//!
//! - [`ShardedCounter`]: 16-shard [`CachePadded`] atomic counter indexed by a
//!   thread-local slot to eliminate cross-core cache-line bouncing on frequent
//!   increments.
//! - [`AtomicPeak`]: Read-mostly atomic maximum tracker (`#[repr(transparent)]`
//!   over [`AtomicU64`]) that skips exclusive atomic RMW instructions on the
//!   common non-peak path. Callers that need standalone cache-line isolation
//!   can wrap it in [`CachePadded<AtomicPeak>`].

#![forbid(unsafe_code)]

use std::{
    fmt,
    sync::atomic::{AtomicU64, AtomicUsize, Ordering},
};

use crate::CachePadded;

const SHARD_COUNT: usize = 16;
const SHARD_MASK: usize = SHARD_COUNT - 1;

static NEXT_SHARD: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    static SHARD: usize = NEXT_SHARD.fetch_add(1, Ordering::Relaxed) & SHARD_MASK;
}

/// Cache-line-padded, 16-way sharded `u64` counter for hot-path increments.
///
/// Each thread hashes onto a stable shard via a `thread_local!` slot, turning
/// concurrent `inc`/`add` calls into local cache-line updates at the cost of
/// summing 16 [`CachePadded<AtomicU64>`] slots on [`Self::get`].
pub struct ShardedCounter {
    shards: [CachePadded<AtomicU64>; SHARD_COUNT],
}

impl ShardedCounter {
    /// Creates a new zero-initialized [`ShardedCounter`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            shards: [const { CachePadded::new(AtomicU64::new(0)) }; SHARD_COUNT],
        }
    }

    #[inline]
    fn shard_index() -> usize {
        // `try_with` guards against access during thread-local destruction.
        SHARD.try_with(|&idx| idx).unwrap_or(0)
    }

    /// Increments the counter by `1` using [`Ordering::Relaxed`].
    #[inline]
    pub fn inc(&self) {
        self.add(1);
    }

    /// Adds `n` to the calling thread's shard using [`Ordering::Relaxed`].
    #[inline]
    pub fn add(&self, n: u64) {
        self.shards[Self::shard_index()].fetch_add(n, Ordering::Relaxed);
    }

    /// Returns the sum across all 16 shards using [`Ordering::Relaxed`] loads.
    ///
    /// Uses `wrapping_add` to match [`AtomicU64::fetch_add`] modulo-`2^64` semantics.
    #[inline]
    #[must_use]
    pub fn get(&self) -> u64 {
        let mut total = 0u64;
        for shard in &self.shards {
            total = total.wrapping_add(shard.load(Ordering::Relaxed));
        }
        total
    }

    /// Resets all 16 shards to `0` using [`Ordering::Relaxed`].
    #[inline]
    pub fn reset(&self) {
        for shard in &self.shards {
            shard.store(0, Ordering::Relaxed);
        }
    }
}

impl Default for ShardedCounter {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for ShardedCounter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShardedCounter")
            .field("total", &self.get())
            .finish()
    }
}

/// Read-mostly atomic high-water mark (`u64` maximum) tracker.
///
/// Checks the current peak with a shared [`Ordering::Relaxed`] load before
/// issuing [`AtomicU64::fetch_max`], eliminating exclusive RMW traffic (`LOCK`
/// / CAS) on the vast majority of observations that do not exceed the peak.
///
/// `AtomicPeak` is `#[repr(transparent)]` over [`AtomicU64`] so it can replace
/// embedded `AtomicU64` fields without inflating parent structs; wrap it in
/// [`CachePadded`] when standalone cache-line isolation is required.
#[repr(transparent)]
pub struct AtomicPeak {
    inner: AtomicU64,
}

impl AtomicPeak {
    /// Creates a new [`AtomicPeak`] initialized to `initial`.
    #[must_use]
    pub const fn new(initial: u64) -> Self {
        Self {
            inner: AtomicU64::new(initial),
        }
    }

    /// Observes `val`, updating the peak if `val` exceeds the current maximum,
    /// and returns the resulting peak (`>= val`).
    #[inline]
    pub fn observe(&self, val: u64) -> u64 {
        let current = self.inner.load(Ordering::Relaxed);
        if val > current {
            self.inner.fetch_max(val, Ordering::Relaxed).max(val)
        } else {
            current
        }
    }

    /// Loads the current peak using [`Ordering::Relaxed`].
    #[inline]
    #[must_use]
    pub fn load(&self) -> u64 {
        self.inner.load(Ordering::Relaxed)
    }

    /// Resets the stored peak to `0` using [`Ordering::Relaxed`].
    #[inline]
    pub fn reset(&self) {
        self.inner.store(0, Ordering::Relaxed);
    }
}

impl Default for AtomicPeak {
    #[inline]
    fn default() -> Self {
        Self::new(0)
    }
}

impl fmt::Debug for AtomicPeak {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AtomicPeak")
            .field("peak", &self.load())
            .finish()
    }
}

