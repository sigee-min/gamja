//! Zero-`unsafe`, zero-external-dependency bounded CLOCK (Second-Chance) caches.
//!
//! - [`ClockCache`] & [`ShardedCache`]: entry-count-bounded CLOCK caches with
//!   `&self` atomic reference-bit tracking (plus optional [`crate::time::Clock`] TTL on
//!   [`ShardedCache`]).
//! - [`ShardedWeightedClockCache`]: byte-budget-bounded sharded CLOCK
//!   cache with O(1) amortized eviction and oversized-entry rejection.
//! - [`TtlCache`] & [`ShardedTtlClockCache`]: entry-count-bounded monotonic
//!   [`std::time::Instant`] TTL CLOCK caches with lazy expiry and `purge_expired()`.

mod clock;
mod ttl;
mod weighted;

pub use clock::{ClockCache, DEFAULT_SHARDS, ShardedCache};
pub use ttl::{ShardedTtlClockCache, TtlCache};
pub use weighted::ShardedWeightedClockCache;

#[inline]
pub(super) fn shard_index<Q: std::hash::Hash + ?Sized>(key: &Q, shard_mask: usize) -> usize {
    use std::hash::Hasher as _;
    if shard_mask == 0 {
        return 0;
    }
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    key.hash(&mut hasher);
    let h = hasher.finish();
    ((h ^ (h >> 32)) as usize) & shard_mask
}

pub(super) fn build_shards<T>(
    total: usize,
    shard_count: usize,
    min_per_shard: usize,
    mut make_shard: impl FnMut(usize) -> T,
) -> (usize, Box<[crate::CachePadded<parking_lot::RwLock<T>>]>) {
    let desired = shard_count.max(1).next_power_of_two();
    let min_total = desired.saturating_mul(min_per_shard.max(1));
    let actual_shards = if total >= min_total { desired } else { 1 };
    let shard_mask = actual_shards - 1;
    let base = total / actual_shards;
    let rem = total % actual_shards;
    let shards = (0..actual_shards)
        .map(|idx| {
            crate::CachePadded::new(parking_lot::RwLock::new(make_shard(
                base + usize::from(idx < rem),
            )))
        })
        .collect::<Vec<_>>()
        .into_boxed_slice();
    (shard_mask, shards)
}
