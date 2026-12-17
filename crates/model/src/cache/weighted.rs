//! Byte-budgeted CLOCK (Second-Chance) cache with O(1) amortized eviction.

use super::{ClockCache, DEFAULT_SHARDS, shard_index};
use crate::CachePadded;
use parking_lot::RwLock;
use std::{borrow::Borrow, fmt, hash::Hash};

#[derive(Debug)]
struct WeightedEntry<V> {
    value: V,
    weight_bytes: usize,
}

/// Byte-budgeted CLOCK (Second-Chance) cache with `&self` read-hit tracking.
///
/// Tracks `used_bytes()` against `max_bytes`. Entries larger than `max_bytes`
/// (or any entry when `max_bytes == 0`) are rejected without evicting existing entries.
#[derive(Debug)]
pub struct WeightedCache<K, V> {
    max_bytes: usize,
    total_bytes: usize,
    inner: ClockCache<K, WeightedEntry<V>>,
}

impl<K: Eq + Hash, V> WeightedCache<K, V> {
    /// Creates an empty byte-budgeted CLOCK cache capped at `max_bytes`.
    pub fn new(max_bytes: usize) -> Self {
        Self {
            max_bytes,
            total_bytes: 0,
            inner: ClockCache::with_capacity_hint(usize::MAX, 0),
        }
    }

    /// Maximum byte budget configured for this cache.
    #[inline]
    pub const fn max_bytes(&self) -> usize {
        self.max_bytes
    }

    /// Total weight in bytes of all currently cached entries.
    #[inline]
    pub const fn used_bytes(&self) -> usize {
        self.total_bytes
    }

    /// Number of currently cached entries.
    #[inline]
    pub fn len(&self) -> usize {
        self.inner.len()
    }

    /// Returns `true` when no entries are cached.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    /// Returns `true` if `key` is currently present without altering its reference bit.
    #[inline]
    pub fn contains_key<Q>(&self, key: &Q) -> bool
    where
        K: Borrow<Q>,
        Q: Eq + Hash + ?Sized,
    {
        self.inner.contains_key(key)
    }

    /// Looks up `key` under a shared reference, setting its CLOCK reference bit.
    pub fn get<Q>(&self, key: &Q) -> Option<&V>
    where
        K: Borrow<Q>,
        Q: Eq + Hash + ?Sized,
    {
        self.inner.get(key).map(|entry| &entry.value)
    }

    /// Inserts or updates `(key, value)` with weight `weight_bytes`.
    ///
    /// Returns `Err(value)` if the entry exceeds `max_bytes` (or `max_bytes == 0`); if `key`
    /// previously existed, the stale entry is still removed so stale data is never served.
    /// Otherwise returns `Ok(previous_value)`.
    #[cfg(test)]
    pub fn try_insert(
        &mut self,
        key: K,
        value: V,
        weight_bytes: usize,
    ) -> std::result::Result<Option<V>, V>
    where
        K: Clone,
    {
        let prev = self.invalidate(&key);
        if !self.fits(weight_bytes) {
            return Err(value);
        }
        let referenced = prev.is_some();
        self.insert_fresh(key, value, weight_bytes, referenced);
        Ok(prev)
    }

    /// Inserts or updates `(key, value)` with weight `weight_bytes`, returning the previous
    /// value if `key` existed. Oversized entries are rejected (and any stale entry for `key`
    /// is invalidated).
    pub fn insert(&mut self, key: K, value: V, weight_bytes: usize) -> Option<V>
    where
        K: Clone,
    {
        let prev = self.invalidate(&key);
        if !self.fits(weight_bytes) {
            return prev;
        }
        let referenced = prev.is_some();
        self.insert_fresh(key, value, weight_bytes, referenced);
        prev
    }

    /// Returns a reference to the cached value for `key`, or inserts `(key, value, weight_bytes)`
    /// if missing. Returns `None` if `key` was missing and `weight_bytes` exceeds `max_bytes`.
    pub fn get_or_insert(&mut self, key: K, weight_bytes: usize, value: V) -> Option<&V>
    where
        K: Clone,
    {
        self.get_or_insert_with(key, || (value, weight_bytes))
    }

    /// Returns a reference to the cached value for `key`, or constructs and inserts
    /// `init() -> (value, weight_bytes)` if missing. Returns `None` if the newly constructed
    /// entry exceeds `max_bytes`.
    pub fn get_or_insert_with<F>(&mut self, key: K, init: F) -> Option<&V>
    where
        K: Clone,
        F: FnOnce() -> (V, usize),
    {
        if self.inner.contains_key(&key) {
            return self.get(&key);
        }
        let (value, weight_bytes) = init();
        if !self.fits(weight_bytes) {
            return None;
        }
        let idx = self.insert_fresh(key, value, weight_bytes, false);
        self.inner.peek_at(idx).map(|entry| &entry.value)
    }

    /// Removes `key` from the cache, returning its value and reclaiming its byte weight.
    pub fn invalidate<Q>(&mut self, key: &Q) -> Option<V>
    where
        K: Borrow<Q>,
        Q: Eq + Hash + ?Sized,
    {
        let entry = self.inner.remove(key)?;
        self.total_bytes = self.total_bytes.saturating_sub(entry.weight_bytes);
        Some(entry.value)
    }

    /// Retains only entries satisfying `keep(&key, &value)`, reclaiming evicted byte weights.
    pub fn retain<F>(&mut self, mut keep: F) -> usize
    where
        F: FnMut(&K, &V) -> bool,
    {
        let mut reclaimed = 0usize;
        let removed = self.inner.retain_with(
            |k, entry| keep(k, &entry.value),
            |_, entry| reclaimed = reclaimed.saturating_add(entry.weight_bytes),
        );
        if self.inner.is_empty() {
            self.total_bytes = 0;
        } else {
            self.total_bytes = self.total_bytes.saturating_sub(reclaimed);
        }
        removed
    }

    /// Drops all cached entries and resets `used_bytes()` to `0`.
    pub fn clear(&mut self) {
        self.inner.clear();
        self.total_bytes = 0;
    }

    #[inline]
    const fn fits(&self, weight_bytes: usize) -> bool {
        self.max_bytes > 0 && weight_bytes <= self.max_bytes
    }

    fn insert_fresh(&mut self, key: K, value: V, weight_bytes: usize, referenced: bool) -> usize
    where
        K: Clone,
    {
        while self.total_bytes.saturating_add(weight_bytes) > self.max_bytes {
            let Some((_, evicted)) = self.inner.evict_one_entry() else {
                break;
            };
            self.total_bytes = self.total_bytes.saturating_sub(evicted.weight_bytes);
        }
        self.total_bytes = self.total_bytes.saturating_add(weight_bytes);
        self.inner.insert_slot(
            key,
            WeightedEntry {
                value,
                weight_bytes,
            },
            referenced,
        )
    }
}

type WeightedShard<K, V> = CachePadded<RwLock<WeightedCache<K, V>>>;

/// Cache-line-padded sharded [`WeightedCache`] for concurrent byte-budgeted workloads.
pub struct ShardedWeightedClockCache<K, V> {
    shard_mask: usize,
    shards: Box<[WeightedShard<K, V>]>,
}

impl<K: Eq + Hash, V> fmt::Debug for ShardedWeightedClockCache<K, V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShardedWeightedClockCache")
            .field("shards", &self.shards.len())
            .field("max_bytes", &self.max_bytes())
            .field("used_bytes", &self.used_bytes())
            .field("len", &self.len())
            .finish()
    }
}

impl<K: Eq + Hash, V> ShardedWeightedClockCache<K, V> {
    /// Creates a sharded byte-budgeted CLOCK cache using up to [`DEFAULT_SHARDS`]
    /// shards, falling back to 1 shard when `max_bytes < DEFAULT_SHARDS`.
    pub fn new(max_bytes: usize) -> Self {
        Self::with_shards_and_min(max_bytes, DEFAULT_SHARDS, 1)
    }

    /// Creates a sharded byte-budgeted CLOCK cache with `shard_count` rounded up to a power
    /// of two, falling back to 1 shard when `max_bytes < shard_count * min_bytes_per_shard`.
    pub fn with_shards_and_min(
        max_bytes: usize,
        shard_count: usize,
        min_bytes_per_shard: usize,
    ) -> Self {
        let (shard_mask, shards) = super::build_shards(
            max_bytes,
            shard_count,
            min_bytes_per_shard,
            WeightedCache::new,
        );
        Self { shard_mask, shards }
    }

    #[inline]
    pub fn shard_count(&self) -> usize {
        self.shards.len()
    }

    pub fn max_bytes(&self) -> usize {
        self.shards.iter().map(|s| s.read().max_bytes()).sum()
    }

    pub fn used_bytes(&self) -> usize {
        self.shards.iter().map(|s| s.read().used_bytes()).sum()
    }

    pub fn len(&self) -> usize {
        self.shards.iter().map(|s| s.read().len()).sum()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn shard_len(&self, index: usize) -> Option<usize> {
        self.shards.get(index).map(|s| s.read().len())
    }

    pub fn shard_used_bytes(&self, index: usize) -> Option<usize> {
        self.shards.get(index).map(|s| s.read().used_bytes())
    }

    pub fn get<Q>(&self, key: &Q) -> Option<V>
    where
        K: Borrow<Q>,
        Q: Eq + Hash + ?Sized,
        V: Clone,
    {
        self.shards[shard_index(key, self.shard_mask)]
            .read()
            .get(key)
            .cloned()
    }

    pub fn insert(&self, key: K, value: V, weight_bytes: usize) -> Option<V>
    where
        K: Clone,
    {
        self.shards[shard_index(&key, self.shard_mask)]
            .write()
            .insert(key, value, weight_bytes)
    }

    pub fn invalidate<Q>(&self, key: &Q) -> Option<V>
    where
        K: Borrow<Q>,
        Q: Eq + Hash + ?Sized,
    {
        self.shards[shard_index(key, self.shard_mask)]
            .write()
            .invalidate(key)
    }

    pub fn retain<F>(&self, mut keep: F) -> usize
    where
        F: FnMut(&K, &V) -> bool,
    {
        self.shards
            .iter()
            .map(|s| s.write().retain(&mut keep))
            .sum()
    }

    pub fn clear(&self) {
        for shard in &self.shards {
            shard.write().clear();
        }
    }
}

