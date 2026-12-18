//! Bounded CLOCK (Second-Chance) cache with monotonic [`Instant`] per-entry TTL.

use super::{ClockCache, DEFAULT_SHARDS, shard_index};
use crate::CachePadded;
use parking_lot::RwLock;
use std::{
    borrow::Borrow,
    fmt,
    hash::Hash,
    time::{Duration, Instant},
};

#[derive(Debug, Clone)]
struct TtlEntry<V> {
    value: V,
    inserted_at: Instant,
    expires_at: Instant,
}

#[inline]
fn add_ttl(base: Instant, ttl: Duration) -> Instant {
    base.checked_add(ttl).unwrap_or(base)
}

/// Bounded-capacity CLOCK cache with per-entry monotonic [`Instant`] TTL,
/// lazy read-path expiry, and explicit [`Self::purge_expired`] compaction.
#[derive(Debug)]
pub struct TtlCache<K, V> {
    inner: ClockCache<K, TtlEntry<V>>,
    ttl: Duration,
}

impl<K: Eq + Hash, V> TtlCache<K, V> {
    /// Creates a bounded TTL CLOCK cache retaining at most `capacity.max(1)` entries
    /// with default per-entry `ttl`.
    pub fn new(capacity: usize, ttl: Duration) -> Self {
        Self {
            inner: ClockCache::new(capacity),
            ttl,
        }
    }

    /// Returns the default per-entry TTL.
    #[inline]
    pub const fn ttl(&self) -> Duration {
        self.ttl
    }

    /// Updates the default TTL and recalculates entry deadlines relative to their insertion time.
    pub fn set_ttl(&mut self, ttl: Duration) {
        self.ttl = ttl;
        for entry in self.inner.iter_values_mut() {
            entry.expires_at = add_ttl(entry.inserted_at, ttl);
        }
    }

    /// Returns the maximum number of cached entries.
    #[inline]
    pub fn capacity(&self) -> usize {
        self.inner.capacity()
    }

    /// Returns the total number of stored entries (including not-yet-purged expired slots).
    #[inline]
    pub fn len(&self) -> usize {
        self.inner.len()
    }

    /// Returns `true` when no entries are stored.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    /// Looks up `key` at [`Instant::now()`], returning `None` lazily if expired without
    /// modifying the CLOCK reference bit on expired entries.
    #[inline]
    pub fn get<Q>(&self, key: &Q) -> Option<&V>
    where
        K: Borrow<Q>,
        Q: Eq + Hash + ?Sized,
    {
        self.get_at(key, Instant::now())
    }

    /// Looks up `key` at explicit monotonic `now`, setting the CLOCK reference bit only if live.
    pub fn get_at<Q>(&self, key: &Q, now: Instant) -> Option<&V>
    where
        K: Borrow<Q>,
        Q: Eq + Hash + ?Sized,
    {
        self.inner
            .get_if(key, |entry| entry.expires_at > now)
            .map(|entry| &entry.value)
    }

    /// Inserts or updates `(key, value)` with the cache's default TTL at [`Instant::now()`],
    /// returning the previous non-expired value if present.
    #[inline]
    pub fn insert(&mut self, key: K, value: V) -> Option<V>
    where
        K: Clone,
    {
        self.insert_with_ttl_at(key, value, self.ttl, Instant::now())
    }

    /// Inserts or updates `(key, value)` with the cache's default TTL at monotonic `now`.
    #[cfg(test)]
    #[inline]
    pub fn insert_at(&mut self, key: K, value: V, now: Instant) -> Option<V>
    where
        K: Clone,
    {
        self.insert_with_ttl_at(key, value, self.ttl, now)
    }

    /// Inserts or updates `(key, value)` with an explicit per-entry `ttl` at monotonic `now`,
    /// purging expired entries before evicting live entries when at capacity.
    pub fn insert_with_ttl_at(&mut self, key: K, value: V, ttl: Duration, now: Instant) -> Option<V>
    where
        K: Clone,
    {
        if self.inner.len() >= self.inner.capacity() && !self.inner.contains_key(&key) {
            self.purge_expired_at(now);
        }
        let entry = TtlEntry {
            value,
            inserted_at: now,
            expires_at: add_ttl(now, ttl),
        };
        self.inner
            .insert(key, entry)
            .filter(|prev| prev.expires_at > now)
            .map(|prev| prev.value)
    }

    /// Inserts `(key, value)` with the cache's default TTL at [`Instant::now()`] only when no
    /// live (non-expired) entry for `key` exists, returning `true` when inserted.
    #[inline]
    pub fn insert_if_absent(&mut self, key: K, value: V) -> bool
    where
        K: Clone,
    {
        self.insert_if_absent_at(key, value, Instant::now())
    }

    /// Inserts `(key, value)` with the cache's default TTL at monotonic `now` only when no live
    /// (non-expired) entry for `key` exists, returning `true` when inserted.
    pub fn insert_if_absent_at(&mut self, key: K, value: V, now: Instant) -> bool
    where
        K: Clone,
    {
        if self.get_at(&key, now).is_some() {
            return false;
        }
        self.insert_with_ttl_at(key, value, self.ttl, now);
        true
    }

    /// Removes `key`, returning its value only if it had not expired at [`Instant::now()`].
    #[inline]
    pub fn remove<Q>(&mut self, key: &Q) -> Option<V>
    where
        K: Borrow<Q>,
        Q: Eq + Hash + ?Sized,
    {
        self.remove_at(key, Instant::now())
    }

    /// Removes `key`, returning its value only if it had not expired at monotonic `now`.
    pub fn remove_at<Q>(&mut self, key: &Q, now: Instant) -> Option<V>
    where
        K: Borrow<Q>,
        Q: Eq + Hash + ?Sized,
    {
        self.inner
            .remove(key)
            .filter(|prev| prev.expires_at > now)
            .map(|prev| prev.value)
    }

    /// Removes all entries expired at [`Instant::now()`], returning the number purged.
    #[inline]
    pub fn purge_expired(&mut self) -> usize {
        self.purge_expired_at(Instant::now())
    }

    /// Removes all entries expired at monotonic `now`, returning the number purged.
    pub fn purge_expired_at(&mut self, now: Instant) -> usize {
        self.inner.retain(|_, entry| entry.expires_at > now)
    }

    /// Drops all cached entries.
    pub fn clear(&mut self) {
        self.inner.clear();
    }
}

type TtlShard<K, V> = CachePadded<RwLock<TtlCache<K, V>>>;

/// Cache-line-padded sharded [`TtlCache`] for concurrent read-mostly TTL workloads.
pub struct ShardedTtlClockCache<K, V> {
    shard_mask: usize,
    shards: Box<[TtlShard<K, V>]>,
}

impl<K: Eq + Hash, V> fmt::Debug for ShardedTtlClockCache<K, V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShardedTtlClockCache")
            .field("shards", &self.shards.len())
            .field("capacity", &self.capacity())
            .field("len", &self.len())
            .finish()
    }
}

impl<K: Eq + Hash, V> ShardedTtlClockCache<K, V> {
    /// Creates a sharded TTL CLOCK cache with [`DEFAULT_SHARDS`] shards.
    pub fn new(capacity: usize, ttl: Duration) -> Self {
        Self::with_shards(capacity, DEFAULT_SHARDS, ttl)
    }

    /// Creates a sharded TTL CLOCK cache with `shard_count` rounded up to a power of two
    /// (falling back to 1 shard when `capacity < shard_count`).
    pub fn with_shards(capacity: usize, shard_count: usize, ttl: Duration) -> Self {
        let (shard_mask, shards) = super::build_shards(capacity.max(1), shard_count, 1, |cap| {
            TtlCache::new(cap, ttl)
        });
        Self { shard_mask, shards }
    }

    #[inline]
    pub fn shard_count(&self) -> usize {
        self.shards.len()
    }

    pub fn capacity(&self) -> usize {
        self.shards.iter().map(|s| s.read().capacity()).sum()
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

    /// Looks up `key` under a shared shard read lock, lazily removing an expired entry if seen.
    pub fn get<Q>(&self, key: &Q) -> Option<V>
    where
        K: Borrow<Q>,
        Q: Eq + Hash + ?Sized,
        V: Clone,
    {
        self.get_with_hooks(key, Instant::now, || {})
    }

    fn get_with_hooks<Q>(
        &self,
        key: &Q,
        mut now: impl FnMut() -> Instant,
        on_before_write_lock: impl FnOnce(),
    ) -> Option<V>
    where
        K: Borrow<Q>,
        Q: Eq + Hash + ?Sized,
        V: Clone,
    {
        let idx = shard_index(key, self.shard_mask);
        {
            let shard = self.shards[idx].read();
            if !shard.inner.contains_key(key) {
                return None;
            }
            if let Some(val) = shard.get_at(key, now()) {
                return Some(val.clone());
            }
        }
        on_before_write_lock();
        let mut shard = self.shards[idx].write();
        let write_now = now();
        if let Some(val) = shard.get_at(key, write_now) {
            return Some(val.clone());
        }
        shard.remove_at(key, write_now);
        None
    }

    pub fn insert(&self, key: K, value: V) -> Option<V>
    where
        K: Clone,
    {
        self.shards[shard_index(&key, self.shard_mask)]
            .write()
            .insert(key, value)
    }

    /// Atomically inserts `(key, value)` with the cache's default TTL only when no live
    /// (non-expired) entry exists for `key`, returning `true` if admitted.
    ///
    /// Live hits return `false` under a shared shard read lock; misses and expired entries
    /// re-check and insert atomically under the shard write lock.
    pub fn insert_if_absent(&self, key: K, value: V) -> bool
    where
        K: Clone,
    {
        self.insert_if_absent_with_hooks(key, value, Instant::now, || {})
    }

    fn insert_if_absent_with_hooks(
        &self,
        key: K,
        value: V,
        mut now: impl FnMut() -> Instant,
        on_before_write_lock: impl FnOnce(),
    ) -> bool
    where
        K: Clone,
    {
        let idx = shard_index(&key, self.shard_mask);
        {
            let shard = self.shards[idx].read();
            if shard.inner.contains_key(&key) && shard.get_at(&key, now()).is_some() {
                return false;
            }
        }
        on_before_write_lock();
        let mut shard = self.shards[idx].write();
        shard.insert_if_absent_at(key, value, now())
    }

    pub fn remove<Q>(&self, key: &Q) -> Option<V>
    where
        K: Borrow<Q>,
        Q: Eq + Hash + ?Sized,
    {
        self.shards[shard_index(key, self.shard_mask)]
            .write()
            .remove(key)
    }

    pub fn purge_expired(&self) -> usize {
        self.purge_expired_with_now(Instant::now)
    }

    fn purge_expired_with_now(&self, mut now: impl FnMut() -> Instant) -> usize {
        self.shards
            .iter()
            .map(|s| {
                let mut shard = s.write();
                shard.purge_expired_at(now())
            })
            .sum()
    }

    pub fn clear(&self) {
        for shard in &self.shards {
            shard.write().clear();
        }
    }
}
