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

/// Bounded-capacity CLOCK cache with per-entry monotonic [`Instant`] TTL and lazy read-path expiry.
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

    fn insert_if_absent_at(&mut self, key: K, value: V, now: Instant) -> bool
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

    fn remove_at<Q>(&mut self, key: &Q, now: Instant) -> Option<V>
    where
        K: Borrow<Q>,
        Q: Eq + Hash + ?Sized,
    {
        self.inner
            .remove(key)
            .filter(|prev| prev.expires_at > now)
            .map(|prev| prev.value)
    }

    fn purge_expired_at(&mut self, now: Instant) -> usize {
        self.inner.retain(|_, entry| entry.expires_at > now)
    }

    fn clear(&mut self) {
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

    /// Looks up `key` under a shared shard read lock, lazily removing an expired entry if seen.
    pub fn get<Q>(&self, key: &Q) -> Option<V>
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
            if let Some(val) = shard.get_at(key, Instant::now()) {
                return Some(val.clone());
            }
        }
        let mut shard = self.shards[idx].write();
        let write_now = Instant::now();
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
        let idx = shard_index(&key, self.shard_mask);
        {
            let shard = self.shards[idx].read();
            if shard.inner.contains_key(&key) && shard.get_at(&key, Instant::now()).is_some() {
                return false;
            }
        }
        let mut shard = self.shards[idx].write();
        shard.insert_if_absent_at(key, value, Instant::now())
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
        let now = Instant::now();
        self.shards
            .iter()
            .map(|s| s.write().purge_expired_at(now))
            .sum()
    }

    pub fn clear(&self) {
        for shard in &self.shards {
            shard.write().clear();
        }
    }
}
