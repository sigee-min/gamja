//! Bounded CLOCK (Second-Chance) cache and cache-line-padded sharded wrapper.
//!
//! [`ClockCache::get`] takes `&self` and updates only a per-entry [`AtomicBool`]
//! reference bit, allowing `RwLock<ClockCache<K, V>>` read hits to scale
//! concurrently across all cores without write-lock upgrades.

use super::shard_index;
use crate::{
    CachePadded,
    time::{Clock, SystemClock},
};
use parking_lot::{RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::{
    borrow::Borrow,
    collections::HashMap,
    fmt,
    hash::Hash,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

#[derive(Debug)]
struct ClockSlot<K, V> {
    key: K,
    value: V,
    referenced: AtomicBool,
}

/// Bounded CLOCK (Second-Chance) cache with `&self` read-hit tracking.
#[derive(Debug)]
pub struct ClockCache<K, V> {
    capacity: usize,
    index: HashMap<K, usize>,
    slots: Vec<Option<ClockSlot<K, V>>>,
    free: Vec<usize>,
    hand: usize,
}

impl<K: Eq + Hash, V> ClockCache<K, V> {
    /// Creates a bounded cache retaining at most `capacity.max(1)` entries.
    pub fn new(capacity: usize) -> Self {
        Self::with_capacity_hint(capacity, capacity.clamp(1, 256))
    }

    /// Creates a bounded cache retaining at most `capacity.max(1)` entries,
    /// preallocating up to `initial_cap.min(capacity.max(1))` backing slots.
    pub fn with_capacity_hint(capacity: usize, initial_cap: usize) -> Self {
        let cap = capacity.max(1);
        let hint = initial_cap.min(cap);
        Self {
            capacity: cap,
            index: HashMap::with_capacity(hint),
            slots: Vec::with_capacity(hint),
            free: Vec::new(),
            hand: 0,
        }
    }

    /// Returns the maximum number of cached entries.
    #[inline]
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    /// Returns the number of currently cached entries.
    #[inline]
    pub fn len(&self) -> usize {
        self.index.len()
    }

    /// Returns `true` when no entries are cached.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.index.is_empty()
    }

    /// Returns `true` if `key` is present without modifying its reference bit.
    #[inline]
    pub fn contains_key<Q>(&self, key: &Q) -> bool
    where
        K: Borrow<Q>,
        Q: Eq + Hash + ?Sized,
    {
        self.index.contains_key(key)
    }

    /// Looks up `key` without modifying its CLOCK reference bit.
    #[inline]
    pub fn peek<Q>(&self, key: &Q) -> Option<&V>
    where
        K: Borrow<Q>,
        Q: Eq + Hash + ?Sized,
    {
        let idx = *self.index.get(key)?;
        self.slots.get(idx)?.as_ref().map(|slot| &slot.value)
    }

    /// Looks up `key` under a shared reference, setting the entry's reference bit.
    pub fn get<Q>(&self, key: &Q) -> Option<&V>
    where
        K: Borrow<Q>,
        Q: Eq + Hash + ?Sized,
    {
        let idx = *self.index.get(key)?;
        let slot = self.slots.get(idx)?.as_ref()?;
        slot.referenced.store(true, Ordering::Relaxed);
        Some(&slot.value)
    }

    /// Looks up `key` and sets the CLOCK reference bit only when `pred` accepts the value.
    pub(super) fn get_if<Q>(&self, key: &Q, pred: impl FnOnce(&V) -> bool) -> Option<&V>
    where
        K: Borrow<Q>,
        Q: Eq + Hash + ?Sized,
    {
        let idx = *self.index.get(key)?;
        let slot = self.slots.get(idx)?.as_ref()?;
        if !pred(&slot.value) {
            return None;
        }
        slot.referenced.store(true, Ordering::Relaxed);
        Some(&slot.value)
    }

    /// Iterates over all currently cached values without touching reference bits.
    pub fn values(&self) -> impl Iterator<Item = &V> {
        self.slots
            .iter()
            .filter_map(|slot| slot.as_ref().map(|entry| &entry.value))
    }

    /// Looks up the slot at `idx` without modifying its reference bit.
    #[inline]
    pub(super) fn peek_at(&self, idx: usize) -> Option<&V> {
        self.slots.get(idx)?.as_ref().map(|slot| &slot.value)
    }

    /// Inserts or updates `(key, value)` without evicting, setting the new slot's reference bit.
    pub(super) fn insert_slot(&mut self, key: K, value: V, referenced: bool) -> usize
    where
        K: Clone,
    {
        if let Some(&idx) = self.index.get(&key)
            && let Some(slot) = self.slots.get_mut(idx).and_then(Option::as_mut)
        {
            slot.value = value;
            *slot.referenced.get_mut() = referenced;
            return idx;
        }
        let idx = if let Some(slot_idx) = self.free.pop() {
            slot_idx
        } else {
            self.slots.push(None);
            self.slots.len() - 1
        };
        self.slots[idx] = Some(ClockSlot {
            key: key.clone(),
            value,
            referenced: AtomicBool::new(referenced),
        });
        self.index.insert(key, idx);
        idx
    }

    /// Inserts or updates `(key, value)`, returning the previous value if `key` existed.
    pub fn insert(&mut self, key: K, value: V) -> Option<V>
    where
        K: Clone,
    {
        if let Some(&idx) = self.index.get(&key)
            && let Some(slot) = self.slots.get_mut(idx).and_then(Option::as_mut)
        {
            let prev = std::mem::replace(&mut slot.value, value);
            *slot.referenced.get_mut() = true;
            return Some(prev);
        }
        if self.index.len() >= self.capacity {
            self.evict_one();
        }
        self.insert_slot(key, value, false);
        None
    }

    /// Removes `key` from the cache, returning its value if present.
    pub fn remove<Q>(&mut self, key: &Q) -> Option<V>
    where
        K: Borrow<Q>,
        Q: Eq + Hash + ?Sized,
    {
        let idx = self.index.remove(key)?;
        let slot = self.slots.get_mut(idx).and_then(Option::take)?;
        self.free.push(idx);
        Some(slot.value)
    }

    /// Retains only entries for which `keep(&key, &value)` returns `true`, returning the number
    /// of evicted entries.
    pub fn retain<F>(&mut self, keep: F) -> usize
    where
        F: FnMut(&K, &V) -> bool,
    {
        self.retain_with(keep, |_, _| {})
    }

    pub(super) fn retain_with<F, E>(&mut self, mut keep: F, mut on_evict: E) -> usize
    where
        F: FnMut(&K, &V) -> bool,
        E: FnMut(&K, V),
    {
        let mut removed = 0usize;
        for idx in 0..self.slots.len() {
            let evict = match self.slots[idx].as_ref() {
                Some(slot) => !keep(&slot.key, &slot.value),
                None => false,
            };
            if evict && let Some(slot) = self.slots[idx].take() {
                self.index.remove(&slot.key);
                self.free.push(idx);
                on_evict(&slot.key, slot.value);
                removed += 1;
            }
        }
        if self.index.is_empty() {
            self.slots.clear();
            self.free.clear();
            self.hand = 0;
        }
        removed
    }

    /// Drops all cached entries.
    pub fn clear(&mut self) {
        self.index.clear();
        self.slots.clear();
        self.free.clear();
        self.hand = 0;
    }

    pub(super) fn iter_values_mut(&mut self) -> impl Iterator<Item = &mut V> {
        self.slots
            .iter_mut()
            .filter_map(|slot| slot.as_mut().map(|entry| &mut entry.value))
    }

    fn evict_one(&mut self) {
        let _ = self.evict_one_entry();
    }

    /// Removes and returns one entry using the cache eviction policy.
    pub fn evict_one_entry(&mut self) -> Option<(K, V)> {
        let len = self.slots.len();
        if len == 0 || self.index.is_empty() {
            return None;
        }
        if self.hand >= len {
            self.hand = 0;
        }
        for _ in 0..(len.saturating_mul(2).saturating_add(1)) {
            let idx = self.hand;
            self.hand = (idx + 1) % len;
            let evict = match self.slots[idx].as_mut() {
                None => false,
                Some(slot) => {
                    let referenced = slot.referenced.get_mut();
                    if *referenced {
                        *referenced = false;
                        false
                    } else {
                        true
                    }
                }
            };
            if evict {
                let evicted = self.slots[idx].take().map(|entry| {
                    self.index.remove(&entry.key);
                    (entry.key, entry.value)
                });
                self.free.push(idx);
                return evicted;
            }
        }
        None
    }
}

/// Default shard count for [`ShardedCache`].
pub const DEFAULT_SHARDS: usize = 16;

#[derive(Debug, Clone)]
struct CacheEntry<V> {
    value: V,
    expires_at_ms: Option<u64>,
}

type CacheShard<K, V> = CachePadded<RwLock<ClockCache<K, CacheEntry<V>>>>;

/// Cache-line-padded sharded bounded CLOCK cache for concurrent read-mostly workloads,
/// with optional TTL expiration backed by [`Clock`].
///
/// Read hits acquire only a shard-level shared `RwLock` read lock and set the underlying
/// [`ClockCache`] atomic reference bit without write-lock upgrades.
pub struct ShardedCache<K, V> {
    shard_mask: usize,
    shards: Box<[CacheShard<K, V>]>,
    ttl_ms: Option<u64>,
    clock: Option<Arc<dyn Clock>>,
}

impl<K: Eq + Hash, V> fmt::Debug for ShardedCache<K, V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShardedCache")
            .field("shards", &self.shards.len())
            .field("capacity", &self.capacity())
            .field("len", &self.len())
            .field("ttl_ms", &self.ttl_ms)
            .finish()
    }
}

impl<K: Eq + Hash, V> ShardedCache<K, V> {
    /// Creates a bounded sharded CLOCK cache with [`DEFAULT_SHARDS`] shards
    /// (falling back to 1 shard when `capacity < DEFAULT_SHARDS`).
    pub fn new(capacity: usize) -> Self {
        Self::with_shards(capacity, DEFAULT_SHARDS)
    }

    /// Creates a bounded sharded CLOCK cache with `shard_count` rounded up to a power of two
    /// (falling back to 1 shard when `capacity < shard_count`).
    pub fn with_shards(capacity: usize, shard_count: usize) -> Self {
        Self::build(capacity, shard_count, None, None)
    }

    /// Creates a bounded sharded CLOCK cache where entries expire after `ttl` using [`SystemClock`].
    pub fn with_ttl(capacity: usize, ttl: Duration) -> Self {
        Self::with_ttl_and_clock(capacity, ttl, Arc::new(SystemClock))
    }

    /// Creates a bounded sharded CLOCK cache with deterministic TTL expiration driven by `clock`.
    pub fn with_ttl_and_clock(capacity: usize, ttl: Duration, clock: Arc<dyn Clock>) -> Self {
        Self::with_shards_and_ttl(capacity, DEFAULT_SHARDS, ttl, clock)
    }

    /// Creates a bounded sharded CLOCK cache with explicit shard count, `ttl`, and `clock`.
    pub fn with_shards_and_ttl(
        capacity: usize,
        shard_count: usize,
        ttl: Duration,
        clock: Arc<dyn Clock>,
    ) -> Self {
        let ttl_ms = u64::try_from(ttl.as_millis()).unwrap_or(u64::MAX);
        Self::build(capacity, shard_count, Some(ttl_ms), Some(clock))
    }

    fn build(
        capacity: usize,
        shard_count: usize,
        ttl_ms: Option<u64>,
        clock: Option<Arc<dyn Clock>>,
    ) -> Self {
        let (shard_mask, shards) =
            super::build_shards(capacity.max(1), shard_count, 1, ClockCache::new);
        Self {
            shard_mask,
            shards,
            ttl_ms,
            clock,
        }
    }

    #[inline]
    fn read_shard<Q: Hash + ?Sized>(
        &self,
        key: &Q,
    ) -> RwLockReadGuard<'_, ClockCache<K, CacheEntry<V>>> {
        self.shards[shard_index(key, self.shard_mask)].read()
    }

    #[inline]
    fn write_shard<Q: Hash + ?Sized>(
        &self,
        key: &Q,
    ) -> RwLockWriteGuard<'_, ClockCache<K, CacheEntry<V>>> {
        self.shards[shard_index(key, self.shard_mask)].write()
    }

    #[inline]
    fn next_expiry_ms(&self) -> Option<u64> {
        let ttl_ms = self.ttl_ms?;
        let now_ms = self
            .clock
            .as_ref()
            .map_or_else(crate::time::now_ms, |c| c.now_ms());
        Some(now_ms.saturating_add(ttl_ms))
    }

    #[inline]
    fn is_expired(&self, expires_at_ms: Option<u64>) -> bool {
        let Some(exp) = expires_at_ms else {
            return false;
        };
        let now_ms = self
            .clock
            .as_ref()
            .map_or_else(crate::time::now_ms, |c| c.now_ms());
        now_ms >= exp
    }

    /// Returns the number of active shards.
    #[inline]
    pub fn shard_count(&self) -> usize {
        self.shards.len()
    }

    /// Returns the total bounded capacity summed across all shards.
    pub fn capacity(&self) -> usize {
        self.shards
            .iter()
            .map(|shard| shard.read().capacity())
            .sum()
    }

    /// Alias for [`Self::capacity`].
    #[inline]
    pub fn total_capacity(&self) -> usize {
        self.capacity()
    }

    /// Returns the current number of cached entries summed across all shards.
    pub fn len(&self) -> usize {
        self.shards.iter().map(|shard| shard.read().len()).sum()
    }

    /// Returns `true` when all shards are empty.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns the current entry count of shard `index`, or `None` if out of bounds.
    pub fn shard_len(&self, index: usize) -> Option<usize> {
        self.shards.get(index).map(|s| s.read().len())
    }

    /// Looks up `key` under a shared shard read lock, lazily evicting expired TTL entries.
    pub fn get<Q>(&self, key: &Q) -> Option<V>
    where
        K: Borrow<Q>,
        Q: Eq + Hash + ?Sized,
        V: Clone,
    {
        let expired = {
            let shard = self.read_shard(key);
            let entry = shard.get(key)?;
            if !self.is_expired(entry.expires_at_ms) {
                return Some(entry.value.clone());
            }
            true
        };
        if expired {
            let mut shard = self.write_shard(key);
            if let Some(entry) = shard.get(key) {
                if !self.is_expired(entry.expires_at_ms) {
                    return Some(entry.value.clone());
                }
                shard.remove(key);
            }
        }
        None
    }

    /// Inserts or updates `(key, value)`, returning the previous non-expired value if present.
    pub fn insert(&self, key: K, value: V) -> Option<V>
    where
        K: Clone,
    {
        let entry = CacheEntry {
            value,
            expires_at_ms: self.next_expiry_ms(),
        };
        self.write_shard(&key)
            .insert(key, entry)
            .filter(|prev| !self.is_expired(prev.expires_at_ms))
            .map(|prev| prev.value)
    }

    /// Fast-path shared lookup with double-checked single-flight write initialization per shard.
    pub fn get_or_try_insert_with<Q, E, F>(&self, key: &Q, init: F) -> std::result::Result<V, E>
    where
        K: Borrow<Q> + Clone,
        Q: Eq + Hash + ToOwned<Owned = K> + ?Sized,
        V: Clone,
        F: FnOnce() -> std::result::Result<V, E>,
    {
        {
            let shard = self.read_shard(key);
            if let Some(entry) = shard.get(key)
                && !self.is_expired(entry.expires_at_ms)
            {
                return Ok(entry.value.clone());
            }
        }
        let mut shard = self.write_shard(key);
        if let Some(entry) = shard.get(key)
            && !self.is_expired(entry.expires_at_ms)
        {
            return Ok(entry.value.clone());
        }
        let value = init()?;
        shard.insert(
            key.to_owned(),
            CacheEntry {
                value: value.clone(),
                expires_at_ms: self.next_expiry_ms(),
            },
        );
        Ok(value)
    }

    /// Infallible variant of [`Self::get_or_try_insert_with`].
    pub fn get_or_insert_with<Q, F>(&self, key: &Q, init: F) -> V
    where
        K: Borrow<Q> + Clone,
        Q: Eq + Hash + ToOwned<Owned = K> + ?Sized,
        V: Clone,
        F: FnOnce() -> V,
    {
        match self.get_or_try_insert_with(key, || Ok::<V, std::convert::Infallible>(init())) {
            Ok(v) => v,
            Err(never) => match never {},
        }
    }

    /// Exclusively accesses `key`'s shard slot under its write lock so callers can perform
    /// atomic read-modify-write transitions (e.g., bounded sequence-batch allocation).
    pub fn try_update_entry<E, R, F>(&self, key: K, f: F) -> std::result::Result<R, E>
    where
        K: Clone,
        V: Clone,
        F: FnOnce(&mut Option<V>) -> std::result::Result<R, E>,
    {
        let mut shard = self.write_shard(&key);
        let mut current = shard
            .get(&key)
            .filter(|entry| !self.is_expired(entry.expires_at_ms))
            .map(|entry| entry.value.clone());
        let out = f(&mut current)?;
        match current {
            Some(next) => {
                shard.insert(
                    key,
                    CacheEntry {
                        value: next,
                        expires_at_ms: self.next_expiry_ms(),
                    },
                );
            }
            None => {
                shard.remove(&key);
            }
        }
        Ok(out)
    }

    /// Removes `key` from its shard, returning its non-expired value if present.
    pub fn remove<Q>(&self, key: &Q) -> Option<V>
    where
        K: Borrow<Q>,
        Q: Eq + Hash + ?Sized,
    {
        self.write_shard(key)
            .remove(key)
            .filter(|prev| !self.is_expired(prev.expires_at_ms))
            .map(|prev| prev.value)
    }

    /// Retains only entries matching `keep`, returning the number of removed entries across all shards.
    pub fn retain<F>(&self, mut keep: F) -> usize
    where
        F: FnMut(&K, &V) -> bool,
    {
        let mut removed = 0;
        for shard in &self.shards {
            removed += shard.write().retain(|k, entry| keep(k, &entry.value));
        }
        removed
    }

    /// Clears all entries from every shard.
    pub fn clear(&self) {
        for shard in &self.shards {
            shard.write().clear();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Barrier};

    #[test]
    fn clock_cache_crud_eviction_clamp_slot_reuse_and_concurrent_pin() {
        let mut c: ClockCache<String, i32> = ClockCache::new(3);
        assert!(c.is_empty() && c.capacity() == 3);
        assert_eq!(
            (
                c.insert("alpha".into(), 1),
                c.insert("beta".into(), 2),
                c.len()
            ),
            (None, None, 2)
        );
        assert_eq!((c.get("alpha"), c.get("missing")), (Some(&1), None));
        assert_eq!(c.insert("alpha".into(), 10), Some(1));
        assert_eq!(
            (c.remove("alpha"), c.remove("alpha"), c.len()),
            (Some(10), None, 1)
        );
        c.clear();
        assert!(c.is_empty());

        let mut ev = ClockCache::new(2);
        ev.insert("a", 1);
        ev.insert("b", 2);
        assert_eq!(ev.get("a"), Some(&1));
        ev.insert("c", 3);
        assert_eq!(
            (ev.get("b"), ev.get("a"), ev.get("c")),
            (None, Some(&1), Some(&3))
        );
        ev.insert("d", 4);
        assert_eq!(
            (ev.get("a"), ev.get("c"), ev.get("d")),
            (None, Some(&3), Some(&4))
        );

        let mut z = ClockCache::new(0);
        assert_eq!(z.capacity(), 1);
        z.insert(1, "one");
        z.insert(2, "two");
        assert_eq!((z.len(), z.get(&1), z.get(&2)), (1, None, Some(&"two")));

        let mut reuse = ClockCache::new(4);
        for r in 0..64u32 {
            for i in 0..4u32 {
                reuse.insert(r * 10 + i, i);
            }
            assert!(
                reuse.len() == 4
                    && reuse.slots.len() <= 4
                    && reuse.remove(&(r * 10 + 3)) == Some(3)
            );
        }

        let rw = RwLock::new(ClockCache::new(4));
        {
            let mut w = rw.write();
            for (k, v) in [("hot1", 10), ("cold1", 20), ("hot2", 30), ("cold2", 40)] {
                w.insert(k, v);
            }
        }
        let bar = Arc::new(Barrier::new(4));
        std::thread::scope(|s| {
            for _ in 0..4 {
                let (b, r) = (Arc::clone(&bar), &rw);
                s.spawn(move || {
                    b.wait();
                    let g = r.read();
                    assert_eq!((g.get("hot1"), g.get("hot2")), (Some(&10), Some(&30)));
                });
            }
        });
        let mut w = rw.write();
        w.insert("new1", 50);
        w.insert("new2", 60);
        assert_eq!(
            (w.get("hot1"), w.get("hot2"), w.get("cold1"), w.get("cold2")),
            (Some(&10), Some(&30), None, None)
        );
    }

    use crate::time::ManualClock;

    #[test]
    fn sharded_clock_cache_alignment_capacity_concurrent_ops_and_ttl() {
        assert_eq!(
            std::mem::align_of::<CacheShard<u64, u64>>(),
            crate::CACHE_LINE_ALIGN
        );

        let small: ShardedCache<String, u32> = ShardedCache::new(4);
        assert_eq!(
            (small.shard_count(), small.capacity(), small.is_empty()),
            (1, 4, true)
        );

        let cache: ShardedCache<Arc<str>, u64> = ShardedCache::new(64);
        assert_eq!(
            (cache.shard_count(), cache.total_capacity()),
            (DEFAULT_SHARDS, 64)
        );

        let barrier = Barrier::new(8);
        std::thread::scope(|scope| {
            for t in 0..8u64 {
                let (c, bar) = (&cache, &barrier);
                scope.spawn(move || {
                    bar.wait();
                    for j in 0..128u64 {
                        let id = t * 128 + j;
                        let key = format!("k-{id}");
                        c.insert(Arc::from(key.as_str()), id);
                        if let Some(got) = c.get(key.as_str()) {
                            assert_eq!(got, id);
                        }
                    }
                });
            }
        });
        assert_eq!(cache.len(), 64);
        for idx in 0..DEFAULT_SHARDS {
            assert_eq!(cache.shard_len(idx), Some(4));
        }
        cache.clear();
        assert!(cache.is_empty());

        // Single-flight get_or_try_insert_with across threads.
        let init_cache: ShardedCache<String, usize> = ShardedCache::new(64);
        let inits = std::sync::atomic::AtomicUsize::new(0);
        let init_bar = Barrier::new(8);
        std::thread::scope(|scope| {
            for _ in 0..8 {
                let (c, bar, cnt) = (&init_cache, &init_bar, &inits);
                scope.spawn(move || {
                    bar.wait();
                    for i in 0..16usize {
                        let key = format!("ns-{i}");
                        let val = c
                            .get_or_try_insert_with::<str, (), _>(&key, || {
                                cnt.fetch_add(1, Ordering::Relaxed);
                                Ok(i)
                            })
                            .unwrap();
                        assert_eq!(val, i);
                    }
                });
            }
        });
        assert_eq!(inits.load(Ordering::Relaxed), 16);

        // Deterministic TTL expiration + refresh via Clock port.
        let clock = ManualClock::arc(10_000);
        let ttl_cache: ShardedCache<String, u32> =
            ShardedCache::with_ttl_and_clock(32, Duration::from_millis(500), clock.clone());
        assert_eq!(ttl_cache.insert("k".into(), 1), None);
        assert_eq!(ttl_cache.get("k"), Some(1));
        clock.advance_ms(499);
        assert_eq!(ttl_cache.get("k"), Some(1));
        clock.advance_ms(1);
        assert_eq!(ttl_cache.get("k"), None);
        assert_eq!(ttl_cache.len(), 0);

        let refreshed = ttl_cache.get_or_insert_with::<str, _>("k", || 2);
        assert_eq!(refreshed, 2);
        clock.advance_ms(500);
        assert_eq!(ttl_cache.insert("k".into(), 3), None);
        assert_eq!(ttl_cache.get("k"), Some(3));
        assert_eq!(ttl_cache.remove("k"), Some(3));
    }
}
