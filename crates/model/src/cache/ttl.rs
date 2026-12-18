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

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{
        Arc, Barrier,
        atomic::{AtomicU64, Ordering},
    };

    #[test]
    fn ttl_clock_cache_lazy_expiry_purge_and_clock_eviction() {
        let t0 = Instant::now();
        let mut cache = TtlCache::new(2, Duration::from_secs(10));
        assert_eq!(cache.insert_at("a", 1, t0), None);
        assert_eq!(
            cache.insert_with_ttl_at("b", 2, Duration::from_secs(3), t0),
            None
        );

        let t2 = t0 + Duration::from_secs(2);
        assert_eq!(cache.get_at("a", t2), Some(&1));
        assert_eq!(cache.get_at("b", t2), Some(&2));

        // At t4, "b" is expired (lazy expiry returns None), while "a" remains live.
        let t4 = t0 + Duration::from_secs(4);
        assert_eq!(cache.get_at("b", t4), None);
        assert_eq!(cache.get_at("a", t4), Some(&1));

        // Inserting "c" when full purges expired "b" instead of evicting live "a".
        assert_eq!(cache.insert_at("c", 3, t4), None);
        assert_eq!(
            (
                cache.len(),
                cache.inner.peek("a").map(|e| e.value),
                cache.inner.peek("c").map(|e| e.value)
            ),
            (2, Some(1), Some(3))
        );

        // Touching "a" marks it referenced while "c" stays unreferenced; CLOCK evicts "c" for "d".
        assert_eq!(cache.get_at("a", t4), Some(&1));
        assert_eq!(cache.insert_at("d", 4, t4), None);
        assert_eq!(
            (
                cache.get_at("a", t4),
                cache.get_at("c", t4),
                cache.get_at("d", t4)
            ),
            (Some(&1), None, Some(&4))
        );

        // Explicit purge_expired_at clears entries whose deadline elapsed.
        let t11 = t0 + Duration::from_secs(11);
        assert_eq!(cache.purge_expired_at(t11), 1); // "a" expired at t0 + 10s, "d" lives until t4 + 10s
        assert_eq!((cache.len(), cache.get_at("d", t11)), (1, Some(&4)));

        // Dynamic set_ttl recalculates deadline relative to insertion time.
        cache.set_ttl(Duration::from_secs(5));
        assert_eq!(cache.get_at("d", t11), None);
        assert_eq!(cache.purge_expired_at(t11), 1);
        assert!(cache.is_empty());
    }

    #[test]
    fn sharded_ttl_clock_cache_concurrency_and_bounds() {
        assert_eq!(
            std::mem::align_of::<TtlShard<u64, u64>>(),
            crate::CACHE_LINE_ALIGN
        );
        let cache: ShardedTtlClockCache<String, u64> =
            ShardedTtlClockCache::new(64, Duration::from_secs(30));
        assert_eq!(
            (cache.shard_count(), cache.capacity()),
            (DEFAULT_SHARDS, 64)
        );

        let barrier = Arc::new(Barrier::new(8));
        std::thread::scope(|scope| {
            for t in 0..8u64 {
                let (c, bar) = (&cache, &barrier);
                scope.spawn(move || {
                    bar.wait();
                    for i in 0..128u64 {
                        let key = format!("k-{t}-{i}");
                        c.insert(key.clone(), i);
                        if let Some(v) = c.get(&key) {
                            assert_eq!(v, i);
                        }
                        if i % 5 == 0 {
                            c.remove(&key);
                        }
                    }
                });
            }
        });
        assert!(cache.len() <= 64);
        assert_eq!(cache.purge_expired(), 0);
        cache.clear();
        assert!(cache.is_empty());
    }

    fn single_shard() -> (Instant, ShardedTtlClockCache<&'static str, u64>, usize) {
        let cache = ShardedTtlClockCache::with_shards(8, 1, Duration::from_secs(5));
        let idx = shard_index(&"k", cache.shard_mask);
        (Instant::now(), cache, idx)
    }

    fn assert_read_lock_held<K, V>(shard: &TtlShard<K, V>) {
        assert!(
            shard.try_write().is_none(),
            "TTL timestamp sampled without holding shard read lock"
        );
        assert!(
            shard.try_read().is_some(),
            "expected shard read lock (not write lock) during read-path TTL sample"
        );
    }

    fn assert_write_lock_held<K, V>(shard: &TtlShard<K, V>) {
        assert!(
            shard.try_read().is_none() && shard.try_write().is_none(),
            "TTL timestamp sampled without holding shard write lock"
        );
    }

    fn assert_two_phase_sample<K, V>(shard: &TtlShard<K, V>, sample: u64) {
        match sample {
            0 => assert_read_lock_held(shard),
            1 => assert_write_lock_held(shard),
            n => panic!("unexpected extra TTL timestamp sample #{n}"),
        }
    }

    fn run_after_write_lock_release<R: Send>(
        cache: &ShardedTtlClockCache<&'static str, u64>,
        idx: usize,
        t0: Instant,
        initial: u64,
        op: impl FnOnce(&AtomicU64, &AtomicU64) -> R + Send,
    ) -> (R, u64) {
        let clock_secs = AtomicU64::new(0);
        let samples = AtomicU64::new(0);
        let started = Barrier::new(2);
        let result = std::thread::scope(|scope| {
            let mut guard = cache.shards[idx].write();
            guard.insert_at("k", initial, t0);
            let worker = scope.spawn(|| {
                started.wait();
                op(&clock_secs, &samples)
            });
            started.wait();
            clock_secs.store(10, Ordering::Release);
            drop(guard);
            worker.join().expect("lock-wait worker panicked")
        });
        (result, samples.load(Ordering::Acquire))
    }

    #[test]
    fn sharded_ttl_clock_cache_uncontended_lock_ownership_at_clock_sample() {
        let (t0, cache, idx) = single_shard();

        // 1. Read-lock fast path (live entry): samples once while holding the shard read lock.
        cache.shards[idx].write().insert_at("k", 11, t0);
        let mut read_samples = 0u64;
        let hit = cache.get_with_hooks(
            &"k",
            || {
                read_samples += 1;
                assert_read_lock_held(&cache.shards[idx]);
                t0 + Duration::from_secs(1)
            },
            || panic!("live fast path must not acquire write lock"),
        );
        assert_eq!((hit, read_samples), (Some(11), 1));

        // 2. Expired read-lock + write-lock recheck/removal path: samples once under each lock.
        let mut get_samples = 0u64;
        let expired = cache.get_with_hooks(
            &"k",
            || {
                assert_two_phase_sample(&cache.shards[idx], get_samples);
                get_samples += 1;
                t0 + Duration::from_secs(10)
            },
            || {},
        );
        assert_eq!((expired, get_samples), (None, 2));
        assert!(cache.is_empty());

        // 3. `purge_expired` write-lock path: samples once while holding the shard write lock.
        cache.shards[idx].write().insert_at("k", 22, t0);
        let mut purge_samples = 0u64;
        let purged = cache.purge_expired_with_now(|| {
            purge_samples += 1;
            assert_write_lock_held(&cache.shards[idx]);
            t0 + Duration::from_secs(10)
        });
        assert_eq!((purged, purge_samples), (1, 1));
        assert!(cache.is_empty());
    }

    #[test]
    fn sharded_ttl_clock_cache_get_rechecks_ttl_after_read_lock_wait() {
        let (t0, cache, idx) = single_shard();

        let (result, samples) =
            run_after_write_lock_release(&cache, idx, t0, 42, |clock, count| {
                cache.get_with_hooks(
                    &"k",
                    || {
                        assert_two_phase_sample(
                            &cache.shards[idx],
                            count.fetch_add(1, Ordering::AcqRel),
                        );
                        let secs = clock.load(Ordering::Acquire);
                        assert_eq!(secs, 10);
                        t0 + Duration::from_secs(secs)
                    },
                    || {},
                )
            });
        assert_eq!((samples, result), (2, None));
        assert!(cache.is_empty());

        // End-to-end public `get` check with real `Instant::now()` across a held shard write lock.
        let real_started = Barrier::new(2);
        let real_result = std::thread::scope(|scope| {
            let mut guard = cache.shards[idx].write();
            let inserted_at = Instant::now();
            let ttl = Duration::from_millis(5);
            guard.insert_with_ttl_at("k", 99, ttl, inserted_at);
            let reader = scope.spawn(|| {
                real_started.wait();
                cache.get(&"k")
            });
            real_started.wait();
            while Instant::now() <= inserted_at + ttl {
                std::thread::yield_now();
            }
            drop(guard);
            reader.join().expect("reader thread panicked")
        });
        assert_eq!(real_result, None);
        assert!(cache.is_empty());
    }

    #[test]
    fn sharded_ttl_clock_cache_get_rechecks_ttl_after_write_lock_wait() {
        let (t0, cache, idx) = single_shard();

        // Case 1: concurrent writer refreshes with TTL=5s (expired at t0+20s) -> None & empty.
        // Case 2: concurrent writer refreshes with TTL=20s (live at t0+20s) -> Some(3) & len 1.
        for (val, ttl_secs, expected, expected_len) in [(2, 5, None, 0), (3, 20, Some(3), 1)] {
            cache.shards[idx].write().insert_at("k", 1, t0);
            let clock_secs = AtomicU64::new(10);
            let samples = AtomicU64::new(0);
            let start_writer = Barrier::new(2);
            let writer_holding = Barrier::new(2);

            let res = std::thread::scope(|scope| {
                let writer = scope.spawn(|| {
                    start_writer.wait();
                    let mut guard = cache.shards[idx].write();
                    guard.insert_with_ttl_at(
                        "k",
                        val,
                        Duration::from_secs(ttl_secs),
                        t0 + Duration::from_secs(10),
                    );
                    writer_holding.wait();
                    clock_secs.store(20, Ordering::Release);
                    drop(guard);
                });

                let got = cache.get_with_hooks(
                    &"k",
                    || {
                        let secs = clock_secs.load(Ordering::Acquire);
                        let sample = samples.fetch_add(1, Ordering::AcqRel);
                        assert_two_phase_sample(&cache.shards[idx], sample);
                        assert_eq!(secs, if sample == 0 { 10 } else { 20 });
                        t0 + Duration::from_secs(secs)
                    },
                    || {
                        start_writer.wait();
                        writer_holding.wait();
                    },
                );
                writer.join().expect("writer thread panicked");
                got
            });
            assert_eq!(
                (samples.load(Ordering::Acquire), res, cache.len()),
                (2, expected, expected_len)
            );
        }
    }

    #[test]
    fn sharded_ttl_clock_cache_purge_expired_samples_after_shard_lock() {
        let (t0, cache, idx) = single_shard();
        let (purged, samples) = run_after_write_lock_release(&cache, idx, t0, 7, |clock, count| {
            cache.purge_expired_with_now(|| {
                count.fetch_add(1, Ordering::AcqRel);
                assert_write_lock_held(&cache.shards[idx]);
                let secs = clock.load(Ordering::Acquire);
                assert_eq!(secs, 10);
                t0 + Duration::from_secs(secs)
            })
        });
        assert_eq!((samples, purged), (1, 1));
        assert!(cache.is_empty());
    }

    #[test]
    fn ttl_cache_insert_if_absent_respects_ttl_and_does_not_refresh_live_entry() {
        let t0 = Instant::now();
        let mut cache = TtlCache::new(4, Duration::from_secs(5));

        assert!(cache.insert_if_absent_at("a", 1, t0));
        assert!(!cache.insert_if_absent_at("a", 2, t0 + Duration::from_secs(2)));
        assert_eq!(cache.get_at("a", t0 + Duration::from_secs(4)), Some(&1));

        let t5 = t0 + Duration::from_secs(5);
        assert!(cache.insert_if_absent_at("a", 3, t5));
        assert_eq!(cache.get_at("a", t5), Some(&3));
        assert!(!cache.insert_if_absent_at("a", 4, t5 + Duration::from_secs(1)));
        assert_eq!(cache.get_at("a", t5 + Duration::from_secs(1)), Some(&3));
    }

    #[test]
    fn sharded_ttl_clock_cache_insert_if_absent_is_atomic_and_lock_scoped() {
        use std::sync::atomic::AtomicUsize;

        let (t0, cache, idx) = single_shard();

        // 1. Miss path: samples once under write lock and admits.
        let mut miss_samples = 0u64;
        assert!(cache.insert_if_absent_with_hooks(
            "k",
            10,
            || {
                miss_samples += 1;
                assert_write_lock_held(&cache.shards[idx]);
                t0
            },
            || {},
        ));
        assert_eq!(miss_samples, 1);

        // 2. Live fast path: samples once under read lock and never takes write lock.
        let mut hit_samples = 0u64;
        assert!(!cache.insert_if_absent_with_hooks(
            "k",
            20,
            || {
                hit_samples += 1;
                assert_read_lock_held(&cache.shards[idx]);
                t0 + Duration::from_secs(2)
            },
            || panic!("live fast path must not acquire write lock"),
        ));
        assert_eq!(hit_samples, 1);
        assert_eq!(
            cache.shards[idx]
                .read()
                .get_at("k", t0 + Duration::from_secs(2)),
            Some(&10)
        );

        // 3. Race between read-lock miss (expired) and write-lock acquisition.
        let samples = AtomicU64::new(0);
        let start_writer = Barrier::new(2);
        let writer_done = Barrier::new(2);
        let admitted = std::thread::scope(|scope| {
            let writer = scope.spawn(|| {
                start_writer.wait();
                assert!(cache.shards[idx].write().insert_if_absent_at(
                    "k",
                    30,
                    t0 + Duration::from_secs(10)
                ));
                writer_done.wait();
            });
            let res = cache.insert_if_absent_with_hooks(
                "k",
                40,
                || {
                    assert_two_phase_sample(
                        &cache.shards[idx],
                        samples.fetch_add(1, Ordering::AcqRel),
                    );
                    t0 + Duration::from_secs(10)
                },
                || {
                    start_writer.wait();
                    writer_done.wait();
                },
            );
            writer.join().expect("writer thread panicked");
            res
        });
        assert!(!admitted);
        assert_eq!(samples.load(Ordering::Acquire), 2);
        assert_eq!(
            cache.shards[idx]
                .read()
                .get_at("k", t0 + Duration::from_secs(10)),
            Some(&30)
        );

        // 4. Barrier-synchronized concurrent contention: 16 threads x 32 rounds -> 1 admission each.
        let concurrent: ShardedTtlClockCache<usize, ()> =
            ShardedTtlClockCache::new(128, Duration::from_secs(60));
        for round in 0..32usize {
            let barrier = Barrier::new(16);
            let admitted_count = AtomicUsize::new(0);
            std::thread::scope(|scope| {
                for _ in 0..16 {
                    scope.spawn(|| {
                        barrier.wait();
                        if concurrent.insert_if_absent(round, ()) {
                            admitted_count.fetch_add(1, Ordering::AcqRel);
                        }
                    });
                }
            });
            assert_eq!(
                admitted_count.load(Ordering::Acquire),
                1,
                "round {round} must admit exactly once"
            );
        }
    }
}
