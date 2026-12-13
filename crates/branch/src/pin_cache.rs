#![forbid(unsafe_code)]
//! Epoch-guarded tri-state atomic cache for `\x82branch_pin/` presence per `volume::Store`.
//!
//! Shared SSOT across `pool`, `table`, and `rdb`: packing the tri-state (`UNKNOWN = 0`,
//! `ABSENT = 1`, `PRESENT = 2`) with a 62-bit monotonic `mutation_epoch` in a single
//! cache-line-padded `AtomicU64` gives an O(1) ~1 ns fast path when zero COW branch pins
//! exist while remaining strictly fail-closed and ABA-free under concurrent branch creation
//! and deletion.

use crate::keys;
use model::{CachePadded, Result};
use parking_lot::RwLock;
use std::{
    collections::BTreeMap,
    sync::{
        Arc, OnceLock, Weak,
        atomic::{AtomicU64, Ordering},
    },
};
use volume::{Snapshot, Transaction};

/// Pin presence is unknown (initial or post-delete); next write must scan `keys::PIN` once.
pub const STATE_UNKNOWN: u8 = 0;
/// Verified zero active `\x82branch_pin/` entries exist in the backing store.
pub const STATE_ABSENT: u8 = 1;
/// At least one active `\x82branch_pin/` entry exists (or is being committed).
pub const STATE_PRESENT: u8 = 2;

const STATE_MASK: u64 = 0b11;
const EPOCH_SHIFT: u32 = 2;
const EPOCH_MASK: u64 = (1u64 << (64 - EPOCH_SHIFT)) - 1;

const REGISTRY_SHARDS: usize = 16;
const REGISTRY_SHARD_MASK: usize = REGISTRY_SHARDS - 1;

#[inline]
const fn pack(epoch: u64, state: u8) -> u64 {
    ((epoch & EPOCH_MASK) << EPOCH_SHIFT) | ((state as u64) & STATE_MASK)
}

#[inline]
const fn unpack_state(packed: u64) -> u8 {
    (packed & STATE_MASK) as u8
}

#[inline]
const fn unpack_epoch(packed: u64) -> u64 {
    packed >> EPOCH_SHIFT
}

/// Direct scan-backed check for any active `\x82branch_pin/` entry inside a write `Transaction`.
pub fn has_any_branch_pins_tx(tx: &mut Transaction<'_>) -> Result<bool> {
    let scan = tx.scan(Some(keys::PIN), 1)?;
    Ok(scan
        .entries
        .first()
        .is_some_and(|(k, _)| k.starts_with(keys::PIN)))
}

/// Direct scan-backed check for any active `\x82branch_pin/` entry inside a `Snapshot`
/// (uses `PrefixFilter::may_contain_prefix` for an O(1) fast path when absent).
pub fn has_any_branch_pins_snap(snap: &Snapshot) -> Result<bool> {
    if !snap.may_contain_prefix(keys::PIN) {
        return Ok(false);
    }
    let page = snap.scan_prefix(keys::PIN, None, 1)?;
    Ok(!page.entries.is_empty())
}

/// Epoch-guarded tri-state atomic cache tracking whether any `\x82branch_pin/` entries
/// exist in a backing `volume::Store`.
pub struct BranchPinPresenceCache {
    frontier: RwLock<()>,
    table_history: parking_lot::Mutex<()>,
    packed: CachePadded<AtomicU64>,
    scan_count: AtomicU64,
}

#[cfg(feature = "test-frontier")]
type AllocationHook = Box<dyn FnOnce(u64)>;

#[cfg(feature = "test-frontier")]
thread_local! {
    static AFTER_ALLOCATION: std::cell::RefCell<Option<AllocationHook>> = const { std::cell::RefCell::new(None) };
    static ON_CONTENTION: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = const { std::cell::RefCell::new(None) };
    static BEFORE_WRITE: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = const { std::cell::RefCell::new(None) };
}

/// Interleave a cut just before this thread enters the serialized allocation phase.
#[cfg(feature = "test-frontier")]
pub fn before_next_history_write(hook: impl FnOnce() + 'static) {
    BEFORE_WRITE.set(Some(Box::new(hook)));
}

/// Pause this thread after staging the history batch, before submission.
#[cfg(feature = "test-frontier")]
pub fn after_next_history_allocation(hook: impl FnOnce(u64) + 'static) {
    AFTER_ALLOCATION.set(Some(Box::new(hook)));
}

/// Observe a competing writer that actually encountered the held frontier.
#[cfg(feature = "test-frontier")]
pub fn on_history_contention(hook: impl FnOnce() + 'static) {
    ON_CONTENTION.set(Some(Box::new(hook)));
}

#[inline]
pub fn history_staged(_generation: u64) {
    #[cfg(feature = "test-frontier")]
    if let Some(hook) = AFTER_ALLOCATION.take() {
        hook(_generation);
    }
}

impl Default for BranchPinPresenceCache {
    fn default() -> Self {
        Self::new()
    }
}

impl BranchPinPresenceCache {
    /// Construct a cache initialized to [`STATE_UNKNOWN`] (fail-closed until verified).
    pub fn new() -> Self {
        Self {
            frontier: RwLock::new(()),
            table_history: parking_lot::Mutex::new(()),
            packed: CachePadded::new(AtomicU64::new(pack(0, STATE_UNKNOWN))),
            scan_count: AtomicU64::new(0),
        }
    }

    /// Hold through submission so a cut or role transition cannot intervene.
    pub fn table_writer(&self) -> parking_lot::RwLockReadGuard<'_, ()> {
        #[cfg(feature = "test-frontier")]
        if let Some(hook) = BEFORE_WRITE.take() {
            hook();
        }
        self.frontier.read()
    }

    /// Table writers share the cut fence. Only those capturing history need
    /// to serialize with each other, from a fresh snapshot through application.
    pub fn table_history_writer(&self) -> parking_lot::MutexGuard<'_, ()> {
        self.table_history.try_lock().unwrap_or_else(|| {
            #[cfg(feature = "test-frontier")]
            if let Some(hook) = ON_CONTENTION.take() {
                hook();
            }
            self.table_history.lock()
        })
    }

    /// Serialize the floor read, allocation and synchronous application across
    /// history writers on this store, including writers on distinct tables.
    pub fn history_writer(&self) -> parking_lot::RwLockWriteGuard<'_, ()> {
        #[cfg(feature = "test-frontier")]
        if let Some(hook) = BEFORE_WRITE.take() {
            hook();
        }
        self.exclusive_frontier()
    }

    /// Enter before resampling the shard and hold through the cut decision.
    /// Projection itself never reacquires this lock.
    pub fn exclusive_frontier(&self) -> parking_lot::RwLockWriteGuard<'_, ()> {
        self.frontier.write()
    }

    /// Record that a `\x82branch_pin/` entry is about to be committed.
    ///
    /// MUST be called **before** committing the pin transaction so no concurrent or
    /// subsequent write can ever observe a stale [`STATE_ABSENT`] state.
    pub fn note_pin_created(&self) {
        let mut cur = self.packed.load(Ordering::Acquire);
        loop {
            let next_epoch = unpack_epoch(cur).wrapping_add(1) & EPOCH_MASK;
            let next = pack(next_epoch, STATE_PRESENT);
            match self
                .packed
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return,
                Err(actual) => cur = actual,
            }
        }
    }

    /// Record that a `\x82branch_pin/` entry was deleted (or a pin creation rolled back).
    ///
    /// Transitions atomically to `(epoch + 1, STATE_UNKNOWN)` so the next write re-verifies
    /// once via `keys::PIN` scan and settles accurately to `ABSENT` or `PRESENT`.
    pub fn note_pin_deleted(&self) {
        let mut cur = self.packed.load(Ordering::Acquire);
        loop {
            let next_epoch = unpack_epoch(cur).wrapping_add(1) & EPOCH_MASK;
            let next = pack(next_epoch, STATE_UNKNOWN);
            match self
                .packed
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return,
                Err(actual) => cur = actual,
            }
        }
    }

    /// Returns `true` when the cache is currently marked [`STATE_PRESENT`] (including during an
    /// in-flight `note_pin_created` transition before the pin transaction finishes committing).
    #[inline]
    pub fn is_present(&self) -> bool {
        unpack_state(self.packed.load(Ordering::Acquire)) == STATE_PRESENT
    }

    /// Return whether any `\x82branch_pin/` entries exist in `tx`, hitting an O(1) atomic
    /// fast path when cached as [`STATE_ABSENT`].
    pub fn has_any_pins_tx(&self, tx: &mut Transaction<'_>) -> Result<bool> {
        self.has_any_pins_with(|| has_any_branch_pins_tx(tx))
    }

    /// Return whether any `\x82branch_pin/` entries exist in `snap`, hitting an O(1) atomic
    /// fast path when cached as [`STATE_ABSENT`].
    pub fn has_any_pins_snap(&self, snap: &Snapshot) -> Result<bool> {
        self.has_any_pins_with(|| has_any_branch_pins_snap(snap))
    }

    /// Generic scan-backed presence check guarded by the packed `(epoch, state)` CAS.
    pub fn has_any_pins_with<F>(&self, scan: F) -> Result<bool>
    where
        F: FnOnce() -> Result<bool>,
    {
        let before = self.packed.load(Ordering::Acquire);
        if unpack_state(before) == STATE_ABSENT {
            return Ok(false);
        }
        self.scan_count.fetch_add(1, Ordering::Relaxed);
        let present = scan()?;
        self.settle_after_scan(before, present);
        Ok(present)
    }

    /// Attempt to settle the cached state after observing `present` for a scan started at `before`.
    ///
    /// Fails closed if `mutation_epoch` or `state` changed concurrently, and never downgrades
    /// `PRESENT -> ABSENT` without an intervening `note_pin_deleted()` (`UNKNOWN`) transition.
    pub fn settle_after_scan(&self, before: u64, present: bool) {
        let state_before = unpack_state(before);
        let epoch_before = unpack_epoch(before);
        let desired_state = if present {
            STATE_PRESENT
        } else if state_before == STATE_UNKNOWN {
            STATE_ABSENT
        } else {
            return;
        };
        let desired = pack(epoch_before, desired_state);
        if desired == before {
            return;
        }
        let _ = self
            .packed
            .compare_exchange(before, desired, Ordering::AcqRel, Ordering::Acquire);
    }

    pub fn state(&self) -> u8 {
        unpack_state(self.packed.load(Ordering::Acquire))
    }

    pub fn mutation_epoch(&self) -> u64 {
        unpack_epoch(self.packed.load(Ordering::Acquire))
    }

    pub fn scan_count(&self) -> u64 {
        self.scan_count.load(Ordering::Acquire)
    }

    pub fn snapshot_token(&self) -> u64 {
        self.packed.load(Ordering::Acquire)
    }
}

type PinCacheShard = CachePadded<RwLock<BTreeMap<[u8; 16], Weak<BranchPinPresenceCache>>>>;

struct PinCacheRegistry {
    shards: [PinCacheShard; REGISTRY_SHARDS],
}

impl PinCacheRegistry {
    fn new() -> Self {
        Self {
            shards: std::array::from_fn(|_| CachePadded::new(RwLock::new(BTreeMap::new()))),
        }
    }
}

static REGISTRY: OnceLock<PinCacheRegistry> = OnceLock::new();

#[inline]
fn registry() -> &'static PinCacheRegistry {
    REGISTRY.get_or_init(PinCacheRegistry::new)
}

#[inline]
fn shard_index(store_id: [u8; 16]) -> usize {
    (usize::from(store_id[0]) ^ usize::from(store_id[15])) & REGISTRY_SHARD_MASK
}

/// Obtain (or initialize) the shared [`BranchPinPresenceCache`] for `store_id`.
///
/// Live owners (`BranchStore`, `NativeBlockShard`, `block::approval::View`, `RdbEngine`) hold an
/// `Arc` to this instance so all pin mutations and writes on the same backing `volume::Store`
/// coordinate through one cache. Expired `Weak` entries are pruned lazily on insert so closed
/// stores do not leak memory and reopened stores start conservatively in [`STATE_UNKNOWN`].
pub fn for_store(store_id: [u8; 16]) -> Arc<BranchPinPresenceCache> {
    let shard = &registry().shards[shard_index(store_id)];
    if let Some(existing) = shard.read().get(&store_id).and_then(Weak::upgrade) {
        return existing;
    }
    let mut guard = shard.write();
    if let Some(existing) = guard.get(&store_id).and_then(Weak::upgrade) {
        return existing;
    }
    guard.retain(|_, weak| weak.strong_count() > 0);
    let cache = Arc::new(BranchPinPresenceCache::new());
    guard.insert(store_id, Arc::downgrade(&cache));
    cache
}

/// Look up an existing live [`BranchPinPresenceCache`] for `store_id` without creating one.
pub fn lookup_store(store_id: [u8; 16]) -> Option<Arc<BranchPinPresenceCache>> {
    registry().shards[shard_index(store_id)]
        .read()
        .get(&store_id)
        .and_then(Weak::upgrade)
}

/// Check `\x82branch_pin/` presence for `tx` using its store's shared cache when present,
/// falling back fail-closed to a direct `keys::PIN` scan when no live owner holds a cache.
pub fn has_any_pins_cached_tx(tx: &mut Transaction<'_>) -> Result<bool> {
    if let Some(cache) = lookup_store(tx.id()) {
        cache.has_any_pins_tx(tx)
    } else {
        has_any_branch_pins_tx(tx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Barrier;

    #[test]
    fn fast_path_skips_scans_after_single_absent_warmup() -> Result<()> {
        let cache = BranchPinPresenceCache::new();
        assert_eq!(cache.state(), STATE_UNKNOWN);
        assert_eq!(cache.scan_count(), 0);

        assert!(!cache.has_any_pins_with(|| Ok(false))?);
        assert_eq!(cache.state(), STATE_ABSENT);
        assert_eq!(cache.scan_count(), 1);

        for _ in 0..100 {
            assert!(!cache.has_any_pins_with(|| Ok(false))?);
        }
        assert_eq!(cache.scan_count(), 1);
        Ok(())
    }

    #[test]
    fn pin_created_and_deleted_transitions_never_stick_or_miss() -> Result<()> {
        let cache = BranchPinPresenceCache::new();
        assert!(!cache.has_any_pins_with(|| Ok(false))?);
        assert_eq!(cache.state(), STATE_ABSENT);
        assert_eq!(cache.scan_count(), 1);

        cache.note_pin_created();
        assert_eq!(cache.state(), STATE_PRESENT);
        assert_eq!(cache.mutation_epoch(), 1);
        assert!(cache.has_any_pins_with(|| Ok(true))?);
        assert_eq!(cache.state(), STATE_PRESENT);
        assert_eq!(cache.scan_count(), 2);

        cache.note_pin_deleted();
        assert_eq!(cache.state(), STATE_UNKNOWN);
        assert_eq!(cache.mutation_epoch(), 2);
        assert!(cache.has_any_pins_with(|| Ok(true))?);
        assert_eq!(cache.state(), STATE_PRESENT);
        assert_eq!(cache.scan_count(), 3);

        cache.note_pin_deleted();
        assert_eq!(cache.state(), STATE_UNKNOWN);
        assert_eq!(cache.mutation_epoch(), 3);
        assert!(!cache.has_any_pins_with(|| Ok(false))?);
        assert_eq!(cache.state(), STATE_ABSENT);
        assert_eq!(cache.scan_count(), 4);

        for _ in 0..32 {
            assert!(!cache.has_any_pins_with(|| Ok(false))?);
        }
        assert_eq!(cache.scan_count(), 4);
        Ok(())
    }

    #[test]
    fn stale_unknown_to_absent_scan_cannot_overwrite_concurrent_pin_created() {
        let cache = Arc::new(BranchPinPresenceCache::new());
        let scan_started = Arc::new(Barrier::new(2));
        let pin_created = Arc::new(Barrier::new(2));

        let c_reader = Arc::clone(&cache);
        let b_start = Arc::clone(&scan_started);
        let b_created = Arc::clone(&pin_created);

        let reader = std::thread::spawn(move || {
            let before = c_reader.snapshot_token();
            assert_eq!(unpack_state(before), STATE_UNKNOWN);
            b_start.wait();
            b_created.wait();
            c_reader.settle_after_scan(before, false);
        });

        scan_started.wait();
        cache.note_pin_created();
        assert_eq!(cache.state(), STATE_PRESENT);
        pin_created.wait();

        reader.join().expect("reader thread must not panic");
        assert_eq!(cache.state(), STATE_PRESENT);
        assert_eq!(cache.mutation_epoch(), 1);
    }

    #[test]
    fn stale_unknown_to_absent_scan_cannot_clobber_aba_create_delete_sequence() {
        let cache = BranchPinPresenceCache::new();
        let before = cache.snapshot_token();
        cache.note_pin_created();
        cache.note_pin_created();
        cache.note_pin_deleted();
        assert_eq!(cache.state(), STATE_UNKNOWN);
        assert_eq!(cache.mutation_epoch(), 3);

        cache.settle_after_scan(before, false);
        assert_eq!(cache.state(), STATE_UNKNOWN);
        assert_eq!(cache.mutation_epoch(), 3);
    }

    #[test]
    fn registry_shares_instance_while_live_and_resets_after_drop() {
        let store_id = [0x42; 16];
        let a = for_store(store_id);
        let b = for_store(store_id);
        assert!(Arc::ptr_eq(&a, &b));
        assert!(lookup_store(store_id).is_some_and(|c| Arc::ptr_eq(&a, &c)));

        a.has_any_pins_with(|| Ok(false)).unwrap();
        assert_eq!(b.state(), STATE_ABSENT);

        drop((a, b));
        assert!(lookup_store(store_id).is_none());

        let reopened = for_store(store_id);
        assert_eq!(reopened.state(), STATE_UNKNOWN);
    }
}
