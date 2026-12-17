#![forbid(unsafe_code)]
//! Epoch-guarded tri-state atomic cache for `\x82branch_pin/` presence per `volume::Store`.
//!
//! Shared SSOT across `pool`, `table`, and `rdb`: packing the tri-state (`UNKNOWN = 0`,
//! `ABSENT = 1`, `PRESENT = 2`) with a 62-bit monotonic `mutation_epoch` in a single
//! cache-line-padded `AtomicU64` gives an O(1) ~1 ns fast path when zero COW branch pins
//! exist while remaining strictly fail-closed and ABA-free under concurrent branch creation
//! and deletion.

use contracts::branch_cow::pins;
use model::{CachePadded, Result};
use parking_lot::{Mutex, MutexGuard, RwLock, RwLockWriteGuard};
use std::{
    collections::BTreeMap,
    sync::{
        Arc, LazyLock, Weak,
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

/// Direct scan-backed check for any history pin entry inside a write `Transaction`.
pub fn has_any_branch_pins_tx(tx: &mut Transaction<'_>) -> Result<bool> {
    let scan = tx.scan(Some(pins::PREFIX), 1)?;
    Ok(scan
        .entries
        .first()
        .is_some_and(|(k, _)| k.starts_with(pins::PREFIX)))
}

/// Direct scan-backed check for any active history pin entry inside a `Snapshot`
/// (uses `PrefixFilter::may_contain_prefix` for an O(1) fast path when absent).
pub fn has_any_branch_pins_snap(snap: &Snapshot) -> Result<bool> {
    crate::history_pins::has_active_history_pin(snap, model::time::now_ms())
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

// Each domain expires independently. Only a live commit lock retains the
// pin cache whose frontier it must acquire.
#[derive(Default)]
struct Entry {
    pins: Weak<BranchPinPresenceCache>,
    commit: Weak<Domain<Arc<BranchPinPresenceCache>>>,
    maintenance: Weak<Domain<()>>,
}

type Shard = CachePadded<RwLock<BTreeMap<[u8; 16], Entry>>>;
static DIRECTORY: LazyLock<[Shard; REGISTRY_SHARDS]> =
    LazyLock::new(|| std::array::from_fn(|_| CachePadded::new(RwLock::new(BTreeMap::new()))));

fn shard(id: [u8; 16]) -> &'static Shard {
    &DIRECTORY[usize::from(id[0] ^ id[15]) & REGISTRY_SHARD_MASK]
}

fn install<T>(slot: &mut Weak<T>, value: T) -> Arc<T> {
    let owner = Arc::new(value);
    *slot = Arc::downgrade(&owner);
    owner
}

fn shared<T>(
    id: [u8; 16],
    slot: fn(&Entry) -> &Weak<T>,
    create: impl FnOnce(&mut Entry) -> Arc<T>,
) -> Arc<T> {
    let directory = shard(id);
    let lookup = |entry: &Entry| slot(entry).upgrade();
    if let Some(live) = directory.read().get(&id).and_then(lookup) {
        return live;
    }
    let mut entries = directory.write();
    if let Some(live) = entries.get(&id).and_then(lookup) {
        return live;
    }
    entries.retain(|_, e| {
        e.pins.strong_count() > 0 || e.commit.strong_count() > 0 || e.maintenance.strong_count() > 0
    });
    create(entries.entry(id).or_default())
}

fn new_cache(entry: &mut Entry) -> Arc<BranchPinPresenceCache> {
    install(&mut entry.pins, BranchPinPresenceCache::new())
}

/// Reopened stores start in [`STATE_UNKNOWN`].
pub fn for_store(id: [u8; 16]) -> Arc<BranchPinPresenceCache> {
    shared(id, |e| &e.pins, new_cache)
}

/// Never create a cache on a write path that should fall back to scanning pins.
pub fn lookup_store(id: [u8; 16]) -> Option<Arc<BranchPinPresenceCache>> {
    shard(id).read().get(&id)?.pins.upgrade()
}

struct Domain<T> {
    id: [u8; 16],
    mutex: Mutex<()>,
    contention: AtomicU64,
    frontier: T,
}

#[derive(Clone)]
pub struct StoreLock<T>(Arc<Domain<T>>);

pub struct StoreGuard<'a, F> {
    id: [u8; 16],
    // Fields drop in declaration order, reversing acquisition.
    _frontier: F,
    _mutex: MutexGuard<'a, ()>,
}

impl<F> StoreGuard<'_, F> {
    pub fn store_id(&self) -> [u8; 16] {
        self.id
    }
}

impl<T> StoreLock<T> {
    fn acquire<'a, F>(&'a self, frontier: impl FnOnce(&'a T) -> F) -> StoreGuard<'a, F> {
        let mutex = self.0.mutex.try_lock().unwrap_or_else(|| {
            self.0.contention.fetch_add(1, Ordering::Release);
            self.0.mutex.lock()
        });
        StoreGuard {
            id: self.0.id,
            _frontier: frontier(&self.0.frontier),
            _mutex: mutex,
        }
    }

    /// Cumulative blocked acquisitions during this domain's lifetime.
    pub fn contended_waiters(&self) -> u64 {
        self.0.contention.load(Ordering::Acquire)
    }
}

impl<T> Domain<T> {
    fn new(id: [u8; 16], frontier: T) -> Self {
        Self {
            id,
            frontier,
            mutex: Mutex::new(()),
            contention: AtomicU64::new(0),
        }
    }
}

/// History GC takes this after the catalog lock and before storage.
pub type HistoryMaintenanceLock = StoreLock<()>;
pub type HistoryMaintenanceGuard<'a> = StoreGuard<'a, ()>;

pub fn history_maintenance_lock(store: &volume::Store) -> HistoryMaintenanceLock {
    let id = store.id();
    StoreLock(shared(
        id,
        |e| &e.maintenance,
        |e| install(&mut e.maintenance, Domain::new(id, ())),
    ))
}
impl HistoryMaintenanceLock {
    pub fn lock(&self) -> HistoryMaintenanceGuard<'_> {
        self.acquire(|_| ())
    }
}

/// RDB takes the commit mutex and writer frontier before TxManager and storage.
pub type StoreCommitLock = StoreLock<Arc<BranchPinPresenceCache>>;
pub type StoreCommitGuard<'a> = StoreGuard<'a, RwLockWriteGuard<'a, ()>>;

pub fn store_commit_lock(store: &volume::Store) -> StoreCommitLock {
    let id = store.id();
    StoreLock(shared(
        id,
        |e| &e.commit,
        |e| {
            // Already under the shard write lock. Never re-enter for_store.
            let pins = e.pins.upgrade().unwrap_or_else(|| new_cache(e));
            install(&mut e.commit, Domain::new(id, pins))
        },
    ))
}
impl StoreCommitLock {
    pub fn lock(&self) -> StoreCommitGuard<'_> {
        self.acquire(|pins| pins.history_writer())
    }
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

