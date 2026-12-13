use crate::keys;
use model::{CachePadded, Result};
use parking_lot::{Mutex, MutexGuard, RwLock};
use std::{
    collections::BTreeMap,
    sync::{
        Arc, OnceLock, Weak,
        atomic::{AtomicU64, Ordering},
    },
};
use volume::{Snapshot, Store, tree::MAX_SCAN};

const HIST_LOCK_SHARDS: usize = 16;
const HIST_LOCK_SHARD_MASK: usize = HIST_LOCK_SHARDS - 1;

struct HistoryLockEntry {
    mutex: Mutex<()>,
    contended_waiters: AtomicU64,
}

impl HistoryLockEntry {
    fn new() -> Self {
        Self {
            mutex: Mutex::new(()),
            contended_waiters: AtomicU64::new(0),
        }
    }
}

type HistoryLockShard = CachePadded<RwLock<BTreeMap<[u8; 16], Weak<HistoryLockEntry>>>>;

struct HistoryLockRegistry {
    shards: [HistoryLockShard; HIST_LOCK_SHARDS],
}

impl HistoryLockRegistry {
    fn new() -> Self {
        Self {
            shards: std::array::from_fn(|_| CachePadded::new(RwLock::new(BTreeMap::new()))),
        }
    }
}

static HISTORY_LOCK_REGISTRY: OnceLock<HistoryLockRegistry> = OnceLock::new();

#[inline]
fn history_lock_registry() -> &'static HistoryLockRegistry {
    HISTORY_LOCK_REGISTRY.get_or_init(HistoryLockRegistry::new)
}

#[inline]
fn history_lock_shard_index(store_id: [u8; 16]) -> usize {
    (usize::from(store_id[0]) ^ usize::from(store_id[15])) & HIST_LOCK_SHARD_MASK
}

/// Per-store exclusive serialization handle coordinating `\x82branch_hist/` -> `\x82branch_hgen/`
/// backfill and all history GC owners (`pool`, `table`, `rdb`) sharing a `volume::Store`.
///
/// Canonical lock order: caller catalog lock (if any) -> [`HistoryMaintenanceLock`] ->
/// `KvDurabilityPort` / `volume::Store`.
#[derive(Clone)]
pub struct HistoryMaintenanceLock {
    store_id: [u8; 16],
    entry: Arc<HistoryLockEntry>,
}

impl HistoryMaintenanceLock {
    /// Acquire exclusive maintenance access for this backing `volume::Store`.
    pub fn lock(&self) -> HistoryMaintenanceGuard<'_> {
        let guard = match self.entry.mutex.try_lock() {
            Some(g) => g,
            None => {
                self.entry.contended_waiters.fetch_add(1, Ordering::Release);
                self.entry.mutex.lock()
            }
        };
        HistoryMaintenanceGuard {
            store_id: self.store_id,
            _guard: guard,
        }
    }

    /// Monotonic count of maintenance operations that observed contention on this store.
    pub fn contended_waiters(&self) -> u64 {
        self.entry.contended_waiters.load(Ordering::Acquire)
    }
}

/// Active guard proving exclusive history maintenance ownership on a `volume::Store`.
pub struct HistoryMaintenanceGuard<'a> {
    store_id: [u8; 16],
    _guard: MutexGuard<'a, ()>,
}

impl HistoryMaintenanceGuard<'_> {
    /// Return the 16-byte `volume::Store` identifier guarded by this lock.
    pub fn store_id(&self) -> [u8; 16] {
        self.store_id
    }
}

/// Obtain (or initialize) the shared per-store [`HistoryMaintenanceLock`] for `store`.
///
/// Expired `Weak` entries are pruned lazily on insert so closed stores do not leak memory.
pub fn history_maintenance_lock(store: &Store) -> HistoryMaintenanceLock {
    let store_id = store.id();
    let shard = &history_lock_registry().shards[history_lock_shard_index(store_id)];
    if let Some(existing) = shard.read().get(&store_id).and_then(Weak::upgrade) {
        return HistoryMaintenanceLock {
            store_id,
            entry: existing,
        };
    }
    let mut guard = shard.write();
    if let Some(existing) = guard.get(&store_id).and_then(Weak::upgrade) {
        return HistoryMaintenanceLock {
            store_id,
            entry: existing,
        };
    }
    guard.retain(|_, weak| weak.strong_count() > 0);
    let entry = Arc::new(HistoryLockEntry::new());
    guard.insert(store_id, Arc::downgrade(&entry));
    HistoryMaintenanceLock { store_id, entry }
}

/// Return the lowest generation retained by a live history pin.
pub fn min_active_pin_generation(snap: &Snapshot) -> Result<Option<u64>> {
    min_active_pin_generation_at(snap, model::time::now_ms())
}

/// Use the catalog's expiry instant throughout a maintenance pass.
pub fn min_active_pin_generation_at(snap: &Snapshot, now_ms: u64) -> Result<Option<u64>> {
    pin_floor(snap, now_ms, |_| Ok(()))
}

fn pin_floor(
    snap: &Snapshot,
    now_ms: u64,
    expired: impl FnMut(&[u8]) -> Result<()>,
) -> Result<Option<u64>> {
    let mut min: Option<u64> = None;
    crate::history_pins::visit_history_pins_with_expiry(
        snap,
        now_ms,
        |generation| {
            min = Some(min.map_or(generation, |current| current.min(generation)));
            Ok(())
        },
        expired,
    )?;
    Ok(min)
}

/// Return the lowest generation referenced by any retained timestamp (`\x82branch_ts/`).
pub fn min_retained_timestamp_generation(snap: &Snapshot) -> Result<Option<u64>> {
    if !snap.may_contain_prefix(keys::TS) {
        return Ok(None);
    }
    let mut min_gen: Option<u64> = None;
    let mut cursor: Option<Vec<u8>> = None;
    loop {
        let page = snap.scan_prefix(keys::TS, cursor.as_deref(), MAX_SCAN)?;
        if page.entries.is_empty() {
            break;
        }
        for (key, _) in &page.entries {
            let (_, gen_num) = keys::decode_branch_ts_key(key)?;
            min_gen = Some(min_gen.map_or(gen_num, |cur| cur.min(gen_num)));
        }
        if page.next_cursor.is_none() {
            break;
        }
        cursor = page.entries.last().map(|(k, _)| k.clone());
    }
    Ok(min_gen)
}

/// Return the lowest generation retained by a live history pin or a recorded timestamp.
pub fn min_retained_history_generation(snap: &Snapshot, now_ms: u64) -> Result<Option<u64>> {
    retained_history_floor(snap, now_ms, |_| Ok(()))
}

/// Resolve the same floor while collecting expired keys for the catalog owner.
pub fn retained_history_floor(
    snap: &Snapshot,
    now_ms: u64,
    expired: impl FnMut(&[u8]) -> Result<()>,
) -> Result<Option<u64>> {
    let min_pin = pin_floor(snap, now_ms, expired)?;
    let min_ts = min_retained_timestamp_generation(snap)?;
    Ok(match (min_pin, min_ts) {
        (Some(p), Some(t)) => Some(p.min(t)),
        (Some(p), None) => Some(p),
        (None, Some(t)) => Some(t),
        (None, None) => None,
    })
}
