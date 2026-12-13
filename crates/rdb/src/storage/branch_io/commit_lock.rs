//! Per-store exclusive commit serialization boundary for `crates/rdb`.
//!
//! Canonical lock order:
//! `StoreCommitGuard` (Level 1) -> `TxManager::inner` (Level 2) -> `volume::Store` / `KvDurabilityPort` (Level 3).
//!
//! Holding a [`StoreCommitGuard`] across commit-sequence allocation, `store.snapshot()` pre-image
//! derivation, and atomic WAL publication guarantees strict monotonic `RDB_COMMIT_SEQ_KEY`,
//! monotonic `MAIN_LAST_GEN` / branch `last_overlay_gen`, and exact history pre-image chaining
//! across concurrent DML, DDL, and branch pin operations while allowing independent shard stores
//! to commit in parallel.

use model::CachePadded;
use parking_lot::{Mutex, MutexGuard, RwLock};
use std::{
    collections::BTreeMap,
    sync::{
        Arc, OnceLock, Weak,
        atomic::{AtomicU64, Ordering},
    },
};
use volume::Store;

const REGISTRY_SHARDS: usize = 16;
const REGISTRY_SHARD_MASK: usize = REGISTRY_SHARDS - 1;

struct StoreLockEntry {
    pins: Arc<branch::BranchPinPresenceCache>,
    mutex: Mutex<()>,
    contended_waiters: AtomicU64,
}

impl StoreLockEntry {
    fn new(store_id: [u8; 16]) -> Self {
        Self {
            pins: branch::pin_cache_for_store(store_id),
            mutex: Mutex::new(()),
            contended_waiters: AtomicU64::new(0),
        }
    }
}

type LockShard = CachePadded<RwLock<BTreeMap<[u8; 16], Weak<StoreLockEntry>>>>;

struct StoreCommitLockRegistry {
    shards: [LockShard; REGISTRY_SHARDS],
}

impl StoreCommitLockRegistry {
    fn new() -> Self {
        Self {
            shards: std::array::from_fn(|_| CachePadded::new(RwLock::new(BTreeMap::new()))),
        }
    }
}

static REGISTRY: OnceLock<StoreCommitLockRegistry> = OnceLock::new();

#[inline]
fn registry() -> &'static StoreCommitLockRegistry {
    REGISTRY.get_or_init(StoreCommitLockRegistry::new)
}

#[inline]
fn shard_index(store_id: [u8; 16]) -> usize {
    (usize::from(store_id[0]) ^ usize::from(store_id[15])) & REGISTRY_SHARD_MASK
}

/// Handle to the per-store commit serialization mutex for a backing [`volume::Store`].
#[derive(Clone)]
pub struct StoreCommitLock {
    store_id: [u8; 16],
    entry: Arc<StoreLockEntry>,
}

impl StoreCommitLock {
    /// Acquire the exclusive per-store commit serialization guard.
    pub fn lock(&self) -> StoreCommitGuard<'_> {
        let guard = match self.entry.mutex.try_lock() {
            Some(g) => g,
            None => {
                self.entry.contended_waiters.fetch_add(1, Ordering::Release);
                self.entry.mutex.lock()
            }
        };
        StoreCommitGuard {
            store_id: self.store_id,
            // Sequence allocation, MVCC history and outbox keys must all
            // refer to the same side of a published stack cut.
            _frontier: self.entry.pins.history_writer(),
            _guard: guard,
        }
    }

    /// Monotonic count of writers that observed contention and blocked at this store's
    /// commit serialization boundary.
    pub fn contended_waiters(&self) -> u64 {
        self.entry.contended_waiters.load(Ordering::Acquire)
    }
}

/// Type-level capability proof that the caller holds the exclusive per-store commit lock.
pub struct StoreCommitGuard<'a> {
    store_id: [u8; 16],
    _frontier: parking_lot::RwLockWriteGuard<'a, ()>,
    _guard: MutexGuard<'a, ()>,
}

impl StoreCommitGuard<'_> {
    /// Return the 16-byte `volume::Store` identifier protected by this guard.
    pub fn store_id(&self) -> [u8; 16] {
        self.store_id
    }
}

/// Obtain (or initialize) the shared [`StoreCommitLock`] for `store`.
///
/// Expired `Weak` entries are pruned lazily on insert so closed stores do not leak memory.
pub fn store_commit_lock(store: &Store) -> StoreCommitLock {
    let store_id = store.id();
    let shard = &registry().shards[shard_index(store_id)];
    if let Some(existing) = shard.read().get(&store_id).and_then(Weak::upgrade) {
        return StoreCommitLock {
            store_id,
            entry: existing,
        };
    }
    let mut guard = shard.write();
    if let Some(existing) = guard.get(&store_id).and_then(Weak::upgrade) {
        return StoreCommitLock {
            store_id,
            entry: existing,
        };
    }
    guard.retain(|_, weak| weak.strong_count() > 0);
    let entry = Arc::new(StoreLockEntry::new(store_id));
    guard.insert(store_id, Arc::downgrade(&entry));
    StoreCommitLock { store_id, entry }
}

#[cfg(test)]
mod tests {
    use super::*;
    use volume::{Limits, device::Group};

    #[test]
    fn registry_shares_mutex_while_live_and_cleans_up_after_drop() {
        let dir = tempfile::tempdir().unwrap();
        let group = Group::create_image(dir.path().join("s.img"), 16 << 20).unwrap();
        let store = Store::new(group, Limits::default()).unwrap();
        let store_id = store.id();

        let a = store_commit_lock(&store);
        let b = store_commit_lock(&store);
        assert!(Arc::ptr_eq(&a.entry, &b.entry));
        assert_eq!(a.lock().store_id(), store_id);

        drop((a, b));
        let shard = &registry().shards[shard_index(store_id)];
        assert!(
            shard
                .read()
                .get(&store_id)
                .and_then(Weak::upgrade)
                .is_none()
        );
    }
}
