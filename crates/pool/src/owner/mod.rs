use crate::blob::NativeBlob;
use arc_swap::ArcSwapOption;
use metadata::MetadataStore;
use model::{CachePadded, DatasetId, Error, Result};
use parking_lot::RwLock;
use std::{
    borrow::Borrow,
    collections::BTreeMap,
    sync::{
        Arc, Weak,
        atomic::{AtomicUsize, Ordering},
    },
};
use volume::Store;

pub mod files_approval;
mod files_move;
pub(crate) mod format;
pub(crate) mod lifecycle;
mod protocols;
mod quota_baseline;
mod retire;
pub use retire::{BlobPurgeBatch, DatasetResidualCounts, RetireDeferred};
mod shared_approval;
pub use shared_approval::SharedPool;

pub type Files = filesystem::FileSystem<MetadataStore, NativeBlob>;
pub type Objects = crate::storage::Storage<Arc<MetadataStore>, Arc<NativeBlob>>;
pub(crate) type FilesApprovalFactory =
    Arc<dyn Fn(DatasetId) -> Arc<dyn filesystem::FilesApproval> + Send + Sync>;

pub(crate) fn checkpoint_batch_limit(store: &Store) -> usize {
    16usize
        .min(store.limits().max_write_operations.saturating_sub(3))
        .max(1)
}

const REGISTRY_SHARDS: usize = 16;
const REGISTRY_SHARD_MASK: usize = REGISTRY_SHARDS - 1;
pub(super) const MAX_REGISTERED_ENTRIES: usize = 128;

#[inline]
pub(super) fn dataset_shard(dataset: DatasetId) -> usize {
    ((dataset.0 as usize) ^ ((dataset.0 >> 16) as usize)) & REGISTRY_SHARD_MASK
}

struct SlotReservation<'a> {
    count: &'a AtomicUsize,
    committed: bool,
}

impl SlotReservation<'_> {
    fn commit(&mut self) {
        self.committed = true;
    }
}

impl Drop for SlotReservation<'_> {
    fn drop(&mut self) {
        if !self.committed {
            self.count.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

type RegistryShard<K, V> = CachePadded<RwLock<BTreeMap<K, Weak<V>>>>;

pub(super) struct ShardedWeakRegistry<K, V> {
    shards: [RegistryShard<K, V>; REGISTRY_SHARDS],
    count: CachePadded<AtomicUsize>,
    limit: usize,
}

impl<K: Ord, V> ShardedWeakRegistry<K, V> {
    pub(super) fn new(limit: usize) -> Self {
        Self {
            shards: std::array::from_fn(|_| CachePadded::new(RwLock::new(BTreeMap::new()))),
            count: CachePadded::new(AtomicUsize::new(0)),
            limit,
        }
    }

    pub(super) fn get_cached<Q>(&self, shard_idx: usize, key: &Q) -> Option<Arc<V>>
    where
        K: Borrow<Q> + Ord,
        Q: Ord + ?Sized,
    {
        self.shards[shard_idx]
            .read()
            .get(key)
            .and_then(Weak::upgrade)
    }

    pub(super) fn remove<Q>(&self, shard_idx: usize, key: &Q)
    where
        K: Borrow<Q> + Ord,
        Q: Ord + ?Sized,
    {
        let mut shard = self.shards[shard_idx].write();
        if shard.remove(key).is_some() {
            self.count.fetch_sub(1, Ordering::AcqRel);
        }
    }

    fn prune_shard(&self, shard: &mut BTreeMap<K, Weak<V>>) -> usize {
        let before = shard.len();
        shard.retain(|_, entry| entry.strong_count() != 0);
        let pruned = before - shard.len();
        if pruned > 0 {
            self.count.fetch_sub(pruned, Ordering::AcqRel);
        }
        pruned
    }

    fn try_reserve_slot(&self) -> Option<SlotReservation<'_>> {
        let mut current = self.count.load(Ordering::Acquire);
        loop {
            if current >= self.limit {
                return None;
            }
            match self.count.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Some(SlotReservation {
                        count: &self.count,
                        committed: false,
                    });
                }
                Err(actual) => current = actual,
            }
        }
    }

    fn sweep_dead_entries(&self) -> bool {
        let mut pruned = 0usize;
        for shard in &self.shards {
            let mut guard = shard.write();
            pruned += self.prune_shard(&mut guard);
        }
        pruned > 0 || self.count.load(Ordering::Acquire) < self.limit
    }

    pub(super) fn get_or_insert_with<Q>(
        &self,
        shard_idx: usize,
        key: &Q,
        to_owned: impl FnOnce(&Q) -> K,
        limit_err: &'static str,
        build: impl FnOnce() -> Result<Arc<V>>,
    ) -> Result<Arc<V>>
    where
        K: Borrow<Q> + Ord,
        Q: Ord + ?Sized,
    {
        let (mut shard, mut slot) = loop {
            let mut shard = self.shards[shard_idx].write();
            if let Some(existing) = shard.get(key).and_then(Weak::upgrade) {
                return Ok(existing);
            }
            self.prune_shard(&mut shard);
            if let Some(slot) = self.try_reserve_slot() {
                break (shard, slot);
            }
            drop(shard);
            if !self.sweep_dead_entries() {
                return Err(Error::ResourceExhausted(limit_err.into()));
            }
        };
        let value = build()?;
        shard.insert(to_owned(key), Arc::downgrade(&value));
        slot.commit();
        Ok(value)
    }
}

/// One embedded owner. Every service role uses namespaces in this exact same raw COW root.
pub struct Pool {
    pub(crate) store: Arc<Store>,
    pub(crate) metadata: Arc<MetadataStore>,
    pub(crate) blob: Arc<NativeBlob>,
    pub(crate) objects: Arc<Objects>,
    pub(super) system_objects: Arc<Objects>,
    pub(super) default_user_objects: Arc<dyn contracts::ObjectService>,
    pub(super) protocol_service: Arc<dyn contracts::ObjectService>,
    pub(super) files: ShardedWeakRegistry<DatasetId, Files>,
    pub(super) files_approval: CachePadded<ArcSwapOption<FilesApprovalFactory>>,
    pub(super) publication_retry: crate::storage::PublicationRetry,
}

impl Pool {
    pub(crate) fn object_storage(&self, dataset: DatasetId) -> &Objects {
        if dataset == DatasetId::SYSTEM {
            &self.system_objects
        } else {
            &self.objects
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;
    use volume::Limits;

    #[test]
    fn concurrent_filesystem_reads_share_cached_instances() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let pool = Arc::new(Pool::create_image(
            dir.path().join("owner.img"),
            64 << 20,
            Limits::default(),
        )?);
        let ds = DatasetId(11);
        let initial_files = pool.filesystem(ds, true)?;

        let barrier = std::sync::Barrier::new(8);
        thread::scope(|scope| -> Result<()> {
            let mut handles = Vec::with_capacity(8);
            for _ in 0..8 {
                let pool = Arc::clone(&pool);
                let initial_files = Arc::clone(&initial_files);
                let barrier = &barrier;
                handles.push(scope.spawn(move || -> Result<()> {
                    barrier.wait();
                    for _ in 0..16 {
                        let fs = pool.filesystem(ds, false)?;
                        assert!(Arc::ptr_eq(&fs, &initial_files));
                        let cp = pool.filesystem_for_checkpoint(ds)?;
                        assert!(Arc::ptr_eq(&cp, &initial_files));
                    }
                    Ok(())
                }));
            }
            for h in handles {
                h.join().expect("owner concurrent read worker panicked")?;
            }
            Ok(())
        })?;
        Ok(())
    }

    #[test]
    fn sharded_weak_registry_aligns_shards_enforces_cap_and_sweeps_dropped_entries() -> Result<()> {
        assert_eq!(
            std::mem::align_of::<RegistryShard<DatasetId, Files>>(),
            model::CACHE_LINE_ALIGN
        );

        let registry: ShardedWeakRegistry<u64, u64> =
            ShardedWeakRegistry::new(MAX_REGISTERED_ENTRIES);
        let mut pinned = Vec::with_capacity(MAX_REGISTERED_ENTRIES);
        let mut shards_hit = std::collections::BTreeSet::new();
        for key in 0..MAX_REGISTERED_ENTRIES as u64 {
            let shard = dataset_shard(DatasetId(key));
            shards_hit.insert(shard);
            let val = registry.get_or_insert_with(
                shard,
                &key,
                |&k| k,
                "registry limit reached",
                || Ok(Arc::new(key)),
            )?;
            pinned.push(val);
        }
        assert_eq!(shards_hit.len(), REGISTRY_SHARDS);

        // 129th simultaneous live entry must fail with ResourceExhausted.
        let overflow_key = MAX_REGISTERED_ENTRIES as u64;
        let err = registry
            .get_or_insert_with(
                dataset_shard(DatasetId(overflow_key)),
                &overflow_key,
                |&k| k,
                "registry limit reached",
                || Ok(Arc::new(overflow_key)),
            )
            .unwrap_err();
        assert!(matches!(err, Error::ResourceExhausted(_)));

        // Drop a few entries from different shards; sweep must reclaim capacity for new keys.
        pinned.drain(0..4);
        for extra in overflow_key..overflow_key + 4 {
            let val = registry.get_or_insert_with(
                dataset_shard(DatasetId(extra)),
                &extra,
                |&k| k,
                "registry limit reached",
                || Ok(Arc::new(extra)),
            )?;
            pinned.push(val);
        }
        assert_eq!(
            registry.count.load(Ordering::Acquire),
            MAX_REGISTERED_ENTRIES
        );
        assert_eq!(
            std::mem::align_of::<CachePadded<AtomicUsize>>(),
            model::CACHE_LINE_ALIGN
        );
        assert_eq!(
            std::mem::align_of::<CachePadded<ArcSwapOption<FilesApprovalFactory>>>(),
            model::CACHE_LINE_ALIGN
        );
        Ok(())
    }

    #[test]
    fn concurrent_filesystem_opens_with_wait_free_approval_factory_updates() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let pool = Arc::new(Pool::create_image(
            dir.path().join("owner-approval.img"),
            64 << 20,
            Limits::default(),
        )?);
        let barrier = std::sync::Barrier::new(6);
        thread::scope(|scope| -> Result<()> {
            let mut handles = Vec::with_capacity(6);
            for tid in 0..6u64 {
                let pool = Arc::clone(&pool);
                let barrier = &barrier;
                handles.push(scope.spawn(move || -> Result<()> {
                    barrier.wait();
                    let ds = DatasetId(20 + tid);
                    let first = pool.filesystem(ds, true)?;
                    for _ in 0..16 {
                        let again = pool.filesystem(ds, false)?;
                        assert!(Arc::ptr_eq(&first, &again));
                    }
                    Ok(())
                }));
            }
            for h in handles {
                h.join().expect("owner approval worker panicked")?;
            }
            Ok(())
        })?;
        Ok(())
    }
}
