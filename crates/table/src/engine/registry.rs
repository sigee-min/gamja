//! Lock-free `ArcSwap`-backed CoW registries and cache-line-padded write-lock shards.

use crate::engine::{
    branch_search::BranchDeltaCache,
    hybrid::cache::{MultiVectorIndexCache, PayloadIndexCache, SparseIndexCache},
    vector_search,
    vector_tiering::VectorPerfMetricsSnapshot,
};
use arc_swap::{ArcSwap, Guard};
use contracts::table::TableId;
use parking_lot::{Mutex, RwLock};
#[cfg(test)]
use std::sync::atomic::{AtomicUsize, Ordering};
use std::{collections::BTreeMap, sync::Arc};

/// Wait-free `ArcSwap<BTreeMap>` registry with serialized Copy-on-Write updates.
pub(crate) struct CowMap<K, V> {
    map: ArcSwap<BTreeMap<K, V>>,
    write_lock: Mutex<()>,
}

impl<K: Ord + Clone, V: Clone> CowMap<K, V> {
    pub(crate) fn new() -> Self {
        Self {
            map: ArcSwap::from_pointee(BTreeMap::new()),
            write_lock: Mutex::new(()),
        }
    }

    #[inline]
    pub(crate) fn load(&self) -> Guard<Arc<BTreeMap<K, V>>> {
        self.map.load()
    }

    pub(crate) fn get_or_insert_with(&self, key: K, create: impl FnOnce() -> V) -> V {
        if let Some(existing) = self.map.load().get(&key) {
            return existing.clone();
        }
        let _guard = self.write_lock.lock();
        let current = self.map.load();
        if let Some(existing) = current.get(&key) {
            return existing.clone();
        }
        let value = create();
        let mut next = (**current).clone();
        next.insert(key, value.clone());
        self.map.store(Arc::new(next));
        value
    }

    pub(crate) fn insert_unless(
        &self,
        key: K,
        value: V,
        keep_existing: impl FnOnce(&V) -> bool,
    ) -> V {
        let _guard = self.write_lock.lock();
        let current = self.map.load();
        if let Some(existing) = current.get(&key)
            && keep_existing(existing)
        {
            return existing.clone();
        }
        let mut next = (**current).clone();
        next.insert(key, value.clone());
        self.map.store(Arc::new(next));
        value
    }

    pub(crate) fn update_if(
        &self,
        should_update: impl FnOnce(&BTreeMap<K, V>) -> bool,
        mutate: impl FnOnce(&mut BTreeMap<K, V>),
    ) -> bool {
        let _guard = self.write_lock.lock();
        let current = self.map.load();
        if !should_update(&current) {
            return false;
        }
        let mut next = (**current).clone();
        mutate(&mut next);
        self.map.store(Arc::new(next));
        true
    }

    pub(crate) fn remove(&self, key: &K) -> bool {
        let _guard = self.write_lock.lock();
        let current = self.map.load();
        if !current.contains_key(key) {
            return false;
        }
        let mut next = (**current).clone();
        next.remove(key);
        self.map.store(Arc::new(next));
        true
    }

    pub(crate) fn retain(&self, keep: impl Fn(&K, &V) -> bool) {
        let _guard = self.write_lock.lock();
        let current = self.map.load();
        if current.iter().all(|(k, v)| keep(k, v)) {
            return;
        }
        let mut next = (**current).clone();
        next.retain(|k, v| keep(k, v));
        self.map.store(Arc::new(next));
    }
}

pub(crate) type SpfreshIndexCache =
    Arc<CowMap<(TableId, u32), Arc<vector_search::CachedSpfreshIndex>>>;
pub(crate) type SpfreshGenMap =
    Arc<CowMap<(TableId, u32), Arc<vector_search::SpfreshIndexGeneration>>>;
pub(crate) type VecDeltaTrackerMap =
    Arc<CowMap<(TableId, u32), Arc<vector_search::VecDeltaTracker>>>;

pub(crate) const WRITE_LOCK_SHARDS: usize = 64;

#[inline]
pub(crate) fn write_lock_shard_index(table_id: TableId) -> usize {
    (table_id.0 as usize) & (WRITE_LOCK_SHARDS - 1)
}

/// Cohesive vector & hybrid index registry subsystem owned by [`crate::engine::TableEngine`].
///
/// Groups all lock-free `CowMap` index caches, generation epochs, delta trackers, and the
/// background maintenance mutex and striped posting generation guards.
#[derive(Clone)]
pub(super) struct VectorIndexRegistry {
    spfresh_indexes: SpfreshIndexCache,
    spfresh_gens: SpfreshGenMap,
    vec_delta_trackers: VecDeltaTrackerMap,
    payload_indexes: PayloadIndexCache,
    sparse_indexes: SparseIndexCache,
    multivec_indexes: MultiVectorIndexCache,
    branch_deltas: Arc<BranchDeltaCache>,
    maint_lock: Arc<Mutex<()>>,
    posting_generations: Arc<[RwLock<()>; WRITE_LOCK_SHARDS]>,
    #[cfg(test)]
    payload_rebuilds: Arc<AtomicUsize>,
    #[cfg(test)]
    multivec_rebuilds: Arc<AtomicUsize>,
}

impl super::TableEngine {
    /// A volume snapshot pins KV pages, but not companion slab extents. Hold
    /// the shared generation across snapshot acquisition and late reranking.
    /// Publishers drain readers before replacing or retiring either half.
    pub(crate) fn posting_generation(&self, table_id: TableId) -> &RwLock<()> {
        &self.vector_registry.posting_generations[write_lock_shard_index(table_id)]
    }
}

impl VectorIndexRegistry {
    pub(super) fn new() -> Self {
        Self {
            spfresh_indexes: Arc::new(CowMap::new()),
            spfresh_gens: Arc::new(CowMap::new()),
            vec_delta_trackers: Arc::new(CowMap::new()),
            payload_indexes: Arc::new(CowMap::new()),
            sparse_indexes: Arc::new(CowMap::new()),
            multivec_indexes: Arc::new(CowMap::new()),
            branch_deltas: Arc::new(BranchDeltaCache::new()),
            maint_lock: Arc::new(Mutex::new(())),
            posting_generations: Arc::new(std::array::from_fn(|_| RwLock::new(()))),
            #[cfg(test)]
            payload_rebuilds: Arc::new(AtomicUsize::new(0)),
            #[cfg(test)]
            multivec_rebuilds: Arc::new(AtomicUsize::new(0)),
        }
    }

    #[cfg(test)]
    pub(super) fn record_payload_rebuild(&self) {
        self.payload_rebuilds.fetch_add(1, Ordering::Relaxed);
    }

    #[cfg(test)]
    pub(super) fn record_multivec_rebuild(&self) {
        self.multivec_rebuilds.fetch_add(1, Ordering::Relaxed);
    }

    #[cfg(test)]
    pub(super) fn hybrid_rebuild_counts(&self) -> (usize, usize) {
        (
            self.payload_rebuilds.load(Ordering::Relaxed),
            self.multivec_rebuilds.load(Ordering::Relaxed),
        )
    }

    #[inline]
    pub(super) fn maint_lock_arc(&self) -> &Arc<Mutex<()>> {
        &self.maint_lock
    }

    #[inline]
    pub(super) fn spfresh_indexes(&self) -> &SpfreshIndexCache {
        &self.spfresh_indexes
    }

    #[inline]
    pub(super) fn payload_indexes(&self) -> &PayloadIndexCache {
        &self.payload_indexes
    }

    #[inline]
    pub(super) fn sparse_indexes(&self) -> &SparseIndexCache {
        &self.sparse_indexes
    }

    #[inline]
    pub(super) fn multivec_indexes(&self) -> &MultiVectorIndexCache {
        &self.multivec_indexes
    }

    #[inline]
    pub(super) fn branch_deltas(&self) -> &Arc<BranchDeltaCache> {
        &self.branch_deltas
    }

    pub(super) fn spfresh_gen_state(
        &self,
        table_id: TableId,
        vidx_id: u32,
    ) -> Arc<vector_search::SpfreshIndexGeneration> {
        self.spfresh_gens
            .get_or_insert_with((table_id, vidx_id), || {
                Arc::new(vector_search::SpfreshIndexGeneration::default())
            })
    }

    pub(super) fn vec_delta_tracker(
        &self,
        table_id: TableId,
        vidx_id: u32,
    ) -> Arc<vector_search::VecDeltaTracker> {
        self.vec_delta_trackers
            .get_or_insert_with((table_id, vidx_id), || {
                Arc::new(vector_search::VecDeltaTracker::new())
            })
    }

    pub(super) fn invalidate_spfresh(&self, table_id: TableId, vidx_id: u32, store_gen: u64) {
        self.spfresh_gen_state(table_id, vidx_id).bump_at(store_gen);
        self.spfresh_indexes.remove(&(table_id, vidx_id));
    }

    pub(super) fn invalidate_sparse(&self, table_id: TableId, sidx_id: u32) {
        self.sparse_indexes.remove(&(table_id, sidx_id));
    }

    pub(super) fn purge_table(&self, table_id: TableId) {
        self.spfresh_indexes.retain(|&(tid, _), _| tid != table_id);
        self.spfresh_gens.update_if(
            |gens| gens.keys().any(|&(tid, _)| tid == table_id),
            |gens| {
                for (&(tid, _), state) in gens.iter() {
                    if tid == table_id {
                        state.bump();
                    }
                }
                gens.retain(|&(tid, _), _| tid != table_id);
            },
        );
        self.vec_delta_trackers.update_if(
            |trackers| trackers.keys().any(|&(tid, _)| tid == table_id),
            |trackers| {
                for (&(tid, _), tracker) in trackers.iter() {
                    if tid == table_id {
                        tracker.reset_unknown();
                    }
                }
                trackers.retain(|&(tid, _), _| tid != table_id);
            },
        );
        self.payload_indexes.remove(&table_id);
        self.sparse_indexes.retain(|&(tid, _), _| tid != table_id);
        self.multivec_indexes.retain(|&(tid, _), _| tid != table_id);
        self.branch_deltas.purge_table(table_id);
    }

    pub(super) fn accumulate_microbatch_stats(&self, snap: &mut VectorPerfMetricsSnapshot) {
        for cached in self.spfresh_indexes.load().values() {
            let ms = cached.microbatch.stats();
            snap.microbatch_fused_batches_total = snap
                .microbatch_fused_batches_total
                .saturating_add(ms.fused_batches);
            snap.microbatch_fused_queries_total = snap
                .microbatch_fused_queries_total
                .saturating_add(ms.fused_queries);
            snap.microbatch_bypassed_total = snap
                .microbatch_bypassed_total
                .saturating_add(ms.bypassed_count);
        }
    }
}
