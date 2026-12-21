//! Native durable `pgvector` index engine (`USING hnsw` & `USING spfresh`) backed by
//! `crates/vector` (`CentroidDirectory`, `SpfreshConfig`, `apply_mutations`, `search_spfresh`,
//! SIMD distance kernels) with durable shard `volume::Store` KV + zero-leak `SlabFabric`
//! centroid directory extent persistence and automatic restart hydration.

mod build;
mod mutation;
mod persist;

use crate::{
    catalog::{IndexMeta, IndexMethod, VectorOpClass},
    storage::RdbStoreRouter,
};
use contracts::{
    rdb::{RdbError, RdbResult},
    slab::SlabPort,
    storage::{KvDurabilityPort, NoopKvDurabilityPort},
};
use parking_lot::RwLock;
use persist::{VectorIndexMeta, hydrate_persisted_index, purge_persisted_index};
pub(crate) use persist::{
    directory_pointer, validated_vector_index_dim, verify_persisted_vector_index,
};
use std::{collections::BTreeMap, sync::Arc};
use vector::{
    DistanceMetric, QuantizerKind,
    spfresh::{
        CentroidDirectory, NlistTarget, PostingList, PostingListId, PostingStorage, SearchParams,
        SearchScratch, SpfreshConfig, search_spfresh,
    },
};
use volume::Store;

/// Key uniquely identifying a vector index (`(db_id, index_oid)`).
pub type VectorIndexKey = (u32, u32);

/// `(primary_key_bytes, distance)` hit returned from a vector Top-K search.
pub type VectorSearchHit = (Vec<u8>, f32);

/// Expected persisted vector index configuration derived from a pinned catalog entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ExpectedVectorConfig {
    pub(crate) method: IndexMethod,
    pub(crate) metric: DistanceMetric,
    pub(crate) dim: Option<usize>,
}

impl ExpectedVectorConfig {
    pub(crate) fn from_index_meta(meta: &IndexMeta, dim: Option<u32>) -> Self {
        Self {
            method: meta.method,
            metric: effective_metric(meta),
            dim: dim.map(|d| d as usize),
        }
    }
}

pub(super) fn effective_metric(meta: &IndexMeta) -> DistanceMetric {
    meta.vector_op_class
        .unwrap_or(VectorOpClass::L2)
        .to_distance_metric()
}

/// Parameters for Top-K vector search against a durable `pgvector` index.
pub struct VectorQueryParams<'a> {
    pub query: &'a [f32],
    pub metric: DistanceMetric,
    pub top_k: usize,
}

#[derive(Default)]
struct CachedPostingStorage {
    lists: BTreeMap<PostingListId, Arc<PostingList>>,
}

impl CachedPostingStorage {
    fn apply(&mut self, deleted: &[PostingListId], updated: Vec<PostingList>) {
        for id in deleted {
            self.lists.remove(id);
        }
        for list in updated {
            self.lists.insert(list.list_id, Arc::new(list));
        }
    }
}

impl PostingStorage for CachedPostingStorage {
    fn load_list(&mut self, list_id: PostingListId) -> model::Result<PostingList> {
        self.lists
            .get(&list_id)
            .map(|list| list.as_ref().clone())
            .ok_or(model::Error::NotFound)
    }
}

struct LiveVectorIndex {
    method: IndexMethod,
    metric: DistanceMetric,
    dim: usize,
    directory: CentroidDirectory,
    storage: CachedPostingStorage,
    /// Map stable `VectorRecordId` -> encoded primary row key bytes.
    id_to_pk: BTreeMap<u64, Vec<u8>>,
    /// Map encoded primary row key -> `(rec_id, current_list_id, version)`.
    pk_to_meta: BTreeMap<Vec<u8>, (u64, Option<PostingListId>, u64)>,
    next_id: u64,
    generation: u64,
}

impl LiveVectorIndex {
    fn meta(&self) -> VectorIndexMeta {
        VectorIndexMeta {
            method: self.method,
            metric: self.metric,
            dim: self.dim,
            next_id: self.next_id,
            generation: self.generation,
        }
    }
}

/// Manages durable `USING hnsw` and `USING spfresh` `pgvector` indexes in `crates/rdb`.
#[derive(Default)]
pub struct VectorIndexRegistry {
    indexes: RwLock<BTreeMap<VectorIndexKey, LiveVectorIndex>>,
    store_router: Option<Arc<dyn RdbStoreRouter>>,
}

fn pk_hash64(pk: &[u8]) -> u64 {
    let h = blake3::hash(pk);
    let b = h.as_bytes();
    u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
}

fn new_directory(dim: usize, metric: DistanceMetric) -> RdbResult<CentroidDirectory> {
    let mut cfg = SpfreshConfig::new(dim, metric, QuantizerKind::Float32);
    cfg.nlist_target = NlistTarget::Unconfigured;
    CentroidDirectory::new(cfg).map_err(RdbError::from_model_error)
}

fn check_dim(kind: &str, got: usize, expected: usize) -> RdbResult<()> {
    if got != expected {
        return Err(RdbError::invalid_text_rep(format!(
            "{kind} dimension {got} does not match index dimension {expected}"
        )));
    }
    Ok(())
}

impl VectorIndexRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_router(store_router: Arc<dyn RdbStoreRouter>) -> Self {
        Self {
            indexes: RwLock::new(BTreeMap::new()),
            store_router: Some(store_router),
        }
    }

    fn durability_for(&self, store: &Store) -> RdbResult<Arc<dyn KvDurabilityPort>> {
        match &self.store_router {
            Some(router) => router
                .durability_for_store(store)
                .map_err(RdbError::from_model_error),
            None => Ok(Arc::new(NoopKvDurabilityPort)),
        }
    }

    /// Returns `true` when `key` is currently resident in the registry cache.
    pub fn is_loaded(&self, key: VectorIndexKey) -> bool {
        self.indexes.read().contains_key(&key)
    }

    /// Hydrate `key` from durable `(store, slab)` state into RAM if not already loaded.
    /// Returns `Ok(true)` if the index exists (cached or hydrated), `Ok(false)` if absent.
    pub fn hydrate_index(
        &self,
        key: VectorIndexKey,
        store: &Store,
        slab: &dyn SlabPort,
    ) -> RdbResult<bool> {
        if self.indexes.read().contains_key(&key) {
            return Ok(true);
        }
        let mut guard = self.indexes.write();
        if guard.contains_key(&key) {
            return Ok(true);
        }
        let Some(hydrated) = hydrate_persisted_index(key, store, slab, None)? else {
            return Ok(false);
        };
        persist::drain_directory_release(key, store, self.durability_for(store)?.as_ref(), slab)?;
        let meta = hydrated.manifest.meta;
        guard.insert(
            key,
            LiveVectorIndex {
                method: meta.method,
                metric: meta.metric,
                dim: meta.dim,
                directory: hydrated.directory,
                storage: CachedPostingStorage {
                    lists: hydrated.lists,
                },
                id_to_pk: hydrated.id_to_pk,
                pk_to_meta: hydrated.pk_to_meta,
                next_id: meta.next_id,
                generation: meta.generation,
            },
        );
        Ok(true)
    }

    /// Drop an index from RAM, purge its durable KV state, and release its `SlabFabric` extent.
    pub fn drop_index(
        &self,
        key: VectorIndexKey,
        store: &Store,
        slab: &dyn SlabPort,
    ) -> RdbResult<()> {
        let durability = self.durability_for(store)?;
        let mut indexes = self.indexes.write();
        indexes.remove(&key);
        purge_persisted_index(key, store, durability.as_ref(), slab)
    }

    /// Search Top-K candidate primary keys via `crates/vector::spfresh::search_spfresh`,
    /// automatically hydrating persisted index state after restart.
    pub fn search_top_k(
        &self,
        key: VectorIndexKey,
        store: &Store,
        slab: &dyn SlabPort,
        params: VectorQueryParams<'_>,
    ) -> RdbResult<Option<Vec<VectorSearchHit>>> {
        if !self.hydrate_index(key, store, slab)? {
            return Ok(None);
        }
        let guard = self.indexes.read();
        let Some(live) = guard.get(&key) else {
            return Ok(None);
        };
        if live.metric != params.metric || live.id_to_pk.is_empty() {
            return Ok(None);
        }
        check_dim("query vector", params.query.len(), live.dim)?;
        let sp_params = SearchParams {
            k: params.top_k.max(1),
            nprobe: live.directory.entries.len().clamp(1, 32),
            oversample: 2,
        };
        let mut scratch = SearchScratch::default();
        let (hits, _probed) = search_spfresh(
            &live.directory,
            params.query,
            sp_params,
            None,
            |_| true,
            |list_id| {
                live.storage
                    .lists
                    .get(&list_id)
                    .cloned()
                    .ok_or(model::Error::NotFound)
            },
            &mut scratch,
        )
        .map_err(RdbError::from_model_error)?;
        let out = hits
            .into_iter()
            .filter_map(|hit| {
                let pk = live.id_to_pk.get(&hit.id)?;
                let score = match params.metric {
                    DistanceMetric::L2 => hit.distance.max(0.0).sqrt(),
                    DistanceMetric::Cosine | DistanceMetric::Dot => hit.distance,
                };
                Some((pk.clone(), score))
            })
            .collect();
        Ok(Some(out))
    }
}
