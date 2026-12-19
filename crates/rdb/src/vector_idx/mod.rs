//! Native durable `pgvector` index engine (`USING hnsw` & `USING spfresh`) backed by
//! `crates/vector` (`CentroidDirectory`, `SpfreshConfig`, `apply_mutations`, `search_spfresh`,
//! SIMD distance kernels) with durable shard `volume::Store` KV + zero-leak `SlabFabric`
//! centroid directory extent persistence and automatic restart hydration.

mod persist;

use crate::{
    catalog::{IndexMeta, IndexMethod, VectorOpClass},
    exec::check_statement_deadline,
};
use contracts::{
    rdb::{RdbError, RdbResult},
    slab::SlabPort,
};
use parking_lot::RwLock;
pub(crate) use persist::directory_pointer;
use persist::{
    DurableBuildBatch, DurableDeltaBatch, RecordMapping, VectorIndexMeta, hydrate_persisted_index,
    persist_delta, persist_full_index, purge_persisted_index,
};
use std::{collections::BTreeMap, sync::Arc, time::Instant};
use vector::{
    DistanceMetric, QuantizerKind,
    spfresh::{
        CentroidDirectory, PostingList, PostingListId, PostingStorage, SearchParams, SearchScratch,
        SpfreshConfig, VectorDelete, VectorUpsert, apply_mutations,
        lire::{LirePhase, apply_mutations_checked},
        search_spfresh,
    },
};
use volume::Store;

/// Key uniquely identifying a vector index (`(db_id, index_oid)`).
pub type VectorIndexKey = (u32, u32);

/// `(primary_key_bytes, distance)` hit returned from a vector Top-K search.
pub type VectorSearchHit = (Vec<u8>, f32);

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
    store_router: Option<std::sync::Arc<dyn crate::storage::RdbStoreRouter>>,
}

fn pk_hash64(pk: &[u8]) -> u64 {
    let h = blake3::hash(pk);
    let b = h.as_bytes();
    u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
}

fn build_spfresh_config(dim: usize, metric: DistanceMetric) -> SpfreshConfig {
    let mut cfg = SpfreshConfig::new(dim, metric, QuantizerKind::Float32);
    cfg.nlist_target = vector::spfresh::NlistTarget::Unconfigured;
    cfg
}

impl VectorIndexRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_router(store_router: std::sync::Arc<dyn crate::storage::RdbStoreRouter>) -> Self {
        Self {
            indexes: RwLock::new(BTreeMap::new()),
            store_router: Some(store_router),
        }
    }

    fn durability_for(
        &self,
        store: &Store,
    ) -> RdbResult<std::sync::Arc<dyn contracts::storage::KvDurabilityPort>> {
        match &self.store_router {
            Some(router) => router
                .durability_for_store(store)
                .map_err(RdbError::from_model_error),
            None => Ok(std::sync::Arc::new(
                contracts::storage::NoopKvDurabilityPort,
            )),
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
        let Some(hydrated) = hydrate_persisted_index(key, store, slab)? else {
            return Ok(false);
        };
        persist::drain_directory_release(key, store, self.durability_for(store)?.as_ref(), slab)?;
        guard.entry(key).or_insert_with(|| LiveVectorIndex {
            method: hydrated.manifest.meta.method,
            metric: hydrated.manifest.meta.metric,
            dim: hydrated.manifest.meta.dim,
            directory: hydrated.directory,
            storage: CachedPostingStorage {
                lists: hydrated.lists,
            },
            id_to_pk: hydrated.id_to_pk,
            pk_to_meta: hydrated.pk_to_meta,
            next_id: hydrated.manifest.meta.next_id,
            generation: hydrated.manifest.meta.generation,
        });
        Ok(true)
    }

    /// Create or replace an index entry, persisting metadata, postings, record mappings, and
    /// `SlabFabric` centroid directory durably while releasing any replaced extent.
    ///
    /// In-memory preparation honors `deadline` at row, posting-list, and pre-publication boundaries.
    /// Once durable persistence starts, publication completes non-interruptibly.
    pub fn build_index(
        &self,
        meta: &IndexMeta,
        dim: usize,
        initial: &[(Vec<u8>, Vec<f32>)],
        deadline: Option<Instant>,
        store: &Store,
        slab: &dyn SlabPort,
    ) -> RdbResult<()> {
        self.build_index_checked(meta, dim, initial, store, slab, |_| {
            check_statement_deadline(deadline)
        })
    }

    fn build_index_checked(
        &self,
        meta: &IndexMeta,
        dim: usize,
        initial: &[(Vec<u8>, Vec<f32>)],
        store: &Store,
        slab: &dyn SlabPort,
        mut check_deadline: impl FnMut(Option<LirePhase>) -> RdbResult<()>,
    ) -> RdbResult<()> {
        check_deadline(None)?;
        let key = (meta.db_id, meta.index_oid);
        let metric = meta
            .vector_op_class
            .unwrap_or(VectorOpClass::L2)
            .to_distance_metric();
        let effective_dim = dim.max(initial.first().map_or(0, |(_, v)| v.len())).max(1);
        let cfg = build_spfresh_config(effective_dim, metric);
        let dir = CentroidDirectory::new(cfg).map_err(RdbError::from_model_error)?;
        let mut live = LiveVectorIndex {
            method: meta.method,
            metric,
            dim: effective_dim,
            directory: dir,
            storage: CachedPostingStorage::default(),
            id_to_pk: BTreeMap::new(),
            pk_to_meta: BTreeMap::new(),
            next_id: 1,
            generation: 1,
        };
        if !initial.is_empty() {
            let mut upserts = Vec::with_capacity(initial.len());
            for (pk, vec) in initial {
                check_deadline(None)?;
                if vec.len() != live.dim {
                    return Err(RdbError::invalid_text_rep(format!(
                        "vector dimension {} does not match index dimension {}",
                        vec.len(),
                        live.dim
                    )));
                }
                let rec_id = live.next_id;
                live.next_id = live.next_id.saturating_add(1);
                live.id_to_pk.insert(rec_id, pk.clone());
                live.pk_to_meta.insert(pk.clone(), (rec_id, None, 1));
                upserts.push(VectorUpsert {
                    id: rec_id,
                    version: 1,
                    pk_hash: pk_hash64(pk),
                    old_list_id: None,
                    vector: vec.as_slice(),
                });
            }
            // Keep one logical mutation group: the initial centroids, posting
            // assignments and directory version all depend on the full input.
            let outcome = apply_mutations_checked(
                &live.directory,
                &mut live.storage,
                &upserts,
                &[],
                |phase| check_deadline(Some(phase)),
            )?;
            check_deadline(None)?;
            live.storage
                .apply(&outcome.deleted_list_ids, outcome.updated_lists);
            live.directory = outcome.directory;
            for (rec_id, list_id, ver) in outcome.moved_records {
                check_deadline(None)?;
                if let Some(pk) = live.id_to_pk.get(&rec_id) {
                    live.pk_to_meta
                        .insert(pk.clone(), (rec_id, Some(list_id), ver));
                }
            }
        }

        let mut records = Vec::with_capacity(live.pk_to_meta.len());
        for (pk, &(rec_id, list_id, version)) in &live.pk_to_meta {
            check_deadline(None)?;
            records.push((
                rec_id,
                RecordMapping {
                    list_id,
                    version,
                    pk: pk.clone(),
                },
            ));
        }
        let durability = self.durability_for(store)?;
        let index_meta = live.meta();
        // Final cancellation boundary before the non-interruptible durable
        // persistence and in-memory publication section.
        let mut indexes = self.indexes.write();
        check_deadline(None)?;
        persist_full_index(
            &DurableBuildBatch {
                key,
                meta: index_meta,
                directory: &live.directory,
                lists: &live.storage.lists,
                records: &records,
            },
            store,
            durability.as_ref(),
            slab,
        )
        .inspect_err(|_| {
            indexes.remove(&key);
        })?;

        indexes.insert(key, live);
        Ok(())
    }

    /// Incrementally upsert a vector for `pk` into an existing index and commit durably.
    pub fn upsert(
        &self,
        key: VectorIndexKey,
        pk: Vec<u8>,
        vec: Vec<f32>,
        store: &Store,
        slab: &dyn SlabPort,
    ) -> RdbResult<()> {
        if !self.hydrate_index(key, store, slab)? {
            return Ok(());
        }
        let mut guard = self.indexes.write();
        let Some(live) = guard.get_mut(&key) else {
            return Ok(());
        };
        let mut next_dir = live.directory.clone();
        let mut next_dim = live.dim;
        if live.id_to_pk.is_empty() && next_dim != vec.len() {
            let cfg = build_spfresh_config(vec.len(), live.metric);
            next_dir = CentroidDirectory::new(cfg).map_err(RdbError::from_model_error)?;
            next_dim = vec.len();
        }
        if vec.len() != next_dim {
            return Err(RdbError::invalid_text_rep(format!(
                "vector dimension {} does not match index dimension {}",
                vec.len(),
                next_dim
            )));
        }

        let (rec_id, old_list_id, version, allocated_new) =
            if let Some(&(id, list_id, ver)) = live.pk_to_meta.get(&pk) {
                (id, list_id, ver.saturating_add(1), false)
            } else {
                (live.next_id, None, 1, true)
            };
        let outcome = apply_mutations(
            &next_dir,
            &mut live.storage,
            &[VectorUpsert {
                id: rec_id,
                version,
                pk_hash: pk_hash64(&pk),
                old_list_id,
                vector: vec.as_slice(),
            }],
            &[],
        )
        .map_err(RdbError::from_model_error)?;

        let mut updated_list = old_list_id;
        let mut put_records = Vec::with_capacity(outcome.moved_records.len() + 1);
        for &(moved_id, list_id, moved_ver) in &outcome.moved_records {
            if moved_id == rec_id {
                updated_list = Some(list_id);
            } else if let Some(mpk) = live.id_to_pk.get(&moved_id) {
                put_records.push((
                    moved_id,
                    RecordMapping {
                        list_id: Some(list_id),
                        version: moved_ver,
                        pk: mpk.clone(),
                    },
                ));
            }
        }
        put_records.push((
            rec_id,
            RecordMapping {
                list_id: updated_list,
                version,
                pk: pk.clone(),
            },
        ));

        let next_id = if allocated_new {
            live.next_id.saturating_add(1)
        } else {
            live.next_id
        };
        let next_gen = live.generation.saturating_add(1);
        let meta = VectorIndexMeta {
            dim: next_dim,
            next_id,
            generation: next_gen,
            ..live.meta()
        };
        let durability = self.durability_for(store)?;
        if let Err(e) = persist_delta(
            &DurableDeltaBatch {
                key,
                meta,
                directory: &outcome.directory,
                updated_lists: &outcome.updated_lists,
                deleted_list_ids: &outcome.deleted_list_ids,
                put_records: &put_records,
                delete_record_ids: &[],
            },
            store,
            durability.as_ref(),
            slab,
        ) {
            guard.remove(&key);
            return Err(e);
        }

        live.dim = next_dim;
        live.next_id = next_id;
        live.generation = next_gen;
        live.directory = outcome.directory;
        live.storage
            .apply(&outcome.deleted_list_ids, outcome.updated_lists);
        if allocated_new {
            live.id_to_pk.insert(rec_id, pk.clone());
        }
        for (moved_id, list_id, moved_ver) in outcome.moved_records {
            if let Some(mpk) = live.id_to_pk.get(&moved_id) {
                live.pk_to_meta
                    .insert(mpk.clone(), (moved_id, Some(list_id), moved_ver));
            }
        }
        live.pk_to_meta.insert(pk, (rec_id, updated_list, version));
        Ok(())
    }

    /// Incrementally delete a vector for `pk` from an existing index and commit durably.
    pub fn delete(
        &self,
        key: VectorIndexKey,
        pk: &[u8],
        store: &Store,
        slab: &dyn SlabPort,
    ) -> RdbResult<()> {
        if !self.hydrate_index(key, store, slab)? {
            return Ok(());
        }
        let mut guard = self.indexes.write();
        let Some(live) = guard.get_mut(&key) else {
            return Ok(());
        };
        let Some(&(rec_id, list_id, _)) = live.pk_to_meta.get(pk) else {
            return Ok(());
        };

        let outcome = if let Some(lid) = list_id {
            Some(
                apply_mutations(
                    &live.directory,
                    &mut live.storage,
                    &[],
                    &[VectorDelete {
                        id: rec_id,
                        list_id: lid,
                    }],
                )
                .map_err(RdbError::from_model_error)?,
            )
        } else {
            None
        };

        let next_gen = live.generation.saturating_add(1);
        let dir_ref = outcome
            .as_ref()
            .map_or(&live.directory, |out| &out.directory);
        let meta = VectorIndexMeta {
            generation: next_gen,
            ..live.meta()
        };
        let durability = self.durability_for(store)?;
        if let Err(e) = persist_delta(
            &DurableDeltaBatch {
                key,
                meta,
                directory: dir_ref,
                updated_lists: outcome
                    .as_ref()
                    .map_or(&[][..], |o| o.updated_lists.as_slice()),
                deleted_list_ids: outcome
                    .as_ref()
                    .map_or(&[][..], |o| o.deleted_list_ids.as_slice()),
                put_records: &[],
                delete_record_ids: &[rec_id],
            },
            store,
            durability.as_ref(),
            slab,
        ) {
            guard.remove(&key);
            return Err(e);
        }

        live.pk_to_meta.remove(pk);
        live.id_to_pk.remove(&rec_id);
        live.generation = next_gen;
        if let Some(out) = outcome {
            live.directory = out.directory;
            live.storage.apply(&out.deleted_list_ids, out.updated_lists);
        }
        Ok(())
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
        purge_persisted_index(key, store, durability.as_ref(), slab)?;
        Ok(())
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
        if params.query.len() != live.dim {
            return Err(RdbError::invalid_text_rep(format!(
                "query vector dimension {} does not match index dimension {}",
                params.query.len(),
                live.dim
            )));
        }
        let nprobe = live.directory.entries.len().clamp(1, 32);
        let sp_params = SearchParams {
            k: params.top_k.max(1),
            nprobe,
            oversample: 2,
        };
        let _ = live.method;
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
        let mut out = Vec::with_capacity(hits.len());
        for hit in hits {
            if let Some(pk) = live.id_to_pk.get(&hit.id) {
                let score = match params.metric {
                    DistanceMetric::L2 => hit.distance.max(0.0).sqrt(),
                    DistanceMetric::Cosine | DistanceMetric::Dot => hit.distance,
                };
                out.push((pk.clone(), score));
            }
        }
        Ok(Some(out))
    }
}
