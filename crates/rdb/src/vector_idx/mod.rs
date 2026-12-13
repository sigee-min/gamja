//! Native durable `pgvector` index engine (`USING hnsw` & `USING spfresh`) backed by
//! `crates/vector` (`CentroidDirectory`, `SpfreshConfig`, `apply_mutations`, `search_spfresh`,
//! SIMD distance kernels) with durable shard `volume::Store` KV + zero-leak `SlabFabric`
//! centroid directory extent persistence and automatic restart hydration.

mod migration;
mod persist;

use crate::{
    catalog::{IndexMeta, IndexMethod, VectorOpClass},
    exec::check_statement_deadline,
};
use contracts::{
    rdb::{RdbError, RdbResult},
    slab::{ExtentPtr, SlabPort},
};
use parking_lot::RwLock;
pub(crate) use persist::directory_pointer;
use persist::{
    DurableBuildBatch, DurableDeltaBatch, RecordMapping, VectorIndexManifest,
    hydrate_persisted_index, persist_delta, persist_full_index, purge_persisted_index,
};
use std::{collections::BTreeMap, sync::Arc, time::Instant};
use vector::{
    DistanceMetric, QuantizerKind,
    spfresh::{
        CentroidDirectory, LireOutcome, PostingList, PostingListId, PostingStorage, SearchParams,
        SearchScratch, SpfreshConfig, VectorDelete, VectorUpsert, apply_mutations,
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
    lists: BTreeMap<PostingListId, PostingList>,
}

impl CachedPostingStorage {
    fn apply(&mut self, outcome: &LireOutcome) {
        for id in &outcome.deleted_list_ids {
            self.lists.remove(id);
        }
        for list in &outcome.updated_lists {
            self.lists.insert(list.list_id, list.clone());
        }
    }

    fn get(&self, list_id: PostingListId) -> Option<&PostingList> {
        self.lists.get(&list_id)
    }
}

impl PostingStorage for CachedPostingStorage {
    fn load_list(&mut self, list_id: PostingListId) -> model::Result<PostingList> {
        self.lists
            .get(&list_id)
            .cloned()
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
    /// Authoritative `SlabFabric` extent pointer for the serialized `CentroidDirectory`.
    dir_extent_ptr: Option<ExtentPtr>,
}

impl LiveVectorIndex {
    fn manifest(&self) -> VectorIndexManifest {
        VectorIndexManifest {
            method: self.method,
            metric: self.metric,
            dim: self.dim,
            next_id: self.next_id,
            generation: self.generation,
            acquisition: None,
            dir_extent_ptr: self.dir_extent_ptr,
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
        migration::activate_directory(self, key, store, slab)?;
        let Some(hydrated) = hydrate_persisted_index(key, store, slab)? else {
            return Ok(false);
        };
        guard.entry(key).or_insert_with(|| LiveVectorIndex {
            method: hydrated.manifest.method,
            metric: hydrated.manifest.metric,
            dim: hydrated.manifest.dim,
            directory: hydrated.directory,
            storage: CachedPostingStorage {
                lists: hydrated.lists,
            },
            id_to_pk: hydrated.id_to_pk,
            pk_to_meta: hydrated.pk_to_meta,
            next_id: hydrated.manifest.next_id,
            generation: hydrated.manifest.generation,
            dir_extent_ptr: hydrated.manifest.dir_extent_ptr,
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
            dir_extent_ptr: None,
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
            live.storage.apply(&outcome);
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
        let manifest = live.manifest();
        // Final cancellation boundary before the non-interruptible durable
        // persistence and in-memory publication section.
        let mut indexes = self.indexes.write();
        check_deadline(None)?;
        let new_ptr = persist_full_index(
            &DurableBuildBatch {
                key,
                manifest: &manifest,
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
        live.dir_extent_ptr = new_ptr;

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
        let manifest = VectorIndexManifest {
            dim: next_dim,
            next_id,
            generation: next_gen,
            ..live.manifest()
        };
        let durability = self.durability_for(store)?;
        let result = persist_delta(
            &DurableDeltaBatch {
                key,
                manifest: &manifest,
                directory: &outcome.directory,
                updated_lists: &outcome.updated_lists,
                deleted_list_ids: &outcome.deleted_list_ids,
                put_records: &put_records,
                delete_record_ids: &[],
            },
            store,
            durability.as_ref(),
            slab,
        );
        let new_ptr = match result {
            Ok(ptr) => ptr,
            Err(e) => {
                guard.remove(&key);
                return Err(e);
            }
        };

        live.dim = next_dim;
        live.next_id = next_id;
        live.generation = next_gen;
        live.directory = outcome.directory.clone();
        live.storage.apply(&outcome);
        live.dir_extent_ptr = new_ptr;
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
        let manifest = VectorIndexManifest {
            generation: next_gen,
            ..live.manifest()
        };
        let durability = self.durability_for(store)?;
        let result = persist_delta(
            &DurableDeltaBatch {
                key,
                manifest: &manifest,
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
        );
        let new_ptr = match result {
            Ok(ptr) => ptr,
            Err(e) => {
                guard.remove(&key);
                return Err(e);
            }
        };

        live.pk_to_meta.remove(pk);
        live.id_to_pk.remove(&rec_id);
        live.generation = next_gen;
        live.dir_extent_ptr = new_ptr;
        if let Some(out) = outcome {
            live.directory = out.directory.clone();
            live.storage.apply(&out);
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
                    .get(list_id)
                    .cloned()
                    .map(Arc::new)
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

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    mod migration;
    use super::*;
    use bytes::Bytes;
    use contracts::{
        rdb::RdbErrorCode,
        slab::{Codec, CompactReport, ContentId, SlabId},
    };
    use model::{Error, Result, cdc::Sketch};
    use parking_lot::Mutex;
    use std::io::Read;
    use volume::{Limits, device::Group};

    #[derive(Default)]
    struct CountingSlab {
        pins: contracts::test_support::TestPins,
        live: Mutex<BTreeMap<u32, (Bytes, usize)>>,
        next_off: Mutex<u32>,
        released_tokens: Mutex<std::collections::BTreeSet<[u8; 32]>>,
    }

    impl CountingSlab {
        fn live_extents(&self) -> usize {
            self.live.lock().len()
        }

        fn live_refcounts(&self) -> usize {
            self.live.lock().values().map(|(_, rc)| *rc).sum()
        }
    }

    impl SlabPort for CountingSlab {
        contracts::test_slab_acquisitions!();
        fn put(&self, raw: &[u8]) -> Result<ExtentPtr> {
            let mut off_guard = self.next_off.lock();
            let off = *off_guard;
            *off_guard = off.saturating_add(raw.len() as u32 + 64);
            self.live
                .lock()
                .insert(off, (Bytes::copy_from_slice(raw), 1));
            Ok(ExtentPtr {
                content_id: ContentId::from_bytes(raw),
                slab_id: SlabId(1),
                byte_offset: off,
                stored_len: raw.len() as u32,
                raw_len: raw.len() as u32,
                codec: Codec::Raw,
                delta_base: None,
            })
        }

        fn put_batch(&self, chunks: &[(&[u8], Sketch)]) -> Result<Vec<ExtentPtr>> {
            chunks.iter().map(|(raw, _)| self.put(raw)).collect()
        }

        fn put_stream(&self, _input: &mut dyn Read) -> Result<Vec<ExtentPtr>> {
            Ok(Vec::new())
        }

        fn put_aligned(&self, raw: &[u8], _frame: usize) -> Result<Vec<ExtentPtr>> {
            Ok(vec![self.put(raw)?])
        }

        fn pin(&self, ptr: &ExtentPtr) -> Result<ExtentPtr> {
            if let Some((_, rc)) = self.live.lock().get_mut(&ptr.byte_offset) {
                *rc += 1;
                return Ok(*ptr);
            }
            Err(Error::NotFound)
        }

        fn get(&self, ptr: &ExtentPtr) -> Result<Bytes> {
            self.live
                .lock()
                .get(&ptr.byte_offset)
                .map(|(b, _)| b.clone())
                .ok_or(Error::NotFound)
        }

        fn get_batch(&self, ptrs: &[ExtentPtr]) -> Result<Vec<Bytes>> {
            ptrs.iter().map(|p| self.get(p)).collect()
        }

        fn release(&self, ptr: &ExtentPtr) -> Result<()> {
            let mut live = self.live.lock();
            if let Some((_, rc)) = live.get_mut(&ptr.byte_offset) {
                *rc = rc.saturating_sub(1);
                if *rc == 0 {
                    live.remove(&ptr.byte_offset);
                }
            }
            Ok(())
        }

        fn release_idempotent_batch(&self, items: &[([u8; 32], ExtentPtr)]) -> Result<()> {
            let mut released = self.released_tokens.lock();
            for (token, ptr) in items {
                if released.insert(*token) {
                    self.release(ptr)?;
                }
            }
            Ok(())
        }

        fn compact(&self) -> Result<CompactReport> {
            Ok(CompactReport::default())
        }
    }

    fn open_test_store(dir: &tempfile::TempDir, name: &str) -> Store {
        let group = Group::create_image(dir.path().join(name), 16 << 20).unwrap();
        Store::new(group, Limits::default()).unwrap()
    }

    fn test_meta(method: IndexMethod, index_oid: u32) -> IndexMeta {
        IndexMeta {
            index_oid,
            db_id: 1,
            schema_name: "public".into(),
            table_oid: 10,
            table_name: "docs".into(),
            name: format!("docs_emb_{index_oid}"),
            unique: false,
            method,
            columns: vec!["emb".into()],
            vector_op_class: Some(VectorOpClass::L2),
            created_at_ms: 0,
        }
    }

    fn sample_vectors(count: usize) -> Vec<(Vec<u8>, Vec<f32>)> {
        (0..count)
            .map(|i| {
                let x = i as f32;
                (
                    (i as u32).to_be_bytes().to_vec(),
                    vec![x, x * 0.5, (i % 7) as f32, 1.0],
                )
            })
            .collect()
    }

    fn rdb_kv_count(store: &Store) -> usize {
        store
            .snapshot()
            .unwrap()
            .scan_prefix_iter(crate::storage::keys::RDB_NS_PREFIX, volume::tree::MAX_SCAN)
            .count()
    }

    #[test]
    fn build_index_persists_bulk_mutation_bytes_with_or_without_deadline() {
        let dir = tempfile::tempdir().unwrap();
        // Both exceed the formerly introduced 64-row chunk size. The larger
        // input also exercises multi-centroid seeding and LIRE rebalancing.
        for count in [69, 261] {
            let initial = sample_vectors(count);
            let upserts: Vec<_> = initial
                .iter()
                .enumerate()
                .map(|(idx, (pk, vector))| VectorUpsert {
                    id: idx as u64 + 1,
                    version: 1,
                    pk_hash: pk_hash64(pk),
                    old_list_id: None,
                    vector,
                })
                .collect();
            let directory =
                CentroidDirectory::new(build_spfresh_config(4, DistanceMetric::L2)).unwrap();
            // The pre-timeout build contract is one mutation over all rows.
            let expected = apply_mutations(
                &directory,
                &mut CachedPostingStorage::default(),
                &upserts,
                &[],
            )
            .unwrap();
            assert_eq!(expected.directory.global_version, 1);
            assert_eq!(expected.moved_records.len(), count);
            if count == 69 {
                assert_eq!(expected.directory.entries.len(), 1);
                assert_eq!(expected.directory.entries[0].centroid[0], 34.0);
            }

            for method in [IndexMethod::Hnsw, IndexMethod::Spfresh] {
                let meta = test_meta(method, 99);
                let key = (meta.db_id, meta.index_oid);
                let expected_postings: BTreeMap<_, _> = expected
                    .updated_lists
                    .iter()
                    .map(|list| {
                        (
                            persist::posting_key(key, list.list_id),
                            list.encode().unwrap(),
                        )
                    })
                    .collect();
                let expected_records: BTreeMap<_, _> = expected
                    .moved_records
                    .iter()
                    .map(|&(id, list_id, version)| {
                        let mapping = RecordMapping {
                            list_id: Some(list_id),
                            version,
                            pk: initial[(id - 1) as usize].0.clone(),
                        };
                        (
                            persist::record_key(key, id),
                            persist::encode_record(&mapping).unwrap(),
                        )
                    })
                    .collect();

                let store = open_test_store(&dir, &format!("parity_{count}_{method:?}.img"));
                let slab = CountingSlab::default();
                let registry = VectorIndexRegistry::new();
                for deadline in [
                    None,
                    Some(Instant::now() + std::time::Duration::from_secs(3600)),
                ] {
                    registry
                        .build_index(&meta, 4, &initial, deadline, &store, &slab)
                        .unwrap();
                    let manifest = persist::read_manifest(&store, key).unwrap().unwrap();
                    assert_eq!(manifest.next_id, count as u64 + 1);
                    let actual_directory = slab.get(&manifest.dir_extent_ptr.unwrap()).unwrap();
                    assert_eq!(
                        actual_directory.as_ref(),
                        expected.directory.encode().unwrap()
                    );
                    {
                        let snapshot = store.snapshot().unwrap();
                        let actual_postings = snapshot
                            .scan_prefix_iter(&persist::posting_prefix(key), volume::SCAN_PAGE)
                            .collect::<Result<BTreeMap<_, _>>>()
                            .unwrap();
                        let actual_records = snapshot
                            .scan_prefix_iter(&persist::record_prefix(key), volume::SCAN_PAGE)
                            .collect::<Result<BTreeMap<_, _>>>()
                            .unwrap();
                        assert_eq!(actual_postings, expected_postings);
                        assert_eq!(actual_records, expected_records);
                    }

                    registry.drop_index(key, &store, &slab).unwrap();
                    assert!(!registry.is_loaded(key));
                    assert_eq!(rdb_kv_count(&store), 0);
                    assert_eq!(slab.live_extents(), 0);
                    assert_eq!(slab.live_refcounts(), 0);
                }
            }
        }
    }

    #[test]
    fn build_index_cancels_at_every_preparatory_boundary_without_publishing_or_leaking() {
        let dir = tempfile::tempdir().unwrap();
        let initial = sample_vectors(69);

        for (idx, method) in [IndexMethod::Hnsw, IndexMethod::Spfresh]
            .into_iter()
            .enumerate()
        {
            let meta = test_meta(method, 100 + idx as u32);
            let key = (meta.db_id, meta.index_oid);

            // Baseline succeeding build to measure the exact number of checks
            // across upsert preparation, LIRE, moved records, record mappings,
            // and the final pre-publication gate.
            let baseline_store = open_test_store(&dir, &format!("baseline_{idx}.img"));
            let baseline_slab = CountingSlab::default();
            let baseline_reg = VectorIndexRegistry::new();
            let mut total_checks = 0usize;
            baseline_reg
                .build_index_checked(&meta, 4, &initial, &baseline_store, &baseline_slab, |_| {
                    total_checks += 1;
                    Ok(())
                })
                .unwrap();
            assert!(
                total_checks > initial.len() * 8,
                "expected per-vector checks in upsert prep, LIRE and record mappings, plus phase and pre-publish checks; got {total_checks}"
            );
            assert!(baseline_reg.is_loaded(key));
            assert!(rdb_kv_count(&baseline_store) > 0);
            assert!(baseline_slab.live_extents() > 0);

            // Deterministically expire at every individual preparatory
            // checkpoint, including those inside the single LIRE mutation and
            // the final check immediately before persist_full_index.
            let store = open_test_store(&dir, &format!("cancel_{idx}.img"));
            let slab = CountingSlab::default();
            let registry = VectorIndexRegistry::new();
            for fail_at in 1..=total_checks {
                let mut seen = 0usize;
                let err = registry
                    .build_index_checked(&meta, 4, &initial, &store, &slab, |_| {
                        seen += 1;
                        if seen == fail_at {
                            return Err(RdbError::new(
                                RdbErrorCode::QueryCanceled,
                                "canceling statement due to statement timeout",
                            ));
                        }
                        Ok(())
                    })
                    .unwrap_err();
                assert_eq!(err.code, RdbErrorCode::QueryCanceled, "fail_at={fail_at}");
                assert!(!registry.is_loaded(key), "fail_at={fail_at}");
                assert_eq!(rdb_kv_count(&store), 0, "fail_at={fail_at}");
                assert_eq!(slab.live_extents(), 0, "fail_at={fail_at}");
                assert_eq!(slab.live_refcounts(), 0, "fail_at={fail_at}");
            }

            // Expiry after the final pre-publication check does not interrupt durable
            // persistence or in-memory publication.
            let mut seen = 0usize;
            registry
                .build_index_checked(&meta, 4, &initial, &store, &slab, |_| {
                    seen += 1;
                    if seen > total_checks {
                        return Err(RdbError::new(
                            RdbErrorCode::QueryCanceled,
                            "canceling statement due to statement timeout",
                        ));
                    }
                    Ok(())
                })
                .unwrap();
            assert_eq!(seen, total_checks);
            assert!(registry.is_loaded(key));
            assert!(rdb_kv_count(&store) > 0);
            assert!(slab.live_extents() > 0);
        }
    }

    #[test]
    fn build_index_cancels_inside_bulk_training_and_rebalance_without_residuals() {
        let dir = tempfile::tempdir().unwrap();
        let store = open_test_store(&dir, "bulk_cancel.img");
        let slab = CountingSlab::default();
        let registry = VectorIndexRegistry::new();
        let meta = test_meta(IndexMethod::Spfresh, 110);
        let key = (meta.db_id, meta.index_oid);

        // Two distinct clusters with the default 128-row maximum and 16-row
        // minimum. The large list splits into two 128-row children, and the
        // 10-row list must merge.
        let mut initial = sample_vectors(266);
        for (i, (_, vector)) in initial.iter_mut().enumerate() {
            vector.fill(if i < 256 { 0.0 } else { 100.0 });
        }
        let rows = initial.len();
        for (phase, fail_at) in [
            // Trainer entry and sample indexing precede the K-means++ distance pass.
            (LirePhase::SeedTraining, rows + 16),
            // The weighted draw inspects 1..=rows samples. This checkpoint
            // lies within the first Lloyd assignment pass for any draw.
            (LirePhase::SeedTraining, 3 * rows + 3),
            // After finding the oversized list, extract its rows for two-means.
            (LirePhase::Split, 16),
            // After finding the small list and checking its two siblings,
            // transfer rows from the small list into the chosen sibling.
            (LirePhase::Merge, 8),
        ] {
            let mut seen = 0;
            let err = registry
                .build_index_checked(&meta, 4, &initial, &store, &slab, |current| {
                    if current != Some(phase) {
                        seen = 0;
                        return Ok(());
                    }
                    seen += 1;
                    if seen == fail_at {
                        return check_statement_deadline(Some(Instant::now()));
                    }
                    Ok(())
                })
                .expect_err("the deadline must be reached inside the requested phase");
            assert_eq!(err.code.sqlstate(), "57014", "{phase:?} at {fail_at}");
            assert_eq!(seen, fail_at, "{phase:?}");
            assert!(!registry.is_loaded(key), "{phase:?}");
            assert!(
                !registry.hydrate_index(key, &store, &slab).unwrap(),
                "{phase:?}"
            );
            assert_eq!(rdb_kv_count(&store), 0, "{phase:?}");
            assert_eq!(slab.live_extents(), 0, "{phase:?}");
            assert_eq!(slab.live_refcounts(), 0, "{phase:?}");
        }
    }

    #[test]
    fn build_index_honors_expired_instant_deadline_without_publishing() {
        let dir = tempfile::tempdir().unwrap();
        let store = open_test_store(&dir, "expired_deadline.img");
        let slab = CountingSlab::default();
        let registry = VectorIndexRegistry::new();
        let initial = sample_vectors(8);

        for (idx, method) in [IndexMethod::Hnsw, IndexMethod::Spfresh]
            .into_iter()
            .enumerate()
        {
            let meta = test_meta(method, 200 + idx as u32);
            let err = registry
                .build_index(&meta, 4, &initial, Some(Instant::now()), &store, &slab)
                .unwrap_err();
            assert_eq!(err.code, RdbErrorCode::QueryCanceled);
            assert!(!registry.is_loaded((meta.db_id, meta.index_oid)));
            assert_eq!(rdb_kv_count(&store), 0);
            assert_eq!(slab.live_extents(), 0);
            assert_eq!(slab.live_refcounts(), 0);
        }
    }
}
