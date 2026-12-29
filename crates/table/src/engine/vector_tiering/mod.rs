//! Cold Tier 2 `SlabPort` range-read tiering, bounded S3-FIFO posting cache,
//! and vector performance metrics.

mod cache;
pub(crate) mod codec;

pub(crate) use cache::{
    ColdCacheKey, ColdSparseCache, DEFAULT_COLD_CACHE_BYTES, approx_sparse_bucket_mem_bytes,
};
pub use cache::{ColdPostingCache, ColdTierCache};
pub use codec::{ColdListExtent, ColdVectorManifest};

use crate::{
    engine::{
        TableEngine, WriteContext, WriteOpKind, codec::decode_raw_or_slab, store_io,
        write_tx::TableWriteTx,
    },
    keys,
};
use contracts::{
    slab::{ExtentPtr, SlabPort},
    table::TableId,
};
use model::{Error, Result, ShardedCounter, io};
use parking_lot::Mutex;
use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};
use vector::{
    RawEncoding,
    spfresh::{PostingList, PostingListId},
};
use volume::Snapshot;

/// Result summary returned by [`TableEngine::seal_cold_vector_lists`] and [`TableEngine::seal_cold_sparse_lists`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ColdSealReport {
    pub sealed_lists: usize,
    pub segment_bytes: u64,
    pub deleted_hot_bytes: u64,
}

macro_rules! define_vector_perf_metrics {
    (
        atomic_gauges: [ $( $gauge_vis:vis $gauge:ident ),* $(,)? ],
        sharded_counters: [ $( $counter_vis:vis $counter:ident ),* $(,)? ],
        mapped_counters: [ $( $atomic_vis:vis $atomic_name:ident => $snap_name:ident ),* $(,)? ],
        atomic_only: [ $( $only_vis:vis $only_name:ident : $only_ty:ty ),* $(,)? ],
    ) => {
        /// Vector storage and Cold Tier 2 performance metrics exposed on [`TableEngine`].
        #[derive(Debug, Default)]
        pub struct AtomicVectorPerfMetrics {
            cold_index_bytes: Mutex<BTreeMap<Vec<u8>, u64>>,
            $( $gauge_vis $gauge: AtomicU64, )*
            $( $counter_vis $counter: ShardedCounter, )*
            $( $atomic_vis $atomic_name: ShardedCounter, )*
            $( $only_vis $only_name: $only_ty, )*
        }

        /// Point-in-time snapshot of [`AtomicVectorPerfMetrics`].
        #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
        pub struct VectorPerfMetricsSnapshot {
            pub cold_lrc_segment_bytes: u64,
            $( pub $gauge: u64, )*
            $( pub $counter: u64, )*
            $( pub $snap_name: u64, )*
        }

        impl AtomicVectorPerfMetrics {
            pub fn snapshot(&self) -> VectorPerfMetricsSnapshot {
                VectorPerfMetricsSnapshot {
                    cold_lrc_segment_bytes: self.cold_index_bytes.lock().values()
                        .copied().fold(0, u64::saturating_add),
                    $( $gauge: self.$gauge.load(Ordering::Relaxed), )*
                    $( $counter: self.$counter.get(), )*
                    $( $snap_name: self.$atomic_name.get(), )*
                }
            }
        }
    };
}

define_vector_perf_metrics! {
    atomic_gauges: [
        pub hot_extent_bytes,
    ],
    sharded_counters: [
        pub cold_lrc_range_bytes_total,
        pub cold_cache_hits_total,
        pub cold_cache_misses_total,
        pub spfresh_splits_total,
        pub spfresh_merges_total,
        pub rabitq4_fastscan_queries_total,
        pub cascade_stage1_screened_total,
        pub cascade_stage1_kept_total,
        pub cascade_stage2_scored_total,
        pub cascade_rerank_evaluated_total,
        pub cascade_rerank_early_stopped_total,
    ],
    mapped_counters: [
        pub(crate) retired_microbatch_fused_batches => microbatch_fused_batches_total,
        pub(crate) retired_microbatch_fused_queries => microbatch_fused_queries_total,
        pub(crate) retired_microbatch_bypassed => microbatch_bypassed_total,
    ],
    atomic_only: [
        pub(crate) item_hydration_reads_total: ShardedCounter,
    ],
}

impl AtomicVectorPerfMetrics {
    #[inline]
    pub(crate) fn record_cascade(&self, stats: &vector::spfresh::CascadeStats) {
        if stats.stage1_screened > 0 {
            self.cascade_stage1_screened_total
                .add(stats.stage1_screened as u64);
        }
        if stats.stage1_kept > 0 {
            self.cascade_stage1_kept_total.add(stats.stage1_kept as u64);
        }
        if stats.stage2_scored > 0 {
            self.cascade_stage2_scored_total
                .add(stats.stage2_scored as u64);
        }
        if stats.rerank_evaluated > 0 {
            self.cascade_rerank_evaluated_total
                .add(stats.rerank_evaluated as u64);
        }
        if stats.rerank_early_stopped > 0 {
            self.cascade_rerank_early_stopped_total
                .add(stats.rerank_early_stopped as u64);
        }
    }

    #[inline]
    pub(crate) fn retire_microbatch(&self, stats: vector::spfresh::MicroBatchStats) {
        if stats.fused_batches > 0 {
            self.retired_microbatch_fused_batches
                .add(stats.fused_batches);
        }
        if stats.fused_queries > 0 {
            self.retired_microbatch_fused_queries
                .add(stats.fused_queries);
        }
        if stats.bypassed_count > 0 {
            self.retired_microbatch_bypassed.add(stats.bypassed_count);
        }
    }

    pub(crate) fn adjust_hot_extent_bytes(&self, added: u64, removed: u64) {
        let _ = self
            .hot_extent_bytes
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |cur| {
                Some(cur.saturating_sub(removed).saturating_add(added))
            });
    }

    pub(super) fn record_cold_index_bytes(&self, changes: Vec<(Vec<u8>, u64)>) {
        if changes.is_empty() {
            return;
        }
        let mut indexes = self.cold_index_bytes.lock();
        for (key, bytes) in changes {
            if bytes == 0 {
                indexes.remove(&key);
            } else {
                indexes.insert(key, bytes);
            }
        }
    }

    pub(super) fn replace_cold_index_bytes(&self, entries: Vec<(Vec<u8>, u64)>) {
        *self.cold_index_bytes.lock() = entries
            .into_iter()
            .filter(|(_, bytes)| *bytes > 0)
            .collect();
    }

    #[inline]
    pub(crate) fn record_item_hydration_read(&self) {
        self.item_hydration_reads_total.inc();
    }
}

pub(crate) fn load_cold_manifest_by_key<M>(
    snap: &Snapshot,
    slab: &dyn SlabPort,
    key: &[u8],
    decode: impl FnOnce(&[u8]) -> Result<M>,
) -> Result<Option<M>> {
    snap.get(key)?
        .map(|raw| decode(&decode_raw_or_slab(slab, &raw)?))
        .transpose()
}

pub(crate) fn load_cold_manifest_snap(
    snap: &Snapshot,
    slab: &dyn SlabPort,
    table_id: TableId,
    vidx_id: u32,
) -> Result<Option<ColdVectorManifest>> {
    let key = ColdVectorManifest::meta_key(table_id, vidx_id)?;
    load_cold_manifest_by_key(snap, slab, &key, ColdVectorManifest::decode)
}

pub(crate) fn load_full_cold_posting_list(
    slab: &dyn SlabPort,
    manifest: &ColdVectorManifest,
    list_id: PostingListId,
) -> Result<PostingList> {
    let entry = manifest.lists.get(&list_id).ok_or(Error::NotFound)?;
    let bytes = slab.get(&entry.posting_ptr)?;
    let mut list = PostingList::decode(&bytes)?;
    list.check_binding(list_id, entry.raw_chunk_vecs, entry.raw_ptrs.len())?;
    if !entry.raw_ptrs.is_empty() {
        let raw_chunks = slab.get_batch(&entry.raw_ptrs)?;
        if raw_chunks.len() != entry.raw_ptrs.len() {
            return Err(Error::corruption("short cold companion batch"));
        }
        for (i, chunk) in raw_chunks.into_iter().enumerate() {
            list.verify_raw_chunk(i, &chunk)?;
            list.raw_vecs.extend_from_slice(&chunk);
        }
    }
    Ok(list)
}

pub(in crate::engine) type ColdStageOutput = (Vec<u8>, u64, u64, Vec<ExtentPtr>);

impl TableEngine {
    /// Single checked cold-list publication sequence shared by dense SPFresh lists and sparse buckets.
    #[allow(clippy::too_many_arguments)]
    pub(in crate::engine) fn publish_cold_seal<M>(
        &self,
        table_id: TableId,
        cold_key: Vec<u8>,
        ext_prefix: &[u8],
        requested_ids: Option<&[u32]>,
        lock_posting_generation: bool,
        decode_manifest: impl FnOnce(&[u8]) -> Result<M>,
        decode_hot_id: impl Fn(&[u8]) -> Result<u32>,
        has_cold_id: impl Fn(&M, u32) -> bool,
        stage: impl FnOnce(
            &Snapshot,
            &dyn SlabPort,
            Option<M>,
            &[u32],
            &mut dyn FnMut(&[&[u8]]) -> Result<Vec<ExtentPtr>>,
        ) -> Result<ColdStageOutput>,
        tx_apply: impl FnOnce(
            &mut TableWriteTx,
            Option<Snapshot>,
            &[u32],
            u64,
            u64,
            &mut dyn FnMut(&mut TableWriteTx) -> Result<()>,
        ) -> Result<u64>,
        invalidate: impl FnOnce(),
    ) -> Result<ColdSealReport> {
        io::with_class(io::Class::Background, || {
            let _maint_guard = self.vector_maint_lock.lock();
            let ctx = WriteContext {
                table_id,
                kind: WriteOpKind::VectorCompact,
            };
            self.bridge.before_write(&ctx)?;
            if lock_posting_generation {
                self.recover_lire(&ctx)?;
            }

            let generation = lock_posting_generation
                .then(|| self.posting_generation(table_id).upgradable_read());
            let snap = self.store.snapshot()?;
            let slab = self.slab_port().as_ref();
            let existing = load_cold_manifest_by_key(&snap, slab, &cold_key, decode_manifest)?;
            let mut hot_ids = BTreeSet::new();
            store_io::scan_snapshot_prefix(&snap, ext_prefix, None, true, |k, _| {
                hot_ids.insert(decode_hot_id(k)?);
                Ok(true)
            })?;

            let to_seal: Vec<u32> = match requested_ids {
                Some(ids) => {
                    let mut selected = BTreeSet::new();
                    for &id in ids {
                        if hot_ids.contains(&id) {
                            selected.insert(id);
                        } else if !existing.as_ref().is_some_and(|m| has_cold_id(m, id)) {
                            return Err(Error::NotFound);
                        }
                    }
                    selected.into_iter().collect()
                }
                None => hot_ids.into_iter().collect(),
            };
            if to_seal.is_empty() {
                return Ok(ColdSealReport {
                    sealed_lists: 0,
                    segment_bytes: 0,
                    deleted_hot_bytes: 0,
                });
            }

            let mut write = self.manifest_write(table_id, &cold_key)?;
            let (manifest_bytes, total_logical_bytes, sealed_bytes, replaced_ptrs) =
                match stage(&snap, slab, existing, &to_seal, &mut |chunks| {
                    if chunks.len() == 1 {
                        write.put(chunks[0]).map(|ptr| vec![ptr])
                    } else {
                        write.put_batch(chunks)
                    }
                }) {
                    Ok(staged) => staged,
                    Err(error) => {
                        write.abandon()?;
                        return Err(error);
                    }
                };
            let replaced_bytes: u64 = replaced_ptrs.iter().map(|p| u64::from(p.raw_len)).sum();
            let snap_for_tx = (!lock_posting_generation).then_some(snap);
            let generation = generation.map(parking_lot::RwLockUpgradableReadGuard::upgrade);

            let mut staged = Some(write);
            let mut payload = Some((cold_key, manifest_bytes, total_logical_bytes, replaced_ptrs));
            let result = self.execute_write_tx(table_id, &ctx, |tx| {
                let mut publish = |tx: &mut TableWriteTx| -> Result<()> {
                    let (key, bytes, logical, retired) = payload
                        .take()
                        .ok_or_else(|| Error::corruption("duplicate cold manifest publish"))?;
                    tx.manifest = staged.take();
                    tx.retire_manifest(table_id, &key, retired)?;
                    tx.put_cold_manifest(table_id, key, bytes, logical)
                };
                tx_apply(
                    tx,
                    snap_for_tx,
                    &to_seal,
                    sealed_bytes,
                    replaced_bytes,
                    &mut publish,
                )
            });
            if let Some(write) = staged {
                write.abandon()?;
            }
            let deleted_hot_bytes = result?;

            let post_gen = self.store.generation()?;
            invalidate();
            if deleted_hot_bytes > 0 {
                self.cold_runtime
                    .perf()
                    .adjust_hot_extent_bytes(0, deleted_hot_bytes);
            }
            drop(generation);
            self.bridge.after_commit(&ctx, post_gen)?;

            Ok(ColdSealReport {
                sealed_lists: to_seal.len(),
                segment_bytes: sealed_bytes,
                deleted_hot_bytes,
            })
        })
    }

    /// Seals selected (or all) hot SPFresh posting lists 1-pass directly into `SlabPort`,
    /// persists [`ColdVectorManifest`] carrying `ExtentPtr`s, and atomically deletes hot extents.
    pub fn seal_cold_vector_lists(
        &self,
        table_id: TableId,
        index_name: &str,
        list_ids: Option<&[PostingListId]>,
    ) -> Result<ColdSealReport> {
        let schema = self.get_table_schema(table_id)?;
        schema
            .vector_indexes
            .iter()
            .find(|v| v.name == index_name)
            .ok_or(Error::InvalidArgument("vector index not found".into()))?;
        let vidx_id = keys::deterministic_index_id(index_name);
        let ext_prefix = keys::vec_list_extent_index_prefix(table_id, vidx_id)?;

        self.publish_cold_seal(
            table_id,
            ColdVectorManifest::meta_key(table_id, vidx_id)?,
            &ext_prefix,
            list_ids,
            true,
            ColdVectorManifest::decode,
            |k| {
                model::binary::read_u32_be(
                    k.get(ext_prefix.len()..)
                        .ok_or_else(|| Error::corruption("truncated vec list extent key"))?,
                )
            },
            |m, lid| m.lists.contains_key(&lid),
            |snap, slab, existing, to_seal, put_batch| {
                let next_epoch = existing
                    .as_ref()
                    .map_or(1, |c| c.manifest_epoch.saturating_add(1));
                let mut lists = existing.map_or_else(BTreeMap::new, |c| c.lists);
                let (mut sealed_bytes, mut replaced_ptrs) = (0u64, Vec::new());
                let mut payloads = Vec::with_capacity(to_seal.len());
                for &lid in to_seal {
                    let list = store_io::load_posting_list(snap, slab, table_id, vidx_id, lid)?;
                    let stride = list.raw_vecs.len() / list.record_ids.len().max(1);
                    let raw_chunk_vecs = ((16 * 1024) / stride.max(1)).max(1) as u32;
                    let codes = list.encode_chunked(raw_chunk_vecs)?;
                    sealed_bytes =
                        sealed_bytes.saturating_add((list.raw_vecs.len() + codes.len()) as u64);
                    payloads.push((
                        lid,
                        raw_chunk_vecs,
                        stride.max(1) * raw_chunk_vecs as usize,
                        list.raw_vecs,
                        codes,
                    ));
                }
                let chunks: Vec<&[u8]> = payloads
                    .iter()
                    .flat_map(|(_, _, width, raw, codes)| {
                        raw.chunks(*width).chain(std::iter::once(codes.as_slice()))
                    })
                    .collect();
                let mut ptrs = put_batch(&chunks)?.into_iter();
                for (lid, raw_chunk_vecs, width, raw, _) in payloads {
                    let raw_ptrs = ptrs.by_ref().take(raw.len().div_ceil(width)).collect();
                    let posting_ptr = ptrs
                        .next()
                        .ok_or_else(|| Error::corruption("missing cold posting"))?;
                    if let Some(prev) = lists.insert(
                        lid,
                        ColdListExtent {
                            posting_ptr,
                            raw_chunk_vecs,
                            raw_ptrs,
                        },
                    ) {
                        replaced_ptrs.push(prev.posting_ptr);
                        replaced_ptrs.extend(prev.raw_ptrs);
                    }
                }
                let manifest = ColdVectorManifest {
                    manifest_epoch: next_epoch,
                    lists,
                };
                Ok((
                    manifest.encode()?,
                    manifest.total_logical_bytes(),
                    sealed_bytes,
                    replaced_ptrs,
                ))
            },
            |tx, _, to_seal, sealed_bytes, replaced_bytes, publish| {
                publish(tx)?;
                let mut deleted_hot_bytes = 0u64;
                for &lid in to_seal {
                    deleted_hot_bytes = deleted_hot_bytes
                        .saturating_add(store_io::delete_posting_list(tx, table_id, vidx_id, lid)?);
                }
                let hot_key = keys::spfresh_hot_bytes_key(table_id, vidx_id)?;
                if let Some(raw) = tx.get(&hot_key)? {
                    let remaining = model::binary::read_u64_be(&raw)?
                        .checked_sub(deleted_hot_bytes)
                        .ok_or_else(|| Error::corruption("SPFresh hot inventory underflow"))?;
                    tx.put(&hot_key, &remaining.to_be_bytes())?;
                }
                store_io::update_vector_total(
                    tx,
                    table_id,
                    vidx_id,
                    deleted_hot_bytes.saturating_add(replaced_bytes),
                    sealed_bytes,
                )?;
                Ok(deleted_hot_bytes)
            },
            || self.invalidate_spfresh_index(table_id, vidx_id),
        )
    }

    pub(in crate::engine) fn load_cold_cached<V: Clone>(
        &self,
        cache: &ColdTierCache<V>,
        cache_key: ColdCacheKey,
        validate_hit: impl FnOnce(&V) -> Result<()>,
        load_miss: impl FnOnce() -> Result<(V, u64, usize)>,
    ) -> Result<V> {
        let perf = self.cold_runtime.perf();
        if let Some(hit) = cache.get(&cache_key) {
            perf.cold_cache_hits_total.inc();
            validate_hit(&hit)?;
            return Ok(hit);
        }
        perf.cold_cache_misses_total.inc();
        let (value, fetched_bytes, approx_mem_bytes) = load_miss()?;
        perf.cold_lrc_range_bytes_total.add(fetched_bytes);
        cache.insert(cache_key, value.clone(), approx_mem_bytes);
        Ok(value)
    }

    pub(crate) fn load_cold_posting_list(
        &self,
        table_id: TableId,
        vidx_id: u32,
        manifest: &ColdVectorManifest,
        list_id: PostingListId,
    ) -> Result<Arc<PostingList>> {
        let entry = manifest.lists.get(&list_id).ok_or(Error::NotFound)?;
        let cache_key = (table_id, vidx_id, list_id, manifest.manifest_epoch);
        self.load_cold_cached(
            self.cold_runtime.cold_cache(),
            cache_key,
            |hit| hit.check_binding(list_id, entry.raw_chunk_vecs, entry.raw_ptrs.len()),
            || {
                let bytes = self.slab_port().get(&entry.posting_ptr)?;
                let fetched = bytes.len() as u64;
                let list = PostingList::decode(&bytes)?;
                list.check_binding(list_id, entry.raw_chunk_vecs, entry.raw_ptrs.len())?;
                let approx = list.estimated_heap_bytes();
                Ok((Arc::new(list), fetched, approx))
            },
        )
    }

    pub(crate) fn fetch_cold_raw_vectors(
        &self,
        manifest: &ColdVectorManifest,
        raw_encoding: RawEncoding,
        dim: usize,
        meta: &mut std::collections::HashMap<
            PostingListId,
            crate::engine::vector_search::LoadedSearchList,
        >,
        targets: &[(usize, PostingListId, usize)],
        out_f32: &mut [f32],
    ) -> Result<()> {
        if targets.is_empty() {
            return Ok(());
        }
        let raw_stride = raw_encoding.bytes_per_vec(dim);
        // Track membership separately so the batch retains first-seen chunk order.
        let mut pending = HashSet::new();
        let mut missing_keys: Vec<(PostingListId, usize)> = Vec::new();
        let mut ptrs = Vec::new();
        for &(_, list_id, slot) in targets {
            let entry = manifest.lists.get(&list_id).ok_or(Error::NotFound)?;
            let chunk_vecs = entry.raw_chunk_vecs as usize;
            if chunk_vecs == 0 {
                return Err(Error::corruption("invalid cold posting chunk width"));
            }
            let sub_idx = slot / chunk_vecs;
            let already_loaded = meta
                .get(&list_id)
                .is_some_and(|e| e.cold_raw_chunks.contains_key(&sub_idx));
            if !already_loaded && pending.insert((list_id, sub_idx)) {
                let raw_ptr = entry.raw_ptrs.get(sub_idx).ok_or_else(|| {
                    Error::corruption("cold raw vector chunk missing for posting list")
                })?;
                missing_keys.push((list_id, sub_idx));
                ptrs.push(*raw_ptr);
            }
        }
        if !ptrs.is_empty() {
            let raw_chunks = self.slab_port().get_batch(&ptrs)?;
            if raw_chunks.len() != missing_keys.len() {
                return Err(Error::corruption("short cold companion batch"));
            }
            for (&(id, index), chunk) in missing_keys.iter().zip(&raw_chunks) {
                meta.get(&id)
                    .ok_or(Error::NotFound)?
                    .list
                    .verify_raw_chunk(index, chunk)?;
            }
            let total_bytes: u64 = raw_chunks.iter().map(|b| b.len() as u64).sum();
            self.cold_runtime
                .perf()
                .cold_lrc_range_bytes_total
                .add(total_bytes);
            for ((list_id, sub_idx), chunk) in missing_keys.into_iter().zip(raw_chunks) {
                if let Some(entry) = meta.get_mut(&list_id) {
                    entry.cold_raw_chunks.insert(sub_idx, chunk);
                }
            }
        }

        for &(out_idx, list_id, slot) in targets {
            let entry = manifest.lists.get(&list_id).ok_or(Error::NotFound)?;
            let chunk_vecs = entry.raw_chunk_vecs as usize;
            let sub_idx = slot / chunk_vecs;
            let local_slot = slot % chunk_vecs;
            let raw_buf = meta
                .get(&list_id)
                .and_then(|e| e.cold_raw_chunks.get(&sub_idx).map(bytes::Bytes::as_ref))
                .ok_or(Error::NotFound)?;
            let start = local_slot
                .checked_mul(raw_stride)
                .ok_or_else(|| Error::corruption("cold raw vector slot overflow"))?;
            let end = start
                .checked_add(raw_stride)
                .filter(|&e| e <= raw_buf.len())
                .ok_or_else(|| Error::corruption("cold raw vector slot out of bounds"))?;
            raw_encoding.decode_slice_to_f32(
                &raw_buf[start..end],
                &mut out_f32[out_idx * dim..(out_idx + 1) * dim],
            )?;
        }
        Ok(())
    }
}
