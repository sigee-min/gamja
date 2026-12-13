//! Cold Tier 2 `SlabPort` range-read tiering, bounded S3-FIFO posting cache,
//! and vector performance metrics.

mod cache;
pub(crate) mod codec;
#[cfg(test)]
mod raw_fetch_tests;

pub use cache::ColdPostingCache;
pub(crate) use cache::{ColdSparseCache, DEFAULT_COLD_CACHE_BYTES, approx_sparse_bucket_mem_bytes};
pub use codec::{ColdListExtent, ColdVectorManifest};

use crate::{
    engine::{TableEngine, WriteContext, WriteOpKind, codec::decode_raw_or_slab, store_io},
    keys,
};
use contracts::{
    slab::{ScopedSlabWrite, SlabPort},
    table::TableId,
};
use model::{
    Error, Result, ShardedCounter,
    cdc::{GearTable, Sketch},
    io,
};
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

    #[cfg(test)]
    #[inline]
    pub(crate) fn item_hydration_reads(&self) -> u64 {
        self.item_hydration_reads_total.get()
    }
}

pub(crate) fn load_cold_manifest_snap(
    snap: &Snapshot,
    slab: &dyn SlabPort,
    table_id: TableId,
    vidx_id: u32,
) -> Result<Option<ColdVectorManifest>> {
    let key = ColdVectorManifest::meta_key(table_id, vidx_id)?;
    let Some(raw) = snap.get(&key)? else {
        return Ok(None);
    };
    let bytes = decode_raw_or_slab(slab, &raw)?;
    ColdVectorManifest::decode(&bytes).map(Some)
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

impl TableEngine {
    /// Seals selected (or all) hot SPFresh posting lists 1-pass directly into `SlabPort`,
    /// persists [`ColdVectorManifest`] carrying `ExtentPtr`s, and atomically deletes hot extents.
    pub fn seal_cold_vector_lists(
        &self,
        table_id: TableId,
        index_name: &str,
        list_ids: Option<&[PostingListId]>,
    ) -> Result<ColdSealReport> {
        io::with_class(io::Class::Background, || {
            self.seal_cold_vector_lists_inner(table_id, index_name, list_ids)
        })
    }

    fn seal_cold_vector_lists_inner(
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
        let _maint_guard = self.vector_maint_lock.lock();

        let ctx = WriteContext {
            table_id,
            kind: WriteOpKind::VectorCompact,
        };
        self.bridge.before_write(&ctx)?;
        self.recover_lire(&ctx)?;

        let generation = self.posting_generation(table_id).upgradable_read();
        let snap = self.store.snapshot()?;
        let slab = self.slab_port().as_ref();
        let existing_cold = load_cold_manifest_snap(&snap, slab, table_id, vidx_id)?;
        let ext_prefix = keys::vec_list_extent_index_prefix(table_id, vidx_id)?;
        let mut hot_lists = BTreeSet::new();
        store_io::scan_snapshot_prefix(&snap, &ext_prefix, None, true, |k, _v| {
            let list_id = model::binary::read_u32_be(
                k.get(ext_prefix.len()..)
                    .ok_or_else(|| Error::corruption("truncated vec list extent key"))?,
            )?;
            hot_lists.insert(list_id);
            Ok(true)
        })?;

        let to_seal: Vec<PostingListId> = match list_ids {
            Some(ids) => {
                let mut selected = BTreeSet::new();
                for &lid in ids {
                    if hot_lists.contains(&lid) {
                        selected.insert(lid);
                    } else if !existing_cold
                        .as_ref()
                        .is_some_and(|c| c.lists.contains_key(&lid))
                    {
                        return Err(Error::NotFound);
                    }
                }
                selected.into_iter().collect()
            }
            None => hot_lists.into_iter().collect(),
        };
        if to_seal.is_empty() {
            return Ok(ColdSealReport {
                sealed_lists: 0,
                segment_bytes: 0,
                deleted_hot_bytes: 0,
            });
        }

        let mut lists = existing_cold
            .as_ref()
            .map_or_else(BTreeMap::new, |c| c.lists.clone());
        let mut slab_guard = ScopedSlabWrite::new(slab);
        let mut sealed_bytes = 0u64;
        let mut replaced_ptrs = Vec::new();

        const TARGET_COLD_RAW_CHUNK_BYTES: usize = 16 * 1024;
        struct PendingSealList {
            lid: PostingListId,
            raw_chunk_vecs: u32,
            raw_count: usize,
        }
        let mut pending_payloads: Vec<Vec<u8>> =
            Vec::with_capacity(to_seal.len().saturating_mul(2));
        let mut pending_lists: Vec<PendingSealList> = Vec::with_capacity(to_seal.len());

        for &lid in &to_seal {
            let list = store_io::load_posting_list(&snap, slab, table_id, vidx_id, lid)?;
            let mut raw_count = 0usize;
            let mut raw_chunk_vecs = 1u32;
            if !list.raw_vecs.is_empty() && !list.record_ids.is_empty() {
                let raw_stride = list.raw_vecs.len() / list.record_ids.len();
                raw_chunk_vecs = (TARGET_COLD_RAW_CHUNK_BYTES / raw_stride.max(1)).max(1) as u32;
                let chunk_bytes = (raw_chunk_vecs as usize) * raw_stride;
                for slice in list.raw_vecs.chunks(chunk_bytes) {
                    sealed_bytes = sealed_bytes.saturating_add(slice.len() as u64);
                    pending_payloads.push(slice.to_vec());
                    raw_count += 1;
                }
            }
            let encoded_codes = list.encode_chunked(raw_chunk_vecs)?;
            sealed_bytes = sealed_bytes.saturating_add(encoded_codes.len() as u64);
            pending_payloads.push(encoded_codes);
            pending_lists.push(PendingSealList {
                lid,
                raw_chunk_vecs,
                raw_count,
            });
        }

        let batch: Vec<(&[u8], Sketch)> = pending_payloads
            .iter()
            .map(|buf| (buf.as_slice(), GearTable::DEFAULT.sketch(buf)))
            .collect();
        let all_ptrs = slab_guard.put_batch(&batch)?;
        let mut ptr_iter = all_ptrs.into_iter();
        for pending in pending_lists {
            let mut raw_ptrs = Vec::with_capacity(pending.raw_count);
            for _ in 0..pending.raw_count {
                raw_ptrs.push(ptr_iter.next().ok_or_else(|| {
                    Error::backend_message("put_batch returned fewer pointers than requested")
                })?);
            }
            let posting_ptr = ptr_iter
                .next()
                .ok_or_else(|| Error::backend_message("put_batch missing posting list pointer"))?;
            if let Some(prev) = lists.insert(
                pending.lid,
                ColdListExtent {
                    posting_ptr,
                    raw_chunk_vecs: pending.raw_chunk_vecs,
                    raw_ptrs,
                },
            ) {
                replaced_ptrs.push(prev.posting_ptr);
                replaced_ptrs.extend(prev.raw_ptrs);
            }
        }
        drop(snap);

        let next_epoch = existing_cold.map_or(1, |c| c.manifest_epoch.saturating_add(1));
        let cold_key = ColdVectorManifest::meta_key(table_id, vidx_id)?;
        let manifest = ColdVectorManifest {
            manifest_epoch: next_epoch,
            lists,
        };
        let sealed_lists = to_seal.len();
        let mut deleted_hot_bytes = 0u64;

        let generation = parking_lot::RwLockUpgradableReadGuard::upgrade(generation);
        self.execute_write_tx(table_id, &ctx, |tx| {
            // Transfer rollback responsibility to the transaction, including
            // its OutcomeUnknown protection for a possibly published manifest.
            tx.track_staged_extents(&slab_guard.disarm_after_kv_commit());
            tx.put_cold_manifest(cold_key, manifest.encode()?, manifest.total_logical_bytes())?;
            for &lid in &to_seal {
                deleted_hot_bytes = deleted_hot_bytes
                    .saturating_add(store_io::delete_posting_list(tx, table_id, vidx_id, lid)?);
            }
            let hot_key = keys::spfresh_hot_bytes_key(table_id, vidx_id)?;
            if let Some(raw) = tx.get(&hot_key)? {
                let hot = model::binary::read_u64_be(&raw)?;
                let remaining = hot
                    .checked_sub(deleted_hot_bytes)
                    .ok_or_else(|| Error::corruption("SPFresh hot inventory underflow"))?;
                tx.put(&hot_key, &remaining.to_be_bytes())?;
            }
            let replaced_bytes = replaced_ptrs
                .iter()
                .map(|ptr| u64::from(ptr.raw_len))
                .sum::<u64>();
            store_io::update_vector_total(
                tx,
                table_id,
                vidx_id,
                deleted_hot_bytes.saturating_add(replaced_bytes),
                sealed_bytes,
            )?;
            for ptr in replaced_ptrs {
                tx.schedule_slab_release(ptr);
            }
            Ok(())
        })?;

        let post_gen = self.store.generation()?;
        self.invalidate_spfresh_index(table_id, vidx_id);
        let perf = self.cold_runtime.perf();
        if deleted_hot_bytes > 0 {
            perf.adjust_hot_extent_bytes(0, deleted_hot_bytes);
        }
        drop(generation);
        self.bridge.after_commit(&ctx, post_gen)?;

        Ok(ColdSealReport {
            sealed_lists,
            segment_bytes: sealed_bytes,
            deleted_hot_bytes,
        })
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
        let perf = self.cold_runtime.perf();
        if let Some(hit) = self.cold_runtime.cold_cache().get(&cache_key) {
            perf.cold_cache_hits_total.inc();
            hit.check_binding(list_id, entry.raw_chunk_vecs, entry.raw_ptrs.len())?;
            return Ok(hit);
        }

        perf.cold_cache_misses_total.inc();
        let bytes = self.slab_port().get(&entry.posting_ptr)?;
        perf.cold_lrc_range_bytes_total.add(bytes.len() as u64);
        let list = PostingList::decode(&bytes)?;
        list.check_binding(list_id, entry.raw_chunk_vecs, entry.raw_ptrs.len())?;
        let approx = list.estimated_heap_bytes();
        let arc = Arc::new(list);
        self.cold_runtime
            .cold_cache()
            .insert(cache_key, Arc::clone(&arc), approx);
        Ok(arc)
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

#[cfg(test)]
mod perf_metrics_tests {
    use super::*;
    use std::sync::Barrier;

    #[test]
    fn atomic_vector_perf_metrics_sharded_counters_concurrent_snapshot() {
        let metrics = Arc::new(AtomicVectorPerfMetrics::default());
        let threads = 8usize;
        let iters = 250u64;
        let barrier = Arc::new(Barrier::new(threads));

        std::thread::scope(|scope| {
            for _ in 0..threads {
                let m = Arc::clone(&metrics);
                let b = Arc::clone(&barrier);
                scope.spawn(move || {
                    b.wait();
                    for _ in 0..iters {
                        m.cold_lrc_range_bytes_total.add(64);
                        m.cold_cache_hits_total.inc();
                        m.cold_cache_misses_total.inc();
                        m.spfresh_splits_total.add(2);
                        m.spfresh_merges_total.inc();
                        m.rabitq4_fastscan_queries_total.inc();
                        m.record_cascade(&vector::spfresh::CascadeStats {
                            stage1_screened: 10,
                            stage1_kept: 5,
                            stage2_scored: 3,
                            rerank_evaluated: 2,
                            rerank_early_stopped: 1,
                        });
                        m.retire_microbatch(vector::spfresh::MicroBatchStats {
                            total_queries: 4,
                            bypassed_count: 1,
                            fused_batches: 1,
                            fused_queries: 3,
                        });
                        m.record_item_hydration_read();
                    }
                });
            }
        });

        let total = threads as u64 * iters;
        let snap = metrics.snapshot();
        assert_eq!(snap.cold_lrc_range_bytes_total, total * 64);
        assert_eq!(snap.cold_cache_hits_total, total);
        assert_eq!(snap.cold_cache_misses_total, total);
        assert_eq!(snap.spfresh_splits_total, total * 2);
        assert_eq!(snap.spfresh_merges_total, total);
        assert_eq!(snap.rabitq4_fastscan_queries_total, total);
        assert_eq!(snap.cascade_stage1_screened_total, total * 10);
        assert_eq!(snap.cascade_stage1_kept_total, total * 5);
        assert_eq!(snap.cascade_stage2_scored_total, total * 3);
        assert_eq!(snap.cascade_rerank_evaluated_total, total * 2);
        assert_eq!(snap.cascade_rerank_early_stopped_total, total);
        assert_eq!(snap.microbatch_fused_batches_total, total);
        assert_eq!(snap.microbatch_fused_queries_total, total * 3);
        assert_eq!(snap.microbatch_bypassed_total, total);
        assert_eq!(metrics.item_hydration_reads(), total);
    }
}
