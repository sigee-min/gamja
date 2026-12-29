//! `CachedSpfreshIndex` lifecycle, generation validation, and hot posting prefetch.

use super::record_maps::{
    PkPostingIndex, RecordToDocMap, RecordToKeyMap, scan_spfresh_record_maps,
};
use crate::{
    engine::{
        codec::{ROW_TAG_SLAB, ROW_TAG_SLAB_MULTI, decode_raw_or_slab},
        hot_cache::HotCache,
        store_io,
        vector_tiering::{AtomicVectorPerfMetrics, ColdVectorManifest, load_cold_manifest_snap},
    },
    keys,
};
use contracts::{
    slab::{ExtentPtr, SlabPort},
    table::TableId,
};
use model::Result;
use std::{
    collections::{HashMap, HashSet},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};
use vector::spfresh::{CentroidDirectory, MicroBatchFusion, PostingList, PostingListId};
use volume::Snapshot;

const MAX_CACHED_LISTS: usize = 1024;

/// Lock-free per-`(table_id, vidx_id)` generation counter for `CachedSpfreshIndex` validation.
#[derive(Debug)]
pub(crate) struct SpfreshIndexGeneration {
    pub(crate) epoch: AtomicU64,
    pub(crate) min_store_gen: AtomicU64,
}

impl Default for SpfreshIndexGeneration {
    fn default() -> Self {
        Self {
            epoch: AtomicU64::new(1),
            min_store_gen: AtomicU64::new(0),
        }
    }
}

impl SpfreshIndexGeneration {
    #[inline]
    pub(crate) fn bump(&self) {
        self.epoch.fetch_add(1, Ordering::AcqRel);
    }

    #[inline]
    pub(crate) fn bump_at(&self, store_gen: u64) {
        self.min_store_gen.fetch_max(store_gen, Ordering::AcqRel);
        self.epoch.fetch_add(1, Ordering::AcqRel);
    }
}

// A replicated overlay commit can leave both the local maintenance epoch
// and the tree generation unchanged. Hash the inline values or slab pointers
// in the query snapshot without fetching slab data.
// Tiering can move lists to cold storage without changing the directory.
#[derive(Default, PartialEq, Eq)]
pub(super) struct PostingRoots {
    directory: Option<model::ChunkId>,
    cold: Option<model::ChunkId>,
}

impl PostingRoots {
    pub(super) fn read(snap: &Snapshot, table: TableId, index: u32) -> Result<Self> {
        let digest = |bytes: &[u8]| Ok(model::ChunkId::from_bytes(bytes));
        Ok(Self {
            directory: snap.get_with(&keys::spfresh_dir_key(table, index)?, digest)?,
            cold: snap.get_with(&ColdVectorManifest::meta_key(table, index)?, digest)?,
        })
    }
}

/// Cached SPFresh `CentroidDirectory`, lazy codes-only `PostingList` cache, optional
/// `ColdVectorManifest`, `pk_ord -> (lists, vec_ids)` index, dense `record_id` maps,
/// and per-index `MicroBatchFusion` GEMM coalescer.
pub(crate) struct CachedSpfreshIndex {
    pub(super) gen_state: Arc<SpfreshIndexGeneration>,
    pub(super) cached_gen: u64,
    store_generation: u64,
    pub(super) roots: PostingRoots,
    pub(crate) directory: Arc<CentroidDirectory>,
    pub(super) cold_manifest: Option<Arc<ColdVectorManifest>>,
    lists: HotCache<Arc<PostingList>>,
    pub(super) pk_index: HashMap<Vec<u8>, PkPostingIndex>,
    pub(super) record_to_doc: RecordToDocMap,
    pub(super) record_to_key: RecordToKeyMap,
    pub(crate) microbatch: Arc<MicroBatchFusion>,
    vector_perf: Arc<AtomicVectorPerfMetrics>,
}

impl Drop for CachedSpfreshIndex {
    fn drop(&mut self) {
        self.vector_perf.retire_microbatch(self.microbatch.stats());
    }
}

impl CachedSpfreshIndex {
    pub(super) fn open(
        snap: &Snapshot,
        slab: &dyn contracts::slab::SlabPort,
        table_id: TableId,
        vidx_id: u32,
        gen_state: Arc<SpfreshIndexGeneration>,
        gens: (u64, u64),
        vector_perf: Arc<AtomicVectorPerfMetrics>,
    ) -> Result<Option<Self>> {
        let (cached_gen, store_generation) = gens;
        let Some(directory) = store_io::load_centroid_directory(snap, slab, table_id, vidx_id)?
        else {
            return Ok(None);
        };
        let cold_manifest = load_cold_manifest_snap(snap, slab, table_id, vidx_id)?.map(Arc::new);
        let maps = scan_spfresh_record_maps(snap, table_id, vidx_id)?;
        let initial_cap = nlist_hint(&maps.pk_index);

        Ok(Some(Self {
            gen_state,
            cached_gen,
            store_generation,
            roots: PostingRoots::read(snap, table_id, vidx_id)?,
            directory: Arc::new(directory),
            cold_manifest,
            lists: HotCache::new(MAX_CACHED_LISTS, initial_cap),
            pk_index: maps.pk_index,
            record_to_doc: maps.record_to_doc,
            record_to_key: maps.record_to_key,
            microbatch: Arc::new(MicroBatchFusion::default()),
            vector_perf,
        }))
    }

    pub(super) fn is_valid_for(&self, snap_gen: u64, roots: &PostingRoots) -> bool {
        self.gen_state.epoch.load(Ordering::Acquire) == self.cached_gen
            && self.store_generation <= snap_gen
            && self.roots == *roots
    }

    fn collect_missing_hot_lists(&self, list_ids: &[PostingListId]) -> Vec<PostingListId> {
        let mut missing: Vec<PostingListId> = Vec::new();
        let mut seen: HashSet<PostingListId> = HashSet::with_capacity(list_ids.len());
        for &list_id in list_ids {
            if !seen.insert(list_id) {
                continue;
            }
            if self.lists.get(list_id).is_some() {
                continue;
            }
            if self
                .cold_manifest
                .as_ref()
                .is_some_and(|m| m.lists.contains_key(&list_id))
            {
                continue;
            }
            missing.push(list_id);
        }
        missing
    }

    /// Prefetches all uncached hot `PostingList` payloads, batching `ROW_TAG_SLAB` reads via [`SlabPort::get_batch`].
    pub(crate) fn prefetch_hot_entries(
        &self,
        snap: &Snapshot,
        slab: &dyn SlabPort,
        table_id: TableId,
        vidx_id: u32,
        list_ids: &[PostingListId],
    ) -> Result<()> {
        if list_ids.is_empty() {
            return Ok(());
        }
        let missing = self.collect_missing_hot_lists(list_ids);
        if missing.is_empty() {
            return Ok(());
        }

        enum PendingListPayload {
            Inline(Vec<u8>),
            Slab(usize),
            Multi(Vec<u8>),
        }
        struct PendingListMeta {
            list_id: PostingListId,
            payload: PendingListPayload,
        }
        let mut meta = Vec::with_capacity(missing.len());
        let mut slab_ptrs = Vec::new();
        for list_id in missing {
            let list_key = keys::vec_list_extent_key(table_id, vidx_id, list_id)?;
            let Some(payload) = snap.get_with(&list_key, |raw_list_val| {
                Ok(match raw_list_val.first().copied() {
                    Some(ROW_TAG_SLAB) => {
                        let idx = slab_ptrs.len();
                        slab_ptrs.push(ExtentPtr::decode(&raw_list_val[1..])?);
                        PendingListPayload::Slab(idx)
                    }
                    Some(ROW_TAG_SLAB_MULTI | contracts::slab::acquisition::row::TAG) => {
                        PendingListPayload::Multi(raw_list_val.to_vec())
                    }
                    _ => PendingListPayload::Inline(raw_list_val.to_vec()),
                })
            })?
            else {
                continue;
            };
            meta.push(PendingListMeta { list_id, payload });
        }
        if meta.is_empty() {
            return Ok(());
        }

        let fetched_slab = if slab_ptrs.is_empty() {
            Vec::new()
        } else {
            slab.get_batch(&slab_ptrs)?
        };
        let mut entries = Vec::with_capacity(meta.len());
        for info in meta {
            let list = match info.payload {
                PendingListPayload::Inline(raw) => store_io::decode_hot_codes(&raw, info.list_id)?,
                PendingListPayload::Slab(idx) => store_io::decode_hot_codes(
                    fetched_slab
                        .get(idx)
                        .ok_or_else(|| model::Error::corruption("missing posting batch result"))?,
                    info.list_id,
                )?,
                PendingListPayload::Multi(raw) => {
                    let bytes = decode_raw_or_slab(slab, &raw)?;
                    store_io::decode_hot_codes(&bytes, info.list_id)?
                }
            };
            entries.push((info.list_id, Arc::new(list)));
        }

        self.lists.insert_missing_batch(entries);
        Ok(())
    }

    pub(super) fn load_hot_list(
        &self,
        snap: &Snapshot,
        slab: &dyn SlabPort,
        table_id: TableId,
        vidx_id: u32,
        list_id: PostingListId,
    ) -> Result<Arc<PostingList>> {
        if let Some(cached) = self.lists.get(list_id) {
            return Ok(cached);
        }
        let loaded =
            store_io::load_posting_list_codes_only(snap, slab, table_id, vidx_id, list_id)?;
        Ok(self.lists.insert_if_absent(list_id, Arc::new(loaded)))
    }
}

fn nlist_hint(pk_index: &HashMap<Vec<u8>, PkPostingIndex>) -> usize {
    pk_index
        .values()
        .map(|entry| entry.lists.len())
        .max()
        .unwrap_or(0)
}

pub(crate) struct LoadedSearchList {
    pub(crate) list: Arc<PostingList>,
    pub(crate) hot_raw_vecs: Option<bytes::Bytes>,
    pub(crate) is_cold: bool,
    pub(crate) cold_raw_chunks: HashMap<usize, bytes::Bytes>,
}
