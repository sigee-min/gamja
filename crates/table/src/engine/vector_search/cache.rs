//! `CachedSpfreshIndex` lifecycle, generation validation, and hot posting prefetch.

use super::{
    list_cache::{CachedPostingEntry, MAX_CACHED_LISTS, ShardedBoundedListMap},
    record_maps::{PkPostingIndex, RecordToDocMap, RecordToKeyMap, scan_spfresh_record_maps},
};
use crate::{
    engine::{
        codec::{ROW_TAG_SLAB, ROW_TAG_SLAB_MULTI, decode_raw_or_slab},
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
    lists: ShardedBoundedListMap,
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
            lists: ShardedBoundedListMap::with_capacity(MAX_CACHED_LISTS, initial_cap),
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
            if self.lists.shard(list_id).read().get(&list_id).is_some() {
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
                    Some(ROW_TAG_SLAB_MULTI) => PendingListPayload::Multi(raw_list_val.to_vec()),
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
            entries.push((
                info.list_id,
                CachedPostingEntry {
                    list: Arc::new(list),
                },
            ));
        }

        self.lists.insert_missing_batch(entries);
        Ok(())
    }

    pub(super) fn get_or_load_hot_entry(
        &self,
        snap: &Snapshot,
        slab: &dyn SlabPort,
        table_id: TableId,
        vidx_id: u32,
        list_id: PostingListId,
    ) -> Result<CachedPostingEntry> {
        if let Some(cached) = self.lists.get(list_id) {
            return Ok(cached);
        }
        let loaded =
            store_io::load_posting_list_codes_only(snap, slab, table_id, vidx_id, list_id)?;
        let entry = CachedPostingEntry {
            list: Arc::new(loaded),
        };
        Ok(self.lists.get_or_insert(list_id, entry))
    }

    #[cfg(test)]
    pub(crate) fn cached_list_count(&self) -> usize {
        self.lists.len()
    }

    #[cfg(test)]
    pub(crate) fn cached_raw_vecs_bytes(&self) -> usize {
        self.lists.raw_vecs_bytes()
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        engine::{
            codec::SpfreshMapEntry,
            vector_search::{
                list_cache::{BoundedListMap, LIST_CACHE_SHARDS},
                record_maps::DENSE_RECORD_TO_DOC_LIMIT,
            },
            vector_tiering::ColdListExtent,
        },
        test_support::{temp_store, tkey},
    };
    use contracts::slab::ExtentPtr;
    use model::CachePadded;
    use parking_lot::RwLock;
    use std::{collections::BTreeMap, time::Duration};
    use vector::{DistanceMetric, QuantizerKind, spfresh::SpfreshConfig};

    fn test_cfg() -> SpfreshConfig {
        SpfreshConfig::new(4, DistanceMetric::Cosine, QuantizerKind::RaBitQ4)
    }
    fn mk_entry(cfg: &SpfreshConfig, lid: PostingListId) -> CachedPostingEntry {
        CachedPostingEntry {
            list: Arc::new(PostingList::new(cfg, lid, 1, vec![0.0; cfg.dim])),
        }
    }
    fn mk_idx(max: usize, cold: &[PostingListId]) -> Result<CachedSpfreshIndex> {
        let cold_manifest = (!cold.is_empty()).then(|| {
            let lists = cold
                .iter()
                .map(|&l| {
                    (
                        l,
                        ColdListExtent {
                            posting_ptr: ExtentPtr::zero(1),
                            raw_chunk_vecs: 8,
                            raw_ptrs: Vec::new(),
                        },
                    )
                })
                .collect::<BTreeMap<_, _>>();
            Arc::new(ColdVectorManifest {
                manifest_epoch: 1,
                lists,
            })
        });
        Ok(CachedSpfreshIndex {
            gen_state: Arc::default(),
            cached_gen: 1,
            store_generation: 0,
            roots: PostingRoots::default(),
            directory: Arc::new(CentroidDirectory::new(test_cfg())?),
            cold_manifest,
            lists: ShardedBoundedListMap::with_capacity(max, 0),
            pk_index: HashMap::new(),
            record_to_doc: RecordToDocMap::from_pairs(&[]),
            record_to_key: RecordToKeyMap::from_pairs(vec![]),
            microbatch: Arc::default(),
            vector_perf: Arc::default(),
        })
    }

    #[test]
    fn record_to_doc_prefetch_clock_sharding_and_doc_map_join() -> Result<()> {
        let sparse_id = (DENSE_RECORD_TO_DOC_LIMIT as u64) + 77;
        let rmap = RecordToDocMap::from_pairs(&[(0, 10), (5, 42), (sparse_id, 999)]);
        for (k, v) in [
            (0, Some(10)),
            (1, None),
            (5, Some(42)),
            (sparse_id, Some(999)),
            (sparse_id + 1, None),
        ] {
            assert_eq!(rmap.get(k), v);
        }

        let (cfg, cached) = (test_cfg(), mk_idx(8, &[4])?);
        cached
            .lists
            .shard(2)
            .write()
            .insert_missing(2, mk_entry(&cfg, 2));
        assert_eq!(
            cached.collect_missing_hot_lists(&[5, 2, 5, 3, 4, 3, 1, 5]),
            vec![5, 3, 1]
        );

        let (_dir, store) = temp_store("spfresh-cache.img", 32 << 20)?;
        let (tid, vidx) = (TableId(31), 7);
        let dir_bytes = CentroidDirectory::new(cfg.clone())?.encode()?;
        store.transaction_wait(Duration::from_secs(5), |tx| {
            for lid in 0..4u32 {
                let bytes = PostingList::new(&cfg, lid, 1, vec![1.0, 0.0, 0.0, 0.0]).encode()?;
                tx.put(&keys::vec_list_extent_key(tid, vidx, lid)?, &bytes)?;
            }
            tx.put(&keys::spfresh_dir_key(tid, vidx)?, &dir_bytes)?;
            tx.put(
                &keys::spfresh_dir_format_key(tid, vidx)?,
                &vector::spfresh::codec::DIRECTORY_FORMAT_STAMP,
            )?;
            tx.put(&keys::doc_seq_key(tid)?, &1000u32.to_be_bytes())
        })?;
        let snap = store.snapshot()?;
        let slab = crate::engine::cold_runtime::test_slab_port_for_store(&store);
        cached.prefetch_hot_entries(&snap, slab.as_ref(), tid, vidx, &[1, 1, 3, 1, 2, 4])?;
        assert!(
            cached.cached_list_count() == 3
                && cached.lists.get(1).is_some()
                && cached.lists.get(4).is_none()
        );

        // Bounded CLOCK eviction pins hot lists under read lock + 16-shard alignment & clear.
        let bounded = mk_idx(3, &[])?;
        {
            let mut m = bounded.lists.shard(10).write();
            for id in [10, 20, 30] {
                m.insert_missing(id, mk_entry(&cfg, id));
            }
        }
        assert!(bounded.lists.get(10).is_some());
        {
            let mut m = bounded.lists.shard(40).write();
            m.insert_missing(40, mk_entry(&cfg, 40));
            assert!(m.contains_key(&10) && !m.contains_key(&20));
            m.insert_missing(50, mk_entry(&cfg, 50));
            assert!(m.contains_key(&10) && !m.contains_key(&30));
        }
        assert_eq!(
            std::mem::align_of::<CachePadded<RwLock<BoundedListMap>>>(),
            model::CACHE_LINE_ALIGN
        );
        let sh = mk_idx(MAX_CACHED_LISTS, &[])?;
        sh.lists.insert_missing_batch(
            (0..(MAX_CACHED_LISTS + 64) as u32)
                .map(|l| (l, mk_entry(&cfg, l)))
                .collect(),
        );
        assert!(
            sh.cached_list_count() == MAX_CACHED_LISTS
                && sh
                    .lists
                    .shards
                    .iter()
                    .all(|s| s.read().len() == MAX_CACHED_LISTS / LIST_CACHE_SHARDS)
        );
        sh.lists.clear();
        assert_eq!(sh.cached_list_count(), 0);

        // Multi-page sequential doc_map join.
        for start in (0..160u32).step_by(40) {
            store.transaction_wait(Duration::from_secs(5), |tx| {
                for i in start..(start + 40).min(160) {
                    let comp = tkey(&format!("pk-{i:04}"), None).encode_composite_key()?;
                    if i % 11 != 0 {
                        tx.put(&keys::doc_map_key(tid, &comp)?, &(i + 1).to_be_bytes())?;
                    }
                    if i % 7 != 0 {
                        tx.put(
                            &keys::spfresh_map_key(tid, vidx, &comp)?,
                            &SpfreshMapEntry {
                                record_id: u64::from(i),
                                list_id: i % 4,
                                version: 1,
                                pk_hash: u64::from(i),
                            }
                            .encode(),
                        )?;
                    }
                }
                Ok(())
            })?;
        }
        let snap2 = store.snapshot()?;
        let opened = CachedSpfreshIndex::open(
            &snap2,
            slab.as_ref(),
            tid,
            vidx,
            Arc::default(),
            (1, snap2.generation()),
            Arc::default(),
        )?
        .unwrap();
        for i in 0..160u32 {
            let (hd, hv, rid) = (i % 11 != 0, i % 7 != 0, u64::from(i));
            assert_eq!(
                opened.record_to_key.get(rid),
                hv.then(|| tkey(&format!("pk-{i:04}"), None)).as_ref()
            );
            assert_eq!(opened.record_to_doc.get(rid), (hv && hd).then_some(i + 1));
        }
        Ok(())
    }
}
