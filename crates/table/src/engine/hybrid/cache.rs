//! Snapshot-version-checked in-memory caches for Payload, Sparse, and Multi-Vector indexes.

use crate::{
    engine::{
        CowMap, TableEngine,
        codec::decode_raw_or_slab,
        hybrid::codec::{
            ColdSparseManifest, SparseDocRecord, SparseIndexMeta, decode_mv_doc_tokens,
            decode_payload_doc, decode_sparse_bucket, to_bm25_params, to_mv_compression,
        },
        sparse::tiering::load_cold_sparse_manifest_snap,
        store_io::scan_snapshot_prefix,
    },
    keys,
};
use contracts::table::{
    MultiVectorIndexSpec, SparseIndexSpec, SparseMetric, TableId, TableKey, TableSchema,
};
use model::Error;
use model::{CachePadded, ClockCache, Result};
use parking_lot::{RwLock, RwLockReadGuard};
use std::{
    collections::{BTreeMap, HashMap},
    sync::Arc,
};
use vector::{
    Bm25Params, MultiVectorIndex, PayloadIndex, PayloadValue,
    sparse::{PostingList, wand::DocLenTable},
};
use volume::Snapshot;

/// Maximum number of decoded hot sparse buckets retained per [`CachedSparseIndex`].
/// Bounds resident posting-list memory on large BM25 corpora via CLOCK (Second-Chance) eviction.
pub(crate) const MAX_HOT_SPARSE_BUCKETS: usize = 16;
const HOT_SPARSE_SHARDS: usize = 16;

pub(crate) struct PayloadIndexState {
    pub version: u64,
    pub index: PayloadIndex,
    pub doc_to_key: HashMap<u32, TableKey>,
    pub key_to_doc: HashMap<Vec<u8>, u32>,
}

pub(crate) struct CachedPayloadIndex {
    pub state: RwLock<PayloadIndexState>,
}

pub(crate) type HotSparseBucket = Arc<BTreeMap<u32, Arc<PostingList>>>;

#[inline]
fn hot_sparse_shard_index(bucket_id: u32, mask: usize) -> usize {
    let mixed = bucket_id ^ (bucket_id >> 8) ^ (bucket_id >> 16);
    (mixed as usize) & mask
}

pub(crate) struct HotSparseBuckets {
    max_buckets: usize,
    shard_mask: usize,
    shards: [CachePadded<RwLock<ClockCache<u32, HotSparseBucket>>>; HOT_SPARSE_SHARDS],
}

impl HotSparseBuckets {
    pub(crate) fn new() -> Self {
        Self::with_capacity(MAX_HOT_SPARSE_BUCKETS)
    }

    pub(crate) fn with_capacity(max_buckets: usize) -> Self {
        let use_multi = max_buckets >= HOT_SPARSE_SHARDS;
        let shard_mask = if use_multi { HOT_SPARSE_SHARDS - 1 } else { 0 };
        let shards = if max_buckets == 0 {
            std::array::from_fn(|_| CachePadded::new(RwLock::new(ClockCache::new(1))))
        } else if use_multi {
            let base = max_buckets / HOT_SPARSE_SHARDS;
            let rem = max_buckets % HOT_SPARSE_SHARDS;
            std::array::from_fn(|idx| {
                CachePadded::new(RwLock::new(ClockCache::new(base + usize::from(idx < rem))))
            })
        } else {
            std::array::from_fn(|idx| {
                let cap = if idx == 0 { max_buckets } else { 1 };
                CachePadded::new(RwLock::new(ClockCache::new(cap)))
            })
        };
        Self {
            max_buckets,
            shard_mask,
            shards,
        }
    }

    #[inline]
    fn shard(&self, bucket_id: u32) -> &RwLock<ClockCache<u32, HotSparseBucket>> {
        &self.shards[hot_sparse_shard_index(bucket_id, self.shard_mask)]
    }

    pub(crate) fn get(&self, bucket_id: u32) -> Option<HotSparseBucket> {
        if self.max_buckets == 0 {
            return None;
        }
        self.shard(bucket_id).read().get(&bucket_id).cloned()
    }

    pub(crate) fn insert_if_absent(
        &self,
        bucket_id: u32,
        bucket: HotSparseBucket,
    ) -> HotSparseBucket {
        if self.max_buckets == 0 {
            return bucket;
        }
        let mut cache = self.shard(bucket_id).write();
        if let Some(existing) = cache.get(&bucket_id) {
            return Arc::clone(existing);
        }
        cache.insert(bucket_id, Arc::clone(&bucket));
        bucket
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        if self.max_buckets == 0 {
            return 0;
        }
        (0..=self.shard_mask)
            .map(|idx| self.shards[idx].read().len())
            .sum()
    }

    #[cfg(test)]
    pub(crate) fn contains_bucket(&self, bucket_id: u32) -> bool {
        if self.max_buckets == 0 {
            return false;
        }
        self.shard(bucket_id).read().get(&bucket_id).is_some()
    }
}

#[cfg(test)]
thread_local! {
    pub(crate) static SPARSE_LENGTH_SCANS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

pub(crate) struct CachedSparseIndex {
    pub version: u64,
    pub metric: SparseMetric,
    pub params: Bm25Params,
    pub total_doc_len: u64,
    pub doc_count: u64,
    pub doc_lens: DocLenTable,
    pub cold_manifest: Option<Arc<ColdSparseManifest>>,
    hot_buckets: HotSparseBuckets,
}

impl CachedSparseIndex {
    pub fn avg_doc_len(&self) -> f32 {
        if self.doc_count == 0 {
            return 1.0;
        }
        (self.total_doc_len as f64 / self.doc_count as f64).max(1.0) as f32
    }

    pub fn get_or_load_posting_list(
        &self,
        engine: &TableEngine,
        snap: &Snapshot,
        table_id: TableId,
        sidx_id: u32,
        term_id: u32,
    ) -> Result<Option<Arc<PostingList>>> {
        let bucket_id = keys::sparse_bucket_id(term_id);
        if let Some(bucket) = self.hot_buckets.get(bucket_id) {
            return Ok(bucket.get(&term_id).cloned());
        }

        let ext_key = keys::sparse_extent_key(table_id, sidx_id, bucket_id)?;
        if let Some(decoded) = snap.get_with(&ext_key, |raw| {
            let bytes = decode_raw_or_slab(engine.slab_port().as_ref(), raw)?;
            decode_sparse_bucket(&bytes)
        })? {
            let wrapped: BTreeMap<u32, Arc<PostingList>> = decoded
                .into_iter()
                .map(|(tid, list)| (tid, Arc::new(list)))
                .collect();
            let entry = self
                .hot_buckets
                .insert_if_absent(bucket_id, Arc::new(wrapped));
            return Ok(entry.get(&term_id).cloned());
        }

        if let Some(cm) = &self.cold_manifest
            && cm.buckets.contains_key(&bucket_id)
        {
            let cached_bucket = engine.load_cold_sparse_bucket(table_id, sidx_id, cm, bucket_id)?;
            return Ok(cached_bucket.get(&term_id).cloned());
        }

        Ok(None)
    }
}

pub(crate) struct MultiVectorIndexState {
    pub version: u64,
    pub index: MultiVectorIndex,
}

pub(crate) struct CachedMultiVectorIndex {
    pub state: RwLock<MultiVectorIndexState>,
}

impl CachedMultiVectorIndex {
    pub(crate) fn read_at(
        &self,
        version: u64,
    ) -> Option<RwLockReadGuard<'_, MultiVectorIndexState>> {
        let guard = self.state.read();
        (guard.version == version).then_some(guard)
    }
}

pub(crate) type PayloadIndexCache = Arc<CowMap<TableId, Arc<CachedPayloadIndex>>>;
pub(crate) type SparseIndexCache = Arc<CowMap<(TableId, u32), Arc<CachedSparseIndex>>>;
pub(crate) type MultiVectorIndexCache = Arc<CowMap<(TableId, u32), Arc<CachedMultiVectorIndex>>>;

impl TableEngine {
    #[cfg(test)]
    pub(crate) fn hybrid_rebuild_counts(&self) -> (usize, usize) {
        self.vector_registry.hybrid_rebuild_counts()
    }

    pub(crate) fn with_payload_index<R>(
        &self,
        snap: &Snapshot,
        schema: &TableSchema,
        read: impl FnOnce(&PayloadIndex) -> Result<R>,
    ) -> Result<(Arc<CachedPayloadIndex>, R)> {
        let ver_key = keys::payload_ver_key(schema.id)?;
        let disk_ver = snap
            .get_with(&ver_key, |raw| {
                if raw.len() == 8 {
                    model::binary::read_u64_be(raw)
                } else {
                    Err(Error::corruption("invalid payload_ver length"))
                }
            })?
            .unwrap_or(0);
        if let Some(cached) = self
            .vector_registry
            .payload_indexes()
            .load()
            .get(&schema.id)
        {
            let guard = cached.state.read();
            if guard.version == disk_ver {
                return Ok((Arc::clone(cached), read(&guard.index)?));
            }
        }

        let mut index = PayloadIndex::new();
        for spec in &schema.payload_indexes {
            index.define_field(&spec.attribute, spec.field_type)?;
        }

        let mut doc_to_key = HashMap::new();
        let mut key_to_doc = HashMap::new();
        let dkey_prefix = keys::doc_key_prefix(schema.id)?;
        scan_snapshot_prefix(snap, &dkey_prefix, None, true, |k, v| {
            let doc_id = keys::decode_doc_key_id(schema.id, k)?;
            let table_key = keys::decode_composite_table_key(v)?;
            doc_to_key.insert(doc_id, table_key);
            key_to_doc.insert(v.to_vec(), doc_id);
            Ok(true)
        })?;

        let pdoc_prefix = keys::payload_doc_prefix(schema.id)?;
        scan_snapshot_prefix(snap, &pdoc_prefix, None, true, |k, v| {
            let doc_id = keys::decode_payload_doc_id(schema.id, k)?;
            let attrs = decode_payload_doc(v)?;
            let refs: Vec<(&str, PayloadValue)> = attrs
                .iter()
                .map(|(name, val)| (name.as_str(), val.clone()))
                .collect();
            index.upsert_doc(doc_id, &refs)?;
            Ok(true)
        })?;

        let result = read(&index)?;
        #[cfg(test)]
        self.vector_registry.record_payload_rebuild();
        let opened = Arc::new(CachedPayloadIndex {
            state: RwLock::new(PayloadIndexState {
                version: disk_ver,
                index,
                doc_to_key,
                key_to_doc,
            }),
        });
        self.vector_registry.payload_indexes().insert_unless(
            schema.id,
            Arc::clone(&opened),
            |existing| existing.state.read().version >= disk_ver,
        );
        Ok((opened, result))
    }

    pub(crate) fn get_or_open_sparse_index(
        &self,
        snap: &Snapshot,
        table_id: TableId,
        spec: &SparseIndexSpec,
    ) -> Result<Arc<CachedSparseIndex>> {
        let sidx_id = keys::deterministic_index_id(&spec.name);
        let meta_key = keys::sparse_meta_key(table_id, sidx_id)?;
        let meta = snap
            .get_with(&meta_key, SparseIndexMeta::decode)?
            .unwrap_or_default();
        if let Some(cached) = self
            .vector_registry
            .sparse_indexes()
            .load()
            .get(&(table_id, sidx_id))
            && cached.version == meta.version
        {
            return Ok(Arc::clone(cached));
        }

        let params = to_bm25_params(spec.metric)?;
        let cold_manifest =
            load_cold_sparse_manifest_snap(snap, self.slab_port().as_ref(), table_id, sidx_id)?
                .map(Arc::new);
        let mut doc_lens = DocLenTable::new();
        // Dot scoring only consumes posting weights. Keep document reads exclusive to BM25.
        if matches!(spec.metric, SparseMetric::Bm25 { .. }) {
            #[cfg(test)]
            SPARSE_LENGTH_SCANS.set(SPARSE_LENGTH_SCANS.get() + 1);
            let sdoc_prefix = keys::sparse_doc_prefix(table_id, sidx_id)?;
            scan_snapshot_prefix(snap, &sdoc_prefix, None, true, |k, v| {
                let doc_id = keys::decode_sparse_doc_id(table_id, sidx_id, k)?;
                let rec = SparseDocRecord::decode(v)?;
                doc_lens.insert(u64::from(doc_id), rec.doc_len.max(1));
                Ok(true)
            })?;
        }

        let opened = Arc::new(CachedSparseIndex {
            version: meta.version,
            metric: spec.metric,
            params,
            total_doc_len: meta.total_doc_len,
            doc_count: meta.doc_count,
            doc_lens,
            cold_manifest,
            hot_buckets: HotSparseBuckets::new(),
        });
        Ok(self.vector_registry.sparse_indexes().insert_unless(
            (table_id, sidx_id),
            opened,
            |existing| existing.version == meta.version,
        ))
    }

    pub(crate) fn with_multivec_index<R>(
        &self,
        snap: &Snapshot,
        table_id: TableId,
        spec: &MultiVectorIndexSpec,
        read: impl FnOnce(&MultiVectorIndex) -> Result<R>,
    ) -> Result<R> {
        let mv_id = keys::deterministic_index_id(&spec.name);
        let ver_key = keys::mv_ver_key(table_id, mv_id)?;
        let disk_ver = snap
            .get_with(&ver_key, |raw| {
                if raw.len() == 8 {
                    model::binary::read_u64_be(raw)
                } else {
                    Err(Error::corruption("invalid mv_ver length"))
                }
            })?
            .unwrap_or(0);
        if let Some(cached) = self
            .vector_registry
            .multivec_indexes()
            .load()
            .get(&(table_id, mv_id))
            && let Some(guard) = cached.read_at(disk_ver)
        {
            return read(&guard.index);
        }

        let compression = to_mv_compression(spec.compression);
        let mut index =
            MultiVectorIndex::with_metric(spec.dimensions as usize, compression, spec.metric)?;
        let slab = self.slab_port().as_ref();
        let prefix = keys::mv_extent_index_prefix(table_id, mv_id)?;
        scan_snapshot_prefix(snap, &prefix, None, true, |k, v| {
            let doc_id = keys::decode_mv_extent_doc_id(table_id, mv_id, k)?;
            let bytes = decode_raw_or_slab(slab, v)?;
            let tokens = decode_mv_doc_tokens(&bytes)?;
            let tok_refs: Vec<&[f32]> = tokens.tokens().collect();
            index.upsert_doc(u64::from(doc_id), &tok_refs)?;
            Ok(true)
        })?;

        let result = read(&index)?;
        #[cfg(test)]
        self.vector_registry.record_multivec_rebuild();
        let opened = Arc::new(CachedMultiVectorIndex {
            state: RwLock::new(MultiVectorIndexState {
                version: disk_ver,
                index,
            }),
        });
        self.vector_registry.multivec_indexes().insert_unless(
            (table_id, mv_id),
            opened,
            |existing| existing.state.read().version >= disk_ver,
        );
        Ok(result)
    }
}

pub(crate) fn resolve_doc_key_from_snap(
    snap: &Snapshot,
    table_id: TableId,
    doc_id: u32,
) -> Result<Option<TableKey>> {
    let k = keys::doc_key_by_id(table_id, doc_id)?;
    snap.get_with(&k, keys::decode_composite_table_key)
}

pub(crate) fn resolve_doc_id_from_snap(
    snap: &Snapshot,
    table_id: TableId,
    key: &TableKey,
) -> Result<Option<u32>> {
    let comp = key.encode_composite_key()?;
    let k = keys::doc_map_key(table_id, &comp)?;
    snap.get_with(&k, |raw| {
        if raw.len() != 4 {
            return Err(Error::corruption("invalid doc_map length"));
        }
        Ok(u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{engine::hybrid::codec::encode_sparse_bucket, test_support::temp_store};
    use contracts::{
        slab::SlabPort,
        table::{SparseMetric, SparseTokenizerMode},
    };
    use std::{
        sync::atomic::{AtomicUsize, Ordering},
        time::Duration,
    };
    use vector::sparse::PostingBlock;

    fn sample_pl(doc_id: u64, w: f32) -> PostingList {
        PostingList {
            blocks: vec![PostingBlock {
                max_doc_id: doc_id,
                block_max_score: w,
                built_avg_dl: 10.0,
                max_tf: w,
                min_doc_len: 10,
                doc_ids: vec![doc_id],
                weights: vec![w],
            }],
            doc_freq: 1,
        }
    }
    fn bucket(id: u32) -> HotSparseBucket {
        Arc::new(BTreeMap::from([(
            id,
            Arc::new(sample_pl(u64::from(id) + 1, 1.0)),
        )]))
    }
    fn mk_sparse(cold: Option<Arc<ColdSparseManifest>>) -> CachedSparseIndex {
        CachedSparseIndex {
            version: 1,
            metric: SparseMetric::Bm25 {
                k1_millis: 1200,
                b_millis: 750,
            },
            params: Bm25Params::default(),
            total_doc_len: 10,
            doc_count: 1,
            doc_lens: DocLenTable::from_iter([(7, 10)]),
            cold_manifest: cold,
            hot_buckets: HotSparseBuckets::new(),
        }
    }

    struct CountingSlab(Arc<dyn SlabPort>, AtomicUsize);
    impl SlabPort for CountingSlab {
        fn put(&self, raw: &[u8]) -> Result<contracts::slab::ExtentPtr> {
            self.0.put(raw)
        }
        fn put_batch(
            &self,
            chunks: &[(&[u8], model::cdc::Sketch)],
        ) -> Result<Vec<contracts::slab::ExtentPtr>> {
            self.0.put_batch(chunks)
        }
        fn put_stream(
            &self,
            input: &mut dyn std::io::Read,
        ) -> Result<Vec<contracts::slab::ExtentPtr>> {
            self.0.put_stream(input)
        }
        fn put_aligned(
            &self,
            raw: &[u8],
            frame_bytes: usize,
        ) -> Result<Vec<contracts::slab::ExtentPtr>> {
            self.0.put_aligned(raw, frame_bytes)
        }
        fn pin(&self, ptr: &contracts::slab::ExtentPtr) -> Result<contracts::slab::ExtentPtr> {
            self.0.pin(ptr)
        }
        fn get(&self, ptr: &contracts::slab::ExtentPtr) -> Result<bytes::Bytes> {
            self.1.fetch_add(1, Ordering::Relaxed);
            self.0.get(ptr)
        }
        fn get_batch(&self, ptrs: &[contracts::slab::ExtentPtr]) -> Result<Vec<bytes::Bytes>> {
            self.1.fetch_add(ptrs.len(), Ordering::Relaxed);
            self.0.get_batch(ptrs)
        }
        fn release(&self, ptr: &contracts::slab::ExtentPtr) -> Result<()> {
            self.0.release(ptr)
        }
        fn compact(&self) -> Result<contracts::slab::CompactReport> {
            self.0.compact()
        }
    }

    #[test]
    fn sparse_hot_clock_sharding_and_cold_cache_hit() -> Result<()> {
        // 1. Hot CLOCK eviction + 16-shard alignment + concurrent fill.
        let (b0, b1, b2) = (bucket(0), bucket(1), bucket(2));
        let dis = HotSparseBuckets::with_capacity(0);
        assert!(Arc::ptr_eq(&dis.insert_if_absent(0, b0.clone()), &b0) && dis.len() == 0);
        let clk = HotSparseBuckets::with_capacity(2);
        clk.insert_if_absent(0, b0.clone());
        clk.insert_if_absent(1, b1.clone());
        assert!(Arc::ptr_eq(&clk.get(0).unwrap(), &b0));
        clk.insert_if_absent(2, b2);
        assert!(
            clk.len() == 2
                && clk.contains_bucket(0)
                && !clk.contains_bucket(1)
                && clk.contains_bucket(2)
                && Arc::ptr_eq(&clk.insert_if_absent(0, bucket(9)), &b0)
        );
        assert_eq!(
            std::mem::align_of::<CachePadded<RwLock<ClockCache<u32, HotSparseBucket>>>>(),
            model::CACHE_LINE_ALIGN
        );
        let sh = HotSparseBuckets::with_capacity(64);
        assert_eq!(sh.shard_mask, HOT_SPARSE_SHARDS - 1);
        std::thread::scope(|s| {
            for t in 0..4u32 {
                let c = &sh;
                s.spawn(move || {
                    for i in 0..32u32 {
                        let id = t * 32 + i;
                        assert!(c.insert_if_absent(id, bucket(id)).contains_key(&id));
                    }
                });
            }
        });
        assert_eq!(sh.len(), 64);

        // 2. Open sparse index + hot load + cold tier range read & zero-copy Arc hit.
        let (_dir, store) = temp_store("hybrid-sparse.img", 32 << 20)?;
        let (tid, sidx_id, term_id) =
            (TableId(19), keys::deterministic_index_id("bm25_body"), 5u32);
        let spec = SparseIndexSpec {
            name: "bm25_body".into(),
            attribute: "body".into(),
            metric: SparseMetric::Bm25 {
                k1_millis: 1200,
                b_millis: 750,
            },
            tokenizer: SparseTokenizerMode::UnicodeWordCjk2Gram,
        };
        let bid = keys::sparse_bucket_id(term_id);
        let pkey = keys::sparse_extent_key(tid, sidx_id, bid)?;
        let enc = encode_sparse_bucket(&BTreeMap::from([(term_id, sample_pl(7, 1.5))]))?;
        store.transaction_wait(Duration::from_secs(5), |tx| {
            tx.put(
                &keys::sparse_meta_key(tid, sidx_id)?,
                &SparseIndexMeta {
                    version: 3,
                    total_doc_len: 42,
                    doc_count: 3,
                }
                .encode(),
            )?;
            for (d, l) in [(0u32, 12u32), (1, 18), (2, 12)] {
                tx.put(
                    &keys::sparse_doc_key(tid, sidx_id, d)?,
                    &SparseDocRecord {
                        doc_len: l,
                        term_ids: vec![1],
                    }
                    .encode()?,
                )?;
            }
            tx.put(&pkey, &enc)
        })?;
        let engine = TableEngine::new_for_test(store.clone());
        let snap = store.snapshot()?;
        let opened = engine.get_or_open_sparse_index(&snap, tid, &spec)?;
        assert_eq!(
            (opened.doc_count, opened.doc_lens.dense_slice()),
            (3, &[12, 18, 12][..])
        );
        let ch = mk_sparse(None);
        assert!(
            ch.get_or_load_posting_list(&engine, &snap, tid, sidx_id, term_id + 1)?
                .is_none()
        );
        let h1 = ch
            .get_or_load_posting_list(&engine, &snap, tid, sidx_id, term_id)?
            .unwrap();
        let h2 = ch
            .get_or_load_posting_list(&engine, &snap, tid, sidx_id, term_id)?
            .unwrap();
        assert!(Arc::ptr_eq(&h1, &h2) && h1.doc_freq == 1);

        let local_slab = crate::engine::cold_runtime::test_slab_port_for_store(&store);
        let ptr = local_slab.put(&enc)?;
        let cm = Arc::new(ColdSparseManifest {
            manifest_epoch: 1,
            buckets: BTreeMap::from([(bid, vec![ptr])]),
        });
        let tier = Arc::new(CountingSlab(
            local_slab,
            std::sync::atomic::AtomicUsize::new(0),
        ));
        let ceng = TableEngine::new(
            store,
            tier.clone(),
            contracts::branch::BranchFrameFormatSource::new_gjbr02(),
        );
        let cc = mk_sparse(Some(cm));
        let c1 = cc
            .get_or_load_posting_list(&ceng, &snap, TableId(20), sidx_id, term_id)?
            .unwrap();
        assert_eq!(tier.1.load(Ordering::Relaxed), 1);
        let c2 = cc
            .get_or_load_posting_list(&ceng, &snap, TableId(20), sidx_id, term_id)?
            .unwrap();
        let perf = ceng.vector_perf_metrics();
        assert_eq!(tier.1.load(Ordering::Relaxed), 1);
        assert!(Arc::ptr_eq(&c1, &c2));
        assert_eq!(perf.cold_cache_misses_total, 1);
        assert_eq!(perf.cold_cache_hits_total, 1);
        Ok(())
    }
}
