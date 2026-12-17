//! Snapshot-version-checked in-memory caches for Payload, Sparse, and Multi-Vector indexes.

use crate::{
    engine::{
        CowMap, TableEngine,
        codec::decode_raw_or_slab,
        hot_cache::HotCache,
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
use model::{Error, Result};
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

pub(crate) struct CachedSparseIndex {
    pub version: u64,
    pub metric: SparseMetric,
    pub params: Bm25Params,
    pub total_doc_len: u64,
    pub doc_count: u64,
    pub doc_lens: DocLenTable,
    pub cold_manifest: Option<Arc<ColdSparseManifest>>,
    hot_buckets: HotCache<HotSparseBucket>,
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
            hot_buckets: HotCache::new(MAX_HOT_SPARSE_BUCKETS, MAX_HOT_SPARSE_BUCKETS),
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

