//! Atomic in-transaction projection of Sparse, Payload, and Multi-Vector indexes.

use crate::{
    engine::{
        codec::{
            decode_raw_or_slab_tx, encode_raw_or_slab_owned_tx, release_slab_blob_tx,
            stored_raw_or_slab_bytes,
        },
        hybrid::{
            codec::{
                ColdSparseManifest, SparseDocRecord, SparseIndexMeta, decode_sparse_bucket,
                encode_mv_doc_tokens, encode_payload_doc, encode_sparse_bucket,
                extract_payload_attrs, to_bm25_params,
            },
            delta::{MultiVecDelta, MultiVecDeltaOp, PayloadDelta, PayloadDeltaOp},
        },
        sparse::tiering::{load_cold_sparse_bucket_direct, remove_cold_bucket_tx},
        write_tx::TableWriteTx,
    },
    keys,
};
use contracts::table::{
    AttributeValue, Item, SparseIndexSpec, SparseTokenizerMode, TableId, TableKey, TableSchema,
};
use model::{Error, Result};
use std::collections::{BTreeMap, BTreeSet};
use vector::sparse::{PostingList, coalesce_sparse_terms};

/// Atomically updates `doc_map`, `SparseIndex`, `PayloadIndex`, and `MultiVectorIndex`
/// within the same `TableWriteTx` as the primary row mutation.
pub fn project_hybrid_indexes_tx(
    tx: &mut TableWriteTx,
    schema: &TableSchema,
    key: &TableKey,
    new_item: Option<&Item>,
) -> Result<()> {
    if schema.sparse_indexes.is_empty()
        && schema.payload_indexes.is_empty()
        && schema.multi_vector_indexes.is_empty()
    {
        return Ok(());
    }

    let comp_key = key.encode_composite_key()?;
    let map_key = keys::doc_map_key(schema.id, &comp_key)?;
    let existing_doc_id = load_doc_id_tx(tx, &map_key)?;

    let doc_id = match (existing_doc_id, new_item) {
        (None, None) => return Ok(()),
        (Some(id), _) => id,
        (None, Some(_)) => {
            let seq_key = keys::doc_seq_key(schema.id)?;
            let next_id = match tx.get(&seq_key)? {
                Some(raw) => {
                    if raw.len() != 4 {
                        return Err(Error::corruption("invalid doc_seq length"));
                    }
                    u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]])
                }
                None => 1,
            };
            let after = next_id
                .checked_add(1)
                .ok_or_else(|| Error::ResourceExhausted("table doc_id u32 overflow".into()))?;
            tx.put(&seq_key, &after.to_be_bytes())?;
            tx.put(&map_key, &next_id.to_be_bytes())?;
            tx.put(&keys::doc_key_by_id(schema.id, next_id)?, &comp_key)?;
            next_id
        }
    };

    for spec in &schema.sparse_indexes {
        project_sparse_index(tx, schema.id, spec, doc_id, new_item, None)?;
    }
    if !schema.payload_indexes.is_empty() {
        project_payload_index(tx, schema, doc_id, key, &comp_key, new_item)?;
    }
    for mv_spec in &schema.multi_vector_indexes {
        project_multivec_index(tx, schema.id, mv_spec, doc_id, new_item)?;
    }

    if new_item.is_none() {
        tx.delete(&map_key)?;
        tx.delete(&keys::doc_key_by_id(schema.id, doc_id)?)?;
    }
    Ok(())
}

pub(crate) fn has_sparse_cleanup_tx(
    tx: &TableWriteTx,
    schema: &TableSchema,
    key: &TableKey,
) -> Result<bool> {
    if schema.sparse_indexes.is_empty() {
        return Ok(false);
    }
    let map_key = keys::doc_map_key(schema.id, &key.encode_composite_key()?)?;
    let Some(doc_id) = load_doc_id_tx(tx, &map_key)? else {
        return Ok(false);
    };
    for spec in &schema.sparse_indexes {
        let doc_key =
            keys::sparse_doc_key(schema.id, keys::deterministic_index_id(&spec.name), doc_id)?;
        if tx.with_value(&doc_key, |_| Ok(()))?.is_some() {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Removes a bounded set of postings from one index of a still-expired row. The
/// sparse document retains exactly the remaining term IDs for the next pass.
/// A regular row write can reproject the complete replacement from this state.
pub(crate) fn prune_expired_sparse_postings_tx(
    tx: &mut TableWriteTx,
    schema: &TableSchema,
    key: &TableKey,
    bucket_limit: usize,
) -> Result<bool> {
    let map_key = keys::doc_map_key(schema.id, &key.encode_composite_key()?)?;
    let Some(doc_id) = load_doc_id_tx(tx, &map_key)? else {
        return Ok(false);
    };
    for spec in &schema.sparse_indexes {
        if project_sparse_index(tx, schema.id, spec, doc_id, None, Some(bucket_limit))? {
            return Ok(true);
        }
    }
    Ok(false)
}

fn load_doc_id_tx(tx: &TableWriteTx, key: &[u8]) -> Result<Option<u32>> {
    tx.with_value(key, |raw| {
        let bytes = raw
            .try_into()
            .map_err(|_| Error::corruption("invalid doc_map length"))?;
        Ok(u32::from_be_bytes(bytes))
    })
}

pub(in crate::engine) type ExtractedSparseTerms = (u32, Vec<(u32, f32)>);

pub(in crate::engine) fn extract_sparse_terms(
    spec: &SparseIndexSpec,
    item: Option<&Item>,
) -> Result<Option<ExtractedSparseTerms>> {
    let Some(val) = item.and_then(|doc| doc.get(&spec.attribute)) else {
        return Ok(None);
    };
    match (spec.tokenizer, val) {
        (SparseTokenizerMode::UnicodeWordCjk2Gram, AttributeValue::S(text)) => {
            let (tf_pairs, total_tokens) = vector::tokenize_for_bm25(text);
            let terms = tf_pairs
                .into_iter()
                .map(|(tid, tf)| (tid, tf as f32))
                .collect();
            Ok(Some((total_tokens.max(1), terms)))
        }
        (SparseTokenizerMode::PreTokenizedSparse, AttributeValue::SparseVector(sv)) => {
            let terms = coalesce_sparse_terms(sv.iter().copied())?;
            let term_len = model::binary::checked_u32_len(terms.len(), "sparse terms")?.max(1);
            Ok(Some((term_len, terms)))
        }
        _ => Err(Error::InvalidArgument(
            "sparse attribute type does not match SparseIndexSpec tokenizer mode".into(),
        )),
    }
}

type SparseBucketMap = BTreeMap<u32, (BTreeMap<u32, PostingList>, Option<Vec<u8>>, u64, bool)>;

fn project_sparse_index(
    tx: &mut TableWriteTx,
    table_id: TableId,
    spec: &SparseIndexSpec,
    doc_id: u32,
    new_item: Option<&Item>,
    removal_bucket_limit: Option<usize>,
) -> Result<bool> {
    let sidx_id = keys::deterministic_index_id(&spec.name);
    let new_sparse = extract_sparse_terms(spec, new_item)?;
    let sdoc_key = keys::sparse_doc_key(table_id, sidx_id, doc_id)?;
    let old_doc = tx
        .get(&sdoc_key)?
        .map(|raw| SparseDocRecord::decode(&raw))
        .transpose()?;

    if old_doc.is_none() && new_sparse.is_none() {
        return Ok(false);
    }

    let meta_key = keys::sparse_meta_key(table_id, sidx_id)?;
    let mut old_term_ids: BTreeSet<u32> = old_doc
        .as_ref()
        .map(|d| d.term_ids.iter().copied().collect())
        .unwrap_or_default();
    let remaining_doc = removal_bucket_limit.and_then(|limit| {
        old_doc
            .as_ref()
            .and_then(|doc| split_sparse_removal(doc, &mut old_term_ids, limit))
    });
    let removed_doc = old_doc.as_ref().filter(|_| remaining_doc.is_none());
    let meta = update_sparse_meta(tx, &meta_key, removed_doc, new_sparse.as_ref())?;
    let avg_dl = meta.avg_doc_len();
    let params = to_bm25_params(spec.metric)?;
    let new_dl = new_sparse.as_ref().map_or(1, |(dl, _)| *dl);
    let new_terms_map: BTreeMap<u32, f32> = new_sparse
        .as_ref()
        .map(|(_, terms)| terms.iter().copied().collect())
        .unwrap_or_default();

    let mut buckets =
        load_touched_sparse_buckets(tx, table_id, sidx_id, &old_term_ids, &new_terms_map)?;
    update_sparse_postings(
        tx,
        &SparsePostingTarget {
            table_id,
            sidx_id,
            doc_id,
            new_dl,
            avg_dl,
            params,
        },
        &mut buckets,
        &old_term_ids,
        &new_terms_map,
    )?;
    flush_sparse_buckets(tx, table_id, sidx_id, buckets)?;
    let new_doc = remaining_doc.or_else(|| {
        new_sparse.map(|(doc_len, terms)| SparseDocRecord {
            doc_len,
            term_ids: terms.into_iter().map(|(term, _)| term).collect(),
        })
    });
    persist_sparse_doc_and_meta(tx, &sdoc_key, &meta_key, new_doc, &meta)?;
    Ok(true)
}

fn split_sparse_removal(
    doc: &SparseDocRecord,
    old_term_ids: &mut BTreeSet<u32>,
    bucket_limit: usize,
) -> Option<SparseDocRecord> {
    let buckets: BTreeSet<_> = old_term_ids
        .iter()
        .copied()
        .map(keys::sparse_bucket_id)
        .collect();
    if buckets.len() <= bucket_limit {
        return None;
    }
    let first_retained_bucket = buckets.iter().nth(bucket_limit).copied()?;
    old_term_ids.retain(|&term| keys::sparse_bucket_id(term) < first_retained_bucket);
    Some(SparseDocRecord {
        doc_len: doc.doc_len,
        term_ids: doc
            .term_ids
            .iter()
            .copied()
            .filter(|&term| keys::sparse_bucket_id(term) >= first_retained_bucket)
            .collect(),
    })
}

struct SparsePostingTarget {
    table_id: TableId,
    sidx_id: u32,
    doc_id: u32,
    new_dl: u32,
    avg_dl: f32,
    params: vector::sparse::Bm25Params,
}

fn update_sparse_meta(
    tx: &TableWriteTx,
    meta_key: &[u8],
    old_doc: Option<&SparseDocRecord>,
    new_sparse: Option<&ExtractedSparseTerms>,
) -> Result<SparseIndexMeta> {
    let mut meta = match tx.get(meta_key)? {
        Some(raw) => SparseIndexMeta::decode(&raw)?,
        None => SparseIndexMeta::default(),
    };
    if let Some(old) = old_doc {
        meta.total_doc_len = meta.total_doc_len.saturating_sub(u64::from(old.doc_len));
        meta.doc_count = meta.doc_count.saturating_sub(1);
    }
    if let Some((new_dl, _)) = new_sparse {
        meta.total_doc_len = meta.total_doc_len.saturating_add(u64::from(*new_dl));
        meta.doc_count = meta.doc_count.saturating_add(1);
    }
    meta.version = meta.version.saturating_add(1);
    Ok(meta)
}

fn load_touched_sparse_buckets(
    tx: &TableWriteTx,
    table_id: TableId,
    sidx_id: u32,
    old_term_ids: &BTreeSet<u32>,
    new_terms_map: &BTreeMap<u32, f32>,
) -> Result<SparseBucketMap> {
    let mut touched_buckets = BTreeSet::new();
    for &tid in old_term_ids {
        touched_buckets.insert(keys::sparse_bucket_id(tid));
    }
    for &tid in new_terms_map.keys() {
        touched_buckets.insert(keys::sparse_bucket_id(tid));
    }

    let cold_manifest = load_cold_sparse_tx(tx, table_id, sidx_id)?;
    let mut buckets: SparseBucketMap = BTreeMap::new();
    for bucket_id in touched_buckets {
        let ext_key = keys::sparse_extent_key(table_id, sidx_id, bucket_id)?;
        if let Some(old_raw) = tx.get(&ext_key)? {
            let old_len = stored_raw_or_slab_bytes(&old_raw)? as u64;
            let bytes = decode_raw_or_slab_tx(tx, &old_raw)?;
            let decoded = decode_sparse_bucket(&bytes)?;
            buckets.insert(bucket_id, (decoded, Some(old_raw), old_len, false));
        } else if let Some(cm) = &cold_manifest
            && cm.buckets.contains_key(&bucket_id)
        {
            let (decoded, _) = load_cold_sparse_bucket_direct(tx.slab_port(), cm, bucket_id)?;
            buckets.insert(bucket_id, (decoded, None, 0, true));
        } else {
            buckets.insert(bucket_id, (BTreeMap::new(), None, 0, false));
        }
    }
    Ok(buckets)
}

fn update_sparse_postings(
    tx: &TableWriteTx,
    target: &SparsePostingTarget,
    buckets: &mut SparseBucketMap,
    old_term_ids: &BTreeSet<u32>,
    new_terms_map: &BTreeMap<u32, f32>,
) -> Result<()> {
    let doc_id_u64 = u64::from(target.doc_id);
    let mut lookup_dl = |id: u64| -> Result<u32> {
        let k = keys::sparse_doc_key(target.table_id, target.sidx_id, id as u32)?;
        match tx.get(&k)? {
            Some(raw) => Ok(SparseDocRecord::decode(&raw)?.doc_len.max(1)),
            None => Ok(1),
        }
    };

    for &tid in old_term_ids {
        if new_terms_map.contains_key(&tid) {
            continue;
        }
        let bucket_id = keys::sparse_bucket_id(tid);
        if let Some((bucket_map, _, _, _)) = buckets.get_mut(&bucket_id)
            && let Some(list) = bucket_map.get_mut(&tid)
        {
            list.remove(doc_id_u64, target.avg_dl, target.params, &mut lookup_dl)?;
            if list.blocks.is_empty() {
                bucket_map.remove(&tid);
            }
        }
    }

    for (&tid, &weight) in new_terms_map {
        let bucket_id = keys::sparse_bucket_id(tid);
        if let Some((bucket_map, _, _, _)) = buckets.get_mut(&bucket_id) {
            let list = bucket_map.entry(tid).or_default();
            list.upsert(
                doc_id_u64,
                weight,
                target.new_dl,
                target.avg_dl,
                target.params,
                &mut lookup_dl,
            )?;
        }
    }
    Ok(())
}

fn flush_sparse_buckets(
    tx: &mut TableWriteTx,
    table_id: TableId,
    sidx_id: u32,
    buckets: SparseBucketMap,
) -> Result<()> {
    for (bucket_id, (bucket_map, old_raw, old_ext_len, was_cold)) in buckets {
        let ext_key = keys::sparse_extent_key(table_id, sidx_id, bucket_id)?;
        if bucket_map.is_empty() {
            if old_raw.is_some() {
                release_slab_blob_tx(tx, old_raw.as_deref())?;
                tx.delete_owned(ext_key)?;
                tx.record_hybrid_extent_delta(0, old_ext_len);
            }
        } else {
            let encoded = encode_sparse_bucket(&bucket_map)?;
            let new_len = encoded.len() as u64;
            let stored = encode_raw_or_slab_owned_tx(tx, encoded, old_raw.as_deref())?;
            tx.put_owned(ext_key, stored)?;
            tx.record_hybrid_extent_delta(new_len, old_ext_len);
        }
        if was_cold {
            remove_cold_bucket_tx(tx, table_id, sidx_id, bucket_id)?;
        }
    }
    Ok(())
}

fn persist_sparse_doc_and_meta(
    tx: &mut TableWriteTx,
    sdoc_key: &[u8],
    meta_key: &[u8],
    new_doc: Option<SparseDocRecord>,
    meta: &SparseIndexMeta,
) -> Result<()> {
    match new_doc {
        Some(rec) => {
            tx.put(sdoc_key, &rec.encode()?)?;
        }
        None => {
            tx.delete(sdoc_key)?;
        }
    }
    tx.put(meta_key, &meta.encode())
}

fn load_cold_sparse_tx(
    tx: &TableWriteTx,
    table_id: TableId,
    sidx_id: u32,
) -> Result<Option<ColdSparseManifest>> {
    let key = ColdSparseManifest::meta_key(table_id, sidx_id)?;
    tx.with_value(&key, |raw| {
        let bytes = decode_raw_or_slab_tx(tx, raw)?;
        ColdSparseManifest::decode(&bytes)
    })
}

fn project_payload_index(
    tx: &mut TableWriteTx,
    schema: &TableSchema,
    doc_id: u32,
    key: &TableKey,
    comp_key: &[u8],
    new_item: Option<&Item>,
) -> Result<()> {
    let pdoc_key = keys::payload_doc_key(schema.id, doc_id)?;
    let old_raw = tx.get(&pdoc_key)?;
    let op = match new_item {
        Some(item) => {
            let attrs = extract_payload_attrs(item, schema)?;
            let encoded = encode_payload_doc(&attrs)?;
            if old_raw.as_deref() != Some(encoded.as_slice()) {
                tx.put(&pdoc_key, &encoded)?;
                Some(PayloadDeltaOp::Upsert {
                    key: key.clone(),
                    comp_key: comp_key.to_vec(),
                    attrs,
                })
            } else {
                None
            }
        }
        None => {
            if old_raw.is_some() {
                tx.delete(&pdoc_key)?;
                Some(PayloadDeltaOp::Remove {
                    comp_key: comp_key.to_vec(),
                })
            } else {
                None
            }
        }
    };
    if let Some(op) = op {
        let (prev_ver, new_ver) = bump_version_key_tx(tx, &keys::payload_ver_key(schema.id)?)?;
        tx.stage_payload_delta(PayloadDelta {
            table_id: schema.id,
            prev_ver,
            new_ver,
            doc_id,
            op,
        });
    }
    Ok(())
}

fn project_multivec_index(
    tx: &mut TableWriteTx,
    table_id: TableId,
    spec: &contracts::table::MultiVectorIndexSpec,
    doc_id: u32,
    new_item: Option<&Item>,
) -> Result<()> {
    let mv_id = keys::deterministic_index_id(&spec.name);
    let mv_key = keys::mv_extent_key(table_id, mv_id, doc_id)?;
    let old_raw = tx.get(&mv_key)?;
    let old_len = old_raw
        .as_deref()
        .map(stored_raw_or_slab_bytes)
        .transpose()?
        .unwrap_or(0) as u64;
    let new_tokens = match new_item.and_then(|item| item.get(&spec.attribute)) {
        Some(AttributeValue::MultiVector(tokens)) => {
            let encoded = encode_mv_doc_tokens(tokens, spec.dimensions as usize)?;
            let new_len = encoded.len() as u64;
            let stored = encode_raw_or_slab_owned_tx(tx, encoded, old_raw.as_deref())?;
            tx.put_owned(mv_key, stored)?;
            tx.record_hybrid_extent_delta(new_len, old_len);
            Some(tokens)
        }
        Some(_) => {
            return Err(Error::InvalidArgument(
                "multi-vector attribute must have type AttributeValue::MultiVector".into(),
            ));
        }
        None if old_raw.is_none() => return Ok(()),
        None => {
            release_slab_blob_tx(tx, old_raw.as_deref())?;
            tx.delete_owned(mv_key)?;
            tx.record_hybrid_extent_delta(0, old_len);
            None
        }
    };

    // Readers opening a cold index during this write must see a version mismatch
    // after commit, even when there is no incremental update to publish.
    let (prev_ver, new_ver) = bump_version_key_tx(tx, &keys::mv_ver_key(table_id, mv_id)?)?;
    if tx.can_stage_multivec(table_id, mv_id, prev_ver) {
        let op = match new_tokens {
            Some(tokens) => MultiVecDeltaOp::Upsert {
                tokens: tokens.clone(),
            },
            None => MultiVecDeltaOp::Remove,
        };
        tx.stage_multivec_delta(MultiVecDelta {
            table_id,
            mv_id,
            prev_ver,
            new_ver,
            doc_id,
            op,
        });
    }
    Ok(())
}

fn bump_version_key_tx(tx: &mut TableWriteTx, key: &[u8]) -> Result<(u64, u64)> {
    let cur = match tx.get(key)? {
        Some(raw) if raw.len() == 8 => model::binary::read_u64_be(&raw)?,
        Some(_) => {
            return Err(Error::corruption("invalid index version length"));
        }
        None => 0,
    };
    let next = cur.saturating_add(1);
    tx.put(key, &next.to_be_bytes())?;
    Ok((cur, next))
}
