//! Durable KV + `SlabFabric` binary persistence for `crates/rdb` `pgvector` indexes.
//!
//! Layout inside each shard's `volume::Store` (`\x83rdb/v` prefix):
//! - `\x83rdb/v` + `db_id:u32be` + `index_oid:u32be` + `m` -> manifest (method, metric, dim,
//!   next_id, generation, and authoritative `SlabFabric` `ExtentPtr` for `CentroidDirectory`)
//! - `\x83rdb/v` + `db_id:u32be` + `index_oid:u32be` + `p` + `list_id:u32be` -> encoded `PostingList`
//! - `\x83rdb/v` + `db_id:u32be` + `index_oid:u32be` + `v` + `list_id:u32be` -> raw companion
//! - `\x83rdb/v` + `db_id:u32be` + `index_oid:u32be` + `k` + `rec_id:u64be` -> `(list_id, version, pk)`

use crate::catalog::IndexMethod;
use contracts::{
    rdb::{RdbError, RdbResult},
    slab::{
        ExtentPtr, SlabPort,
        publication::Journal,
        release_intent::{build_release_intent_entry, directory_release_items},
    },
    storage::{KvBatchOp as Op, KvDurabilityPort},
};
use model::Error;
use model::binary::{ByteCursor, checked_u32_len};
use std::collections::BTreeMap;
use vector::{
    DistanceMetric,
    spfresh::{CentroidDirectory, PostingList, PostingListId},
};
use volume::{KvOp, Snapshot, Store};

use super::VectorIndexKey;

use contracts::slab::release_intent::RDB_VECTOR_PREFIX as VEC_IDX_PREFIX;
const TAG_MANIFEST: u8 = b'm';
const TAG_POSTING: u8 = b'p';
const TAG_RECORD: u8 = b'k';
const MANIFEST_VERSION: u8 = 1;
const RECORD_VERSION: u8 = 1;
const MAX_EXTENT_PTR_BYTES: usize = 256;
const MAX_PK_BYTES: usize = 64 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct VectorIndexManifest {
    pub(super) method: IndexMethod,
    pub(super) metric: DistanceMetric,
    pub(super) dim: usize,
    pub(super) next_id: u64,
    pub(super) generation: u64,
    pub(super) acquisition: Option<[u8; 32]>,
    pub(super) dir_extent_ptr: Option<ExtentPtr>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct RecordMapping {
    pub(super) list_id: Option<PostingListId>,
    pub(super) version: u64,
    pub(super) pk: Vec<u8>,
}

pub(super) struct HydratedVectorIndex {
    pub(super) manifest: VectorIndexManifest,
    pub(super) directory: CentroidDirectory,
    pub(super) lists: BTreeMap<PostingListId, PostingList>,
    pub(super) id_to_pk: BTreeMap<u64, Vec<u8>>,
    pub(super) pk_to_meta: BTreeMap<Vec<u8>, (u64, Option<PostingListId>, u64)>,
}

pub(super) struct DurableBuildBatch<'a> {
    pub(super) key: VectorIndexKey,
    pub(super) manifest: &'a VectorIndexManifest,
    pub(super) directory: &'a CentroidDirectory,
    pub(super) lists: &'a BTreeMap<PostingListId, PostingList>,
    pub(super) records: &'a [(u64, RecordMapping)],
}

pub(super) struct DurableDeltaBatch<'a> {
    pub(super) key: VectorIndexKey,
    pub(super) manifest: &'a VectorIndexManifest,
    pub(super) directory: &'a CentroidDirectory,
    pub(super) updated_lists: &'a [PostingList],
    pub(super) deleted_list_ids: &'a [PostingListId],
    pub(super) put_records: &'a [(u64, RecordMapping)],
    pub(super) delete_record_ids: &'a [u64],
}

fn index_prefix(key: VectorIndexKey) -> Vec<u8> {
    let mut out = Vec::with_capacity(VEC_IDX_PREFIX.len() + 8);
    out.extend_from_slice(VEC_IDX_PREFIX);
    out.extend_from_slice(&key.0.to_be_bytes());
    out.extend_from_slice(&key.1.to_be_bytes());
    out
}

pub(super) fn manifest_key(key: VectorIndexKey) -> Vec<u8> {
    let mut out = index_prefix(key);
    out.push(TAG_MANIFEST);
    out
}

pub(super) fn posting_prefix(key: VectorIndexKey) -> Vec<u8> {
    let mut out = index_prefix(key);
    out.push(TAG_POSTING);
    out
}

pub(super) fn posting_key(key: VectorIndexKey, list_id: PostingListId) -> Vec<u8> {
    let mut out = posting_prefix(key);
    out.extend_from_slice(&list_id.to_be_bytes());
    out
}

fn raw_key(key: VectorIndexKey, list_id: PostingListId) -> Vec<u8> {
    let mut out = index_prefix(key);
    out.push(b'v');
    out.extend_from_slice(&list_id.to_be_bytes());
    out
}

fn stage_posting(
    ops: &mut Vec<(Vec<u8>, Option<Vec<u8>>)>,
    key: VectorIndexKey,
    list: &PostingList,
) -> RdbResult<()> {
    let codes = list.encode().map_err(RdbError::from_model_error)?;
    ops.push((posting_key(key, list.list_id), Some(codes)));
    ops.push((raw_key(key, list.list_id), Some(list.raw_vecs.clone())));
    Ok(())
}

pub(super) fn record_prefix(key: VectorIndexKey) -> Vec<u8> {
    let mut out = index_prefix(key);
    out.push(TAG_RECORD);
    out
}

pub(super) fn record_key(key: VectorIndexKey, rec_id: u64) -> Vec<u8> {
    let mut out = record_prefix(key);
    out.extend_from_slice(&rec_id.to_be_bytes());
    out
}

fn metric_to_u8(metric: DistanceMetric) -> u8 {
    match metric {
        DistanceMetric::L2 => 0,
        DistanceMetric::Cosine => 1,
        DistanceMetric::Dot => 2,
    }
}

fn metric_from_u8(tag: u8) -> model::Result<DistanceMetric> {
    match tag {
        0 => Ok(DistanceMetric::L2),
        1 => Ok(DistanceMetric::Cosine),
        2 => Ok(DistanceMetric::Dot),
        _ => Err(model::Error::corruption(
            "unknown vector distance metric tag",
        )),
    }
}

fn encode_manifest(m: &VectorIndexManifest) -> RdbResult<Vec<u8>> {
    let dim = checked_u32_len(m.dim, "vector index dim").map_err(RdbError::from_model_error)?;
    let mut out = Vec::with_capacity(64);
    out.push(MANIFEST_VERSION);
    out.push(m.method as u8);
    out.push(metric_to_u8(m.metric));
    out.extend_from_slice(&dim.to_be_bytes());
    out.extend_from_slice(&m.next_id.to_be_bytes());
    out.extend_from_slice(&m.generation.to_be_bytes());
    match &m.dir_extent_ptr {
        None => out.push(0),
        Some(ptr) => {
            let encoded = ptr.encode().map_err(RdbError::from_model_error)?;
            let len = checked_u32_len(encoded.len(), "vector dir extent ptr")
                .map_err(RdbError::from_model_error)?;
            out.push(if m.acquisition.is_some() { 2 } else { 1 });
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(&encoded);
            if let Some(token) = m.acquisition {
                out.extend_from_slice(&token);
            }
        }
    }
    Ok(out)
}

fn decode_manifest(bytes: &[u8]) -> RdbResult<VectorIndexManifest> {
    let mut cur = ByteCursor::new(bytes);
    let version = cur.read_u8().map_err(RdbError::from_model_error)?;
    if version != MANIFEST_VERSION {
        return Err(RdbError::from_model_error(model::Error::corruption(
            "unsupported vector index manifest version",
        )));
    }
    let method = IndexMethod::from_u8(cur.read_u8().map_err(RdbError::from_model_error)?)
        .ok_or_else(|| {
            RdbError::from_model_error(model::Error::corruption("invalid vector index method"))
        })?;
    let metric = metric_from_u8(cur.read_u8().map_err(RdbError::from_model_error)?)
        .map_err(RdbError::from_model_error)?;
    let dim = cur.read_u32_be().map_err(RdbError::from_model_error)? as usize;
    let next_id = cur.read_u64_be().map_err(RdbError::from_model_error)?;
    let generation = cur.read_u64_be().map_err(RdbError::from_model_error)?;
    let has_ptr = cur.read_u8().map_err(RdbError::from_model_error)?;
    let dir_extent_ptr = match has_ptr {
        0 => None,
        1 | 2 => {
            let len = cur.read_u32_be().map_err(RdbError::from_model_error)? as usize;
            if len > MAX_EXTENT_PTR_BYTES {
                return Err(RdbError::from_model_error(model::Error::corruption(
                    "vector dir extent ptr exceeds bound",
                )));
            }
            let raw = cur.read_slice(len).map_err(RdbError::from_model_error)?;
            Some(ExtentPtr::decode(raw).map_err(RdbError::from_model_error)?)
        }
        _ => {
            return Err(RdbError::from_model_error(model::Error::corruption(
                "invalid vector dir extent ptr flag",
            )));
        }
    };
    let acquisition = if has_ptr == 2 {
        Some(cur.read_bytes::<32>()?)
    } else {
        None
    };
    if !cur.is_empty() {
        return Err(RdbError::from_model_error(model::Error::corruption(
            "trailing bytes in vector index manifest",
        )));
    }
    Ok(VectorIndexManifest {
        method,
        metric,
        dim,
        next_id,
        generation,
        dir_extent_ptr,
        acquisition,
    })
}

pub(crate) fn directory_pointer(bytes: &[u8]) -> model::Result<Option<ExtentPtr>> {
    decode_manifest(bytes)
        .map(|m| m.dir_extent_ptr)
        .map_err(|e| model::Error::corruption(e.message))
}

pub(super) fn encode_record(rec: &RecordMapping) -> RdbResult<Vec<u8>> {
    let pk_len =
        checked_u32_len(rec.pk.len(), "vector record pk").map_err(RdbError::from_model_error)?;
    let mut out = Vec::with_capacity(18 + rec.pk.len());
    out.push(RECORD_VERSION);
    match rec.list_id {
        None => out.push(0),
        Some(lid) => {
            out.push(1);
            out.extend_from_slice(&lid.to_be_bytes());
        }
    }
    out.extend_from_slice(&rec.version.to_be_bytes());
    out.extend_from_slice(&pk_len.to_be_bytes());
    out.extend_from_slice(&rec.pk);
    Ok(out)
}

fn decode_record(bytes: &[u8]) -> RdbResult<RecordMapping> {
    let mut cur = ByteCursor::new(bytes);
    let version = cur.read_u8().map_err(RdbError::from_model_error)?;
    if version != RECORD_VERSION {
        return Err(RdbError::from_model_error(model::Error::corruption(
            "unsupported vector index record version",
        )));
    }
    let list_id = match cur.read_u8().map_err(RdbError::from_model_error)? {
        0 => None,
        1 => Some(cur.read_u32_be().map_err(RdbError::from_model_error)?),
        _ => {
            return Err(RdbError::from_model_error(model::Error::corruption(
                "invalid vector record list flag",
            )));
        }
    };
    let rec_version = cur.read_u64_be().map_err(RdbError::from_model_error)?;
    let pk_len = cur.read_u32_be().map_err(RdbError::from_model_error)? as usize;
    if pk_len > MAX_PK_BYTES {
        return Err(RdbError::from_model_error(model::Error::corruption(
            "vector record pk exceeds bound",
        )));
    }
    let pk = cur
        .read_slice(pk_len)
        .map_err(RdbError::from_model_error)?
        .to_vec();
    if !cur.is_empty() {
        return Err(RdbError::from_model_error(model::Error::corruption(
            "trailing bytes in vector index record",
        )));
    }
    Ok(RecordMapping {
        list_id,
        version: rec_version,
        pk,
    })
}

fn scan_prefix_entries(snap: &Snapshot, prefix: &[u8]) -> RdbResult<Vec<(Vec<u8>, Vec<u8>)>> {
    snap.scan_prefix_iter(prefix, volume::SCAN_PAGE)
        .collect::<model::Result<Vec<_>>>()
        .map_err(RdbError::from_model_error)
}

#[cfg(test)]
pub(super) fn read_manifest(
    store: &Store,
    key: VectorIndexKey,
) -> RdbResult<Option<VectorIndexManifest>> {
    let snap = store.snapshot().map_err(RdbError::from_model_error)?;
    read_manifest_at(&snap, key)
}

fn read_manifest_at(
    snap: &Snapshot,
    key: VectorIndexKey,
) -> RdbResult<Option<VectorIndexManifest>> {
    let mkey = manifest_key(key);
    let decoded = snap
        .get_with(&mkey, |v| Ok(decode_manifest(v)))
        .map_err(RdbError::from_model_error)?;
    decoded.transpose()
}

/// Atomically persist a freshly built vector index (KV manifest + postings + records + `SlabFabric`
/// centroid directory) and retire the replaced reference through a durable intent.
pub(super) fn persist_full_index(
    batch: &DurableBuildBatch<'_>,
    store: &Store,
    durability: &dyn KvDurabilityPort,
    slab: &dyn SlabPort,
) -> RdbResult<Option<ExtentPtr>> {
    drain_directory_release(batch.key, store, durability, slab)?;
    let snap = store.snapshot().map_err(RdbError::from_model_error)?;
    let pfx = index_prefix(batch.key);
    let old_entries = scan_prefix_entries(&snap, &pfx)?;
    let dir_bytes = batch
        .directory
        .encode()
        .map_err(RdbError::from_model_error)?;
    let mut owned_ops: Vec<(Vec<u8>, Option<Vec<u8>>)> =
        Vec::with_capacity(old_entries.len() + 2 * batch.lists.len() + batch.records.len() + 1);
    for (old_k, _) in old_entries {
        owned_ops.push((old_k, None));
    }
    for list in batch.lists.values() {
        stage_posting(&mut owned_ops, batch.key, list)?;
    }
    for (rec_id, rec) in batch.records {
        let encoded = encode_record(rec)?;
        owned_ops.push((record_key(batch.key, *rec_id), Some(encoded)));
    }
    publish_directory(
        store,
        durability,
        slab,
        batch.key,
        batch.manifest.clone(),
        &dir_bytes,
        owned_ops,
    )
    .map(Some)
}

/// Atomically persist incremental vector mutations (`upsert` / `delete`) and swap the
/// `SlabFabric` centroid directory extent pointer with zero orphaned extents.
pub(super) fn persist_delta(
    batch: &DurableDeltaBatch<'_>,
    store: &Store,
    durability: &dyn KvDurabilityPort,
    slab: &dyn SlabPort,
) -> RdbResult<Option<ExtentPtr>> {
    let dir_bytes = batch
        .directory
        .encode()
        .map_err(RdbError::from_model_error)?;
    let mut owned_ops: Vec<(Vec<u8>, Option<Vec<u8>>)> = Vec::with_capacity(
        2 * (batch.updated_lists.len() + batch.deleted_list_ids.len())
            + batch.put_records.len()
            + batch.delete_record_ids.len()
            + 1,
    );
    for list in batch.updated_lists {
        stage_posting(&mut owned_ops, batch.key, list)?;
    }
    for &list_id in batch.deleted_list_ids {
        owned_ops.push((posting_key(batch.key, list_id), None));
        owned_ops.push((raw_key(batch.key, list_id), None));
    }
    for (rec_id, rec) in batch.put_records {
        let encoded = encode_record(rec)?;
        owned_ops.push((record_key(batch.key, *rec_id), Some(encoded)));
    }
    for &rec_id in batch.delete_record_ids {
        owned_ops.push((record_key(batch.key, rec_id), None));
    }
    publish_directory(
        store,
        durability,
        slab,
        batch.key,
        batch.manifest.clone(),
        &dir_bytes,
        owned_ops,
    )
    .map(Some)
}

/// Remove all persisted KV entries for `key` and release any `SlabFabric` centroid directory extent.
pub(super) fn purge_persisted_index(
    key: VectorIndexKey,
    store: &Store,
    durability: &dyn KvDurabilityPort,
    slab: &dyn SlabPort,
) -> RdbResult<()> {
    drain_directory_release(key, store, durability, slab)?;
    let journal = Journal {
        store,
        durability,
        slab,
        scope: 0,
    };
    journal.begin(&manifest_key(key))?.abandon(&journal)?;
    let snap = store.snapshot().map_err(RdbError::from_model_error)?;
    let pfx = index_prefix(key);
    let entries = scan_prefix_entries(&snap, &pfx)?;
    let mkey = manifest_key(key);
    let previous = entries
        .iter()
        .find(|(k, _)| k.as_slice() == mkey.as_slice())
        .map(|(_, v)| decode_manifest(v))
        .transpose()?;

    if !entries.is_empty() {
        let mut owned_ops: Vec<(Vec<u8>, Option<Vec<u8>>)> =
            entries.into_iter().map(|(k, _)| (k, None)).collect();
        stage_directory_release(key, previous, &mut owned_ops)?;
        commit_owned_ops(store, durability, &owned_ops)?;
        drain_directory_release(key, store, durability, slab)?;
    }
    Ok(())
}

/// Hydrate a persisted vector index (`CentroidDirectory` from `SlabFabric`, postings & record
/// mappings from `volume::Store`). Returns `Ok(None)` when no persisted manifest exists.
pub(super) fn hydrate_persisted_index(
    key: VectorIndexKey,
    store: &Store,
    slab: &dyn SlabPort,
) -> RdbResult<Option<HydratedVectorIndex>> {
    let snap = store.snapshot().map_err(RdbError::from_model_error)?;
    let Some(manifest) = read_manifest_at(&snap, key)? else {
        return Ok(None);
    };
    let Some(ptr) = manifest.dir_extent_ptr.as_ref() else {
        return Err(RdbError::from_model_error(model::Error::corruption(
            "persisted vector index manifest missing SlabFabric directory pointer",
        )));
    };
    let dir_bytes = slab.get(ptr).map_err(RdbError::from_model_error)?;
    let directory = CentroidDirectory::decode(&dir_bytes).map_err(RdbError::from_model_error)?;

    if directory.config.dim != manifest.dim
        || directory.config.metric != manifest.metric
        || directory.config.nlist_target != vector::spfresh::NlistTarget::Unconfigured
    {
        return Err(
            Error::corruption("RDB vector directory disagrees with index configuration").into(),
        );
    }

    let p_prefix = posting_prefix(key);
    let mut lists = BTreeMap::new();
    for (k, v) in scan_prefix_entries(&snap, &p_prefix)? {
        if k.len() != p_prefix.len() + 4 {
            return Err(RdbError::from_model_error(model::Error::corruption(
                "corrupt vector posting key length",
            )));
        }
        let lid =
            u32::from_be_bytes(k[p_prefix.len()..].try_into().map_err(|_| {
                RdbError::from_model_error(model::Error::corruption("bad list id"))
            })?);
        let mut list = PostingList::decode(&v).map_err(RdbError::from_model_error)?;
        let raw = snap
            .get(&raw_key(key, lid))?
            .ok_or_else(|| model::Error::corruption("missing RDB posting companion"))?;
        list.restore_raw(raw.to_vec())?;
        lists.insert(lid, list);
    }

    for entry in &directory.entries {
        let list = lists
            .get(&entry.list_id)
            .ok_or_else(|| model::Error::corruption("missing RDB posting"))?;
        list.check_generation(entry, &directory.config)?;
    }
    if lists.len() != directory.entries.len() {
        return Err(model::Error::corruption("RDB posting count disagrees with directory").into());
    }

    let r_prefix = record_prefix(key);
    let mut id_to_pk = BTreeMap::new();
    let mut pk_to_meta = BTreeMap::new();
    for (k, v) in scan_prefix_entries(&snap, &r_prefix)? {
        if k.len() != r_prefix.len() + 8 {
            return Err(RdbError::from_model_error(model::Error::corruption(
                "corrupt vector record key length",
            )));
        }
        let rec_id = u64::from_be_bytes(
            k[r_prefix.len()..]
                .try_into()
                .map_err(|_| RdbError::from_model_error(model::Error::corruption("bad rec id")))?,
        );
        let rec = decode_record(&v)?;
        id_to_pk.insert(rec_id, rec.pk.clone());
        pk_to_meta.insert(rec.pk, (rec_id, rec.list_id, rec.version));
    }

    Ok(Some(HydratedVectorIndex {
        manifest,
        directory,
        lists,
        id_to_pk,
        pk_to_meta,
    }))
}

fn commit_owned_ops(
    store: &Store,
    durability: &dyn KvDurabilityPort,
    owned_ops: &[(Vec<u8>, Option<Vec<u8>>)],
) -> RdbResult<()> {
    if owned_ops.is_empty() {
        return Ok(());
    }
    let kv_ops: Vec<KvOp<'_>> = owned_ops
        .iter()
        .map(|(k, v)| match v {
            Some(bytes) => KvOp::Put(k.as_slice(), bytes.as_slice()),
            None => KvOp::Delete(k.as_slice()),
        })
        .collect();
    crate::storage::commit_rdb_kv_ops_durable(store, durability, 0, &kv_ops)
        .map_err(RdbError::from_model_error)
}

fn directory_release_prefix(key: VectorIndexKey) -> Vec<u8> {
    let mut prefix = index_prefix(key);
    prefix.push(b'r');
    prefix
}

pub(super) fn drain_directory_release(
    key: VectorIndexKey,
    store: &Store,
    durability: &dyn KvDurabilityPort,
    slab: &dyn SlabPort,
) -> RdbResult<()> {
    // Keep the canonical intent key as a suffix in the replicated index keyspace.
    let prefix = directory_release_prefix(key);
    let page = store.snapshot()?.scan_prefix(&prefix, None, 1)?;
    if page.next_cursor.is_some() {
        return Err(Error::corruption("multiple RDB vector directory release intents").into());
    }
    if let Some((intent_key, value)) = page.entries.first() {
        durability.before_write(0)?;
        let items = directory_release_items(slab, &intent_key[prefix.len()..], value)?;
        slab.release_idempotent_batch(&items)?;
        crate::storage::commit_rdb_kv_ops_durable(
            store,
            durability,
            0,
            &[KvOp::Delete(intent_key)],
        )?;
    }
    Ok(())
}

/// Rebuilds and incremental changes transfer exactly one
/// logical directory reference, even on a content-addressed dedup hit.
fn publish_directory(
    store: &Store,
    durability: &dyn KvDurabilityPort,
    slab: &dyn SlabPort,
    key: VectorIndexKey,
    mut manifest: VectorIndexManifest,
    bytes: &[u8],
    mut edits: Vec<(Vec<u8>, Option<Vec<u8>>)>,
) -> RdbResult<ExtentPtr> {
    durability.before_write(0)?;
    drain_directory_release(key, store, durability, slab)?;
    let owner = manifest_key(key);
    let journal = Journal {
        store,
        durability,
        slab,
        scope: 0,
    };
    let mut write = journal.begin(&owner)?;
    let previous = store.get(&owner)?;
    let old = previous.as_deref().map(decode_manifest).transpose()?;
    let ptr = write.put_for_owner(&journal, bytes)?;
    manifest.dir_extent_ptr = Some(ptr);
    manifest.acquisition = Some(write.first_token()?);
    edits.retain(|(k, _)| k != &owner);
    edits.push((owner.clone(), Some(encode_manifest(&manifest)?)));
    stage_directory_release(key, old, &mut edits)?;
    let mut ops = vec![match &previous {
        Some(v) => Op::AssertEq(&owner, v),
        None => Op::AssertAbsent(&owner),
    }];
    ops.extend(edits.iter().map(|(k, v)| match v {
        Some(v) => Op::Put(k, v),
        None => Op::Delete(k),
    }));
    let generation = write.publish(&journal, &ops)?;
    durability.after_commit(0, generation)?;
    drain_directory_release(key, store, durability, slab)?;
    Ok(ptr)
}

fn stage_directory_release(
    key: VectorIndexKey,
    old: Option<VectorIndexManifest>,
    edits: &mut Vec<(Vec<u8>, Option<Vec<u8>>)>,
) -> RdbResult<()> {
    if let Some(manifest) = old
        && let Some(ptr) = manifest.dir_extent_ptr
        && let Some((suffix, value)) =
            build_release_intent_entry(b"rdb-vector-directory", &manifest_key(key), &[ptr])?
    {
        let mut scoped = directory_release_prefix(key);
        scoped.extend_from_slice(&suffix);
        if let Some(token) = manifest.acquisition {
            scoped.extend_from_slice(&token);
        }
        edits.push((scoped, Some(value)));
    }
    Ok(())
}
