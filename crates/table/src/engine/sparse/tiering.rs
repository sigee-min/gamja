//! Cold Tier 2 `SlabPort` range-read tiering for sparse `BlockMaxWandIndex` posting buckets.

use crate::{
    engine::{
        TableEngine,
        codec::{decode_raw_or_slab_tx, release_slab_blob_tx},
        hybrid::codec::{ColdSparseManifest, SparseIndexMeta, bucket_chunks, decode_sparse_bucket},
        vector_tiering::{
            ColdSealReport, approx_sparse_bucket_mem_bytes, load_cold_manifest_by_key,
        },
        write_tx::TableWriteTx,
    },
    keys,
};
use contracts::{
    slab::{ExtentPtr, MAX_CHUNK_BYTES, SlabPort},
    table::TableId,
};
use model::{Error, Result};
use std::{collections::BTreeMap, sync::Arc};
use vector::sparse::PostingList;
use volume::Snapshot;

pub(crate) fn load_cold_sparse_manifest_snap(
    snap: &Snapshot,
    slab: &dyn SlabPort,
    table_id: TableId,
    sidx_id: u32,
) -> Result<Option<ColdSparseManifest>> {
    let key = ColdSparseManifest::meta_key(table_id, sidx_id)?;
    load_cold_manifest_by_key(snap, slab, &key, ColdSparseManifest::decode)
}

pub(crate) fn load_cold_sparse_bucket_direct(
    slab: &dyn SlabPort,
    manifest: &ColdSparseManifest,
    bucket_id: u32,
) -> Result<(BTreeMap<u32, PostingList>, u64)> {
    let chunks = manifest.buckets.get(&bucket_id).ok_or(Error::NotFound)?;
    let bytes = crate::engine::codec::read_slab_sequence(slab, chunks)?;
    let fetched = bytes.len() as u64;
    let decoded = decode_sparse_bucket(&bytes)?;
    Ok((decoded, fetched))
}

// Repack verified hot batches with at most one unfinished cold chunk in memory.
fn stage_bucket(
    slab: &dyn SlabPort,
    raw: &[u8],
    mut put: impl FnMut(&[u8]) -> Result<ExtentPtr>,
) -> Result<(Vec<ExtentPtr>, u64)> {
    use crate::engine::codec::{declared_bytes, decode_slab_row_ptrs, read_chunks};
    let source = decode_slab_row_ptrs(raw)?;
    let len = if source.is_empty() {
        raw.len()
    } else {
        declared_bytes(&source)?
    };
    let mut chunks = Vec::with_capacity(bucket_chunks(len as u64)?);
    let mut push = |chunk: &[u8]| -> Result<()> {
        let ptr = put(chunk)?;
        if ptr.raw_len as usize != chunk.len() {
            return Err(Error::corruption("staged sparse chunk length mismatch"));
        }
        chunks.push(ptr);
        Ok(())
    };
    let cap = MAX_CHUNK_BYTES as usize;
    let mut buffer = Vec::with_capacity(cap.min(len));
    let mut append = |mut bytes: &[u8]| -> Result<()> {
        while !bytes.is_empty() {
            let (part, rest) = bytes.split_at(bytes.len().min(cap - buffer.len()));
            buffer.extend_from_slice(part);
            if buffer.len() == cap {
                push(&buffer)?;
                buffer.clear();
            }
            bytes = rest;
        }
        Ok(())
    };
    if source.is_empty() {
        append(raw)?;
    } else {
        read_chunks(slab, &source, |chunk| append(&chunk))?;
    }
    if !buffer.is_empty() {
        push(&buffer)?;
    }
    Ok((chunks, len as u64))
}

// Projection writers share the table write shard, but not the maintenance lock.
// Check against the staging snapshot while holding that shard. Only compare stored
// bytes (including slab pointers), never fetch cold payloads under the lock.
fn seal_input(tx: &TableWriteTx, snap: &Snapshot, key: &[u8]) -> Result<Option<Vec<u8>>> {
    let current = tx.get(key)?;
    let matches = snap.get_with(key, |raw| Ok(Some(raw) == current.as_deref()))?;
    if !matches.unwrap_or(current.is_none()) {
        return Err(Error::Conflict(
            "sparse index changed during sealing".into(),
        ));
    }
    Ok(current)
}

impl TableEngine {
    /// Seals selected (or all) hot sparse posting buckets 1-pass directly into `SlabPort`,
    /// persists [`ColdSparseManifest`], and atomically deletes sealed hot extent keys.
    /// A concurrent projection can return [`Error::Conflict`]. Retry from a fresh snapshot.
    pub fn seal_cold_sparse_lists(
        &self,
        table_id: TableId,
        index_name: &str,
        term_ids: Option<&[u32]>,
    ) -> Result<ColdSealReport> {
        let schema = self.get_table_schema(table_id)?;
        schema
            .sparse_indexes
            .iter()
            .find(|s| s.name == index_name)
            .ok_or(Error::InvalidArgument("sparse index not found".into()))?;
        let sidx_id = keys::deterministic_index_id(index_name);
        let cold_key = ColdSparseManifest::meta_key(table_id, sidx_id)?;
        let cold_key_check = cold_key.clone();
        let ext_prefix = keys::sparse_extent_index_prefix(table_id, sidx_id)?;
        let requested_buckets: Option<Vec<u32>> =
            term_ids.map(|ids| ids.iter().map(|&tid| keys::sparse_bucket_id(tid)).collect());

        self.publish_cold_seal(
            table_id,
            cold_key,
            &ext_prefix,
            requested_buckets.as_deref(),
            false,
            ColdSparseManifest::decode,
            |k| keys::decode_sparse_extent_bucket_id(table_id, sidx_id, k),
            |m, b| m.buckets.contains_key(&b),
            |snap, slab, existing, to_seal, put_batch| {
                let next_epoch = existing
                    .as_ref()
                    .map_or(1, |c| c.manifest_epoch.saturating_add(1));
                let mut buckets = existing.map_or_else(BTreeMap::new, |c| c.buckets);
                let (mut sealed_bytes, mut replaced_ptrs) = (0u64, Vec::new());
                for &bucket_id in to_seal {
                    let key = keys::sparse_extent_key(table_id, sidx_id, bucket_id)?;
                    let raw = snap.get(&key)?.ok_or(Error::NotFound)?;
                    let (chunks, len) = stage_bucket(slab, &raw, |chunk| {
                        put_batch(&[chunk])?
                            .pop()
                            .ok_or_else(|| Error::corruption("empty manifest batch"))
                    })?;
                    sealed_bytes += len;
                    if let Some(old) = buckets.insert(bucket_id, chunks) {
                        replaced_ptrs.extend(old);
                    }
                }
                let manifest = ColdSparseManifest {
                    manifest_epoch: next_epoch,
                    buckets,
                };
                Ok((
                    manifest.encode()?,
                    manifest.total_logical_bytes(),
                    sealed_bytes,
                    replaced_ptrs,
                ))
            },
            |tx, snap, to_seal, _, _, publish_manifest| {
                let snap = snap
                    .ok_or_else(|| Error::corruption("missing staging snapshot for sparse seal"))?;
                let smeta_key = keys::sparse_meta_key(table_id, sidx_id)?;
                seal_input(tx, &snap, &cold_key_check)?;
                let mut smeta = match seal_input(tx, &snap, &smeta_key)? {
                    Some(raw) => SparseIndexMeta::decode(&raw)?,
                    None => SparseIndexMeta::default(),
                };
                let mut deleted_hot_bytes = 0u64;
                for &bucket_id in to_seal {
                    let key = keys::sparse_extent_key(table_id, sidx_id, bucket_id)?;
                    // Even a saturated version must not permit a stale bucket to win.
                    let old_raw = seal_input(tx, &snap, &key)?.ok_or(Error::NotFound)?;
                    let len = crate::engine::codec::stored_raw_or_slab_bytes(&old_raw)? as u64;
                    release_slab_blob_tx(tx, Some(&old_raw))?;
                    deleted_hot_bytes = deleted_hot_bytes.saturating_add(len);
                    tx.delete_owned(key)?;
                }
                drop(snap);
                publish_manifest(tx)?;
                smeta.version = smeta.version.saturating_add(1);
                tx.put(&smeta_key, &smeta.encode())?;
                Ok(deleted_hot_bytes)
            },
            || self.invalidate_sparse_index(table_id, sidx_id),
        )
    }

    pub(crate) fn load_cold_sparse_bucket(
        &self,
        table_id: TableId,
        sidx_id: u32,
        manifest: &ColdSparseManifest,
        bucket_id: u32,
    ) -> Result<Arc<BTreeMap<u32, Arc<PostingList>>>> {
        let cache_key = (table_id, sidx_id, bucket_id, manifest.manifest_epoch);
        self.load_cold_cached(
            self.cold_runtime.cold_sparse_cache(),
            cache_key,
            |_| Ok(()),
            || {
                let (decoded, fetched) =
                    load_cold_sparse_bucket_direct(self.slab_port().as_ref(), manifest, bucket_id)?;
                let approx = approx_sparse_bucket_mem_bytes(&decoded);
                let wrapped: BTreeMap<u32, Arc<PostingList>> = decoded
                    .into_iter()
                    .map(|(tid, list)| (tid, Arc::new(list)))
                    .collect();
                Ok((Arc::new(wrapped), fetched, approx))
            },
        )
    }

    pub(crate) fn invalidate_sparse_index(&self, table_id: TableId, sidx_id: u32) {
        self.vector_registry.invalidate_sparse(table_id, sidx_id);
        self.cold_runtime.invalidate_sparse_index(table_id, sidx_id);
    }
}

pub(crate) fn remove_cold_bucket_tx(
    tx: &mut TableWriteTx,
    table_id: TableId,
    sidx_id: u32,
    bucket_id: u32,
) -> Result<()> {
    let cold_key = ColdSparseManifest::meta_key(table_id, sidx_id)?;
    let Some(old_raw) = tx.get(&cold_key)? else {
        return Ok(());
    };
    let mut manifest = {
        let bytes = decode_raw_or_slab_tx(tx, &old_raw)?;
        ColdSparseManifest::decode(&bytes)?
    };
    let Some(removed) = manifest.buckets.remove(&bucket_id) else {
        return Ok(());
    };
    tx.retire_manifest(table_id, &cold_key, removed)?;
    if manifest.buckets.is_empty() {
        tx.retire_blob(table_id, &cold_key, &old_raw)?;
        tx.delete_owned(cold_key)?;
    } else {
        tx.put_cold_manifest(
            table_id,
            cold_key,
            manifest.encode()?,
            manifest.total_logical_bytes(),
        )?;
    }
    Ok(())
}
