//! Durable KV + `SlabFabric` persistence, purge, and directory publication for `crates/rdb`
//! `pgvector` indexes.

mod codec;
mod hydrate;

use super::VectorIndexKey;
pub(crate) use codec::directory_pointer;
pub(super) use codec::{RecordMapping, VectorIndexMeta};
use codec::{
    VectorIndexManifest, decode_manifest, directory_release_prefix, encode_manifest, encode_record,
    index_prefix, manifest_key, posting_key, raw_key, record_key,
};
use contracts::{
    rdb::RdbResult,
    slab::{
        SlabPort,
        publication::Journal,
        release_intent::{build_release_intent_entry, directory_release_items},
    },
    storage::{KvBatchOp as Op, KvDurabilityPort},
};
pub(super) use hydrate::hydrate_persisted_index;
use hydrate::scan_prefix_entries;
pub(crate) use hydrate::{validated_vector_index_dim, verify_persisted_vector_index};
use model::Error;
use std::{collections::BTreeMap, sync::Arc};
use vector::spfresh::{CentroidDirectory, PostingList, PostingListId};
use volume::{KvOp, Store};

pub(super) struct DurableBuildBatch<'a> {
    pub(super) key: VectorIndexKey,
    pub(super) meta: VectorIndexMeta,
    pub(super) directory: &'a CentroidDirectory,
    pub(super) lists: &'a BTreeMap<PostingListId, Arc<PostingList>>,
    pub(super) records: &'a [(u64, RecordMapping)],
}

pub(super) struct DurableDeltaBatch<'a> {
    pub(super) key: VectorIndexKey,
    pub(super) meta: VectorIndexMeta,
    pub(super) directory: &'a CentroidDirectory,
    pub(super) updated_lists: &'a [PostingList],
    pub(super) deleted_list_ids: &'a [PostingListId],
    pub(super) put_records: &'a [(u64, RecordMapping)],
    pub(super) delete_record_ids: &'a [u64],
}

enum PersistBatch<'a, 'b> {
    Full(&'a DurableBuildBatch<'b>),
    Delta(&'a DurableDeltaBatch<'b>),
}

/// Atomically persist a freshly built vector index (KV manifest + postings + records + `SlabFabric`
/// centroid directory) and retire the replaced reference through a durable intent.
pub(super) fn persist_full_index(
    batch: &DurableBuildBatch<'_>,
    store: &Store,
    durability: &dyn KvDurabilityPort,
    slab: &dyn SlabPort,
) -> RdbResult<()> {
    persist_batch(PersistBatch::Full(batch), store, durability, slab)
}

/// Atomically persist incremental vector mutations (`upsert` / `delete`) and swap the
/// `SlabFabric` centroid directory extent pointer with zero orphaned extents.
pub(super) fn persist_delta(
    batch: &DurableDeltaBatch<'_>,
    store: &Store,
    durability: &dyn KvDurabilityPort,
    slab: &dyn SlabPort,
) -> RdbResult<()> {
    persist_batch(PersistBatch::Delta(batch), store, durability, slab)
}

/// Shared staging and publication path for full rebuilds and incremental deltas.
/// Transfers exactly one logical directory reference, even on a content-addressed dedup hit.
fn persist_batch(
    batch: PersistBatch<'_, '_>,
    store: &Store,
    durability: &dyn KvDurabilityPort,
    slab: &dyn SlabPort,
) -> RdbResult<()> {
    let (key, meta, dir, recs) = match batch {
        PersistBatch::Full(b) => (b.key, b.meta, b.directory, b.records),
        PersistBatch::Delta(b) => (b.key, b.meta, b.directory, b.put_records),
    };
    let (old, del_lists, del_recs, list_len) = match batch {
        PersistBatch::Full(b) => {
            drain_directory_release(key, store, durability, slab)?;
            let old = scan_prefix_entries(&store.snapshot()?, &index_prefix(key))?;
            (old, &[][..], &[][..], b.lists.len())
        }
        PersistBatch::Delta(b) => (
            Vec::new(),
            b.deleted_list_ids,
            b.delete_record_ids,
            b.updated_lists.len(),
        ),
    };
    let dir_bytes = dir.encode()?;
    let mut ops_buf = Vec::with_capacity(
        old.len() + 2 * (list_len + del_lists.len()) + recs.len() + del_recs.len() + 1,
    );
    ops_buf.extend(old.into_iter().map(|(k, _)| (k, None)));
    let mut push_list = |list: &PostingList| -> RdbResult<()> {
        ops_buf.push((posting_key(key, list.list_id), Some(list.encode()?)));
        ops_buf.push((raw_key(key, list.list_id), Some(list.raw_vecs.clone())));
        Ok(())
    };
    match batch {
        PersistBatch::Full(b) => b.lists.values().try_for_each(|l| push_list(l))?,
        PersistBatch::Delta(b) => b.updated_lists.iter().try_for_each(push_list)?,
    }
    for &lid in del_lists {
        ops_buf.push((posting_key(key, lid), None));
        ops_buf.push((raw_key(key, lid), None));
    }
    for (rid, rec) in recs {
        ops_buf.push((record_key(key, *rid), Some(encode_record(rec)?)));
    }
    for &rid in del_recs {
        ops_buf.push((record_key(key, rid), None));
    }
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
    let manifest = VectorIndexManifest {
        meta,
        dir_extent_ptr: write.put_for_owner(&journal, &dir_bytes)?,
        acquisition: write.first_token()?,
    };
    ops_buf.retain(|(k, _)| k != &owner);
    ops_buf.push((owner.clone(), Some(encode_manifest(&manifest)?)));
    stage_directory_release(key, old, &mut ops_buf)?;
    let mut ops = vec![match &previous {
        Some(v) => Op::AssertEq(&owner, v),
        None => Op::AssertAbsent(&owner),
    }];
    ops.extend(ops_buf.iter().map(|(k, v)| match v {
        Some(v) => Op::Put(k, v),
        None => Op::Delete(k),
    }));
    let generation = write.publish(&journal, &ops)?;
    durability.after_commit(0, generation)?;
    drain_directory_release(key, store, durability, slab)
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
    let mkey = manifest_key(key);
    journal.begin(&mkey)?.abandon(&journal)?;
    let snap = store.snapshot()?;
    let entries = scan_prefix_entries(&snap, &index_prefix(key))?;
    let previous = entries
        .iter()
        .find(|(k, _)| k.as_slice() == mkey.as_slice())
        .map(|(_, v)| decode_manifest(v))
        .transpose()?;

    if !entries.is_empty() {
        let mut owned_ops: Vec<(Vec<u8>, Option<Vec<u8>>)> =
            entries.into_iter().map(|(k, _)| (k, None)).collect();
        stage_directory_release(key, previous, &mut owned_ops)?;
        let kv_ops: Vec<KvOp<'_>> = owned_ops
            .iter()
            .map(|(k, v)| match v {
                Some(bytes) => KvOp::Put(k.as_slice(), bytes.as_slice()),
                None => KvOp::Delete(k.as_slice()),
            })
            .collect();
        crate::storage::commit_rdb_kv_ops_durable(store, durability, 0, &kv_ops)?;
        drain_directory_release(key, store, durability, slab)?;
    }
    Ok(())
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

fn stage_directory_release(
    key: VectorIndexKey,
    old: Option<VectorIndexManifest>,
    edits: &mut Vec<(Vec<u8>, Option<Vec<u8>>)>,
) -> RdbResult<()> {
    if let Some(manifest) = old {
        let (suffix, value) = build_release_intent_entry(
            b"rdb-vector-directory",
            &manifest_key(key),
            &[manifest.dir_extent_ptr],
        )?
        .ok_or_else(|| Error::corruption("vector dir extent ptr is not releasable"))?;
        let mut scoped = directory_release_prefix(key);
        scoped.extend_from_slice(&suffix);
        scoped.extend_from_slice(&manifest.acquisition);
        edits.push((scoped, Some(value)));
    }
    Ok(())
}
