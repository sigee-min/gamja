//! Activate the SPFresh directory format before hydrating an RDB index.

use super::{
    VectorIndexKey, VectorIndexRegistry,
    persist::{
        commit_owned_ops, directory_format_key, encode_manifest, index_prefix, manifest_key,
        posting_key, raw_key, read_manifest_at,
    },
};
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
use vector::spfresh::{
    CentroidDirectory, NlistTarget,
    codec::{
        DIRECTORY_FORMAT_STAMP, DIRECTORY_ONLY_STAMP,
        migration::{upgrade_contiguous_posting, upgrade_directory},
    },
};
use volume::{KvOp, Store};

pub(super) fn activate_directory(
    registry: &VectorIndexRegistry,
    key: VectorIndexKey,
    store: &Store,
    slab: &dyn SlabPort,
) -> RdbResult<()> {
    let stamp_key = directory_format_key(key);
    let snap = store.snapshot().map_err(RdbError::from_model_error)?;
    if let Some(stamp) = snap.get(&stamp_key)? {
        if stamp.as_ref() == DIRECTORY_FORMAT_STAMP {
            // The format stamp predates incremental updates. A lost publication
            // reply can leave a retirement even when the retry is a no-op.
            drop(snap);
            let durability = registry.durability_for(store)?;
            return drain_directory_release(key, store, durability.as_ref(), slab);
        }
        if stamp.as_ref() != DIRECTORY_ONLY_STAMP {
            return Err(Error::corruption("unsupported RDB vector directory format stamp").into());
        }
    }
    let Some(manifest) = read_manifest_at(&snap, key)? else {
        return Ok(());
    };
    drop(snap);
    let durability = registry.durability_for(store)?;
    durability
        .before_write(0)
        .map_err(RdbError::from_model_error)?;
    let old_ptr = manifest.dir_extent_ptr.ok_or_else(|| {
        RdbError::from_model_error(Error::corruption("missing RDB vector directory extent"))
    })?;
    let bytes = slab.get(&old_ptr).map_err(RdbError::from_model_error)?;
    let converted = upgrade_directory(&bytes, NlistTarget::Unconfigured)?;
    let directory = CentroidDirectory::decode(converted.as_deref().unwrap_or(&bytes))?;
    if let Some(converted) = converted {
        publish_directory(
            store,
            durability.as_ref(),
            slab,
            key,
            manifest,
            &converted,
            Vec::new(),
        )?;
    }
    drain_directory_release(key, store, durability.as_ref(), slab)?;
    // Publish each pair atomically. Until all pairs validate, the old stamp
    // keeps readers fenced and a new owner can resume from any committed pair.
    let snap = store.snapshot()?;
    for entry in &directory.entries {
        let posting = posting_key(key, entry.list_id);
        let companion = raw_key(key, entry.list_id);
        let bytes = snap
            .get(&posting)?
            .ok_or_else(|| Error::corruption("missing RDB posting"))?;
        let raw = snap.get(&companion)?;
        if let Some((codes, vectors)) =
            upgrade_contiguous_posting(&bytes, entry, &directory.config, raw.as_deref())?
        {
            commit_owned_ops(
                store,
                durability.as_ref(),
                &[(posting, Some(codes)), (companion, Some(vectors.to_vec()))],
            )?;
        }
    }
    commit_owned_ops(
        store,
        durability.as_ref(),
        &[(stamp_key, Some(DIRECTORY_FORMAT_STAMP.to_vec()))],
    )
}

pub(super) fn directory_release_prefix(key: VectorIndexKey) -> Vec<u8> {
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

/// Migration, rebuild and incremental changes all transfer exactly one
/// logical directory reference, even on a content-addressed dedup hit.
pub(super) fn publish_directory(
    store: &Store,
    durability: &dyn KvDurabilityPort,
    slab: &dyn SlabPort,
    key: VectorIndexKey,
    mut manifest: super::persist::VectorIndexManifest,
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
    let old = previous
        .as_deref()
        .map(super::persist::decode_manifest)
        .transpose()?;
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

pub(super) fn stage_directory_release(
    key: VectorIndexKey,
    old: Option<super::persist::VectorIndexManifest>,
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
