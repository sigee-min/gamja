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
        ScopedSlabWrite, SlabPort,
        release_intent::{
            build_release_intent_entry_with_op_id, decode_release_intent_items,
            new_release_intent_op_id,
        },
    },
    storage::KvDurabilityPort,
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
            return Ok(());
        }
        if stamp.as_ref() != DIRECTORY_ONLY_STAMP {
            return Err(Error::corruption("unsupported RDB vector directory format stamp").into());
        }
    }
    let Some(mut manifest) = read_manifest_at(&snap, key)? else {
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
        let (ptr, staged) =
            ScopedSlabWrite::put_staged(slab, &converted).map_err(RdbError::from_model_error)?;
        manifest.dir_extent_ptr = Some(ptr);
        let source_key = manifest_key(key);
        let manifest_bytes = encode_manifest(&manifest)?;
        let intent = build_release_intent_entry_with_op_id(
            b"rdb-vector-directory",
            &source_key,
            new_release_intent_op_id()?,
            &[old_ptr],
        )?
        .map(|(intent_key, value)| {
            let mut scoped_key = directory_release_prefix(key);
            scoped_key.extend_from_slice(&intent_key);
            (scoped_key, value)
        });
        let mut ops = vec![KvOp::Put(&source_key, &manifest_bytes)];
        if let Some((intent_key, value)) = &intent {
            ops.push(KvOp::Put(intent_key, value));
        }
        let result = crate::storage::commit_rdb_kv_ops_durable(store, durability.as_ref(), 0, &ops);
        if result.is_ok() || matches!(result, Err(Error::OutcomeUnknown(_))) {
            // Replay can publish this pointer. If the commit never applies, the acquired
            // reference survives a retry until https://github.com/sigee-hub/gamja/issues/1612.
            let _ = staged.disarm_after_kv_commit();
        }
        result?;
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
        let items = decode_release_intent_items(&intent_key[prefix.len()..], value)?;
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
