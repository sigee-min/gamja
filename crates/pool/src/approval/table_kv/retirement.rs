use model::{Error, Result};
use volume::{KvGuard, KvOp, Store};

/// The current primary releases its own pins before submitting the ack.
/// Followers (including a former primary) and recovery must do the same
/// before projecting an approved ack. A crash here replays the same token.
pub(super) fn release_replayed_intents(
    store: &Store,
    slab: &dyn contracts::slab::SlabPort,
    ops: &[KvOp<'_>],
    guards: &[KvGuard<'_>],
) -> Result<()> {
    use contracts::slab::release_intent::{directory_release_items, directory_release_suffix};
    use contracts::table::kv_retirement::{local_release_items, release_suffix};
    let mut items = Vec::new();
    for op in ops {
        if let KvOp::Delete(key) = op
            && let Some(intent) = release_suffix(key).or_else(|| directory_release_suffix(key))
        {
            if !guards.is_empty() {
                return Err(Error::corruption("conditional retirement acknowledgement"));
            }
            if let Some(batch) = store.read_projection_value(key, |raw| {
                if release_suffix(key).is_none() {
                    directory_release_items(slab, intent, raw)
                } else {
                    local_release_items(slab, intent, raw)
                }
            })? {
                items.extend(batch);
            }
        }
    }
    if !items.is_empty() {
        slab.release_idempotent_batch(&items)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::{
        slab::{
            ExtentPtr,
            publication::Journal,
            release_intent::{RDB_VECTOR_PREFIX, build_release_intent_entry},
        },
        storage::{KvBatchOp, NoopKvDurabilityPort},
    };
    use contracts_test_support::MemSlab;
    use volume::{Limits, device::Group};

    #[test]
    fn release_replayed_intents_rejects_malformed_directory_intents_without_releasing() {
        let dir = tempfile::tempdir().unwrap();
        let group = Group::create_image(dir.path().join("retire.img"), 16 << 20).unwrap();
        let store = Store::new(group, Limits::default()).unwrap();
        let slab = MemSlab::default();
        let journal = Journal {
            store: &store,
            durability: &NoopKvDurabilityPort,
            slab: &slab,
            scope: 0,
        };

        let acquire = |owner: &[u8], raw: &[u8]| -> (ExtentPtr, [u8; 32]) {
            let mut w = journal.begin(owner).unwrap();
            let ptr = w.put_for_owner(&journal, raw).unwrap();
            let token = w.first_token().unwrap();
            w.publish(&journal, &[KvBatchOp::Put(owner, b"manifest")])
                .unwrap();
            (ptr, token)
        };

        // Two independent pins referencing the same deduplicated extent, plus one distinct extent.
        let (ptr_shared, token_1) =
            acquire(b"\x83rdb/v\x00\x00\x00\x01\x00\x00\x00\x01m", b"shared-dir");
        let (ptr_shared_2, token_2) =
            acquire(b"\x83rdb/v\x00\x00\x00\x01\x00\x00\x00\x02m", b"shared-dir");
        assert_eq!(ptr_shared.content_id, ptr_shared_2.content_id);
        assert_ne!(token_1, token_2);
        let (ptr_other, _token_other) =
            acquire(b"\x83rdb/v\x00\x00\x00\x01\x00\x00\x00\x03m", b"other-dir");
        assert_eq!(slab.live_refcounts(), 3);

        let dir_prefix = [RDB_VECTOR_PREFIX, &[0, 0, 0, 1, 0, 0, 0, 1, b'r']].concat();
        let (intent_shared, val_shared) =
            build_release_intent_entry(b"rdb-vector-directory", b"idx-1", &[ptr_shared])
                .unwrap()
                .unwrap();
        let (intent_other, val_other) =
            build_release_intent_entry(b"rdb-vector-directory", b"idx-1", &[ptr_other])
                .unwrap()
                .unwrap();
        let (intent_two, val_two) =
            build_release_intent_entry(b"rdb-vector-directory", b"idx-1", &[ptr_shared, ptr_other])
                .unwrap()
                .unwrap();

        let malformed: Vec<(Vec<u8>, Vec<u8>)> = vec![
            // Empty token (must NOT be silently skipped).
            (
                [dir_prefix.as_slice(), &intent_shared].concat(),
                val_shared.clone(),
            ),
            // Short and long tokens.
            (
                [dir_prefix.as_slice(), &intent_shared, &[0xAA; 16]].concat(),
                val_shared.clone(),
            ),
            (
                [dir_prefix.as_slice(), &intent_shared, &[0xBB; 33]].concat(),
                val_shared.clone(),
            ),
            // Unowned token.
            (
                [dir_prefix.as_slice(), &intent_shared, &[0xCC; 32]].concat(),
                val_shared.clone(),
            ),
            // Mismatched extent pointer for owned token_1.
            (
                [dir_prefix.as_slice(), &intent_other, &token_1].concat(),
                val_other,
            ),
            // Multi-extent value.
            (
                [dir_prefix.as_slice(), &intent_two, &token_1].concat(),
                val_two,
            ),
        ];

        for (key, value) in malformed {
            store
                .commit_kv_ops(
                    &[KvOp::Put(&key, &value)],
                    volume::DEFAULT_KV_COMMIT_TIMEOUT,
                )
                .unwrap();
            let err =
                release_replayed_intents(&store, &slab, &[KvOp::Delete(&key)], &[]).unwrap_err();
            assert!(matches!(err, Error::Corruption(_)), "{err:?}");
            assert_eq!(slab.live_refcounts(), 3);
            store
                .commit_kv_ops(&[KvOp::Delete(&key)], volume::DEFAULT_KV_COMMIT_TIMEOUT)
                .unwrap();
        }

        // Valid token-bound directory release releases only its own pin.
        let valid_key = [dir_prefix.as_slice(), &intent_shared, &token_1].concat();
        store
            .commit_kv_ops(
                &[KvOp::Put(&valid_key, &val_shared)],
                volume::DEFAULT_KV_COMMIT_TIMEOUT,
            )
            .unwrap();
        release_replayed_intents(&store, &slab, &[KvOp::Delete(&valid_key)], &[]).unwrap();
        assert_eq!(slab.live_refcounts(), 2);
    }
}
