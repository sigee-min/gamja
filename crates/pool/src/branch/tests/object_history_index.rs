use super::{
    AsOfPoint, BranchId, BranchStore, DatasetId, Limits, ObjectCondition, Pool, open_test_store,
};
use branch::keys::{HIST, HIST_GEN, HistoryChangeKind, branch_hist_pair_keys};
use contracts::{
    BlobPort,
    branch_cow::{branch_obj_key, encode_live_overlay_value, encode_object_preimage_bytes},
    storage::KvDurabilityPort,
};
use parking_lot::Mutex;
use std::sync::Arc;
use volume::{DEFAULT_KV_COMMIT_TIMEOUT, KvOp};

#[test]
fn ready_index_lists_object_mutations_and_prunes_pairs() -> model::Result<()> {
    let dir = tempfile::tempdir()?;
    let pool = Pool::create_image(
        dir.path().join("object-index.img"),
        128 << 20,
        Limits::default(),
    )?;
    let raw = pool.raw_store();
    let branches = BranchStore::new(Arc::clone(&raw));
    let objects = pool.user_objects();
    let ds = DatasetId(77);
    let key = "history";
    let user_key = branch_obj_key(ds, key)?;

    objects.put_object_bytes(ds, key, b"before", ObjectCondition::Any, &[])?;
    let base = branches
        .anchor_snapshot_cut("sk-object-index", AsOfPoint::Latest, None, 1)?
        .base_generation;
    assert!(branch::is_history_index_ready(&raw.snapshot()?)?);

    objects.put_object_bytes(ds, key, b"after", ObjectCondition::Any, &[])?;
    objects.delete_object(ds, key, ObjectCondition::Any)?;
    let changes = branches.changed_since(Some(&user_key), base, None, 8)?.keys;
    assert_eq!(changes.len(), 2);
    assert!(changes[0].generation > base && changes[1].generation > changes[0].generation);

    let before_prune = raw.snapshot()?;
    for (entry, kind) in changes
        .iter()
        .zip([HistoryChangeKind::Put, HistoryChangeKind::Delete])
    {
        assert_eq!(entry.key, user_key);
        assert_eq!(entry.change, kind);
        let (hist, index) = branch_hist_pair_keys(&entry.key, entry.generation)?;
        assert!(before_prune.get(&hist)?.is_some());
        assert_eq!(
            before_prune.get(&index)?.as_deref(),
            Some(kind.encode().as_slice())
        );
    }
    drop(before_prune);
    assert_eq!(branches.prune_history_through(None)?, 0);
    branches.release_snapshot_anchor("sk-object-index", 1)?;

    assert_eq!(
        branches.prune_history_through(Some(changes[0].generation))?,
        1
    );
    let partial = raw.snapshot()?;
    for (entry, retained) in changes.iter().zip([false, true]) {
        let (hist, index) = branch_hist_pair_keys(&entry.key, entry.generation)?;
        assert_eq!(partial.get(&hist)?.is_some(), retained);
        assert_eq!(partial.get(&index)?.is_some(), retained);
    }
    drop(partial);

    assert_eq!(branches.prune_history_through(None)?, 1);
    let after_prune = raw.snapshot()?;
    assert!(after_prune.scan_prefix(HIST, None, 1)?.entries.is_empty());
    assert!(
        after_prune
            .scan_prefix(HIST_GEN, None, 1)?
            .entries
            .is_empty()
    );
    Ok(())
}

pub(super) fn interrupt_after_cut_release() -> contracts::test_support::LocalDurability {
    let bridge = contracts::test_support::LocalDurability::default();
    bridge.before.arm_at(|call| {
        if call == 1 {
            Ok(())
        } else {
            Err(model::Error::OutcomeUnknown(
                "interrupted after cut release".into(),
            ))
        }
    });
    bridge
}

#[test]
fn timestamp_cut_is_unavailable_after_restart_before_history_reclamation() -> model::Result<()> {
    let dir = tempfile::tempdir()?;
    let image = dir.path().join("released-cut.img");

    let raw = open_test_store(&image, 64 << 20);
    let branches = BranchStore::new(Arc::clone(&raw));
    let cut = branches.put_main(b"key", b"before")?;
    let timestamp = AsOfPoint::TimestampMs(u64::MAX);
    assert_eq!(branches.resolve_as_of(timestamp)?, cut);
    let ceiling = branches.put_main(b"key", b"after")?;
    let (history, index) = branch_hist_pair_keys(b"key", ceiling)?;
    assert!(raw.snapshot()?.get(&history)?.is_some());

    let interrupted = branches.with_durability(Arc::new(interrupt_after_cut_release()));
    assert!(matches!(
        interrupted.prune_history_through(Some(ceiling)),
        Err(model::Error::OutcomeUnknown(_))
    ));
    drop((interrupted, raw));

    let reopened = Arc::new(volume::Store::open(&[image], Limits::default())?);
    let branches = BranchStore::new(Arc::clone(&reopened));
    assert!(matches!(
        branches.resolve_as_of(timestamp),
        Err(model::Error::NotFound)
    ));
    assert!(reopened.snapshot()?.get(&history)?.is_some());
    assert!(reopened.snapshot()?.get(&index)?.is_some());
    assert!(branches.prune_history_through(Some(ceiling))? > 0);
    assert_eq!(branches.prune_history_through(Some(ceiling))?, 0);
    let snapshot = reopened.snapshot()?;
    for prefix in [HIST, HIST_GEN, branch::keys::TS] {
        assert!(snapshot.scan_prefix(prefix, None, 1)?.entries.is_empty());
    }
    Ok(())
}

struct AfterRelease<F>(Mutex<Option<F>>);

impl<F: FnOnce(u64) -> model::Result<()> + Send> KvDurabilityPort for AfterRelease<F> {
    fn after_commit(&self, _scope_id: u64, generation: u64) -> model::Result<()> {
        let callback = self.0.lock().take();
        if let Some(callback) = callback {
            callback(generation)?;
        }
        Ok(())
    }
}

#[test]
fn timestamp_cut_published_during_release_keeps_its_preimage() -> model::Result<()> {
    let dir = tempfile::tempdir()?;
    let pool = Arc::new(Pool::create_image(
        dir.path().join("concurrent-cut.img"),
        128 << 20,
        Limits::default(),
    )?);
    let raw = pool.raw_store();
    let branches = BranchStore::new(Arc::clone(&raw));
    let dataset = DatasetId(77);
    let key = "history";
    let user_key = branch_obj_key(dataset, key)?;
    branches.record_timestamp(1)?;
    pool.user_objects()
        .put_object_bytes(dataset, key, b"before", ObjectCondition::Any, &[])?;

    // Publish a cut and overwrite the object after the release batch commits. Native object
    // writes do not take the catalog lock, so their history can race explicit pruning.
    let late_timestamp = 2;
    let writer = Arc::clone(&pool);
    let writer_store = Arc::clone(&raw);
    let branches = branches.with_durability(Arc::new(AfterRelease(Mutex::new(Some(
        move |generation: u64| {
            let cut = branch::keys::branch_ts_key(late_timestamp, generation);
            writer_store.commit_kv_ops(
                &[KvOp::Put(&cut, &generation.to_be_bytes())],
                DEFAULT_KV_COMMIT_TIMEOUT,
            )?;
            writer.user_objects().put_object_bytes(
                dataset,
                key,
                b"after",
                ObjectCondition::Any,
                &[],
            )?;
            Ok(())
        },
    )))));
    assert_eq!(branches.prune_history_through(None)?, 1);
    assert!(matches!(
        branches.resolve_as_of(AsOfPoint::TimestampMs(1)),
        Err(model::Error::NotFound)
    ));
    let view = branches.open_view(
        &BranchId::main(),
        Some(AsOfPoint::TimestampMs(late_timestamp)),
    )?;
    let value = view.get(&user_key)?.ok_or(model::Error::NotFound)?;
    let (receipt, _) =
        crate::branch::keys::decode_receipt_payload(&value)?.ok_or(model::Error::NotFound)?;
    let mut bytes = Vec::new();
    pool.blob()
        .read_range(&receipt, 0, receipt.logical_bytes, &mut bytes)?;
    assert_eq!(bytes, b"before");
    Ok(())
}

#[test]
fn reopen_rejects_an_object_preimage_without_its_index_entry() -> model::Result<()> {
    let dir = tempfile::tempdir()?;
    let raw = open_test_store(&dir.path().join("object-legacy.img"), 64 << 20);
    let branches = BranchStore::new(Arc::clone(&raw));
    let ds = DatasetId(77);
    let user_key = branch_obj_key(ds, "legacy")?;
    let generation = 17;
    let (hist, index) = branch_hist_pair_keys(&user_key, generation)?;
    let receipt = model::PreparedReceipt {
        dataset_id: ds,
        operation_id: model::OperationId(1),
        content_hash: model::ChunkId::from_bytes(b"previous"),
        logical_bytes: 8,
    };
    let preimage = encode_object_preimage_bytes(Some((&receipt, &[])))?;
    let encoded = encode_live_overlay_value(&preimage, volume::tree::MAX_VALUE_BYTES)?;
    raw.commit_kv_ops(
        &[volume::KvOp::Put(&hist, &encoded)],
        volume::DEFAULT_KV_COMMIT_TIMEOUT,
    )?;

    let pending = raw.snapshot()?;
    assert!(!branch::is_history_index_ready(&pending)?);
    assert!(pending.get(&index)?.is_none());
    assert!(branch::is_branch_history_index_pending(
        &branches
            .changed_since(None, 0, None, 8)
            .expect_err("incomplete history"),
    ));
    drop(pending);

    let generation = raw.generation()?;
    let reopened = BranchStore::new(raw.clone());
    assert!(reopened.prune_history_through(None).is_err());
    assert!(reopened.record_timestamp(1).is_err());
    assert_eq!(generation, raw.generation()?);
    let failed = raw.snapshot()?;
    assert!(!branch::is_history_index_ready(&failed)?);
    assert!(
        failed
            .scan_prefix(branch::keys::HIST_GEN_META, None, 1)?
            .entries
            .is_empty()
    );
    assert!(failed.scan_prefix(HIST_GEN, None, 1)?.entries.is_empty());
    assert_eq!(failed.get(&hist)?.as_deref(), Some(encoded.as_slice()));
    drop(failed);
    raw.transaction(|tx| {
        tx.put(
            branch::keys::HIST_GEN_MARKER,
            &branch::keys::HIST_GEN_MARKER_VALUE,
        )
    })?;
    let generation = raw.generation()?;
    assert!(matches!(
        reopened.changed_since(None, 0, None, 8),
        Err(model::Error::Corruption(_))
    ));
    assert!(reopened.prune_history_through(None).is_err());
    assert_eq!(generation, raw.generation()?);
    Ok(())
}

#[test]
fn first_pin_stamps_empty_index_and_preserves_object_writes() -> model::Result<()> {
    let dir = tempfile::tempdir()?;
    let pool = Pool::create_image(
        dir.path().join("object-pending.img"),
        128 << 20,
        Limits::default(),
    )?;
    let raw = pool.raw_store();
    let branches = BranchStore::new(Arc::clone(&raw));
    let ds = DatasetId(77);
    let user_key = branch_obj_key(ds, "pending")?;

    let base = raw.snapshot()?.generation();
    branches.pin_history(
        ds,
        base,
        contracts::branch_cow::pins::HistoryPinKind::PitSaga,
        &BranchId::parse("first-pin")?,
    )?;
    pool.user_objects()
        .put_object_bytes(ds, "pending", b"new", ObjectCondition::Any, &[])?;

    let pending = raw.snapshot()?;
    assert!(branch::is_history_index_ready(&pending)?);
    let entries = pending.scan_prefix(HIST_GEN, None, 8)?.entries.clone();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].1, HistoryChangeKind::Put.encode());
    drop(pending);

    let branches = BranchStore::new(raw.clone());
    assert_eq!(
        raw.snapshot()?.scan_prefix(HIST_GEN, None, 8)?.entries,
        entries
    );
    let changes = branches.changed_since(Some(&user_key), base, None, 8)?;
    assert_eq!(changes.keys.len(), 1);
    assert_eq!(changes.keys[0].change, HistoryChangeKind::Put);
    Ok(())
}

#[test]
fn missing_marker_blocks_release_of_pins_and_timestamp_cuts() -> model::Result<()> {
    use contracts::branch_cow::pins::HistoryPinKind;
    let dir = tempfile::tempdir()?;
    let raw = open_test_store(&dir.path().join("missing.img"), 64 << 20);
    let branches = BranchStore::new(raw.clone());
    let base = branches.record_timestamp(100)?;
    let id = BranchId::parse("pinned")?;
    let kind = HistoryPinKind::PitSaga;
    let ds = DatasetId(77);
    branches.pin_history(ds, base, kind, &id)?;
    branches.put_main(b"race-key", b"published")?;
    raw.commit_kv_ops(
        &[KvOp::Delete(branch::keys::HIST_GEN_MARKER)],
        DEFAULT_KV_COMMIT_TIMEOUT,
    )?;
    let generation = raw.generation()?;
    let reopened = BranchStore::new(raw.clone());
    assert!(reopened.unpin_history(ds, base, kind, &id).is_err());
    assert!(reopened.prune_history_through(None).is_err());
    assert!(reopened.prune_unpinned_history().is_err());
    assert!(reopened.changed_since(None, base, None, 8).is_err());
    assert_eq!(generation, raw.generation()?);
    let snap = raw.snapshot()?;
    assert!(
        snap.get(&contracts::branch_cow::pins::key(
            base,
            contracts::branch_cow::pins::HistoryPinScope::Dataset(ds),
            kind,
            &id,
        ))?
        .is_some()
    );
    assert!(snap.get(&branch::keys::branch_ts_key(100, base))?.is_some());
    assert_eq!(snap.scan_prefix(HIST_GEN, None, 8)?.entries.len(), 1);
    Ok(())
}

#[test]
fn guide_history_reads_main_at_the_live_fork_timestamp() -> model::Result<()> {
    use contracts::branch::{BranchScope, CreateBranchReq, DeleteBranchReq};

    let dir = tempfile::tempdir()?;
    let image = dir.path().join("guide.img");

    let pool = Pool::create_image(&image, 128 << 20, Limits::default())?;
    let branches = BranchStore::with_clock(pool.raw_store(), Arc::new(|| 1_000));
    let ds = DatasetId(77);
    let key = "runbook.txt";
    pool.user_objects()
        .put_object_bytes(ds, key, b"runbook", ObjectCondition::Any, &[])?;
    let request = CreateBranchReq {
        branch_id: BranchId::parse("runbook-snapshot")?,
        parent_branch: Some(BranchId::main()),
        scope: BranchScope::Bucket("docs".into()),
        as_of: None,
        owner: None,
    };
    let fork = branches.create_branch_for_dataset(&request, ds)?;
    let at = AsOfPoint::TimestampMs(fork.base_timestamp_ms);
    let main = BranchId::main();
    assert_eq!(
        branches.open_view(&main, Some(at))?.as_of_generation(),
        fork.base_generation
    );

    pool.user_objects()
        .put_object_bytes(ds, key, b"updated", ObjectCondition::Any, &[])?;
    drop((branches, pool));
    let pool = Pool::open(&[image], Limits::default())?;
    let branches = BranchStore::new(pool.raw_store());
    let view = branches.open_view(&main, Some(at))?;
    let raw = view
        .get(&branch_obj_key(ds, key)?)?
        .ok_or(model::Error::NotFound)?;
    let receipt =
        filesystem::objects::decode_branch_receipt(&raw)?.ok_or(model::Error::NotFound)?;
    let mut body = Vec::new();
    pool.blob()
        .read_range(&receipt, 0, receipt.logical_bytes, &mut body)?;
    assert_eq!(body, b"runbook");
    drop(view);
    // At T3 the view must select the native mutation itself. An absent
    // preimage then delegates to the current object, as in visible_object.
    let after = AsOfPoint::TimestampMs(model::time::now_ms().saturating_add(1));
    let user_key = branch_obj_key(ds, key)?;
    let changes = branches.changed_since(Some(&user_key), fork.base_generation, None, 2)?;
    assert_eq!(changes.keys.len(), 1);
    let view = branches.open_view(&main, Some(after))?;
    assert_eq!(view.as_of_generation(), changes.keys[0].generation);
    assert!(view.get(&user_key)?.is_none());
    let objects = pool.user_objects();
    let info = objects.head_object(ds, key)?;
    body.clear();
    objects.get_range(&info, 0, info.size, &mut body)?;
    assert_eq!(body, b"updated");
    drop(view);

    // A second fork shares the write lookup. Removing it must preserve
    // the first fork's view of the overwrite.
    let second = branches.create_branch_for_dataset(
        &CreateBranchReq {
            branch_id: BranchId::parse("second-snapshot")?,
            ..request
        },
        ds,
    )?;
    branches.delete_branch(&DeleteBranchReq {
        branch_id: second.branch_id,
    })?;
    assert_eq!(branches.resolve_as_of(after)?, changes.keys[0].generation);

    branches.delete_branch(&DeleteBranchReq {
        branch_id: fork.branch_id,
    })?;
    for point in [at, after] {
        assert!(matches!(
            branches.resolve_as_of(point),
            Err(model::Error::NotFound)
        ));
    }
    assert_eq!(branches.prune_unpinned_history()?, 1);
    let snap = pool.raw_store().snapshot()?;
    for prefix in [
        branch::keys::TS,
        branch::keys::FORK_TS,
        branch::keys::FORK_WRITE_TS,
        HIST,
        HIST_GEN,
    ] {
        assert!(snap.scan_prefix(prefix, None, 1)?.entries.is_empty());
    }
    Ok(())
}

#[test]
fn child_index_protects_existing_cuts_and_leaf_skips_sibling_metadata() -> model::Result<()> {
    use super::{BranchScope, create_branch};
    use branch::{
        keys::{branch_meta_key, branch_ohist_branch_prefix},
        view::{CHILD_READY, child_edge},
    };
    let dir = tempfile::tempdir()?;
    let store = open_test_store(&dir.path().join("child-index.img"), 32 << 20);
    let branches = BranchStore::new(store.clone());
    let scope = BranchScope::Bucket("data".into());
    let parent = BranchId::parse("p")?;
    let leaf = BranchId::parse("p/leaf")?;
    create_branch(&branches, &parent, None, scope.clone())?;
    let child = create_branch(&branches, &leaf, Some(&parent), scope)?;
    let edge = child_edge(&child).unwrap();
    let view = branches.open_view(&parent, None)?;
    view.put(b"before", b"restart")?;
    let branches = BranchStore::new(store.clone());
    assert!(store.get(&edge)?.is_some());
    view.put(b"after", b"restart")?;
    let child_view = branches.open_view(&leaf, None)?;
    for key in [b"before".as_slice(), b"after"] {
        assert_eq!(child_view.get(key)?, None);
    }
    let unrelated = branch_meta_key(&BranchId::parse("sibling")?);
    store.transaction(|tx| tx.put(&unrelated, b"invalid"))?;
    child_view.put(b"leaf", b"ok")?;
    assert!(
        store
            .snapshot()?
            .scan_prefix(&branch_ohist_branch_prefix(&leaf), None, 1)?
            .entries
            .is_empty()
    );
    store.transaction(|tx| tx.delete(&unrelated))?;
    store.transaction(|tx| {
        tx.delete(CHILD_READY)?;
        tx.delete(&edge)
    })?;
    let generation = store.generation()?;
    let reopened = BranchStore::new(store.clone());
    assert!(store.get(&edge)?.is_none());
    assert!(store.get(CHILD_READY)?.is_none());
    assert_eq!(generation, store.generation()?);
    assert!(
        reopened
            .delete_branch(&contracts::branch::DeleteBranchReq { branch_id: parent })
            .is_err()
    );
    Ok(())
}
