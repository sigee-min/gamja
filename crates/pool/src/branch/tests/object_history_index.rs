use super::{
    AsOfPoint, BranchId, BranchStore, DatasetId, Limits, ObjectCondition, Pool, open_test_store,
};
use branch::keys::{HIST, HIST_GEN, HIST_GEN_CURSOR, HistoryChangeKind, branch_hist_pair_keys};
use contracts::{
    BlobPort,
    branch_cow::{branch_obj_key, encode_live_overlay_value, encode_object_preimage_bytes},
    storage::{KvCommitStatus, KvDurabilityPort},
};
use parking_lot::Mutex;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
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
    let branches = BranchStore::new(
        Arc::clone(&raw),
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    );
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

#[derive(Default)]
pub(super) struct InterruptAfterCutRelease(AtomicUsize);

impl KvDurabilityPort for InterruptAfterCutRelease {
    fn before_write(&self, _scope_id: u64) -> model::Result<()> {
        if self.0.fetch_add(1, Ordering::Relaxed) == 0 {
            Ok(())
        } else {
            Err(model::Error::OutcomeUnknown(
                "interrupted after cut release".into(),
            ))
        }
    }
}

#[test]
fn timestamp_cut_is_unavailable_after_restart_before_history_reclamation() -> model::Result<()> {
    let dir = tempfile::tempdir()?;
    let image = dir.path().join("released-cut.img");
    let format = contracts::branch::BranchFrameFormatSource::new_gjbr02();
    let raw = open_test_store(&image, 64 << 20);
    let branches = BranchStore::new(Arc::clone(&raw), format.clone());
    let cut = branches.put_main(b"key", b"before")?;
    let timestamp = AsOfPoint::TimestampMs(u64::MAX);
    assert_eq!(branches.resolve_as_of(timestamp)?, cut);
    let ceiling = branches.put_main(b"key", b"after")?;
    let (history, index) = branch_hist_pair_keys(b"key", ceiling)?;
    assert!(raw.snapshot()?.get(&history)?.is_some());

    let interrupted = branches.with_durability(Arc::new(InterruptAfterCutRelease::default()));
    assert!(matches!(
        interrupted.prune_history_through(Some(ceiling)),
        Err(model::Error::OutcomeUnknown(_))
    ));
    drop((interrupted, raw));

    let reopened = Arc::new(volume::Store::open(&[image], Limits::default())?);
    let branches = BranchStore::new(Arc::clone(&reopened), format);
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
    let branches = BranchStore::new(
        Arc::clone(&raw),
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    );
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
fn backfill_rejects_an_object_preimage_without_its_index_entry() -> model::Result<()> {
    let dir = tempfile::tempdir()?;
    let raw = open_test_store(&dir.path().join("object-legacy.img"), 64 << 20);
    let branches = BranchStore::new(
        Arc::clone(&raw),
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    );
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
            .expect_err("legacy history needs backfill"),
    ));
    drop(pending);

    assert!(matches!(
        branches.backfill_history_index_if_needed(),
        Err(model::Error::Corruption(message))
            if message.contains("object history pre-image is missing its generation index entry")
    ));
    let failed = raw.snapshot()?;
    assert!(!branch::is_history_index_ready(&failed)?);
    assert!(failed.get(HIST_GEN_CURSOR)?.is_none());
    assert!(failed.scan_prefix(HIST_GEN, None, 1)?.entries.is_empty());
    assert_eq!(failed.get(&hist)?.as_deref(), Some(encoded.as_slice()));
    Ok(())
}

#[test]
fn backfill_preserves_object_put_recorded_before_index_is_ready() -> model::Result<()> {
    let dir = tempfile::tempdir()?;
    let pool = Pool::create_image(
        dir.path().join("object-pending.img"),
        128 << 20,
        Limits::default(),
    )?;
    let raw = pool.raw_store();
    let branches = BranchStore::new(
        Arc::clone(&raw),
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    );
    let ds = DatasetId(77);
    let user_key = branch_obj_key(ds, "pending")?;

    // A store awaiting index backfill can already hold a history pin.
    let base = raw.snapshot()?.generation();
    let timestamp_key = branch::keys::branch_ts_key(1, base);
    raw.commit_kv_ops(
        &[volume::KvOp::Put(&timestamp_key, &base.to_be_bytes())],
        volume::DEFAULT_KV_COMMIT_TIMEOUT,
    )?;
    branches.pin_history(
        ds,
        base,
        contracts::branch_cow::pins::HistoryPinKind::PitSaga,
        &BranchId::parse("pending-backfill")?,
    )?;
    pool.user_objects()
        .put_object_bytes(ds, "pending", b"new", ObjectCondition::Any, &[])?;

    let pending = raw.snapshot()?;
    assert!(!branch::is_history_index_ready(&pending)?);
    let entries = pending.scan_prefix(HIST_GEN, None, 8)?.entries.clone();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].1, HistoryChangeKind::Put.encode());
    drop(pending);

    branches.backfill_history_index_if_needed()?;
    assert_eq!(
        raw.snapshot()?.scan_prefix(HIST_GEN, None, 8)?.entries,
        entries
    );
    let changes = branches.changed_since(Some(&user_key), base, None, 8)?;
    assert_eq!(changes.keys.len(), 1);
    assert_eq!(changes.keys[0].change, HistoryChangeKind::Put);
    Ok(())
}

struct InjectBeforeConditionalCommit<F>(Mutex<Option<F>>);

impl<F: FnOnce() -> model::Result<()> + Send> KvDurabilityPort
    for InjectBeforeConditionalCommit<F>
{
    fn commit_conditional_kv_ops(
        &self,
        _scope_id: u64,
        _encoded_ops: &[u8],
    ) -> model::Result<KvCommitStatus> {
        if let Some(inject) = self.0.lock().take() {
            inject()?;
        }
        Ok(KvCommitStatus::Unbridged)
    }
}

#[test]
fn backfill_retries_when_a_live_write_wins_after_planning() -> model::Result<()> {
    let dir = tempfile::tempdir()?;
    let pool = Pool::create_image(
        dir.path().join("object-backfill-race.img"),
        128 << 20,
        Limits::default(),
    )?;
    let raw = pool.raw_store();
    let branches = BranchStore::new(
        Arc::clone(&raw),
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    );
    let base = raw.snapshot()?.generation();
    let ds = DatasetId(77);
    branches.pin_history(
        ds,
        base,
        contracts::branch_cow::pins::HistoryPinKind::PitSaga,
        &BranchId::parse("backfill-race")?,
    )?;
    let legacy_key = b"race-key";
    let (hist, index) = branch_hist_pair_keys(legacy_key, base + 1)?;
    let (other_hist, other_index) = branch_hist_pair_keys(b"other-key", base + 1)?;
    let preimage = branch::keys::encode_tombstone();
    raw.commit_kv_ops(
        &[
            KvOp::Put(&hist, &preimage),
            KvOp::Put(&other_hist, &preimage),
        ],
        DEFAULT_KV_COMMIT_TIMEOUT,
    )?;

    let staged_entries = Arc::new(Mutex::new(None));
    let capture = Arc::clone(&staged_entries);
    let store = Arc::clone(&raw);
    let objects = pool.user_objects();
    let put = HistoryChangeKind::Put.encode();
    let delete = HistoryChangeKind::Delete.encode();
    let race = InjectBeforeConditionalCommit(Mutex::new(Some(move || {
        // The plan inferred Delete for this legacy record. Publish the authoritative Put
        // at that exact generation after the plan has already been encoded.
        store.commit_kv_ops(
            &[
                KvOp::Put(legacy_key, b"published"),
                KvOp::Put(&hist, &preimage),
                KvOp::Put(&index, &put),
            ],
            DEFAULT_KV_COMMIT_TIMEOUT,
        )?;
        objects.put_object_bytes(ds, "racing", b"new", ObjectCondition::Any, &[])?;
        objects.delete_object(ds, "racing", ObjectCondition::Any)?;
        let snapshot = store.snapshot()?;
        assert!(!branch::is_history_index_ready(&snapshot)?);
        let staged = snapshot.scan_prefix(HIST_GEN, None, 8)?.entries.clone();
        assert_eq!(staged.len(), 3);
        *capture.lock() = Some(staged);
        Ok(())
    })));
    branches
        .with_durability(Arc::new(race))
        .backfill_history_index()?;

    let mut expected = staged_entries
        .lock()
        .take()
        .expect("write injected before commit");
    expected.push((other_index, delete.to_vec()));
    expected.sort_unstable();
    let snapshot = raw.snapshot()?;
    assert!(branch::is_history_index_ready(&snapshot)?);
    assert_eq!(snapshot.scan_prefix(HIST_GEN, None, 8)?.entries, expected);
    let user_key = branch_obj_key(ds, "racing")?;
    let changes = branch::changed_since(&snapshot, Some(&user_key), base, None, 8)?;
    assert_eq!(
        changes
            .keys
            .iter()
            .map(|entry| entry.change)
            .collect::<Vec<_>>(),
        [HistoryChangeKind::Put, HistoryChangeKind::Delete]
    );
    Ok(())
}

#[test]
fn guide_history_reads_main_at_the_live_fork_timestamp() -> model::Result<()> {
    use contracts::branch::{BranchScope, CreateBranchReq, DeleteBranchReq};

    let dir = tempfile::tempdir()?;
    let image = dir.path().join("guide.img");
    let format = contracts::branch::BranchFrameFormatSource::new_gjbr02();
    let pool = Pool::create_image(&image, 128 << 20, Limits::default())?;
    let branches = BranchStore::with_clock(pool.raw_store(), Arc::new(|| 1_000), format.clone());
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
    let branches = BranchStore::new(pool.raw_store(), format);
    let view = branches.open_view(&main, Some(at))?;
    let raw = view
        .get(&branch_obj_key(ds, key)?)?
        .ok_or(model::Error::NotFound)?;
    let receipt = objects::decode_branch_receipt(&raw)?.ok_or(model::Error::NotFound)?;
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
fn child_index_rebuild_protects_existing_cuts_and_leaf_skips_sibling_metadata() -> model::Result<()>
{
    use super::{BranchScope, create_branch};
    use branch::{
        keys::{branch_meta_key, branch_ohist_branch_prefix},
        view::{CHILD_READY, child_edge},
    };
    let dir = tempfile::tempdir()?;
    let store = open_test_store(&dir.path().join("child-index.img"), 32 << 20);
    let branches = BranchStore::new(
        store.clone(),
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    );
    let scope = BranchScope::Bucket("data".into());
    let parent = BranchId::parse("p")?;
    let leaf = BranchId::parse("p/leaf")?;
    create_branch(&branches, &parent, None, scope.clone())?;
    let child = create_branch(&branches, &leaf, Some(&parent), scope)?;
    let edge = child_edge(&child).unwrap();
    // Simulate a catalog predating the child index.
    store.transaction(|tx| {
        tx.delete(CHILD_READY)?;
        tx.delete(&edge)
    })?;
    let view = branches.open_view(&parent, None)?;
    view.put(b"before", b"backfill")?;
    branches.backfill_history_index_if_needed()?;
    assert!(store.get(&edge)?.is_some());
    view.put(b"after", b"backfill")?;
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
    Ok(())
}
