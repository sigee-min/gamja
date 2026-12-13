mod frame_format;
mod object_history_index;

use super::*;
use crate::{
    Pool,
    gc::{OnlineGcConfig, OnlineGcEngine},
    test_support::pattern_bytes,
};
use contracts::{
    BlobPort,
    agent::OnlineGcRequest,
    block::{Attachment, BlockOwner, SECTOR_BYTES, VolumeId},
    branch::{
        AsOfPoint, BranchDiffKind, BranchId, BranchScope, BranchStatus, CreateBranchReq,
        DeleteBranchReq, DiffBranchReq, MergeBranchReq, MergeStrategy,
    },
    routing::{OwnerEpoch, ShardId},
};
use model::{DatasetId, ObjectCondition, ObjectReference, OperationId};
use std::{
    io::Cursor,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Instant,
};
use volume::{Limits, Store, device::Group};

fn open_test_store(path: &std::path::Path, capacity: u64) -> Arc<Store> {
    Arc::new(
        Store::new(
            Group::create_image(path, capacity).unwrap(),
            Limits::default(),
        )
        .unwrap(),
    )
}

fn create_branch(
    branches: &BranchStore,
    id: &BranchId,
    parent: Option<&BranchId>,
    scope: BranchScope,
) -> model::Result<contracts::branch::BranchRef> {
    branches.create_branch(&CreateBranchReq {
        branch_id: id.clone(),
        parent_branch: parent.cloned(),
        scope,
        as_of: None,
        owner: None,
    })
}

#[test]
fn branch_creation_is_o1_zero_copy_and_main_fast_path_bypasses() -> model::Result<()> {
    let dir = tempfile::tempdir()?;
    let store = open_test_store(&dir.path().join("o1.img"), 128 << 20);
    let branches = BranchStore::new(
        Arc::clone(&store),
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    );
    let payload = vec![b'x'; 2048];
    for batch in 0..4 {
        store.transaction(|tx| {
            for i in 0..50 {
                tx.put(
                    format!("data/item-{:04}", batch * 50 + i).as_bytes(),
                    &payload,
                )?;
            }
            Ok(())
        })?;
    }

    let before = store.telemetry().write_bytes;
    let started = Instant::now();
    let created = create_branch(
        &branches,
        &BranchId::parse("exp/fast-o1")?,
        None,
        BranchScope::Bucket("analytics".into()),
    )?;
    let elapsed = started.elapsed();
    assert!(store.telemetry().write_bytes.saturating_sub(before) < 4096);
    if std::env::var_os("GAMJA_TEST_FAST_SYNC").is_some_and(|v| v == "1") {
        assert!(elapsed.as_millis() < 100);
    }
    assert_eq!(
        (created.overlay_key_count, created.status),
        (0, BranchStatus::Active)
    );

    let snap = store.snapshot()?;
    let fast_none = branch::BranchView::open(&store, &snap, None, None)?;
    let fast_main = branch::BranchView::open(
        &store,
        &snap,
        Some(&BranchId::main()),
        Some(AsOfPoint::Latest),
    )?;
    assert!(
        matches!(fast_none, branch::BranchView::MainFast(_))
            && matches!(fast_main, branch::BranchView::MainFast(_))
    );
    assert_eq!(
        fast_main.get(b"data/item-0042")?.as_deref(),
        Some(payload.as_slice())
    );
    let scanned = fast_main.scan_prefix(b"data/", None, 10)?;
    assert_eq!(scanned.len(), 10);
    assert!(
        scanned
            .iter()
            .all(|(k, _)| !branch::keys::is_internal_branch_key(k))
    );
    Ok(())
}

#[test]
fn branch_isolation_nested_parent_time_travel_and_reopen_durability() -> model::Result<()> {
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("isolation.img");
    let clock = Arc::new(AtomicU64::new(1_000));
    let clock_c = Arc::clone(&clock);
    let (b_a, b_b, b_child) = (
        BranchId::parse("branch-a")?,
        BranchId::parse("branch-b")?,
        BranchId::parse("branch-a/child")?,
    );
    let (gen_t1, gen_t2);
    {
        let store = open_test_store(&img, 128 << 20);
        let branches = BranchStore::with_clock(
            Arc::clone(&store),
            Arc::new(move || clock_c.load(Ordering::Relaxed)),
            contracts::branch::BranchFrameFormatSource::new_gjbr02(),
        );
        gen_t1 = branches.put_main(b"app/k1", b"main-v1")?;
        branches.put_main(b"app/k2", b"main-v1-k2")?;
        branches.put_main(b"app/k3", b"main-v1-k3")?;
        branches.record_timestamp(1_000)?;

        create_branch(&branches, &b_a, None, BranchScope::Namespace("ns1".into()))?;
        create_branch(&branches, &b_b, None, BranchScope::Namespace("ns1".into()))?;
        let view_a = branches.open_view(&b_a, None)?;
        view_a.put(b"app/k1", b"a-v1")?;
        view_a.delete(b"app/k2")?;
        view_a.put(b"app/only-a", b"secret-a")?;

        create_branch(
            &branches,
            &b_child,
            Some(&b_a),
            BranchScope::Namespace("ns1".into()),
        )?;
        branches
            .open_view(&b_child, None)?
            .put(b"app/k3", b"child-k3")?;

        clock.store(2_000, Ordering::Relaxed);
        gen_t2 = branches.put_main(b"app/k1", b"main-v2")?;
        branches.delete_main(b"app/k3")?;
        branches.put_main(b"app/k4", b"main-v2-k4")?;

        assert!(store.get(b"app/only-a")?.is_none());
        assert_eq!(
            (
                store.get(b"app/k1")?.unwrap().as_ref(),
                store.get(b"app/k2")?.unwrap().as_ref()
            ),
            (b"main-v2".as_slice(), b"main-v1-k2".as_slice())
        );
        let view_b = branches.open_view(&b_b, None)?;
        assert_eq!(
            (
                view_b.get(b"app/only-a")?,
                view_b.get(b"app/k1")?.as_deref()
            ),
            (None, Some(b"main-v1".as_slice()))
        );
        assert_eq!(
            (
                view_a.get(b"app/k1")?.as_deref(),
                view_a.get(b"app/k2")?,
                view_a.get(b"app/only-a")?.as_deref()
            ),
            (Some(b"a-v1".as_slice()), None, Some(b"secret-a".as_slice()))
        );
    }

    let reopened = Arc::new(Store::new(
        Group::open(std::slice::from_ref(&img))?,
        Limits::default(),
    )?);
    let branches = BranchStore::new(
        Arc::clone(&reopened),
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    );
    let view_a = branches.open_view(&b_a, None)?;
    assert_eq!(
        (
            view_a.get(b"app/k1")?.as_deref(),
            view_a.get(b"app/k2")?,
            view_a.get(b"app/k3")?.as_deref(),
            view_a.get(b"app/k4")?
        ),
        (
            Some(b"a-v1".as_slice()),
            None,
            Some(b"main-v1-k3".as_slice()),
            None
        )
    );

    let view_child = branches.open_view(&b_child, None)?;
    assert_eq!(
        (
            view_child.get(b"app/k1")?.as_deref(),
            view_child.get(b"app/k2")?,
            view_child.get(b"app/k3")?.as_deref(),
            view_child.get(b"app/only-a")?.as_deref()
        ),
        (
            Some(b"a-v1".as_slice()),
            None,
            Some(b"child-k3".as_slice()),
            Some(b"secret-a".as_slice())
        )
    );
    assert_eq!(
        view_child
            .scan_merged(b"app/", None, 64)?
            .iter()
            .map(|(k, _)| k.as_slice())
            .collect::<Vec<_>>(),
        [b"app/k1".as_slice(), b"app/k3", b"app/only-a"]
    );

    let view_t1 = branches.open_view(&BranchId::main(), Some(AsOfPoint::Generation(gen_t1)))?;
    assert_eq!(
        (view_t1.get(b"app/k1")?.as_deref(), view_t1.get(b"app/k3")?),
        (Some(b"main-v1".as_slice()), None)
    );
    let view_ts = branches.open_view(&BranchId::main(), Some(AsOfPoint::TimestampMs(1_500)))?;
    assert_eq!(
        (
            view_ts.get(b"app/k1")?.as_deref(),
            view_ts.get(b"app/k3")?.as_deref(),
            view_ts.get(b"app/k4")?
        ),
        (
            Some(b"main-v1".as_slice()),
            Some(b"main-v1-k3".as_slice()),
            None
        )
    );
    assert_eq!(
        branches
            .open_view(&BranchId::main(), Some(AsOfPoint::Generation(gen_t2)))?
            .get(b"app/k1")?
            .as_deref(),
        Some(b"main-v2".as_slice())
    );
    Ok(())
}

#[test]
fn receipt_publication_inspects_the_merged_pre_write_record() -> model::Result<()> {
    let dir = tempfile::tempdir()?;
    let store = open_test_store(&dir.path().join("mutation.img"), 64 << 20);
    store.transaction(|tx| tx.put(b"obj/base", b"main-value"))?;
    let branches = BranchStore::new(
        Arc::clone(&store),
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    );
    let receipt = model::PreparedReceipt {
        dataset_id: DatasetId(1),
        operation_id: OperationId(7),
        content_hash: model::ChunkId::from_bytes(b"receipt"),
        logical_bytes: 7,
    };
    let parent = BranchId::parse("mutation/parent")?;
    create_branch(&branches, &parent, None, BranchScope::Bucket("b".into()))?;
    let view = branches.open_view(&parent, None)?;
    let put = |view: &BranchOverlayView, key: &[u8]| {
        view.put_receipt_with(key, &receipt, b"meta", |raw| Ok(raw.map(<[u8]>::to_vec)))
    };
    // The domain sees the exact inherited value, or absence, before publication.
    assert_eq!(
        put(&view, b"obj/base")?.as_deref(),
        Some(b"main-value".as_slice())
    );
    assert_eq!(put(&view, b"obj/new")?, None);
    assert_eq!(put(&view, b"obj/new")?, view.get(b"obj/new")?);
    // A low-level overlay tombstone masks the key. Object-level deletion records are
    // values interpreted by the object service instead, not by the generic overlay.
    view.delete(b"obj/new")?;
    assert_eq!(put(&view, b"obj/new")?, None);
    view.delete(b"obj/base")?;
    assert_eq!(put(&view, b"obj/base")?, None);

    let before = view.get(b"obj/new")?;
    let rejected = view.put_receipt_with(b"obj/new", &receipt, b"different-meta", |_| {
        Err::<(), _>(model::Error::Conflict(
            "inspection rejected publication".into(),
        ))
    });
    assert!(matches!(rejected, Err(model::Error::Conflict(_))));
    assert_eq!(view.get(b"obj/new")?, before);

    // A child resolves through its parent overlay chain.
    let child = BranchId::parse("mutation/child")?;
    create_branch(
        &branches,
        &child,
        Some(&parent),
        BranchScope::Bucket("b".into()),
    )?;
    let child_view = branches.open_view(&child, None)?;
    assert_eq!(put(&child_view, b"obj/new")?, before);
    assert_eq!(put(&child_view, b"obj/child")?, None);
    // The parent did not observe the child's writes.
    assert_eq!(put(&view, b"obj/child")?, None);
    Ok(())
}

#[test]
fn retention_window_roots_history_until_expiry_after_branch_drop() -> model::Result<()> {
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("gc-pin.img");
    let (base_payload, branch_payload) = (pattern_bytes(160_000, 701), pattern_bytes(160_000, 702));
    let branch_id = BranchId::parse("gc-pin-branch")?;
    use contracts::branch_cow::pins::HistoryPinKind;
    let window = BranchId::parse("gc-retention-window")?;
    let dataset = DatasetId(1);
    let (base_receipt, branch_receipt, cut);
    {
        let pool = Pool::create_image(&img, 768 << 20, Limits::default())?;
        let objects = pool.user_objects();
        let ObjectReference::Blob(rcpt) = objects
            .put_object(
                DatasetId(1),
                "base-obj",
                &mut Cursor::new(&base_payload),
                ObjectCondition::Missing,
                &[],
            )?
            .into_info()
            .reference
        else {
            panic!()
        };
        base_receipt = rcpt;
        pool.raw_store().seal_active_data_segments()?;

        let branches = BranchStore::new(
            pool.raw_store(),
            contracts::branch::BranchFrameFormatSource::new_gjbr02(),
        );
        cut = branches.record_timestamp(1_000)?;
        branches.pin_history(
            dataset,
            cut,
            HistoryPinKind::Retention {
                expires_at_ms: u64::MAX,
            },
            &window,
        )?;
        create_branch(
            &branches,
            &branch_id,
            None,
            BranchScope::Bucket("b1".into()),
        )?;

        branch_receipt = pool.blob().prepare(
            DatasetId(1),
            OperationId(44_444),
            &mut Cursor::new(&branch_payload),
        )?;
        pool.raw_store().transaction(|tx| {
            let key =
                crate::blob::keys::stage(branch_receipt.dataset_id, branch_receipt.operation_id);
            let mut stage = crate::blob::format::Stage::decode(&tx.get(&key)?.unwrap())?;
            stage.kind = crate::blob::format::StageKind::Committed;
            tx.put(&key, &stage.encode())
        })?;
        branches.open_view(&branch_id, None)?.put_receipt(
            b"branch-only-obj",
            &branch_receipt,
            b"meta",
        )?;
        pool.raw_store().seal_active_data_segments()?;

        let report_pinned = OnlineGcEngine::for_pool(&pool, OnlineGcConfig::default())?
            .run_once(OnlineGcRequest::default())?;
        assert!(report_pinned.ran && report_pinned.reclaimed_bytes == 0);
        for (rcpt, exp) in [
            (&base_receipt, &base_payload),
            (&branch_receipt, &branch_payload),
        ] {
            let mut got = Vec::new();
            pool.blob()
                .read_range(rcpt, 0, rcpt.logical_bytes, &mut got)?;
            assert_eq!(&got, exp);
        }
    }

    let pool = Pool::open(std::slice::from_ref(&img), Limits::default())?;
    let branches = BranchStore::new(
        pool.raw_store(),
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    );
    let mut got = Vec::new();
    pool.blob()
        .read_range(&branch_receipt, 0, branch_receipt.logical_bytes, &mut got)?;
    assert_eq!(got, branch_payload);
    branches.delete_branch(&DeleteBranchReq {
        branch_id: branch_id.clone(),
    })?;
    assert!(matches!(
        branches.get_branch(&branch_id),
        Err(model::Error::NotFound)
    ));
    pool.user_objects().put_object_bytes(
        DatasetId(1),
        "base-obj",
        b"overwritten",
        ObjectCondition::Any,
        &[],
    )?;
    let rep = OnlineGcEngine::for_pool(&pool, OnlineGcConfig::default())?
        .run_once(OnlineGcRequest::default())?;
    assert!(rep.ran);
    assert_eq!(active_pin_count(&pool.raw_store().snapshot()?)?, 0);
    assert_eq!(branches.resolve_as_of(AsOfPoint::TimestampMs(1_000))?, cut);
    let historical = branches.open_view(&BranchId::main(), Some(AsOfPoint::TimestampMs(1_000)))?;
    let object_key = contracts::branch_cow::branch_obj_key(DatasetId(1), "base-obj")?;
    let previous = historical.get(&object_key)?.ok_or(model::Error::NotFound)?;
    let (receipt, _) =
        super::keys::decode_receipt_payload(&previous)?.ok_or(model::Error::NotFound)?;
    assert_eq!(receipt, base_receipt);
    let mut historical_body = Vec::new();
    pool.blob()
        .read_range(&receipt, 0, receipt.logical_bytes, &mut historical_body)?;
    assert_eq!(historical_body, base_payload);
    assert!(matches!(
        pool.blob().read_range(
            &branch_receipt,
            0,
            branch_receipt.logical_bytes,
            &mut Vec::new()
        ),
        Err(model::Error::NotFound)
    ));
    drop(historical);
    assert_eq!(branches.prune_unpinned_history()?, 0);
    assert_eq!(branches.resolve_as_of(AsOfPoint::TimestampMs(1_000))?, cut);

    // Move the persisted deadline into the past to exercise expiry without a wall-clock wait.
    branches.pin_history(
        dataset,
        cut,
        HistoryPinKind::Retention { expires_at_ms: 1 },
        &window,
    )?;
    // Pin expiry deletes only the pin row; the shared timestamp-only cut and its KV history
    // survive ordinary pruning until explicitly released via prune_history_through.
    assert_eq!(branches.prune_unpinned_history()?, 0);
    assert_eq!(branches.resolve_as_of(AsOfPoint::TimestampMs(1_000))?, cut);
    let snap = pool.raw_store().snapshot()?;
    assert!(
        snap.scan_prefix(contracts::branch_cow::pins::PREFIX, None, 1)?
            .entries
            .is_empty(),
        "expired pin row must be deleted by ordinary pruning"
    );
    assert!(
        !snap
            .scan_prefix(branch::keys::TS, None, 1)?
            .entries
            .is_empty(),
        "shared timestamp cut must survive pin expiry and ordinary pruning"
    );
    assert!(
        !snap
            .scan_prefix(branch::keys::HIST, None, 1)?
            .entries
            .is_empty(),
        "history retained by a timestamp-only cut must survive pin expiry and ordinary pruning"
    );
    drop(snap);
    let ts_only_view =
        branches.open_view(&BranchId::main(), Some(AsOfPoint::TimestampMs(1_000)))?;
    let ts_only_meta = ts_only_view
        .get(&object_key)?
        .expect("timestamp-only cut metadata must remain readable after pin expiry");
    let (ts_only_receipt, _) =
        super::keys::decode_receipt_payload(&ts_only_meta)?.ok_or(model::Error::NotFound)?;
    assert_eq!(ts_only_receipt, base_receipt);
    drop(ts_only_view);

    // Explicit release removes both the timestamp cut and the retained history, allowing GC.
    assert!(branches.prune_history_through(None)? > 0);
    assert!(matches!(
        branches.resolve_as_of(AsOfPoint::TimestampMs(1_000)),
        Err(model::Error::NotFound)
    ));
    let snap = pool.raw_store().snapshot()?;
    for prefix in [
        branch::keys::HIST,
        branch::keys::HIST_GEN,
        branch::keys::TS,
        contracts::branch_cow::pins::PREFIX,
    ] {
        assert!(snap.scan_prefix(prefix, None, 1)?.entries.is_empty());
    }
    drop(snap);
    OnlineGcEngine::for_pool(&pool, OnlineGcConfig::default())?
        .run_once(OnlineGcRequest::default())?;
    assert!(matches!(
        pool.blob().read_range(&base_receipt, 0, 1, &mut Vec::new()),
        Err(model::Error::NotFound)
    ));

    Ok(())
}

#[test]
fn diff_is_o_delta_and_merge_supports_all_three_strategies() -> model::Result<()> {
    let dir = tempfile::tempdir()?;
    let store = open_test_store(&dir.path().join("merge.img"), 128 << 20);
    let branches = BranchStore::new(
        Arc::clone(&store),
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    );
    for i in 0..100 {
        branches.put_main(format!("k/{i:03}").as_bytes(), b"base-val")?;
    }

    let (b_ff, b_conflict, b_win, b_target) = (
        BranchId::parse("feat-ff")?,
        BranchId::parse("feat-conflict")?,
        BranchId::parse("feat-win")?,
        BranchId::parse("feat-target")?,
    );
    for b in [&b_ff, &b_conflict, &b_win, &b_target] {
        create_branch(&branches, b, None, BranchScope::Table("orders".into()))?;
    }

    let view_ff = branches.open_view(&b_ff, None)?;
    view_ff.put(b"k/new", b"added-1")?;
    view_ff.put(b"k/005", b"modified-5")?;
    view_ff.delete(b"k/009")?;

    let diff = branches.diff_branches(&DiffBranchReq {
        source_branch: b_ff.clone(),
        target_branch: BranchId::main(),
        prefix_hex: None,
        limit: None,
    })?;
    assert_eq!(
        diff.iter().map(|d| d.kind).collect::<Vec<_>>(),
        [
            BranchDiffKind::Modified,
            BranchDiffKind::Deleted,
            BranchDiffKind::Added
        ]
    );

    let ff = branches.merge_branch(&MergeBranchReq {
        source_branch: b_ff.clone(),
        target_branch: BranchId::main(),
        strategy: MergeStrategy::FastForward,
    })?;
    assert_eq!(
        (
            ff.merged_keys,
            ff.deleted_keys,
            ff.committed_generation.is_some()
        ),
        (2, 1, true)
    );
    assert_eq!(
        (
            store.get(b"k/new")?.as_deref(),
            store.get(b"k/005")?.as_deref(),
            store.get(b"k/009")?.is_none()
        ),
        (
            Some(b"added-1".as_slice()),
            Some(b"modified-5".as_slice()),
            true
        )
    );
    assert_eq!(branches.get_branch(&b_ff)?.status, BranchStatus::Merged);

    let view_c = branches.open_view(&b_conflict, None)?;
    view_c.put(b"k/005", b"conflict-5")?;
    view_c.put(b"k/other", b"clean-other")?;
    assert!(matches!(
        branches.merge_branch(&MergeBranchReq {
            source_branch: b_conflict.clone(),
            target_branch: BranchId::main(),
            strategy: MergeStrategy::FastForward
        }),
        Err(model::Error::Conflict(_))
    ));
    let fail = branches.merge_branch(&MergeBranchReq {
        source_branch: b_conflict,
        target_branch: BranchId::main(),
        strategy: MergeStrategy::FailOnConflict,
    })?;
    assert_eq!(
        (
            fail.conflicts.len(),
            fail.committed_generation,
            fail.merged_keys
        ),
        (1, None, 0)
    );
    assert!(
        store.get(b"k/other")?.is_none() && store.get(b"k/005")?.unwrap().as_ref() == b"modified-5"
    );

    branches
        .open_view(&b_target, None)?
        .put(b"k/010", b"target-10")?;
    branches
        .open_view(&b_win, None)?
        .put(b"k/010", b"source-wins-10")?;
    let win = branches.merge_branch(&MergeBranchReq {
        source_branch: b_win,
        target_branch: b_target.clone(),
        strategy: MergeStrategy::SourceWins,
    })?;
    assert_eq!(
        (
            win.overwritten_keys,
            win.merged_keys,
            win.committed_generation.is_some()
        ),
        (1, 1, true)
    );
    assert_eq!(
        branches
            .open_view(&b_target, None)?
            .get(b"k/010")?
            .as_deref(),
        Some(b"source-wins-10".as_slice())
    );
    Ok(())
}

#[test]
fn block_volume_cow_branch_clone_isolation_diff_and_restore() -> model::Result<()> {
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("block-cow.img");
    let store = open_test_store(&img, 128 << 20);
    let shard = crate::block::NativeBlockShard::new_for_test(Arc::clone(&store), ShardId(1));
    let access = contracts::block::Access {
        volume: VolumeId([0xAB; 16]),
        shard: ShardId(1),
        owner_epoch: OwnerEpoch(1),
        attachment: Attachment {
            generation: 1,
            writer: [0x11; 16],
        },
    };
    shard.create_volume(
        access.volume,
        access.owner_epoch,
        (SECTOR_BYTES * 64) as u64,
    )?;
    shard.attach(access.volume, access.owner_epoch, access.attachment)?;

    let initial: Vec<u8> = [0xAAu8, 0xBB, 0xCC]
        .into_iter()
        .flat_map(|b| vec![b; SECTOR_BYTES])
        .collect();
    shard.write(access, 0, &initial)?;

    store.flush_delta_overlay()?;
    let before = store.telemetry().write_bytes;
    let clone_id = BranchId::parse("vol-snap-1")?;
    let branch_vol = shard.clone_volume_cow_branch(access.volume, clone_id.clone(), None)?;
    assert!(store.telemetry().write_bytes.saturating_sub(before) < 4096);

    let s1_branch = vec![0xDDu8; SECTOR_BYTES];
    branch_vol.write(SECTOR_BYTES as u64, &s1_branch)?;
    branch_vol.discard(0, SECTOR_BYTES)?;

    let (mut main_buf, mut br_buf) = (vec![0u8; SECTOR_BYTES * 3], vec![0u8; SECTOR_BYTES * 3]);
    shard.read(access, 0, &mut main_buf)?;
    assert_eq!(main_buf, initial);
    branch_vol.read(0, &mut br_buf)?;
    assert_eq!(
        (
            &br_buf[..SECTOR_BYTES],
            &br_buf[SECTOR_BYTES..2 * SECTOR_BYTES],
            &br_buf[2 * SECTOR_BYTES..]
        ),
        (
            vec![0u8; SECTOR_BYTES].as_slice(),
            s1_branch.as_slice(),
            vec![0xCCu8; SECTOR_BYTES].as_slice()
        )
    );
    assert_eq!(branch_vol.diff(None)?.len(), 2);
    drop((branch_vol, shard, store));

    let reopened = Arc::new(Store::new(
        Group::open(std::slice::from_ref(&img))?,
        Limits::default(),
    )?);
    let shard = crate::block::NativeBlockShard::new_for_test(Arc::clone(&reopened), ShardId(1));
    let branch_vol = shard.open_volume_cow_branch(access.volume, clone_id, None)?;
    let rep = branch_vol.restore_to_main(MergeStrategy::FastForward)?;
    assert_eq!((rep.merged_keys, rep.deleted_keys), (1, 1));
    let mut restored_buf = vec![0u8; SECTOR_BYTES * 3];
    shard.read(access, 0, &mut restored_buf)?;
    assert_eq!(restored_buf, br_buf);
    branch_vol.delete()?;
    Ok(())
}

#[test]
fn block_volume_catalog_snapshot_restore_reverts_post_snapshot_writes_and_guards_attachment()
-> model::Result<()> {
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("block-restore.img");
    let store = open_test_store(&img, 128 << 20);
    let shard = crate::block::NativeBlockShard::new_for_test(Arc::clone(&store), ShardId(3));
    let vol_a = VolumeId([0xAA; 16]);
    let vol_b = VolumeId([0xBB; 16]);
    let epoch = OwnerEpoch(1);
    let att_a = Attachment {
        generation: 1,
        writer: [0x21; 16],
    };
    let access_a = contracts::block::Access {
        volume: vol_a,
        shard: ShardId(3),
        owner_epoch: epoch,
        attachment: att_a,
    };

    shard.create_volume(vol_a, epoch, (SECTOR_BYTES * 16) as u64)?;
    shard.create_volume(vol_b, epoch, (SECTOR_BYTES * 8) as u64)?;
    shard.attach(vol_a, epoch, att_a)?;

    // Write initial sectors 0 and 1 on vol_a.
    let s0_v1 = vec![0x11u8; SECTOR_BYTES];
    let s1_v1 = vec![0x22u8; SECTOR_BYTES];
    let mut initial = Vec::with_capacity(SECTOR_BYTES * 2);
    initial.extend_from_slice(&s0_v1);
    initial.extend_from_slice(&s1_v1);
    shard.write(access_a, 0, &initial)?;

    // Catalog listing discovers both volumes in O(#volumes) without scanning sectors.
    let listed = crate::block::list_block_volumes(&store, None, 64)?;
    assert_eq!(listed.len(), 2);
    let info_a = crate::block::get_block_volume(&store, None, vol_a)?.expect("vol_a exists");
    assert_eq!(info_a.shard, ShardId(3));
    assert_eq!(info_a.capacity_bytes, (SECTOR_BYTES * 16) as u64);
    assert_eq!(info_a.status, contracts::block::BlockVolumeStatus::Attached);

    // Take COW snapshot snap-1 while vol_a holds [0x11, 0x22, 0x00].
    let snap_id = BranchId::parse("snap-01020304-base")?;
    let cloned = shard.clone_volume_cow_branch(vol_a, snap_id.clone(), None)?;
    assert_eq!(cloned.bytes(), (SECTOR_BYTES * 16) as u64);

    // Mutate main AFTER snapshot: overwrite sector 0, discard sector 1, write new sector 2.
    shard.write(access_a, 0, &vec![0x99u8; SECTOR_BYTES])?;
    shard.discard(access_a, SECTOR_BYTES as u64, SECTOR_BYTES)?;
    shard.write(
        access_a,
        (SECTOR_BYTES * 2) as u64,
        &vec![0x77u8; SECTOR_BYTES],
    )?;

    let bs = BranchStore::new(
        Arc::clone(&store),
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    );
    // Cross-volume restore attempt fails closed.
    assert!(matches!(
        crate::block::restore_volume_cow_branch(&bs, None, vol_b, &snap_id),
        Err(model::Error::InvalidArgument(_))
    ));

    // Restoring while vol_a is still Attached MUST fail closed with Conflict!
    assert!(matches!(
        crate::block::restore_volume_cow_branch(&bs, Some(ShardId(3)), vol_a, &snap_id),
        Err(model::Error::Conflict(_))
    ));
    // Verify failed restore did NOT touch sector 0.
    let mut check_s0 = vec![0u8; SECTOR_BYTES];
    shard.read(access_a, 0, &mut check_s0)?;
    assert_eq!(check_s0, vec![0x99u8; SECTOR_BYTES]);

    // Detach vol_a, then execute real storage-layer snapshot restore!
    shard.detach(vol_a, epoch, att_a)?;
    let restored = crate::block::restore_volume_cow_branch(&bs, Some(ShardId(3)), vol_a, &snap_id)?;
    assert_eq!(restored.volume_id, vol_a.to_hex());
    assert_eq!(restored.branch_id, snap_id.as_str());
    assert_eq!(restored.restored_sectors, 2); // sectors 0 and 1 restored
    assert_eq!(restored.deleted_sectors, 1); // post-snapshot sector 2 deleted
    assert!(restored.committed_generation > cloned.base_generation());

    // Reopen store and verify actual sector bytes on disk reverted cleanly!
    drop((bs, cloned, shard, store));
    let reopened = Arc::new(Store::new(
        Group::open(std::slice::from_ref(&img))?,
        Limits::default(),
    )?);
    let shard2 = crate::block::NativeBlockShard::new_for_test(Arc::clone(&reopened), ShardId(3));
    let att_a2 = Attachment {
        generation: 2,
        writer: [0x21; 16],
    };
    shard2.attach(vol_a, epoch, att_a2)?;
    let access_a2 = contracts::block::Access {
        attachment: att_a2,
        ..access_a
    };
    let mut after = vec![0xFFu8; SECTOR_BYTES * 3];
    shard2.read(access_a2, 0, &mut after)?;
    assert_eq!(&after[..SECTOR_BYTES], s0_v1.as_slice());
    assert_eq!(&after[SECTOR_BYTES..SECTOR_BYTES * 2], s1_v1.as_slice());
    assert_eq!(
        &after[SECTOR_BYTES * 2..],
        vec![0u8; SECTOR_BYTES].as_slice()
    );
    Ok(())
}

#[test]
fn block_cow_snapshot_concurrent_restore_across_shared_store_volumes() -> model::Result<()> {
    use contracts::block::{Attachment, SECTOR_BYTES, VolumeId};
    use contracts::routing::ShardId;
    use std::sync::Barrier;

    const SECTORS: usize = 40; // spans >1 restore chunk (batch_size <= 32)
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("block-concurrent-restore.img");
    let store = open_test_store(&img, 64 << 20);
    let shard = crate::block::NativeBlockShard::new_for_test(Arc::clone(&store), ShardId(3));

    let vol_a = VolumeId([0x31; 16]);
    let vol_b = VolumeId([0x32; 16]);
    let epoch = OwnerEpoch(1);
    let att_a = Attachment {
        generation: 1,
        writer: [0x41; 16],
    };
    let att_b = Attachment {
        generation: 1,
        writer: [0x42; 16],
    };
    let access_a = contracts::block::Access {
        volume: vol_a,
        shard: ShardId(3),
        owner_epoch: epoch,
        attachment: att_a,
    };
    let access_b = contracts::block::Access {
        volume: vol_b,
        shard: ShardId(3),
        owner_epoch: epoch,
        attachment: att_b,
    };

    shard.create_volume(vol_a, epoch, (SECTOR_BYTES * SECTORS) as u64)?;
    shard.create_volume(vol_b, epoch, (SECTOR_BYTES * SECTORS) as u64)?;
    shard.attach(vol_a, epoch, att_a)?;
    shard.attach(vol_b, epoch, att_b)?;

    let base_a = vec![0x11u8; SECTOR_BYTES * SECTORS];
    let base_b = vec![0x22u8; SECTOR_BYTES * SECTORS];
    shard.write(access_a, 0, &base_a)?;
    shard.write(access_b, 0, &base_b)?;

    let snap_a_base = BranchId::parse("snap-conc-a-base")?;
    let snap_b_base = BranchId::parse("snap-conc-b-base")?;
    shard.clone_volume_cow_branch(vol_a, snap_a_base.clone(), None)?;
    shard.clone_volume_cow_branch(vol_b, snap_b_base.clone(), None)?;

    let post_a = vec![0xA1u8; SECTOR_BYTES * SECTORS];
    let post_b = vec![0xB2u8; SECTOR_BYTES * SECTORS];
    shard.write(access_a, 0, &post_a)?;
    shard.write(access_b, 0, &post_b)?;

    // Second snapshots capture the pre-restore state; restore must preserve their preimages.
    let snap_a_post = BranchId::parse("snap-conc-a-post")?;
    let snap_b_post = BranchId::parse("snap-conc-b-post")?;
    let branch_a_post = shard.clone_volume_cow_branch(vol_a, snap_a_post, None)?;
    let branch_b_post = shard.clone_volume_cow_branch(vol_b, snap_b_post, None)?;

    shard.detach(vol_a, epoch, att_a)?;
    shard.detach(vol_b, epoch, att_b)?;

    let bs = Arc::new(BranchStore::new(
        Arc::clone(&store),
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    ));
    let barrier = Arc::new(Barrier::new(3));

    let (bs_a, bar_a, id_a) = (Arc::clone(&bs), Arc::clone(&barrier), snap_a_base.clone());
    let t_a = std::thread::spawn(move || {
        bar_a.wait();
        crate::block::restore_volume_cow_branch(&bs_a, Some(ShardId(3)), vol_a, &id_a)
    });

    let (bs_b, bar_b, id_b) = (Arc::clone(&bs), Arc::clone(&barrier), snap_b_base.clone());
    let t_b = std::thread::spawn(move || {
        bar_b.wait();
        crate::block::restore_volume_cow_branch(&bs_b, Some(ShardId(3)), vol_b, &id_b)
    });

    let (bs_c, bar_c) = (Arc::clone(&bs), Arc::clone(&barrier));
    let t_c = std::thread::spawn(move || {
        bar_c.wait();
        bs_c.create_branch(&CreateBranchReq {
            branch_id: BranchId::parse("concurrent-pin-branch")?,
            parent_branch: None,
            scope: BranchScope::Bucket("concurrent-pin".into()),
            as_of: None,
            owner: None,
        })
    });

    let res_a = t_a.join().expect("restore vol_a thread")?;
    let res_b = t_b.join().expect("restore vol_b thread")?;
    t_c.join().expect("concurrent create_branch thread")?;

    assert_eq!(res_a.restored_sectors, SECTORS as u64);
    assert_eq!(res_b.restored_sectors, SECTORS as u64);
    assert_ne!(res_a.committed_generation, res_b.committed_generation);

    // Re-attach both volumes and verify exact restored bytes.
    let att_a2 = Attachment {
        generation: 2,
        writer: [0x41; 16],
    };
    let att_b2 = Attachment {
        generation: 2,
        writer: [0x42; 16],
    };
    shard.attach(vol_a, epoch, att_a2)?;
    shard.attach(vol_b, epoch, att_b2)?;
    let mut got_a = vec![0u8; SECTOR_BYTES * SECTORS];
    let mut got_b = vec![0u8; SECTOR_BYTES * SECTORS];
    shard.read(
        contracts::block::Access {
            attachment: att_a2,
            ..access_a
        },
        0,
        &mut got_a,
    )?;
    shard.read(
        contracts::block::Access {
            attachment: att_b2,
            ..access_b
        },
        0,
        &mut got_b,
    )?;
    assert_eq!(got_a, base_a);
    assert_eq!(got_b, base_b);

    // Pre-restore snapshots must still read their exact pre-restore bytes via preimages.
    let mut snap_got_a = vec![0u8; SECTOR_BYTES * SECTORS];
    let mut snap_got_b = vec![0u8; SECTOR_BYTES * SECTORS];
    branch_a_post.read(0, &mut snap_got_a)?;
    branch_b_post.read(0, &mut snap_got_b)?;
    assert_eq!(snap_got_a, post_a);
    assert_eq!(snap_got_b, post_b);
    Ok(())
}

#[test]
fn branch_ref_binary_frame_hardcut_rejects_corrupt_bad_magic_and_legacy_json() -> model::Result<()>
{
    let dir = tempfile::tempdir()?;
    let store = open_test_store(&dir.path().join("branch-hardcut.img"), 32 << 20);

    let samples = [
        contracts::branch::BranchRef {
            branch_id: BranchId::parse("exp/bin-1")?,
            parent_branch: Some(BranchId::parse("parent/v1")?),
            scope: BranchScope::Table("orders".into()),
            base_generation: 7,
            base_timestamp_ms: 1_700_000_000_123,
            created_at_ms: 1_700_000_000_456,
            overlay_key_count: 19,
            status: BranchStatus::Active,
            owner: None,
        },
        contracts::branch::BranchRef {
            branch_id: BranchId::parse("exp/bin-2")?,
            parent_branch: None,
            scope: BranchScope::Bucket("analytics".into()),
            base_generation: 1,
            base_timestamp_ms: 10,
            created_at_ms: 20,
            overlay_key_count: 0,
            status: BranchStatus::Merged,
            owner: None,
        },
        contracts::branch::BranchRef {
            branch_id: BranchId::parse("exp/bin-3")?,
            parent_branch: None,
            scope: BranchScope::Volume("vol-1".into()),
            base_generation: 2,
            base_timestamp_ms: 30,
            created_at_ms: 40,
            overlay_key_count: 5,
            status: BranchStatus::Deleted,
            owner: None,
        },
        contracts::branch::BranchRef {
            branch_id: BranchId::parse("exp/bin-4")?,
            parent_branch: None,
            scope: BranchScope::Namespace("ns-a".into()),
            base_generation: 3,
            base_timestamp_ms: 50,
            created_at_ms: 60,
            overlay_key_count: 8,
            status: BranchStatus::Active,
            owner: None,
        },
    ];
    for meta in &samples {
        let encoded =
            branch::codec::encode_branch_ref(meta, contracts::branch::BranchFrameFormat::Gjbr01)?;
        assert!(encoded.starts_with(b"GJBR01"));
        assert_eq!(branch::codec::decode_ref(&encoded)?, *meta);
    }

    // Seed a legacy catalog entry to verify reads reject tampering and legacy JSON.
    let branches = BranchStore::new(
        Arc::clone(&store),
        contracts::branch::BranchFrameFormatSource::new_gjbr01(),
    );
    let bid = BranchId::parse("exp/stored")?;
    let created = frame_format::seed_legacy_branch(
        &store,
        &CreateBranchReq {
            branch_id: bid.clone(),
            parent_branch: None,
            scope: BranchScope::Table("t1".into()),
            as_of: None,
            owner: None,
        },
    )?;
    let meta_key = branch::keys::branch_meta_key(&bid);
    let stored = store.get(&meta_key)?.expect("stored branch meta");
    assert!(stored.starts_with(b"GJBR01"));

    // Corrupt a byte inside the stored frame -> Error::Corruption.
    let mut corrupted = stored.to_vec();
    let mid = corrupted.len() / 2;
    corrupted[mid] ^= 0x55;
    store.transaction(|tx| tx.put(&meta_key, &corrupted))?;
    assert!(matches!(
        branches.get_branch(&bid),
        Err(model::Error::Corruption(_))
    ));

    // Bad magic -> Error::Corruption.
    let mut bad_magic = stored.to_vec();
    bad_magic[..6].copy_from_slice(b"NOPE01");
    store.transaction(|tx| tx.put(&meta_key, &bad_magic))?;
    assert!(matches!(
        branches.get_branch(&bid),
        Err(model::Error::Corruption(_))
    ));

    // Legacy JSON stored directly at \x82branch/<id> -> Error::Corruption (no fallback).
    let legacy_json = serde_json::to_vec(&created).unwrap();
    store.transaction(|tx| tx.put(&meta_key, &legacy_json))?;
    assert!(matches!(
        branches.get_branch(&bid),
        Err(model::Error::Corruption(_))
    ));
    Ok(())
}

#[test]
fn block_writes_hit_absent_fast_path_and_track_branch_pin_lifecycle() -> model::Result<()> {
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("block-pin-cache.img");
    let store = open_test_store(&img, 128 << 20);
    let shard = crate::block::NativeBlockShard::new_for_test(Arc::clone(&store), ShardId(7));
    let branches = BranchStore::new(
        Arc::clone(&store),
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    );
    assert!(Arc::ptr_eq(shard.pin_cache(), branches.pin_cache()));

    let access = contracts::block::Access {
        volume: VolumeId([0x55; 16]),
        shard: ShardId(7),
        owner_epoch: OwnerEpoch(1),
        attachment: Attachment {
            generation: 1,
            writer: [0x33; 16],
        },
    };
    shard.create_volume(
        access.volume,
        access.owner_epoch,
        (SECTOR_BYTES * 32) as u64,
    )?;
    shard.attach(access.volume, access.owner_epoch, access.attachment)?;

    // Starts conservatively UNKNOWN with 0 scans.
    assert_eq!(shard.pin_cache().state(), super::STATE_UNKNOWN);
    assert_eq!(shard.pin_cache().scan_count(), 0);

    // 1. First write performs 1 warmup scan and settles to ABSENT.
    shard.write(access, 0, &vec![0x11u8; SECTOR_BYTES])?;
    assert_eq!(shard.pin_cache().state(), super::STATE_ABSENT);
    assert_eq!(shard.pin_cache().scan_count(), 1);

    // Repeated block writes & discards hit O(1) ABSENT fast path (0 additional pin scans!).
    for idx in 1..16u64 {
        shard.write(
            access,
            idx * SECTOR_BYTES as u64,
            &vec![(idx as u8) + 0x20; SECTOR_BYTES],
        )?;
    }
    shard.discard(access, 15 * SECTOR_BYTES as u64, SECTOR_BYTES)?;
    assert_eq!(shard.pin_cache().state(), super::STATE_ABSENT);
    assert_eq!(
        shard.pin_cache().scan_count(),
        1,
        "repeated writes/discards with zero pins must incur 0 scans after warmup"
    );

    // 2. Creating a branch/snapshot immediately flips shared cache to PRESENT before commit.
    let snap_a = BranchId::parse("snap-pin-a")?;
    let branch_a = shard.clone_volume_cow_branch(access.volume, snap_a.clone(), None)?;
    assert_eq!(shard.pin_cache().state(), super::STATE_PRESENT);

    // Very next block write MUST see PRESENT and record accurate COW preimage for snap_a.
    shard.write(access, 0, &vec![0xAAu8; SECTOR_BYTES])?;
    let scans_after_present_write = shard.pin_cache().scan_count();
    assert_eq!(scans_after_present_write, 2);
    let mut snap_a_s0 = vec![0u8; SECTOR_BYTES];
    branch_a.read(0, &mut snap_a_s0)?;
    assert_eq!(
        snap_a_s0,
        vec![0x11u8; SECTOR_BYTES],
        "snap_a must see pre-mutation sector 0 via recorded COW preimage"
    );

    // Create a second branch while sector 0 is 0xAA.
    let snap_b = BranchId::parse("snap-pin-b")?;
    let branch_b = shard.clone_volume_cow_branch(access.volume, snap_b.clone(), None)?;
    assert_eq!(shard.pin_cache().state(), super::STATE_PRESENT);

    // Deleting snap_a transitions to UNKNOWN; next write re-verifies once, sees snap_b still
    // pinned, settles back to PRESENT, and preserves snap_b's preimage (0xAA).
    branch_a.delete()?;
    assert_eq!(shard.pin_cache().state(), super::STATE_UNKNOWN);
    shard.write(access, 0, &vec![0xBBu8; SECTOR_BYTES])?;
    assert_eq!(shard.pin_cache().state(), super::STATE_PRESENT);
    assert_eq!(shard.pin_cache().scan_count(), 3);
    let mut snap_b_s0 = vec![0u8; SECTOR_BYTES];
    branch_b.read(0, &mut snap_b_s0)?;
    assert_eq!(
        snap_b_s0,
        vec![0xAAu8; SECTOR_BYTES],
        "snap_b must still receive COW preimages after snap_a is deleted"
    );

    // 3. Deleting the last branch transitions to UNKNOWN; next write re-verifies once and
    // settles cleanly back to ABSENT, resuming 0-scan fast path on subsequent writes!
    branch_b.delete()?;
    assert_eq!(shard.pin_cache().state(), super::STATE_UNKNOWN);
    shard.write(access, 0, &vec![0xCCu8; SECTOR_BYTES])?;
    assert_eq!(shard.pin_cache().state(), super::STATE_ABSENT);
    assert_eq!(shard.pin_cache().scan_count(), 4);

    for idx in 1..12u64 {
        shard.write(
            access,
            idx * SECTOR_BYTES as u64,
            &vec![0xDDu8; SECTOR_BYTES],
        )?;
    }
    shard.discard(access, 11 * SECTOR_BYTES as u64, SECTOR_BYTES)?;
    assert_eq!(shard.pin_cache().state(), super::STATE_ABSENT);
    assert_eq!(
        shard.pin_cache().scan_count(),
        4,
        "writes/discards after deleting last branch must resume 0-scan ABSENT fast path"
    );
    Ok(())
}

#[test]
fn block_approval_checkpoint_shares_pin_cache_and_records_preimages_when_pinned()
-> model::Result<()> {
    use crate::block::approval::{Mutation, Request, View, checkpoint};
    use bytes::Bytes;
    use volume::journal::{
        Shard,
        approval::{ApprovalJournal, BatchOutcomes, BatchRecord, Executor, Work},
    };

    let dir = tempfile::tempdir()?;
    let store = open_test_store(&dir.path().join("approval-pin-cache.img"), 64 << 20);
    let shard = crate::block::NativeBlockShard::new_for_test(Arc::clone(&store), ShardId(4));
    let access = contracts::block::Access {
        volume: VolumeId([0x66; 16]),
        shard: ShardId(4),
        owner_epoch: OwnerEpoch(2),
        attachment: Attachment {
            generation: 1,
            writer: [0x44; 16],
        },
    };
    shard.create_volume(access.volume, access.owner_epoch, (SECTOR_BYTES * 8) as u64)?;
    shard.attach(access.volume, access.owner_epoch, access.attachment)?;

    let backings = store
        .stable_backing_ids()?
        .expect("image store has stable backing id");
    store.approve_backings(&backings)?;
    let container = store.block_container();
    let journal = ApprovalJournal::recover(
        [
            Shard::create_embedded(container, Arc::clone(&store), 0)?,
            Shard::create_embedded(container, Arc::clone(&store), 1)?,
        ],
        |_, _, _| unreachable!("fresh journal"),
    )?;
    let executor = Executor::<_, _, 4>::new(journal)?;
    let view = View::new(Arc::clone(&store))?;

    let submit_and_checkpoint = |offset: u64, fill: u8| -> model::Result<()> {
        let req = Request::new(access, offset, SECTOR_BYTES)?;
        let receipt = executor.register(req.footprint())?;
        executor.prepared(
            receipt,
            req.prepare(&shard, Some(Bytes::from(vec![fill; SECTOR_BYTES])))?,
        )?;
        let outcomes = executor
            .dispatch_batch(
                std::time::Duration::ZERO,
                |work: Work<'_, Mutation>| match work {
                    Work::Mutations(items, publication) => {
                        let (r, m) = items.into_iter().next().unwrap();
                        let outcome = m.prepare_batch(&shard, &view, &publication).and_then(
                            |(mut stage, ctx)| {
                                let (epoch, encoded, body) = stage.batch_parts();
                                let frames = std::slice::from_ref(&body);
                                let mut records = [BatchRecord {
                                    batch_index: 0,
                                    epoch,
                                    encoded,
                                    descriptor: &[],
                                    frames,
                                }];
                                publication.commit_batch(&mut records, |_, payload, record| {
                                    ctx.project(&view, payload, record)
                                })?;
                                ctx.record_access(&shard);
                                Ok(())
                            },
                        );
                        BatchOutcomes::single((r, outcome))
                    }
                    Work::Barrier(..) => unreachable!("no barriers"),
                },
            )?
            .expect("ready Block command");
        assert_eq!(outcomes.len(), 1);
        let (actual, outcome) = outcomes.into_iter().next().unwrap();
        assert_eq!(actual, receipt);
        outcome?;
        let cut = executor.checkpoint_prepared(
            4,
            |_| Ok(()),
            |_, tx, payload, record, decision| checkpoint(tx, payload, record, decision),
            |cut| view.retire(cut),
        )?;
        assert_eq!(cut.count(), 1);
        Ok(())
    };

    // First approval checkpoint warms cache (1 scan -> ABSENT).
    submit_and_checkpoint(0, 0x21)?;
    assert_eq!(shard.pin_cache().state(), super::STATE_ABSENT);
    assert_eq!(shard.pin_cache().scan_count(), 1);

    // Subsequent approval checkpoints hit O(1) ABSENT fast path (0 additional scans!).
    submit_and_checkpoint(SECTOR_BYTES as u64, 0x22)?;
    submit_and_checkpoint((2 * SECTOR_BYTES) as u64, 0x23)?;
    assert_eq!(shard.pin_cache().scan_count(), 1);

    // Create a COW snapshot; next approval checkpoint MUST flip to PRESENT and preserve 0x21!
    let snap_id = BranchId::parse("snap-approval-1")?;
    let snap = shard.clone_volume_cow_branch(access.volume, snap_id, None)?;
    assert_eq!(shard.pin_cache().state(), super::STATE_PRESENT);

    submit_and_checkpoint(0, 0x99)?;
    assert_eq!(shard.pin_cache().scan_count(), 2);

    let mut snap_s0 = vec![0u8; SECTOR_BYTES];
    snap.read(0, &mut snap_s0)?;
    assert_eq!(snap_s0, vec![0x21u8; SECTOR_BYTES]);

    // Deleting snapshot returns approval checkpoints to O(1) ABSENT fast path after 1 verify scan.
    snap.delete()?;
    assert_eq!(shard.pin_cache().state(), super::STATE_UNKNOWN);
    submit_and_checkpoint(0, 0x77)?;
    assert_eq!(shard.pin_cache().state(), super::STATE_ABSENT);
    assert_eq!(shard.pin_cache().scan_count(), 3);
    submit_and_checkpoint(SECTOR_BYTES as u64, 0x88)?;
    assert_eq!(shard.pin_cache().scan_count(), 3);
    Ok(())
}

#[test]
fn branch_overlay_write_batch_zero_cow_gen_bump_and_wal_crash_recovery() -> model::Result<()> {
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("branch-wal.img");
    let parent_id = BranchId::parse("exp/wal-parent")?;
    let child_id = BranchId::parse("exp/wal-child")?;
    let gen_after_setup;
    {
        let store = open_test_store(&img, 128 << 20);
        let branches = BranchStore::new(
            Arc::clone(&store),
            contracts::branch::BranchFrameFormatSource::new_gjbr02(),
        );
        branches.put_main(b"k/base", b"base-v1")?;
        branches.put_main(b"k/del", b"del-v1")?;
        create_branch(
            &branches,
            &parent_id,
            None,
            BranchScope::Namespace("ns-wal".into()),
        )?;
        let parent_view = branches.open_view(&parent_id, None)?;
        parent_view.put(b"k/seed", b"seed-v1")?;

        create_branch(
            &branches,
            &child_id,
            Some(&parent_id),
            BranchScope::Namespace("ns-wal".into()),
        )?;

        store.flush_delta_overlay()?;
        gen_after_setup = store.generation()?;

        // Batch with new keys, duplicate key in same batch, overwrite of existing key, and tombstone.
        parent_view.write_batch(&[
            (b"k/a", Some(b"val-a1")),
            (b"k/a", Some(b"val-a2")),
            (b"k/seed", Some(b"seed-v2")),
            (b"k/del", None),
        ])?;
        assert_eq!(store.generation()?, gen_after_setup);
        assert!(store.overlay_pending_ops() > 0);
        assert_eq!(branches.get_branch(&parent_id)?.overlay_key_count, 3);

        // Concurrent per-branch overlay writes stay race-free on overlay_key_count and zero CoW bumps.
        std::thread::scope(|scope| {
            for t in 0..4usize {
                let b_view = branches.open_view(&parent_id, None).unwrap();
                scope.spawn(move || {
                    for i in 0..5usize {
                        let k = format!("k/conc-{t}-{i}");
                        let v = format!("v-{t}-{i}");
                        b_view.put(k.as_bytes(), v.as_bytes()).unwrap();
                    }
                });
            }
        });
        assert_eq!(store.generation()?, gen_after_setup);
        assert!(store.overlay_pending_ops() > 0);
        assert_eq!(branches.get_branch(&parent_id)?.overlay_key_count, 23);
    }

    // Reopen via Store::open without manual flush -> RPO=0 WAL recovery preserves all overlay state.
    let reopened = Arc::new(Store::open(std::slice::from_ref(&img), Limits::default())?);
    assert_eq!(reopened.generation()?, gen_after_setup);
    let branches = BranchStore::new(
        Arc::clone(&reopened),
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    );
    assert_eq!(branches.get_branch(&parent_id)?.overlay_key_count, 23);
    let view = branches.open_view(&parent_id, None)?;
    assert_eq!(view.get(b"k/a")?.as_deref(), Some(b"val-a2".as_slice()));
    assert_eq!(view.get(b"k/seed")?.as_deref(), Some(b"seed-v2".as_slice()));
    assert_eq!(view.get(b"k/del")?, None);
    assert_eq!(
        view.get(b"k/conc-3-4")?.as_deref(),
        Some(b"v-3-4".as_slice())
    );
    assert_eq!(view.get(b"k/base")?.as_deref(), Some(b"base-v1".as_slice()));

    // Fast-forward merge from child into parent MUST still detect parent's WAL overlay mutation after reopen.
    let ff_err = branches
        .merge_branch(&MergeBranchReq {
            source_branch: child_id,
            target_branch: parent_id,
            strategy: MergeStrategy::FastForward,
        })
        .unwrap_err();
    assert!(matches!(ff_err, model::Error::Conflict(_)));
    Ok(())
}

#[test]
fn pool_branch_catalog_overlay_and_merge_route_through_bridge_and_tier1_quorum() -> model::Result<()>
{
    use crate::{
        approval::Runtime,
        test_support::{DispatchWorkers, create_image, grp_id, rep_id},
    };
    use contracts::{replication::AuthorityTerm, storage::KvDurabilityPort};
    use parking_lot::Mutex;
    use replication::{
        ApprovalApplyPort, CatchupLog, DEFAULT_MAX_CATCHUP_BYTES, QuorumConfig, QuorumCoordinator,
        QuorumPeer, ReplState, ReplicaApplier, ReplicatedLog,
    };
    use std::sync::atomic::AtomicBool;

    struct FencingPoolBranchBridge {
        fenced: AtomicBool,
        before_writes: AtomicU64,
        kv_commits: Mutex<Vec<Vec<u8>>>,
        after_commits: AtomicU64,
    }

    impl FencingPoolBranchBridge {
        fn new() -> Self {
            Self {
                fenced: AtomicBool::new(false),
                before_writes: AtomicU64::new(0),
                kv_commits: Mutex::new(Vec::new()),
                after_commits: AtomicU64::new(0),
            }
        }

        fn reset(&self) {
            self.before_writes.store(0, Ordering::Relaxed);
            self.kv_commits.lock().clear();
            self.after_commits.store(0, Ordering::Relaxed);
        }
    }

    impl KvDurabilityPort for FencingPoolBranchBridge {
        fn before_write(&self, _scope_id: u64) -> model::Result<()> {
            self.before_writes.fetch_add(1, Ordering::Relaxed);
            if self.fenced.load(Ordering::Acquire) {
                return Err(model::Error::OutcomeUnknown("branch bridge fenced".into()));
            }
            Ok(())
        }

        fn commit_kv_ops(&self, _scope_id: u64, encoded_ops: &[u8]) -> model::Result<bool> {
            assert_eq!(&encoded_ops[..4], b"TKV1");
            self.kv_commits.lock().push(encoded_ops.to_vec());
            Ok(false)
        }

        fn after_commit(&self, _scope_id: u64, _generation: u64) -> model::Result<()> {
            self.after_commits.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }
    }

    let dir = tempfile::tempdir()?;
    let store = open_test_store(&dir.path().join("bridge-pool.img"), 64 << 20);
    let bridge = Arc::new(FencingPoolBranchBridge::new());
    let branches = BranchStore::with_bridge(
        Arc::clone(&store),
        bridge.clone(),
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    );

    let b1 = BranchId::parse("exp/bridge-1")?;
    let b2 = BranchId::parse("exp/bridge-2")?;
    bridge.reset();
    branches.record_timestamp(5_000)?;
    create_branch(&branches, &b1, None, BranchScope::Namespace("ns".into()))?;
    create_branch(&branches, &b2, None, BranchScope::Namespace("ns".into()))?;
    let view1 = branches.open_view(&b1, None)?;
    view1.put(b"\x82tbl/\x00\x00\x00\x00\x00\x00\x00\x01/row/k1", b"v1")?;
    assert_eq!(bridge.before_writes.load(Ordering::Relaxed), 4);
    assert_eq!(bridge.kv_commits.lock().len(), 4);
    assert_eq!(bridge.after_commits.load(Ordering::Relaxed), 4);

    // Branch-to-branch merge and delete_branch both invoke the bridge.
    bridge.reset();
    branches.merge_branch(&MergeBranchReq {
        source_branch: b1.clone(),
        target_branch: b2.clone(),
        strategy: MergeStrategy::SourceWins,
    })?;
    branches.delete_branch(&DeleteBranchReq {
        branch_id: b1.clone(),
    })?;
    // 1 merge commit + 1 durable deletion fence + 1 overlay cleanup batch + 1 final marker delete.
    assert_eq!(bridge.kv_commits.lock().len(), 4);

    // Fencing rejects every branch catalog, overlay, pre-image, and merge operation fail-closed.
    bridge.fenced.store(true, Ordering::Release);
    assert!(matches!(
        branches.record_timestamp(6_000),
        Err(model::Error::OutcomeUnknown(_))
    ));
    assert!(matches!(
        branches.put_main(b"app/blocked", b"v"),
        Err(model::Error::OutcomeUnknown(_))
    ));
    assert!(store.get(b"app/blocked")?.is_none());
    assert!(matches!(
        branches.delete_main(b"app/blocked"),
        Err(model::Error::OutcomeUnknown(_))
    ));
    assert!(matches!(
        create_branch(
            &branches,
            &BranchId::parse("exp/fenced")?,
            None,
            BranchScope::Namespace("ns".into())
        ),
        Err(model::Error::OutcomeUnknown(_))
    ));
    let view2 = branches.open_view(&b2, None)?;
    assert!(matches!(
        view2.put(b"k/blocked", b"v"),
        Err(model::Error::OutcomeUnknown(_))
    ));
    assert_eq!(view2.get(b"k/blocked")?, None);
    assert!(matches!(
        branches.merge_branch(&MergeBranchReq {
            source_branch: b2.clone(),
            target_branch: BranchId::main(),
            strategy: MergeStrategy::SourceWins,
        }),
        Err(model::Error::OutcomeUnknown(_))
    ));
    assert!(matches!(
        branches.delete_branch(&DeleteBranchReq {
            branch_id: b2.clone()
        }),
        Err(model::Error::OutcomeUnknown(_))
    ));
    assert!(branches.get_branch(&b2).is_ok());

    // Real Tier-1 Follower fencing + Primary quorum replication via PoolApprovalBranchBridge.
    let limits = Limits::default();
    let img_p = create_image(dir.path(), "br-p.img", 256 << 20, limits.clone())?;
    let img_f = create_image(dir.path(), "br-f.img", 256 << 20, limits.clone())?;
    let rt_p = Runtime::open(std::slice::from_ref(&img_p), limits.clone())?;
    let rt_f = Runtime::open(std::slice::from_ref(&img_f), limits)?;
    rt_f.set_follower_mode();

    let (group, rep_p, rep_f) = (grp_id(77), rep_id(1), rep_id(2));
    let applier_f = Arc::new(ReplicaApplier::new(
        group,
        rep_f,
        rt_f.clone(),
        Arc::new(ReplState::new(rt_f.pool().raw_store())),
        Arc::new(CatchupLog::open(
            dir.path().join("br-cl-f"),
            rt_f.pool().raw_store(),
            DEFAULT_MAX_CATCHUP_BYTES,
        )?),
    )?);
    let coord = QuorumCoordinator::new(
        QuorumConfig::new(group, rep_p, AuthorityTerm(1)),
        vec![QuorumPeer {
            replica: rep_f,
            node: "follower".into(),
            client: applier_f,
        }],
        Arc::new(ReplState::new(rt_p.pool().raw_store())),
        ReplicatedLog::new(
            group,
            rep_p,
            &(rt_p.clone() as Arc<dyn ApprovalApplyPort>),
            Arc::new(CatchupLog::open(
                dir.path().join("br-cl-p"),
                rt_p.pool().raw_store(),
                DEFAULT_MAX_CATCHUP_BYTES,
            )?),
        )?,
    )?;
    rt_p.attach_quorum(coord.clone())?;
    let workers = DispatchWorkers::start(&rt_p, 1);

    let f_branches = BranchStore::with_runtime(
        rt_f.pool().raw_store(),
        rt_f.clone(),
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    );
    assert!(matches!(
        create_branch(
            &f_branches,
            &BranchId::parse("exp/follower-blocked")?,
            None,
            BranchScope::Namespace("ns".into())
        ),
        Err(model::Error::Conflict(_))
    ));

    let p_branches = BranchStore::with_runtime(
        rt_p.pool().raw_store(),
        rt_p.clone(),
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    );
    let rep_b = BranchId::parse("exp/replicated")?;
    create_branch(
        &p_branches,
        &rep_b,
        None,
        BranchScope::Namespace("ns".into()),
    )?;
    let p_view = p_branches.open_view(&rep_b, None)?;
    p_view.put(b"tbl/row-1", b"quorum-val-1")?;
    // Commit one follow-up op so follower learns commit order of `p_view.put`.
    p_branches.record_timestamp(9_999)?;
    // Follower has replicated branch catalog + overlay entry via Tier-1 TKV1 projection.
    assert_eq!(f_branches.get_branch(&rep_b)?.branch_id, rep_b);
    let f_view = f_branches.open_view(&rep_b, None)?;
    assert_eq!(
        f_view.get(b"tbl/row-1")?.as_deref(),
        Some(b"quorum-val-1".as_slice())
    );
    assert!(matches!(
        f_view.put(b"tbl/row-1", b"follower-bypass"),
        Err(model::Error::Conflict(_))
    ));

    workers.shutdown()?;
    coord.shutdown();
    Ok(())
}

#[test]
fn nested_child_branch_isolates_newer_parent_writes_merges_and_reopen() -> model::Result<()> {
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("nested-isolation.img");
    let parent = BranchId::parse("nested-parent")?;
    let child = BranchId::parse("nested-child")?;
    let grandchild = BranchId::parse("nested-grandchild")?;
    let helper = BranchId::parse("nested-helper")?;

    {
        let store = open_test_store(&img, 64 << 20);
        let branches = BranchStore::new(
            Arc::clone(&store),
            contracts::branch::BranchFrameFormatSource::new_gjbr02(),
        );
        branches.put_main(b"n/k1", b"main-k1")?;
        branches.put_main(b"n/k2", b"main-k2")?;
        branches.put_main(b"n/k3", b"main-k3")?;
        branches.put_main(b"n/k4", b"main-k4")?;

        create_branch(
            &branches,
            &parent,
            None,
            BranchScope::Namespace("ns".into()),
        )?;
        let p_view = branches.open_view(&parent, None)?;
        p_view.put(b"n/k1", b"p-v1")?;
        p_view.put(b"n/k2", b"p-v2")?;
        p_view.delete(b"n/k3")?;

        // Branch `child` from `parent` here (`base_target_overlay_gen` = parent's current overlay gen).
        create_branch(
            &branches,
            &child,
            Some(&parent),
            BranchScope::Namespace("ns".into()),
        )?;

        // Mutate `parent` AFTER `child` branched: overwrite k1, delete k2, revive k3, add k5,
        // and overwrite k4 (which had NOT been in parent before `child` branched!).
        p_view.put(b"n/k1", b"p-v2-after-child")?;
        p_view.delete(b"n/k2")?;
        p_view.put(b"n/k3", b"p-revived-after-child")?;
        p_view.put(b"n/k4", b"p-k4-after-child")?;
        p_view.put(b"n/k5", b"p-new-k5-after-child")?;

        // Also mutate `parent` via `merge_branch` from `helper` AFTER `child` branched.
        create_branch(
            &branches,
            &helper,
            None,
            BranchScope::Namespace("ns".into()),
        )?;
        branches
            .open_view(&helper, None)?
            .put(b"n/k6", b"merged-after")?;
        branches.merge_branch(&MergeBranchReq {
            source_branch: helper,
            target_branch: parent.clone(),
            strategy: MergeStrategy::SourceWins,
        })?;

        // `child` writes its own key and spawns `grandchild`, then `child` mutates again.
        let c_view = branches.open_view(&child, None)?;
        c_view.put(b"n/c1", b"c-v1")?;
        create_branch(
            &branches,
            &grandchild,
            Some(&child),
            BranchScope::Namespace("ns".into()),
        )?;
        c_view.put(b"n/c1", b"c-v2-after-grandchild")?;
        c_view.put(b"n/k1", b"c-override-after-grandchild")?;
    }

    let reopened = Arc::new(Store::new(Group::open(&[img])?, Limits::default())?);
    let branches = BranchStore::new(
        Arc::clone(&reopened),
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    );
    let p_view = branches.open_view(&parent, None)?;
    let c_view = branches.open_view(&child, None)?;
    let g_view = branches.open_view(&grandchild, None)?;

    // Parent sees all of its latest mutations.
    assert_eq!(
        p_view.get(b"n/k1")?.as_deref(),
        Some(b"p-v2-after-child".as_slice())
    );
    assert_eq!(
        p_view.get(b"n/k5")?.as_deref(),
        Some(b"p-new-k5-after-child".as_slice())
    );
    assert_eq!(
        p_view.get(b"n/k6")?.as_deref(),
        Some(b"merged-after".as_slice())
    );

    // Child sees its own write to `n/k1` ("c-override-after-grandchild") and MUST NEVER leak
    // any parent mutations made after `child`'s `base_target_overlay_gen`.
    assert_eq!(
        c_view.get(b"n/k1")?.as_deref(),
        Some(b"c-override-after-grandchild".as_slice())
    );
    assert_eq!(c_view.get(b"n/k2")?.as_deref(), Some(b"p-v2".as_slice()));
    assert_eq!(c_view.get(b"n/k3")?, None); // parent's pre-child tombstone still masks main!
    assert_eq!(c_view.get(b"n/k4")?.as_deref(), Some(b"main-k4".as_slice())); // absent in parent at branch point -> falls through to main!
    assert_eq!(c_view.get(b"n/k5")?, None);
    assert_eq!(c_view.get(b"n/k6")?, None);

    // Grandchild respects BOTH `child`'s cutoff AND `parent`'s cutoff.
    assert_eq!(g_view.get(b"n/c1")?.as_deref(), Some(b"c-v1".as_slice()));
    assert_eq!(g_view.get(b"n/k1")?.as_deref(), Some(b"p-v1".as_slice()));
    assert_eq!(g_view.get(b"n/k2")?.as_deref(), Some(b"p-v2".as_slice()));
    assert_eq!(g_view.get(b"n/k3")?, None);
    assert_eq!(g_view.get(b"n/k4")?.as_deref(), Some(b"main-k4".as_slice()));
    assert_eq!(g_view.get(b"n/k5")?, None);
    assert_eq!(g_view.get(b"n/k6")?, None);

    // Merged scans (forward AND reverse) on `grandchild` must match point lookups identically.
    let expected = vec![
        (b"n/c1".to_vec(), b"c-v1".to_vec()),
        (b"n/k1".to_vec(), b"p-v1".to_vec()),
        (b"n/k2".to_vec(), b"p-v2".to_vec()),
        (b"n/k4".to_vec(), b"main-k4".to_vec()),
    ];
    assert_eq!(g_view.scan_merged(b"n/", None, 64)?, expected);
    let snap = reopened.snapshot()?;
    let resolved = branch::View::open(
        &snap,
        &contracts::branch::BranchSelector {
            branch_name: Some("nested-grandchild".into()),
            as_of_ms: None,
        },
    )?;
    let mut rev = Vec::new();
    resolved.scan_merged_range(&snap, b"n/", Some(b"n/\xff"), None, false, |k, v| {
        rev.push((k.to_vec(), v.to_vec()));
        Ok(true)
    })?;
    let mut expected_rev = expected;
    expected_rev.reverse();
    assert_eq!(rev, expected_rev);
    Ok(())
}

#[test]
fn interrupted_branch_delete_fences_before_overlay_cleanup_and_resumes_cleanly() -> model::Result<()>
{
    use contracts::storage::KvDurabilityPort;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct FailAfterFenceBridge {
        commits: AtomicUsize,
        fail_on_commit_num: AtomicUsize,
    }

    impl KvDurabilityPort for FailAfterFenceBridge {
        fn before_write(&self, _scope_id: u64) -> model::Result<()> {
            let n = self.commits.fetch_add(1, Ordering::AcqRel) + 1;
            let fail_at = self.fail_on_commit_num.load(Ordering::Acquire);
            if fail_at > 0 && n == fail_at {
                return Err(model::Error::OutcomeUnknown(
                    "simulated crash after branch deletion fence".into(),
                ));
            }
            Ok(())
        }

        fn commit_kv_ops(&self, _scope_id: u64, _encoded_ops: &[u8]) -> model::Result<bool> {
            Ok(false)
        }

        fn after_commit(&self, _scope_id: u64, _generation: u64) -> model::Result<()> {
            Ok(())
        }
    }

    let dir = tempfile::tempdir()?;
    let img = dir.path().join("b7-delete-fence.img");
    let store = open_test_store(&img, 64 << 20);
    let bridge = Arc::new(FailAfterFenceBridge {
        commits: AtomicUsize::new(0),
        fail_on_commit_num: AtomicUsize::new(0),
    });
    let branches = BranchStore::with_bridge(
        Arc::clone(&store),
        bridge.clone(),
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    );

    // Seed base values on main.
    branches.put_main(b"b7/secret", b"main-secret-should-not-leak")?;
    branches.put_main(b"b7/override", b"main-old-value")?;

    let b1 = BranchId::parse("feature/b7-fenced-delete")?;
    create_branch(&branches, &b1, None, BranchScope::Namespace("ns".into()))?;
    let view = branches.open_view(&b1, None)?;
    view.delete(b"b7/secret")?;
    view.put(b"b7/override", b"branch-new-value")?;
    assert_eq!(view.get(b"b7/secret")?, None);
    assert_eq!(
        view.get(b"b7/override")?.as_deref(),
        Some(b"branch-new-value".as_slice())
    );
    drop(view);

    // Inject crash on the 2nd commit inside delete_branch:
    // Commit #1 = durable BranchStatus::Deleted fence (succeeds!).
    // Commit #2 = first overlay cleanup batch (fails with simulated crash!).
    let base_commits = bridge.commits.load(Ordering::Acquire);
    bridge
        .fail_on_commit_num
        .store(base_commits + 2, Ordering::Release);

    let err = branches
        .delete_branch(&DeleteBranchReq {
            branch_id: b1.clone(),
        })
        .unwrap_err();
    assert!(matches!(err, model::Error::OutcomeUnknown(_)));

    // B7 CRITICAL INVARIANT: Even though overlay cleanup was interrupted, readers MUST NOT
    // resolve the branch or see underlying main values (`b7/secret` / `b7/override`).
    let snap = store.snapshot()?;
    assert!(matches!(
        branch::View::open_branch(&snap, &b1, None),
        Err(model::Error::NotFound)
    ));
    assert!(
        branches
            .list_branches(None)?
            .iter()
            .all(|b| b.branch_id != b1),
        "fenced deleting branch must not appear in list_branches"
    );
    // Re-creating the same branch ID before cleanup completes must fail closed.
    assert!(matches!(
        create_branch(&branches, &b1, None, BranchScope::Namespace("ns".into())),
        Err(model::Error::Conflict(_))
    ));
    drop(snap);

    // Clear fault injection and simulate restart recovery via `resume_pending_deletions`.
    bridge.fail_on_commit_num.store(0, Ordering::Release);
    drop(branches);
    drop(store);

    let reopened = Arc::new(Store::new(Group::open(&[img])?, Limits::default())?);
    let recovered = BranchStore::new(
        Arc::clone(&reopened),
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    );
    assert_eq!(recovered.resume_pending_deletions()?, 1);
    assert_eq!(recovered.resume_pending_deletions()?, 0);

    // Exact Zero Residual proof: 0 overlay, ohist, meta, state, or pin keys remain for `b1`.
    let snap2 = reopened.snapshot()?;
    assert!(
        snap2
            .scan_prefix(&branch::keys::branch_overlay_prefix(&b1), None, 16)?
            .entries
            .is_empty()
    );
    assert!(
        snap2
            .scan_prefix(&branch::keys::branch_ohist_branch_prefix(&b1), None, 16)?
            .entries
            .is_empty()
    );
    assert!(snap2.get(&branch::keys::branch_meta_key(&b1))?.is_none());
    assert!(snap2.get(&branch::keys::branch_state_key(&b1))?.is_none());
    assert!(
        snap2
            .scan_prefix(branch::keys::PIN, None, 16)?
            .entries
            .is_empty()
    );
    Ok(())
}

#[test]
fn resume_pending_deletions_enforces_worm_guard_and_continues_draining_on_error()
-> model::Result<()> {
    use crate::backup::{SealWormSnapshotReq, WormLockStore};
    use contracts::shield::WormLockTarget;
    use contracts::storage::KvDurabilityPort;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct FailNthCommitBridge {
        commits: AtomicUsize,
        fail_on_commit_num: AtomicUsize,
    }
    impl KvDurabilityPort for FailNthCommitBridge {
        fn before_write(&self, _scope_id: u64) -> model::Result<()> {
            let n = self.commits.fetch_add(1, Ordering::AcqRel) + 1;
            let fail_at = self.fail_on_commit_num.load(Ordering::Acquire);
            if fail_at > 0 && n == fail_at {
                return Err(model::Error::OutcomeUnknown(
                    "simulated crash during branch deletion".into(),
                ));
            }
            Ok(())
        }
        fn commit_kv_ops(&self, _scope_id: u64, _encoded_ops: &[u8]) -> model::Result<bool> {
            Ok(false)
        }
        fn after_commit(&self, _scope_id: u64, _generation: u64) -> model::Result<()> {
            Ok(())
        }
    }

    let dir = tempfile::tempdir()?;
    let img = dir.path().join("b7-worm-recovery.img");
    let store = open_test_store(&img, 64 << 20);
    let bridge = Arc::new(FailNthCommitBridge {
        commits: AtomicUsize::new(0),
        fail_on_commit_num: AtomicUsize::new(0),
    });
    let branches = BranchStore::with_bridge(
        Arc::clone(&store),
        bridge.clone(),
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    );

    let b_worm = BranchId::parse("exp/a-worm-locked")?;
    let b_err = BranchId::parse("exp/b-transient-err")?;
    let b_ok = BranchId::parse("exp/c-drain-ok")?;

    for b in [&b_worm, &b_err, &b_ok] {
        create_branch(&branches, b, None, BranchScope::Namespace("ns".into()))?;
        let view = branches.open_view(b, None)?;
        view.put(format!("{}/k", b.as_str()).as_bytes(), b"val")?;
    }

    // Seal a WORM lock on `b_worm` first, then simulate a pre-existing `BranchStatus::Deleted`
    // meta tombstone on disk to prove startup recovery enforces the exact same active WORM
    // retention guard as `delete_branch`.
    let worm = WormLockStore::new(Arc::clone(&store));
    worm.seal_worm_snapshot(&SealWormSnapshotReq {
        lock_id: "lock-b-worm".into(),
        target: WormLockTarget {
            scope: "ns/*".into(),
            base_generation: store.generation()?,
            snapshot_id: "snap-worm".into(),
            branch_id: Some(b_worm.as_str().to_owned()),
            principal_id: "sec-admin".into(),
            reason: "worm-test".into(),
        },
        sealed_at_ms: 1000,
        retain_secs: 3600,
        sealed_by: "sec-admin".into(),
        objects: vec![],
        pinned_receipts: vec![],
    })?;
    let mut worm_meta = branches.get_branch(&b_worm)?;
    worm_meta.status = BranchStatus::Deleted;
    store.commit_kv_ops(
        &[volume::KvOp::Put(
            &branch::keys::branch_meta_key(&b_worm),
            &branch::codec::encode_branch_ref(
                &worm_meta,
                contracts::branch::BranchFrameFormat::Gjbr02,
            )?,
        )],
        std::time::Duration::from_secs(5),
    )?;

    // Fence `b_err` and `b_ok` with simulated crash after the durable fence commit.
    for b in [&b_err, &b_ok] {
        let base = bridge.commits.load(Ordering::Acquire);
        bridge.fail_on_commit_num.store(base + 2, Ordering::Release);
        assert!(matches!(
            branches.delete_branch(&DeleteBranchReq {
                branch_id: b.clone()
            }),
            Err(model::Error::OutcomeUnknown(_))
        ));
    }

    // Inject failure on the 1st commit of `resume_pending_deletions` (which hits `b_err`, since
    // `b_worm` is skipped before any commit!). `b_ok` MUST still be drained instead of halting!
    let base = bridge.commits.load(Ordering::Acquire);
    bridge.fail_on_commit_num.store(base + 1, Ordering::Release);
    let err = branches.resume_pending_deletions().unwrap_err();
    assert!(matches!(err, model::Error::OutcomeUnknown(_)));

    let snap = store.snapshot()?;
    assert!(
        snap.get(&branch::keys::branch_meta_key(&b_ok))?.is_none(),
        "later pending branch b_ok must be drained even when earlier branch b_err errored"
    );
    assert!(
        snap.get(&branch::keys::branch_meta_key(&b_worm))?.is_some(),
        "WORM-protected branch b_worm must NOT be deleted during startup recovery"
    );
    assert!(
        !snap
            .scan_prefix(&branch::keys::branch_overlay_prefix(&b_worm), None, 16)?
            .entries
            .is_empty(),
        "WORM-protected branch b_worm overlay keys must remain intact"
    );
    assert!(
        snap.get(&branch::keys::branch_meta_key(&b_err))?.is_some(),
        "b_err remains pending until retry"
    );
    drop(snap);

    // Clear fault injection: retry drains `b_err` and skips `b_worm` cleanly returning Ok(1).
    bridge.fail_on_commit_num.store(0, Ordering::Release);
    assert_eq!(branches.resume_pending_deletions()?, 1);
    assert_eq!(branches.resume_pending_deletions()?, 0);
    let snap2 = store.snapshot()?;
    assert!(snap2.get(&branch::keys::branch_meta_key(&b_err))?.is_none());
    assert!(
        snap2
            .get(&branch::keys::branch_meta_key(&b_worm))?
            .is_some()
    );
    Ok(())
}

#[test]
fn worm_seal_and_branch_delete_fence_are_mutually_exclusive() -> model::Result<()> {
    use crate::backup::{SealWormSnapshotReq, WormLockStore};
    use contracts::shield::WormLockTarget;
    use contracts::storage::KvDurabilityPort;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct FailNthCommitBridge {
        commits: AtomicUsize,
        fail_on_commit_num: AtomicUsize,
    }
    impl KvDurabilityPort for FailNthCommitBridge {
        fn before_write(&self, _scope_id: u64) -> model::Result<()> {
            let n = self.commits.fetch_add(1, Ordering::AcqRel) + 1;
            let fail_at = self.fail_on_commit_num.load(Ordering::Acquire);
            if fail_at > 0 && n == fail_at {
                return Err(model::Error::OutcomeUnknown(
                    "simulated crash after branch deletion fence".into(),
                ));
            }
            Ok(())
        }
        fn commit_kv_ops(&self, _scope_id: u64, _encoded_ops: &[u8]) -> model::Result<bool> {
            Ok(false)
        }
        fn after_commit(&self, _scope_id: u64, _generation: u64) -> model::Result<()> {
            Ok(())
        }
    }

    let dir = tempfile::tempdir()?;
    let img = dir.path().join("b7-worm-mutex.img");
    let store = open_test_store(&img, 64 << 20);
    let bridge = Arc::new(FailNthCommitBridge {
        commits: AtomicUsize::new(0),
        fail_on_commit_num: AtomicUsize::new(0),
    });
    let branches = Arc::new(BranchStore::with_bridge(
        Arc::clone(&store),
        bridge.clone(),
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    ));
    let worm = Arc::new(WormLockStore::new(Arc::clone(&store)));

    // Part 1: Reject WORM seal on a branch with a pending deletion fence.
    let b_fenced = BranchId::parse("exp/fenced-before-worm")?;
    create_branch(
        &branches,
        &b_fenced,
        None,
        BranchScope::Namespace("ns".into()),
    )?;
    let view = branches.open_view(&b_fenced, None)?;
    view.put(b"k1", b"v1")?;
    drop(view);
    let base = bridge.commits.load(Ordering::Acquire);
    bridge.fail_on_commit_num.store(base + 2, Ordering::Release);
    assert!(matches!(
        branches.delete_branch(&DeleteBranchReq {
            branch_id: b_fenced.clone()
        }),
        Err(model::Error::OutcomeUnknown(_))
    ));
    bridge.fail_on_commit_num.store(0, Ordering::Release);

    let seal_err = worm
        .seal_worm_snapshot(&SealWormSnapshotReq {
            lock_id: "lock-fenced".into(),
            target: WormLockTarget {
                scope: "ns/*".into(),
                base_generation: store.generation()?,
                snapshot_id: "snap-fenced".into(),
                branch_id: Some(b_fenced.as_str().to_owned()),
                principal_id: "sec-admin".into(),
                reason: "worm-test".into(),
            },
            sealed_at_ms: 1000,
            retain_secs: 3600,
            sealed_by: "sec-admin".into(),
            objects: vec![],
            pinned_receipts: vec![],
        })
        .unwrap_err();
    assert!(
        matches!(seal_err, model::Error::Conflict(_)),
        "WORM seal must fail closed with Conflict on a fenced deleting branch, got {seal_err:?}"
    );
    assert!(!crate::backup::is_branch_worm_locked(
        &store.snapshot()?,
        b_fenced.as_str()
    )?);

    // Part 2: Concurrent race between `delete_branch` and `seal_worm_snapshot` on the same branch
    // must be strictly mutually exclusive (never both WORM-locked and fenced/deleted).
    for iter in 0..8 {
        let b_race = BranchId::parse(format!("exp/race-{iter}"))?;
        create_branch(
            &branches,
            &b_race,
            None,
            BranchScope::Namespace("ns".into()),
        )?;
        let base_gen = store.generation()?;
        let barrier = Arc::new(std::sync::Barrier::new(2));

        let b1 = Arc::clone(&branches);
        let br1 = b_race.clone();
        let bar1 = Arc::clone(&barrier);
        let t_del = std::thread::spawn(move || {
            bar1.wait();
            b1.delete_branch(&DeleteBranchReq { branch_id: br1 })
        });

        let w2 = Arc::clone(&worm);
        let br2 = b_race.clone();
        let bar2 = Arc::clone(&barrier);
        let t_seal = std::thread::spawn(move || {
            bar2.wait();
            w2.seal_worm_snapshot(&SealWormSnapshotReq {
                lock_id: format!("lock-race-{iter}"),
                target: WormLockTarget {
                    scope: "ns/*".into(),
                    base_generation: base_gen,
                    snapshot_id: format!("snap-race-{iter}"),
                    branch_id: Some(br2.as_str().to_owned()),
                    principal_id: "sec-admin".into(),
                    reason: "worm-test".into(),
                },
                sealed_at_ms: 1000,
                retain_secs: 3600,
                sealed_by: "sec-admin".into(),
                objects: vec![],
                pinned_receipts: vec![],
            })
        });

        let del_res = t_del.join().expect("delete thread");
        let seal_res = t_seal.join().expect("seal thread");
        let snap = store.snapshot()?;
        let locked = crate::backup::is_branch_worm_locked(&snap, b_race.as_str())?;
        let meta = snap.get_with(
            &branch::keys::branch_meta_key(&b_race),
            branch::codec::decode_ref,
        )?;

        if seal_res.is_ok() {
            assert!(
                matches!(del_res, Err(model::Error::Unauthorized)),
                "when WORM seal wins, delete_branch must fail Unauthorized"
            );
            assert!(locked);
            assert_eq!(meta.map(|m| m.status), Some(BranchStatus::Active));
        } else {
            assert!(
                del_res.is_ok(),
                "when WORM seal loses, delete_branch must win"
            );
            assert!(!locked);
            assert!(meta.is_none());
        }
    }
    Ok(())
}

#[test]
fn fast_forward_rejects_historical_generation_branch_and_preserves_state() -> model::Result<()> {
    let dir = tempfile::tempdir()?;
    let store = open_test_store(&dir.path().join("hist-gen-ff.img"), 128 << 20);
    let branches = BranchStore::new(
        Arc::clone(&store),
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    );

    let g1 = branches.put_main(b"app/k", b"v1")?;
    let g2 = branches.put_main(b"app/k", b"v2")?;
    assert!(g2 > g1);

    let b_hist = BranchId::parse("hist-gen")?;
    let created = branches.create_branch(&CreateBranchReq {
        branch_id: b_hist.clone(),
        parent_branch: None,
        scope: BranchScope::Namespace("ns1".into()),
        as_of: Some(AsOfPoint::Generation(g1)),
        owner: None,
    })?;
    assert_eq!(created.base_generation, g1);

    let state = {
        let snap = store.snapshot()?;
        snap.get_with(
            &branch::keys::branch_state_key(&b_hist),
            branch::codec::State::decode,
        )?
        .expect("branch state persisted")
    };
    assert_eq!(state.base_main_write_gen, g1);

    let view = branches.open_view(&b_hist, None)?;
    assert_eq!(view.get(b"app/k")?.as_deref(), Some(b"v1".as_slice()));
    view.put(b"app/k", b"branch-v")?;
    view.put(b"app/new", b"branch-new")?;

    let catalog_before = branches.list_branches(None)?;
    let err = branches
        .merge_branch(&MergeBranchReq {
            source_branch: b_hist.clone(),
            target_branch: BranchId::main(),
            strategy: MergeStrategy::FastForward,
        })
        .expect_err("historical generation FastForward must be rejected");
    assert!(matches!(err, model::Error::Conflict(_)));

    // Main and branch catalog remain completely unchanged.
    assert_eq!(store.get(b"app/k")?.as_deref(), Some(b"v2".as_slice()));
    assert!(store.get(b"app/new")?.is_none());
    assert_eq!(branches.list_branches(None)?, catalog_before);
    assert_eq!(branches.get_branch(&b_hist)?.status, BranchStatus::Active);
    assert_eq!(
        branches.open_view(&b_hist, None)?.get(b"app/k")?.as_deref(),
        Some(b"branch-v".as_slice())
    );

    // Pre-existing legacy persisted state with stale base_main_write_gen == g2 > base_generation (g1)
    // must still fail closed on FastForward.
    let stale_state = branch::codec::State {
        base_main_write_gen: g2,
        base_target_overlay_gen: state.base_target_overlay_gen,
        last_overlay_gen: state.last_overlay_gen,
    }
    .encode();
    let state_key = branch::keys::branch_state_key(&b_hist);
    let pin_key = branch::keys::branch_pin_key(g1, &b_hist);
    store.commit_kv_ops(
        &[
            volume::KvOp::Put(&state_key, &stale_state),
            volume::KvOp::Put(&pin_key, &stale_state),
        ],
        std::time::Duration::from_secs(5),
    )?;
    let legacy_err = branches
        .merge_branch(&MergeBranchReq {
            source_branch: b_hist.clone(),
            target_branch: BranchId::main(),
            strategy: MergeStrategy::FastForward,
        })
        .expect_err("legacy stale base_main_write_gen must still be rejected");
    assert!(matches!(legacy_err, model::Error::Conflict(_)));
    assert_eq!(store.get(b"app/k")?.as_deref(), Some(b"v2".as_slice()));
    assert!(store.get(b"app/new")?.is_none());
    assert_eq!(branches.get_branch(&b_hist)?.status, BranchStatus::Active);
    Ok(())
}

#[test]
fn fast_forward_rejects_historical_timestamp_branch_and_preserves_state() -> model::Result<()> {
    let dir = tempfile::tempdir()?;
    let store = open_test_store(&dir.path().join("hist-ts-ff.img"), 128 << 20);
    let clock = Arc::new(AtomicU64::new(1_000));
    let clock_c = Arc::clone(&clock);
    let branches = BranchStore::with_clock(
        Arc::clone(&store),
        Arc::new(move || clock_c.load(Ordering::Relaxed)),
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    );

    let g1 = branches.put_main(b"app/k", b"v1")?;
    clock.store(2_000, Ordering::Relaxed);
    let g2 = branches.put_main(b"app/k", b"v2")?;
    assert!(g2 > g1);

    clock.store(3_000, Ordering::Relaxed);
    let b_hist = BranchId::parse("hist-ts")?;
    let created = branches.create_branch(&CreateBranchReq {
        branch_id: b_hist.clone(),
        parent_branch: None,
        scope: BranchScope::Namespace("ns1".into()),
        as_of: Some(AsOfPoint::TimestampMs(1_000)),
        owner: None,
    })?;
    assert_eq!(created.base_generation, g1);

    let view = branches.open_view(&b_hist, None)?;
    assert_eq!(view.get(b"app/k")?.as_deref(), Some(b"v1".as_slice()));
    view.put(b"app/k", b"branch-ts")?;
    view.put(b"app/only-branch", b"extra")?;

    let catalog_before = branches.list_branches(None)?;
    let err = branches
        .merge_branch(&MergeBranchReq {
            source_branch: b_hist.clone(),
            target_branch: BranchId::main(),
            strategy: MergeStrategy::FastForward,
        })
        .expect_err("historical timestamp FastForward must be rejected");
    assert!(matches!(err, model::Error::Conflict(_)));

    assert_eq!(store.get(b"app/k")?.as_deref(), Some(b"v2".as_slice()));
    assert!(store.get(b"app/only-branch")?.is_none());
    assert_eq!(branches.list_branches(None)?, catalog_before);
    assert_eq!(branches.get_branch(&b_hist)?.status, BranchStatus::Active);
    assert_eq!(
        branches.open_view(&b_hist, None)?.get(b"app/k")?.as_deref(),
        Some(b"branch-ts".as_slice())
    );
    Ok(())
}

#[test]
fn fast_forward_succeeds_for_latest_and_matching_main_generation_branches() -> model::Result<()> {
    let dir = tempfile::tempdir()?;
    let store = open_test_store(&dir.path().join("latest-ff.img"), 128 << 20);
    let branches = BranchStore::new(
        Arc::clone(&store),
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    );

    let g1 = branches.put_main(b"app/k1", b"v1")?;

    // Explicit Generation(g1) when main has not advanced past g1 still fast-forwards cleanly.
    let b_exact = BranchId::parse("exact-gen")?;
    branches.create_branch(&CreateBranchReq {
        branch_id: b_exact.clone(),
        parent_branch: None,
        scope: BranchScope::Namespace("ns1".into()),
        as_of: Some(AsOfPoint::Generation(g1)),
        owner: None,
    })?;
    let view_exact = branches.open_view(&b_exact, None)?;
    view_exact.put(b"app/k1", b"v1-updated")?;
    view_exact.put(b"app/k2", b"added")?;

    let report_exact = branches.merge_branch(&MergeBranchReq {
        source_branch: b_exact.clone(),
        target_branch: BranchId::main(),
        strategy: MergeStrategy::FastForward,
    })?;
    assert_eq!(report_exact.merged_keys, 2);
    assert!(report_exact.committed_generation.is_some());
    assert_eq!(
        store.get(b"app/k1")?.as_deref(),
        Some(b"v1-updated".as_slice())
    );
    assert_eq!(store.get(b"app/k2")?.as_deref(), Some(b"added".as_slice()));
    assert_eq!(branches.get_branch(&b_exact)?.status, BranchStatus::Merged);

    // Latest branch created after the merge fast-forwards cleanly too.
    let b_latest = BranchId::parse("latest-ff")?;
    branches.create_branch(&CreateBranchReq {
        branch_id: b_latest.clone(),
        parent_branch: None,
        scope: BranchScope::Namespace("ns1".into()),
        as_of: Some(AsOfPoint::Latest),
        owner: None,
    })?;
    branches
        .open_view(&b_latest, None)?
        .put(b"app/k3", b"from-latest")?;
    let report_latest = branches.merge_branch(&MergeBranchReq {
        source_branch: b_latest.clone(),
        target_branch: BranchId::main(),
        strategy: MergeStrategy::FastForward,
    })?;
    assert_eq!(report_latest.merged_keys, 1);
    assert!(report_latest.committed_generation.is_some());
    assert_eq!(
        store.get(b"app/k3")?.as_deref(),
        Some(b"from-latest".as_slice())
    );
    assert_eq!(branches.get_branch(&b_latest)?.status, BranchStatus::Merged);
    Ok(())
}

#[test]
fn fast_forward_ignores_nul_prefix_colliding_history_keys_and_keeps_exact_conflicts()
-> model::Result<()> {
    let dir = tempfile::tempdir()?;
    let store = open_test_store(&dir.path().join("nul-hist-ff.img"), 128 << 20);
    let branches = BranchStore::new(
        Arc::clone(&store),
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    );

    let k = b"app/k";
    let k_nul = b"app/k\0suffix";

    branches.put_main(k, b"v0")?;
    branches.put_main(k_nul, b"s0")?;

    // Pin an earlier branch so subsequent main writes record history preimages.
    let b_pin = BranchId::parse("pin-earlier")?;
    branches.create_branch(&CreateBranchReq {
        branch_id: b_pin.clone(),
        parent_branch: None,
        scope: BranchScope::Namespace("ns1".into()),
        as_of: Some(AsOfPoint::Latest),
        owner: None,
    })?;

    let g1 = branches.put_main(k, b"v1")?;
    let g2 = branches.put_main(k_nul, b"s1")?;
    assert!(g2 > g1);

    // Confirm the colliding preimage exists in HIST and sorts after `branch_hist_key(k, g2)`.
    let colliding_hist_key = branch::keys::branch_hist_key(k_nul, g2)?;
    assert!(
        store.get(&colliding_hist_key)?.is_some(),
        "expected HIST preimage for embedded-NUL key"
    );
    assert!(colliding_hist_key > branch::keys::branch_hist_key(k, g2)?);

    // A latest branch created after both writes updates only `b"app/k"` and must FastForward cleanly.
    let b_latest = BranchId::parse("latest-after-nul")?;
    branches.create_branch(&CreateBranchReq {
        branch_id: b_latest.clone(),
        parent_branch: None,
        scope: BranchScope::Namespace("ns1".into()),
        as_of: Some(AsOfPoint::Latest),
        owner: None,
    })?;
    branches.open_view(&b_latest, None)?.put(k, b"v2-branch")?;

    let report = branches.merge_branch(&MergeBranchReq {
        source_branch: b_latest.clone(),
        target_branch: BranchId::main(),
        strategy: MergeStrategy::FastForward,
    })?;
    assert_eq!(report.merged_keys, 1);
    assert!(report.committed_generation.is_some());
    assert_eq!(store.get(k)?.as_deref(), Some(b"v2-branch".as_slice()));
    assert_eq!(store.get(k_nul)?.as_deref(), Some(b"s1".as_slice()));
    assert_eq!(branches.get_branch(&b_latest)?.status, BranchStatus::Merged);

    // The earlier branch whose base predates the exact-key main write must still be rejected.
    branches.open_view(&b_pin, None)?.put(k, b"v-from-pin")?;
    let err = branches
        .merge_branch(&MergeBranchReq {
            source_branch: b_pin.clone(),
            target_branch: BranchId::main(),
            strategy: MergeStrategy::FastForward,
        })
        .expect_err("exact-key main history change must still reject FastForward");
    assert!(matches!(err, model::Error::Conflict(_)));
    assert_eq!(store.get(k)?.as_deref(), Some(b"v2-branch".as_slice()));
    assert_eq!(branches.get_branch(&b_pin)?.status, BranchStatus::Active);

    // FailOnConflict also detects the exact-key conflict without being fooled by prefix-colliding keys.
    let conflict_rep = branches.merge_branch(&MergeBranchReq {
        source_branch: b_pin.clone(),
        target_branch: BranchId::main(),
        strategy: MergeStrategy::FailOnConflict,
    })?;
    assert_eq!(conflict_rep.conflicts.len(), 1);
    assert_eq!(conflict_rep.conflicts[0].key_hex, model::hex::encode(k));
    assert_eq!(branches.get_branch(&b_pin)?.status, BranchStatus::Active);
    Ok(())
}

#[test]
fn branch_store_history_index_tracks_drift_gc_and_open_backfill() -> model::Result<()> {
    let dir = tempfile::tempdir()?;
    let store = open_test_store(&dir.path().join("branch-hgen.img"), 64 << 20);
    let branches = BranchStore::new(
        Arc::clone(&store),
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    );

    // Fresh store without branches/history: zero open writes.
    assert!(!branch::is_history_index_ready(&store.snapshot()?)?);

    let b1 = BranchId::parse("feature/hgen")?;
    let bref = branches.create_branch(&CreateBranchReq {
        branch_id: b1.clone(),
        parent_branch: None,
        scope: BranchScope::Namespace("ns1".into()),
        as_of: Some(AsOfPoint::Latest),
        owner: None,
    })?;
    assert!(branch::is_history_index_ready(&store.snapshot()?)?);

    let g1 = branches.put_main(b"ns1/a", b"v1")?;
    let g2 = branches.put_main(b"ns1/b", b"v2")?;
    let g3 = branches.delete_main(b"ns1/a")?;
    assert!(g1 > bref.base_generation && g2 > g1 && g3 > g2);

    let (page, stats) = branches.changed_since_counted(None, bref.base_generation, None, 32)?;
    assert_eq!(stats.seeks, 1);
    assert_eq!(stats.index_keys_read, 3);
    assert_eq!(page.keys.len(), 3);
    assert_eq!(page.keys[0].key, b"ns1/a");
    assert_eq!(page.keys[0].change, branch::keys::HistoryChangeKind::Put);
    assert_eq!(page.keys[1].key, b"ns1/b");
    assert_eq!(page.keys[1].change, branch::keys::HistoryChangeKind::Put);
    assert_eq!(page.keys[2].key, b"ns1/a");
    assert_eq!(page.keys[2].change, branch::keys::HistoryChangeKind::Delete);

    // Delete branch: recorded timestamp cut retains history across ordinary pruning;
    // explicit release drops HIST, HIST_GEN, and TS to zero.
    branches.delete_branch(&DeleteBranchReq { branch_id: b1 })?;
    assert_eq!(branches.prune_unpinned_history()?, 0);
    let pruned = branches.prune_history_through(None)?;
    assert_eq!(pruned, 3);
    let snap = store.snapshot()?;
    assert!(
        !snap.may_contain_prefix(branch::keys::HIST)
            || snap
                .scan_prefix(branch::keys::HIST, None, 1)?
                .entries
                .is_empty()
    );
    assert!(
        !snap.may_contain_prefix(branch::keys::HIST_GEN)
            || snap
                .scan_prefix(branch::keys::HIST_GEN, None, 1)?
                .entries
                .is_empty()
    );
    drop(snap);

    // Simulate legacy pre-existing `_hist` without marker: opening BranchStore backfills automatically.
    let hk = branch::keys::branch_hist_key(b"ns1/legacy", 55)?;
    store.commit_kv_ops(
        &[
            volume::KvOp::Delete(branch::keys::HIST_GEN_MARKER),
            volume::KvOp::Put(&hk, &[branch::keys::OVERLAY_TOMBSTONE]),
            volume::KvOp::Put(b"ns1/legacy", b"live-val"),
        ],
        volume::DEFAULT_KV_COMMIT_TIMEOUT,
    )?;
    let reopened = BranchStore::new(
        Arc::clone(&store),
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    );
    let drift = reopened.changed_since(Some(b"ns1/"), 0, None, 16)?;
    assert_eq!(drift.keys.len(), 1);
    assert_eq!(drift.keys[0].generation, 55);
    assert_eq!(drift.keys[0].key, b"ns1/legacy");
    assert_eq!(drift.keys[0].change, branch::keys::HistoryChangeKind::Put);
    Ok(())
}

#[test]
fn anchor_snapshot_cut_retains_gc_roots_before_member_creation_and_releases_cleanly()
-> model::Result<()> {
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("anchor-gc-roots.img");
    let payload_before = pattern_bytes(160_000, 901);
    let payload_after = pattern_bytes(160_000, 902);
    let pool = Pool::create_image(&img, 512 << 20, Limits::default())?;
    let objects = pool.user_objects();
    let branches = BranchStore::new(
        pool.raw_store(),
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    );
    let ds = DatasetId(42);

    // Put pre-cut object on `main`.
    let put_before = objects.put_object(
        ds,
        "keep.bin",
        &mut Cursor::new(&payload_before),
        ObjectCondition::Any,
        &[],
    )?;
    let ObjectReference::Blob(before_rcpt) = put_before.into_info().reference else {
        panic!("expected blob receipt");
    };

    // Establish shard snapshot anchor BEFORE any member branch exists.
    let stack_id = "01JANCHORGCROOTSTEST000001";
    let anchor =
        branches.anchor_snapshot_cut(stack_id, AsOfPoint::Latest, Some(1_700_000_000_000), 1)?;
    assert_eq!(anchor.lease_epoch, 1);
    assert_eq!(anchor.phase, AnchorPhase::Active);
    assert_eq!(active_pin_count(&pool.raw_store().snapshot()?)?, 1);

    // Overwrite and delete on `main` while ONLY the anchor pin exists (0 member branches).
    let _ = objects.put_object(
        ds,
        "keep.bin",
        &mut Cursor::new(&payload_after),
        ObjectCondition::Any,
        &[],
    )?;
    objects.delete_object(ds, "keep.bin", ObjectCondition::Any)?;

    // GC live-receipt traversal must retain `before_rcpt` solely via the anchor pin!
    let mut live_rcpts = std::collections::HashSet::new();
    visit_branch_live_receipts(&pool.raw_store().snapshot()?, &mut |r| {
        live_rcpts.insert((
            r.receipt.dataset_id,
            r.receipt.operation_id,
            r.receipt.content_hash,
        ));
        Ok(())
    })?;
    assert!(
        live_rcpts.contains(&(
            before_rcpt.dataset_id,
            before_rcpt.operation_id,
            before_rcpt.content_hash
        )),
        "anchor pin must retain pre-cut historical receipt before member branch creation"
    );

    // Stale lease epoch cannot create a member branch; valid epoch 1 pins at `anchor.base_generation`.
    let member_id = BranchId::parse(format!("stk/{stack_id}/s3-0"))?;
    let create_req = CreateBranchReq {
        branch_id: member_id.clone(),
        parent_branch: None,
        scope: BranchScope::Bucket("photos".into()),
        as_of: Some(AsOfPoint::Generation(anchor.base_generation)),
        owner: None,
    };
    assert!(matches!(
        branches.fenced_create_branch(&create_req, stack_id, 2),
        Err(model::Error::Conflict(_))
    ));
    let created = branches.fenced_create_branch(&create_req, stack_id, 1)?;
    assert_eq!(created.base_generation, anchor.base_generation);
    assert_eq!(created.base_timestamp_ms, anchor.base_timestamp_ms);

    // Release anchor (simulating Ready), then fence+delete member -> exact zero residual.
    branches.release_snapshot_anchor(stack_id, 1)?;
    assert!(branches.get_snapshot_anchor(stack_id)?.is_none());
    branches.delete_branch(&DeleteBranchReq {
        branch_id: member_id,
    })?;
    assert_eq!(active_pin_count(&pool.raw_store().snapshot()?)?, 0);
    assert!(branches.list_branches(None)?.is_empty());
    Ok(())
}

#[test]
fn branch_store_prune_scopes_to_pool_and_preserves_rdb_and_table_history() -> model::Result<()> {
    let dir = tempfile::tempdir()?;
    let store = open_test_store(&dir.path().join("branch-owner-scope.img"), 64 << 20);
    let branches = BranchStore::new(
        Arc::clone(&store),
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    );

    let b1 = BranchId::parse("feature/shared-shard")?;
    branches.create_branch(&CreateBranchReq {
        branch_id: b1.clone(),
        parent_branch: None,
        scope: BranchScope::Namespace("ns1".into()),
        as_of: Some(AsOfPoint::Latest),
        owner: None,
    })?;
    branches.put_main(b"ns1/pool-a", b"v1")?;
    branches.put_main(b"ns1/pool-b", b"v2")?;

    // Seed RDB-owned and Table-owned history pairs on the same shared shard store.
    let rdb_key = b"\x83rdb/r\x00\x00\x00\x01\x00\x00\x00\x01pk1";
    let tbl_key = b"\x82tbl/\x00\x00\x00\x00\x00\x00\x00\x01/row/k1";
    let (rdb_hk, rdb_hgk) = branch::keys::branch_hist_pair_keys(rdb_key, 100)?;
    let (tbl_hk, tbl_hgk) = branch::keys::branch_hist_pair_keys(tbl_key, 101)?;
    let rdb_preimage = branch::keys::encode_live_value(b"rdb-row-with-toast-ptr")?;
    let tbl_preimage = branch::keys::encode_live_value(b"tbl-row-preimage")?;
    store.commit_kv_ops(
        &[
            volume::KvOp::Put(&rdb_hk, &rdb_preimage),
            volume::KvOp::Put(&rdb_hgk, &branch::keys::HistoryChangeKind::Put.encode()),
            volume::KvOp::Put(&tbl_hk, &tbl_preimage),
            volume::KvOp::Put(&tbl_hgk, &branch::keys::HistoryChangeKind::Put.encode()),
        ],
        volume::DEFAULT_KV_COMMIT_TIMEOUT,
    )?;

    // Drop the branch pin and run Pool GC (`prune_unpinned_history` and `prune_history_through`).
    // Recorded timestamp cut retains history through ordinary pruning; explicit release prunes
    // only Pool-owned entries.
    branches.delete_branch(&DeleteBranchReq { branch_id: b1 })?;
    assert_eq!(branches.prune_unpinned_history()?, 0);
    let pruned_released = branches.prune_history_through(None)?;
    assert_eq!(pruned_released, 2, "only Pool-owned history may be pruned");

    // RDB and Table pre-images + index keys remain intact for their respective owners.
    let snap = store.snapshot()?;
    assert_eq!(
        snap.get(&rdb_hk)?.as_deref(),
        Some(rdb_preimage.as_slice()),
        "Pool GC must never delete RDB pre-images carrying TOAST pointers"
    );
    assert!(snap.get(&rdb_hgk)?.is_some());
    assert_eq!(snap.get(&tbl_hk)?.as_deref(), Some(tbl_preimage.as_slice()));
    assert!(snap.get(&tbl_hgk)?.is_some());
    Ok(())
}

#[test]
fn anchor_snapshot_cut_preserves_immutable_generation_across_epoch_bump_and_main_writes()
-> model::Result<()> {
    let dir = tempfile::tempdir()?;
    let store = open_test_store(&dir.path().join("anchor-immutable.img"), 128 << 20);
    let branches = BranchStore::new(
        Arc::clone(&store),
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    );

    branches.put_main(b"app/k", b"before-cut")?;
    let stack_id = "01JANCHORIMMUTABLE00000001";
    let anchor1 =
        branches.anchor_snapshot_cut(stack_id, AsOfPoint::Latest, Some(1_700_000_005_000), 1)?;

    // Concurrent main writes advance live generation after the anchor is persisted.
    branches.put_main(b"app/k", b"after-cut-1")?;
    branches.put_main(b"app/new", b"after-cut-2")?;

    // Resuming under bumped lease_epoch=2 MUST preserve the exact original base_generation.
    let anchor2 =
        branches.anchor_snapshot_cut(stack_id, AsOfPoint::Latest, Some(1_700_000_099_000), 2)?;
    assert_eq!(anchor2.base_generation, anchor1.base_generation);
    assert_eq!(anchor2.base_timestamp_ms, anchor1.base_timestamp_ms);
    assert_eq!(anchor2.lease_epoch, 2);

    // Stale epoch=1 is now fenced on both re-anchor and member creation.
    assert!(matches!(
        branches.anchor_snapshot_cut(stack_id, AsOfPoint::Latest, Some(1_700_000_005_000), 1),
        Err(model::Error::Conflict(_))
    ));
    let member_id = BranchId::parse(format!("stk/{stack_id}/s3-0"))?;
    let req = CreateBranchReq {
        branch_id: member_id.clone(),
        parent_branch: None,
        scope: BranchScope::Namespace("ns1".into()),
        as_of: Some(AsOfPoint::Generation(anchor1.base_generation)),
        owner: None,
    };
    assert!(matches!(
        branches.fenced_create_branch(&req, stack_id, 1),
        Err(model::Error::Conflict(_))
    ));

    // Epoch 2 succeeds and sees ONLY pre-cut data.
    branches.fenced_create_branch(&req, stack_id, 2)?;
    let view = branches.open_view(&member_id, None)?;
    assert_eq!(
        view.get(b"app/k")?.as_deref(),
        Some(b"before-cut".as_slice())
    );
    assert!(view.get(b"app/new")?.is_none());

    // Compensating fence prevents further creates and allows fenced delete + release.
    branches.fence_snapshot_anchor(stack_id, 3, AnchorPhase::Compensating)?;
    assert!(matches!(
        branches.fenced_create_branch(&req, stack_id, 3),
        Err(model::Error::Conflict(_))
    ));
    branches.fenced_delete_branch(
        &DeleteBranchReq {
            branch_id: member_id,
        },
        stack_id,
        3,
        AnchorPhase::Compensating,
    )?;
    branches.release_snapshot_anchor(stack_id, 3)?;
    assert_eq!(active_pin_count(&store.snapshot()?)?, 0);
    Ok(())
}

#[test]
fn all_pool_object_publication_paths_preserve_branch_cow_history() -> model::Result<()> {
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("all-pub-paths.img");
    let pool = Pool::create_image(&img, 512 << 20, Limits::default())?;
    let objects = pool.user_objects();
    let branches = BranchStore::new(
        pool.raw_store(),
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    );
    let ds = DatasetId(77);

    // Seed keys across main before branching.
    let seed = |key: &str, body: &[u8]| {
        objects
            .put_object_bytes(ds, key, body, ObjectCondition::Any, &[])
            .unwrap()
            .into_info()
    };
    let orig_small = seed("small.txt", b"small-v1");
    let orig_prep = seed("prepared.txt", b"prepared-v1");
    let orig_once = seed("once.txt", b"once-v1");
    let orig_clone = seed("cloned.txt", b"cloned-v1");
    let orig_comp = seed("composed.txt", b"composed-v1");
    let orig_del = seed("deleted.txt", b"deleted-v1");
    let orig_ren_src = seed("ren-src.txt", b"ren-src-v1");
    let orig_ren_dst = seed("ren-dst.txt", b"ren-dst-v1");
    let src_a = seed("src-a.txt", b"AAAA");
    let src_b = seed("src-b.txt", b"BBBB");

    // Pin branch at current cut.
    let bid = BranchId::parse("all-paths-cut")?;
    create_branch(&branches, &bid, None, BranchScope::Bucket("b".into()))?;

    // 1. Direct small put overwrite.
    objects.put_object_bytes(ds, "small.txt", b"small-v2", ObjectCondition::Any, &[])?;

    // 2. Prepared streaming put (`prepare_put` -> `BufferedPut::publish` or fallback `put_object_bytes`).
    let prep_body = b"prepared-v2-streaming";
    match Arc::clone(&objects).prepare_put(ds, "prepared.txt", prep_body.len())? {
        Some(contracts::puts::PutPreparation::Buffered(buf)) => {
            buf.publish(prep_body.to_vec(), ObjectCondition::Any, &[])?;
        }
        _ => {
            objects.put_object_bytes(ds, "prepared.txt", prep_body, ObjectCondition::Any, &[])?;
        }
    }

    // 3. Idempotent publication (`put_object_once`) + replay.
    let pub_svc = objects
        .publication()
        .expect("pool exposes ObjectPublication");
    let pub_req = model::PublicationRequest {
        dataset_id: ds,
        request_id: model::ChunkId(*blake3::hash(b"once-req-5001").as_bytes()),
        signature: model::ChunkId(*blake3::hash(b"once-sig-5001").as_bytes()),
        key: "once.txt".into(),
        condition: ObjectCondition::Any,
        application_metadata: Vec::new(),
    };
    let mut once_cursor = Cursor::new(b"once-v2");
    pub_svc.put_object_once(&pub_req, &mut once_cursor)?;
    let mut once_replay = Cursor::new(b"once-v2");
    let replay_out = pub_svc.put_object_once(&pub_req, &mut once_replay)?;
    assert_eq!(
        replay_out.info().mutation,
        Some(model::ObjectMutation::Replayed)
    );

    // 4. Zero-copy `clone_object`.
    let clone_svc = objects.cloning().expect("pool exposes ObjectCloning");
    let domain = clone_svc.domain_id();
    clone_svc.clone_object(domain, &src_a, "cloned.txt", ObjectCondition::Any, &[])?;

    // 5. Multi-object `compose_objects`.
    clone_svc.compose_objects(
        domain,
        &[src_a, src_b],
        "composed.txt",
        ObjectCondition::Any,
        &[],
    )?;

    // 6. `delete_object` & `rename_object`.
    objects.delete_object(ds, "deleted.txt", ObjectCondition::Any)?;
    objects.rename_object(ds, "ren-src.txt", "ren-dst.txt")?;

    // Verify EVERY single key on the branch still resolves to its exact pre-branch live receipt!
    let view = branches.open_view(&bid, None)?;
    let assert_branch_matches = |key: &str, expected: &model::ObjectInfo| {
        let obj_key = contracts::branch_cow::branch_obj_key(ds, key).unwrap();
        let raw = view
            .get(&obj_key)
            .unwrap()
            .unwrap_or_else(|| panic!("expected branch key '{key}' to exist"));
        let model::ObjectReference::Blob(receipt) = &expected.reference else {
            panic!("expected Blob reference for '{key}'");
        };
        let expected_bytes = contracts::branch_cow::encode_object_preimage_bytes(Some((
            receipt,
            &expected.application_metadata,
        )))
        .unwrap();
        assert_eq!(
            raw, expected_bytes,
            "branch view for '{key}' must preserve exact pre-branch committed object"
        );
    };

    assert_branch_matches("small.txt", &orig_small);
    assert_branch_matches("prepared.txt", &orig_prep);
    assert_branch_matches("once.txt", &orig_once);
    assert_branch_matches("cloned.txt", &orig_clone);
    assert_branch_matches("composed.txt", &orig_comp);
    assert_branch_matches("deleted.txt", &orig_del);
    assert_branch_matches("ren-src.txt", &orig_ren_src);
    assert_branch_matches("ren-dst.txt", &orig_ren_dst);
    Ok(())
}
