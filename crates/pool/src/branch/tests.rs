use super::*;
use crate::{Pool, test_support::pattern_bytes};
use contracts::{
    BlobPort,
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
    let branches = BranchStore::new(Arc::clone(&store));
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
    assert!(
        snap.scan_prefix(branch::keys::TS, None, 1)?
            .entries
            .is_empty(),
        "a branch pin must not create an independently retained timestamp"
    );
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
    let branches = BranchStore::new(Arc::clone(&reopened));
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
fn explicit_history_release_respects_each_pin_across_restart() -> model::Result<()> {
    use contracts::branch_cow::pins::{self, HistoryPinKind};
    let kinds = [
        HistoryPinKind::Branch,
        HistoryPinKind::PitSaga,
        HistoryPinKind::Retention {
            expires_at_ms: u64::MAX,
        },
    ];
    for selected in [&kinds[..1], &kinds[1..2], &kinds[2..], &kinds[..]] {
        let dir = tempfile::tempdir()?;
        let image = dir.path().join("protected.img");

        let id = BranchId::parse("keep")?;
        let dataset = DatasetId(9);
        let branches = BranchStore::new(open_test_store(&image, 64 << 20));
        let base = branches.put_main(b"k", b"before")?;
        let global_branch = BranchId::parse("global-keep")?;
        if selected.len() == kinds.len() {
            // Interleave a global-scoped branch pin at the exact same generation.
            branches.create_branch(&CreateBranchReq {
                branch_id: global_branch.clone(),
                parent_branch: None,
                scope: BranchScope::Namespace("ns".into()),
                as_of: Some(AsOfPoint::Generation(base)),
                owner: None,
            })?;
        }
        for &kind in selected {
            branches.pin_history(dataset, base, kind, &id)?;
        }
        let latest = branches.put_main(b"k", b"after")?;
        assert_eq!(branches.prune_history_through(Some(latest))?, 1);
        drop(branches);
        let store = Arc::new(Store::open(&[image], Limits::default())?);
        let branches = BranchStore::new(Arc::clone(&store));
        let (hist, index) = branch::keys::branch_hist_pair_keys(b"k", latest)?;
        // An obsolete `\x82branch_pin/` record must fail closed before pruning mutates anything.
        let obsolete = [b"\x82branch_pin/".as_slice(), &base.to_be_bytes(), b"/old"].concat();
        store.transaction(|tx| tx.put(&obsolete, &[]))?;
        assert!(matches!(
            branches.prune_history_through(None),
            Err(model::Error::Corruption(_))
        ));
        store.transaction(|tx| tx.delete(&obsolete))?;
        for &kind in selected {
            assert_eq!(branches.prune_history_through(None)?, 0);
            let snap = store.snapshot()?;
            assert!(snap.get(&hist)?.is_some() && snap.get(&index)?.is_some());
            let view = branches.open_view(&BranchId::main(), Some(AsOfPoint::Generation(base)))?;
            assert_eq!(view.get(b"k")?.as_deref(), Some(b"before".as_slice()));
            branches.unpin_history(dataset, base, kind, &id)?;
        }
        if selected.len() == kinds.len() {
            // Dataset pins are gone, but the global branch still protects as-of reads.
            assert_eq!(branches.prune_history_through(None)?, 0);
            let view = branches.open_view(&BranchId::main(), Some(AsOfPoint::Generation(base)))?;
            assert_eq!(view.get(b"k")?.as_deref(), Some(b"before".as_slice()));
            branches.delete_branch(&DeleteBranchReq {
                branch_id: global_branch,
            })?;
        }
        assert_eq!(branches.prune_history_through(None)?, 1);
        let expired = AsOfPoint::Generation(base);
        assert!(matches!(
            branches.open_view(&BranchId::main(), Some(expired)),
            Err(model::Error::NotFound)
        ));
        assert!(matches!(
            branches.create_branch(&CreateBranchReq {
                branch_id: BranchId::parse("too-late")?,
                parent_branch: None,
                scope: BranchScope::Namespace("ns".into()),
                as_of: Some(expired),
                owner: None,
            }),
            Err(model::Error::NotFound)
        ));
        let boundary =
            branches.open_view(&BranchId::main(), Some(AsOfPoint::Generation(latest)))?;
        assert_eq!(boundary.get(b"k")?.as_deref(), Some(b"after".as_slice()));
        let snap = store.snapshot()?;
        for prefix in [
            pins::PREFIX,
            branch::keys::HIST,
            branch::keys::HIST_GEN,
            branch::keys::TS,
        ] {
            assert!(snap.scan_prefix(prefix, None, 1)?.entries.is_empty());
        }
    }
    Ok(())
}

#[test]
fn receipt_roots_require_an_object_domain_and_valid_payload() -> model::Result<()> {
    let dir = tempfile::tempdir()?;
    let store = open_test_store(&dir.path().join("roots.img"), 64 << 20);
    let branches = BranchStore::new(Arc::clone(&store));
    let id = BranchId::parse("roots")?;
    create_branch(&branches, &id, None, BranchScope::Bucket("bucket".into()))?;
    let view = branches.open_view(&id, None)?;
    let receipt = model::PreparedReceipt {
        dataset_id: DatasetId(1),
        operation_id: OperationId(17),
        content_hash: model::ChunkId::from_bytes(b"real"),
        logical_bytes: 4,
    };
    let key = contracts::branch_cow::branch_obj_key(receipt.dataset_id, "real")?;
    let magic = contracts::branch::BRANCH_RECEIPT_MAGIC;
    view.put(b"app/short", magic)?;
    let full = contracts::branch_cow::encode_object_preimage_bytes(Some((&receipt, b"meta")))?;
    view.put(b"app/complete", &full)?;
    assert!(view.put_receipt(b"app/invalid", &receipt, b"").is_err());
    view.put_receipt(&key, &receipt, b"meta")?;
    let roots = || -> model::Result<_> {
        let mut found = Vec::new();
        visit_branch_live_receipts(&store.snapshot()?, &mut |root| {
            found.push(root.receipt);
            Ok(())
        })?;
        Ok(found)
    };
    assert_eq!(roots()?, [receipt]);
    for bad in [magic, &full[..full.len() - 1], b"wrong magic"] {
        view.put(&key, bad)?;
        assert!(matches!(roots(), Err(model::Error::Corruption(_))));
    }
    Ok(())
}

#[test]
fn typed_diff_and_merge_strategies_and_resumable_checkpoint() -> model::Result<()> {
    use crate::branch::{DecodedTableRow, MergeApplierRegistry, TableBranchDecoder};
    use contracts::{
        branch::{
            ApplyOutcome, ApplyReport, BranchMergeApplier, DiffKey, MemberService, MergeCtx,
            TypedChangePayload,
        },
        table::{AttributeValue, Item},
    };
    use parking_lot::Mutex;
    use std::collections::BTreeMap;

    struct FakeTableDecoder;
    impl TableBranchDecoder for FakeTableDecoder {
        fn row_prefix(&self, _snap: &volume::Snapshot, table: &str) -> model::Result<Vec<u8>> {
            assert_eq!(table, "orders");
            Ok(b"\x82tbl/\x00\x00\x00\x00\x00\x00\x00\x01/row/".to_vec())
        }

        fn decode_row(
            &self,
            _snap: &volume::Snapshot,
            key: &[u8],
            value: Option<&[u8]>,
        ) -> model::Result<Option<DecodedTableRow>> {
            let Some(rest) = key.strip_prefix(b"\x82tbl/\x00\x00\x00\x00\x00\x00\x00\x01/row/")
            else {
                return Ok(None);
            };
            let id = String::from_utf8_lossy(rest).into_owned();
            let mut pk = Item::new();
            pk.insert("id".into(), AttributeValue::S(id.clone()));
            let item = value.map(|bytes| {
                let mut m = pk.clone();
                m.insert(
                    "val".into(),
                    AttributeValue::S(String::from_utf8_lossy(bytes).into_owned()),
                );
                m
            });
            Ok(Some(DecodedTableRow {
                table_id: contracts::table::TableId(1),
                table_name: "orders".into(),
                key: contracts::table::TableKey {
                    pk: contracts::table::KeyScalar::String(id),
                    sk: None,
                },
                pk,
                item,
            }))
        }
    }

    struct RecordingTableApplier {
        store: Arc<Store>,
        applied_ids: Mutex<Vec<String>>,
        fail_on_call: Mutex<Option<usize>>,
        calls: AtomicU64,
    }
    impl BranchMergeApplier for RecordingTableApplier {
        fn service(&self) -> MemberService {
            MemberService::Table
        }
        fn apply(
            &self,
            entry: &contracts::branch::BranchDiffEntry,
            payload: TypedChangePayload,
            ctx: &MergeCtx,
        ) -> model::Result<ApplyOutcome> {
            let call_no = self.calls.fetch_add(1, Ordering::SeqCst) as usize + 1;
            if *self.fail_on_call.lock() == Some(call_no) {
                return Err(model::Error::OutcomeUnknown(
                    "injected service interruption".into(),
                ));
            }
            let TypedChangePayload::TableItem { key, item, .. } = &payload else {
                panic!("table test received another service");
            };
            let contracts::table::KeyScalar::String(id) = &key.pk else {
                panic!("unexpected key")
            };
            let raw_key = [
                b"\x82tbl/\x00\x00\x00\x00\x00\x00\x00\x01/row/".as_slice(),
                id.as_bytes(),
            ]
            .concat();
            let generation = self.store.generation()?.saturating_add(1);
            let progress_key = branch::keys::branch_merge_key(&ctx.merge_id)?;
            let report = self.store.transaction(|tx| {
                let curr = tx.get(&raw_key)?.as_deref().map(branch::codec::row_etag);
                let conflict = curr != entry.base_etag;
                let outcome = if conflict && ctx.strategy == MergeStrategy::FailOnConflict {
                    return Ok(ApplyOutcome::Conflict {
                        main_etag: curr,
                        main_version: None,
                    });
                } else if conflict && ctx.strategy == MergeStrategy::PreferMain {
                    ApplyReport::Skipped
                } else {
                    let change = if item.is_some() {
                        branch::keys::HistoryChangeKind::Put
                    } else {
                        branch::keys::HistoryChangeKind::Delete
                    };
                    crate::branch::catalog::record_main_preimage(tx, &raw_key, generation, change)?;
                    match item {
                        Some(m) => {
                            let Some(AttributeValue::S(s)) = m.get("val") else {
                                panic!("missing val")
                            };
                            tx.put(&raw_key, s.as_bytes())?;
                        }
                        None => tx.delete(&raw_key)?,
                    }
                    ApplyReport::Applied
                };
                let raw = tx.get(&progress_key)?.expect("merge progress");
                let mut progress = branch::codec::decode_merge_progress(&raw)?;
                progress.advance(ctx, outcome)?;
                tx.put(
                    &progress_key,
                    &branch::codec::encode_merge_progress(&progress)?,
                )?;
                Ok(ApplyOutcome::Advanced(outcome))
            })?;
            if matches!(report, ApplyOutcome::Advanced(ApplyReport::Applied)) {
                self.applied_ids.lock().push(id.clone());
            }
            Ok(report)
        }
    }

    let dir = tempfile::tempdir()?;
    let store = open_test_store(&dir.path().join("merge.img"), 128 << 20);
    let applier = Arc::new(RecordingTableApplier {
        store: Arc::clone(&store),
        applied_ids: Mutex::new(Vec::new()),
        fail_on_call: Mutex::new(None),
        calls: AtomicU64::new(0),
    });
    let registry = Arc::new(
        MergeApplierRegistry::new()
            .with_applier(applier.clone())
            .with_table_decoder(Arc::new(FakeTableDecoder)),
    );
    let branches = BranchStore::new(Arc::clone(&store)).with_merge_registry(registry);
    let row_key = |id: &str| {
        [
            b"\x82tbl/\x00\x00\x00\x00\x00\x00\x00\x01/row/".as_slice(),
            id.as_bytes(),
        ]
        .concat()
    };
    for i in 0..50 {
        branches.put_main(&row_key(&format!("k{i:03}")), b"base-val")?;
    }

    // 1. Typed diff + pagination + O(|delta|) read counter test (AC #5, #6).
    let b1 = BranchId::parse("feat-typed")?;
    create_branch(&branches, &b1, None, BranchScope::Table("orders".into()))?;
    let view1 = branches.open_view(&b1, None)?;
    view1.put(&row_key("k005"), b"modified-5")?;
    view1.delete(&row_key("k009"))?;
    view1.put(&row_key("k_new"), b"added-1")?;

    let (page1, stats1) = branches.diff_branches_with_stats(&DiffBranchReq {
        source_branch: b1.clone(),
        target_branch: BranchId::main(),
        cursor: None,
        limit: Some(2),
    })?;
    assert_eq!(page1.entries.len(), 2);
    assert!(page1.next_cursor.is_some());
    // Must only touch O(|page|) keys, never all 50 main rows.
    assert!(stats1.total_data_reads() <= 20, "actual reads: {stats1:?}");

    let (page2, _) = branches.diff_branches_with_stats(&DiffBranchReq {
        source_branch: b1.clone(),
        target_branch: BranchId::main(),
        cursor: page1.next_cursor.clone(),
        limit: Some(2),
    })?;
    assert_eq!(page2.entries.len(), 1);
    assert!(page2.next_cursor.is_none());
    let all_entries: Vec<_> = page1.entries.into_iter().chain(page2.entries).collect();
    assert_eq!(
        all_entries.iter().map(|d| d.change).collect::<Vec<_>>(),
        [
            BranchDiffKind::Modified,
            BranchDiffKind::Deleted,
            BranchDiffKind::Added
        ]
    );
    assert!(matches!(
        &all_entries[0].key,
        DiffKey::Table { table, pk }
            if table == "orders" && pk.get("id") == Some(&AttributeValue::S("k005".into()))
    ));

    // 2. Resumable per-page checkpointing: crash on page 2, resume with same merge_id -> apply each key once (AC #4).
    *applier.fail_on_call.lock() = Some(3);
    let err = branches
        .merge_branch_with_page_size(
            &MergeBranchReq {
                source_branch: b1.clone(),
                target_branch: BranchId::main(),
                strategy: MergeStrategy::FailOnConflict,
                merge_id: Some("resume-1".into()),
            },
            2,
        )
        .expect_err("page 2 must fail with injected crash");
    assert!(matches!(err, model::Error::OutcomeUnknown(_)));
    assert_eq!(applier.applied_ids.lock().len(), 2);
    assert_eq!(branches.get_branch(&b1)?.status, BranchStatus::Merging);
    assert!(view1.put(&row_key("k000"), b"late").is_err());
    assert!(
        branches
            .delete_branch(&DeleteBranchReq {
                branch_id: b1.clone()
            })
            .is_err()
    );

    *applier.fail_on_call.lock() = None;
    let (resumed, _) = branches.merge_branch_with_page_size(
        &MergeBranchReq {
            source_branch: b1.clone(),
            target_branch: BranchId::main(),
            strategy: MergeStrategy::FailOnConflict,
            merge_id: Some("resume-1".into()),
        },
        2,
    )?;
    assert_eq!(resumed.applied, 3);
    assert!(resumed.committed_generation.is_some());
    assert_eq!(branches.get_branch(&b1)?.status, BranchStatus::Merged);
    let mut applied_counts: BTreeMap<String, usize> = BTreeMap::new();
    for id in applier.applied_ids.lock().iter() {
        *applied_counts.entry(id.clone()).or_default() += 1;
    }
    assert_eq!(applied_counts.len(), 3);
    assert!(
        applied_counts.values().all(|&c| c == 1),
        "each key must be applied exactly once across crash+resume: {applied_counts:?}"
    );
    // Re-running a completed merge_id is an idempotent 0-write no-op.
    let (idempotent, _) = branches.merge_branch_with_page_size(
        &MergeBranchReq {
            source_branch: b1.clone(),
            target_branch: BranchId::main(),
            strategy: MergeStrategy::FailOnConflict,
            merge_id: Some("resume-1".into()),
        },
        2,
    )?;
    assert_eq!(idempotent.applied, 3);
    assert_eq!(applier.applied_ids.lock().len(), 3);
    branches.delete_branch(&DeleteBranchReq {
        branch_id: b1.clone(),
    })?;
    {
        let snap = store.snapshot()?;
        assert_eq!(crate::branch::active_pin_count(&snap)?, 0);
        assert_eq!(crate::branch::overlay_entry_count(&snap)?, 0);
        assert!(
            snap.scan_prefix(&branch::keys::branch_ohist_branch_prefix(&b1), None, 1)?
                .entries
                .is_empty()
        );
        assert!(snap.get(&branch::keys::branch_meta_key(&b1))?.is_none());
        assert!(snap.get(&branch::keys::branch_state_key(&b1))?.is_none());
        assert!(
            snap.get(&branch::keys::branch_merge_binding_key(&b1))?
                .is_none()
        );
        assert!(
            branches.has_merge_id("resume-1")?,
            "retain operation identity, not source state"
        );
    }
    create_branch(&branches, &b1, None, BranchScope::Table("orders".into()))?;
    assert!(matches!(
        branches.merge_branch(&MergeBranchReq {
            source_branch: b1,
            target_branch: BranchId::main(),
            strategy: MergeStrategy::FailOnConflict,
            merge_id: Some("resume-1".into()),
        }),
        Err(model::Error::Conflict(_))
    ));

    // 3. 3-way conflict detection: FailOnConflict writes nothing; PreferMain skips conflict; PreferBranch overwrites (AC #3).
    let b_c1 = BranchId::parse("feat-conflict-1")?;
    let b_c2 = BranchId::parse("feat-conflict-2")?;
    create_branch(&branches, &b_c1, None, BranchScope::Table("orders".into()))?;
    create_branch(&branches, &b_c2, None, BranchScope::Table("orders".into()))?;
    // Advance main on k005 after both branches were created.
    branches.put_main(&row_key("k005"), b"main-concurrent-5")?;

    let v_c1 = branches.open_view(&b_c1, None)?;
    v_c1.put(&row_key("k005"), b"branch-conflict-5")?;
    v_c1.put(&row_key("k_clean_1"), b"clean-1")?;

    let fail = branches.merge_branch(&MergeBranchReq {
        source_branch: b_c1.clone(),
        target_branch: BranchId::main(),
        strategy: MergeStrategy::FailOnConflict,
        merge_id: Some("c-fail".into()),
    })?;
    assert_eq!(fail.conflicts.len(), 1);
    assert_eq!(fail.applied, 0);
    assert!(fail.committed_generation.is_none());
    assert!(store.get(&row_key("k_clean_1"))?.is_none());
    assert_eq!(
        store.get(&row_key("k005"))?.as_deref(),
        Some(b"main-concurrent-5".as_slice())
    );

    // PreferMain keeps main's value for k005 and applies k_clean_1.
    let pref_main = branches.merge_branch(&MergeBranchReq {
        source_branch: b_c1,
        target_branch: BranchId::main(),
        strategy: MergeStrategy::PreferMain,
        merge_id: Some("c-prefer-main".into()),
    })?;
    assert_eq!((pref_main.applied, pref_main.skipped), (1, 1));
    assert_eq!(
        store.get(&row_key("k005"))?.as_deref(),
        Some(b"main-concurrent-5".as_slice())
    );
    assert_eq!(
        store.get(&row_key("k_clean_1"))?.as_deref(),
        Some(b"clean-1".as_slice())
    );

    // PreferBranch overwrites main's value for k005.
    branches
        .open_view(&b_c2, None)?
        .put(&row_key("k005"), b"branch-wins-5")?;
    let pref_branch = branches.merge_branch(&MergeBranchReq {
        source_branch: b_c2,
        target_branch: BranchId::main(),
        strategy: MergeStrategy::PreferBranch,
        merge_id: Some("c-prefer-branch".into()),
    })?;
    assert_eq!((pref_branch.applied, pref_branch.skipped), (1, 0));
    assert_eq!(
        store.get(&row_key("k005"))?.as_deref(),
        Some(b"branch-wins-5".as_slice())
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
    assert!(shard.pin_cache().is_present());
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
    assert_eq!(branch_vol.modified_sector_count()?, 2);
    drop((branch_vol, shard, store));

    let reopened = Arc::new(Store::new(
        Group::open(std::slice::from_ref(&img))?,
        Limits::default(),
    )?);
    let shard = crate::block::NativeBlockShard::new_for_test(Arc::clone(&reopened), ShardId(1));
    let branch_vol = shard.open_volume_cow_branch(access.volume, clone_id, None)?;
    assert_eq!(branch_vol.modified_sector_count()?, 2);
    let mut reopened_br = vec![0u8; SECTOR_BYTES * 3];
    branch_vol.read(0, &mut reopened_br)?;
    assert_eq!(reopened_br, br_buf);
    branch_vol.delete()?;
    assert!(!shard.pin_cache().is_present());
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

        fn commit_conditional_kv_ops(
            &self,
            scope: u64,
            encoded: &[u8],
        ) -> model::Result<contracts::storage::KvCommitStatus> {
            assert!(!self.commit_kv_ops(scope, encoded)?);
            Ok(contracts::storage::KvCommitStatus::Unbridged)
        }

        fn after_commit(&self, _scope_id: u64, _generation: u64) -> model::Result<()> {
            self.after_commits.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }
    }

    let dir = tempfile::tempdir()?;
    let store = open_test_store(&dir.path().join("bridge-pool.img"), 64 << 20);
    let bridge = Arc::new(FencingPoolBranchBridge::new());
    let branches = BranchStore::with_bridge(Arc::clone(&store), bridge.clone());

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

    // Empty branch merge into `main` and delete_branch both invoke the bridge.
    bridge.reset();
    branches.merge_branch(&MergeBranchReq {
        source_branch: b2.clone(),
        target_branch: BranchId::main(),
        strategy: MergeStrategy::FailOnConflict,
        merge_id: Some("bridge-merge".into()),
    })?;
    branches.delete_branch(&DeleteBranchReq {
        branch_id: b2.clone(),
    })?;
    // 1 merge finalize commit + 1 durable deletion fence + 1 final marker delete.
    assert!(bridge.kv_commits.lock().len() >= 3);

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
    let view1_fenced = branches.open_view(&b1, None)?;
    assert!(matches!(
        view1_fenced.put(b"k/blocked", b"v"),
        Err(model::Error::OutcomeUnknown(_))
    ));
    assert_eq!(view1_fenced.get(b"k/blocked")?, None);
    assert!(matches!(
        branches.merge_branch(&MergeBranchReq {
            source_branch: b1.clone(),
            target_branch: BranchId::main(),
            strategy: MergeStrategy::PreferBranch,
            merge_id: None,
        }),
        Err(model::Error::OutcomeUnknown(_))
    ));
    assert!(matches!(
        branches.delete_branch(&DeleteBranchReq {
            branch_id: b1.clone()
        }),
        Err(model::Error::OutcomeUnknown(_))
    ));
    assert!(branches.get_branch(&b1).is_ok());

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

    let f_branches = BranchStore::with_runtime(rt_f.pool().raw_store(), rt_f.clone());
    assert!(matches!(
        create_branch(
            &f_branches,
            &BranchId::parse("exp/follower-blocked")?,
            None,
            BranchScope::Namespace("ns".into())
        ),
        Err(model::Error::Conflict(_))
    ));

    let p_branches = BranchStore::with_runtime(rt_p.pool().raw_store(), rt_p.clone());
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
        let branches = BranchStore::new(Arc::clone(&store));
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

        // Also mutate `parent` directly AFTER `child` branched.
        let _ = helper;
        branches
            .open_view(&parent, None)?
            .put(b"n/k6", b"merged-after")?;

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
    let branches = BranchStore::new(Arc::clone(&reopened));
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

fn interrupt_deletion_on_write(bridge: &contracts::test_support::LocalDurability, write: usize) {
    bridge.before.clear();
    bridge.before.arm_at(move |n| {
        if n == write {
            return Err(model::Error::OutcomeUnknown(
                "simulated crash during branch deletion".into(),
            ));
        }
        Ok(())
    });
}

#[test]
fn worm_seal_and_branch_delete_fence_are_mutually_exclusive() -> model::Result<()> {
    use crate::backup::{SealWormSnapshotReq, WormLockStore};
    use contracts::shield::WormLockTarget;
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("b7-worm-mutex.img");
    let store = open_test_store(&img, 64 << 20);
    let bridge = Arc::new(contracts::test_support::LocalDurability::default());
    let branches = Arc::new(BranchStore::with_bridge(Arc::clone(&store), bridge.clone()));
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
    interrupt_deletion_on_write(&bridge, 2);
    assert!(matches!(
        branches.delete_branch(&DeleteBranchReq {
            branch_id: b_fenced.clone()
        }),
        Err(model::Error::OutcomeUnknown(_))
    ));
    bridge.before.clear();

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
fn branch_store_history_index_tracks_drift_gc_and_rejects_incomplete_history() -> model::Result<()>
{
    let dir = tempfile::tempdir()?;
    let store = open_test_store(&dir.path().join("branch-hgen.img"), 64 << 20);
    let branches = BranchStore::new(Arc::clone(&store));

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

    branches.record_timestamp(1_000)?;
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

    let hk = branch::keys::branch_hist_key(b"ns1/legacy", 55)?;
    store.commit_kv_ops(
        &[
            volume::KvOp::Delete(branch::keys::HIST_GEN_MARKER),
            volume::KvOp::Put(&hk, &[branch::keys::OVERLAY_TOMBSTONE]),
            volume::KvOp::Put(b"ns1/legacy", b"live-val"),
        ],
        volume::DEFAULT_KV_COMMIT_TIMEOUT,
    )?;
    let generation = store.generation()?;
    let reopened = BranchStore::new(Arc::clone(&store));
    assert!(reopened.changed_since(Some(b"ns1/"), 0, None, 16).is_err());
    assert!(reopened.prune_history_through(None).is_err());
    assert!(reopened.put_main(b"ns1/legacy", b"overwrite").is_err());
    assert_eq!(store.generation()?, generation);
    assert_eq!(
        store.get(&hk)?.as_deref(),
        Some([branch::keys::OVERLAY_TOMBSTONE].as_slice())
    );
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
    let branches = BranchStore::new(pool.raw_store());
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
    assert_eq!(active_pin_count(&pool.raw_store().snapshot()?)?, 0);
    assert_eq!(
        max_active_pin_generation(&pool.raw_store().snapshot()?)?,
        Some(anchor.base_generation)
    );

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
    let delete = DeleteBranchReq {
        branch_id: member_id,
    };
    assert!(matches!(
        branches.delete_branch(&delete),
        Err(model::Error::Conflict(_))
    ));
    assert_eq!(active_pin_count(&pool.raw_store().snapshot()?)?, 1);
    branches.fence_snapshot_anchor(stack_id, 2, AnchorPhase::Deleting)?;
    branches.fenced_delete_branch(&delete, stack_id, 2, AnchorPhase::Deleting)?;
    branches.release_snapshot_anchor(stack_id, 2)?;
    assert!(branches.get_snapshot_anchor(stack_id)?.is_none());
    assert!(
        pool.raw_store()
            .get(&branch::keys::member_key(&created))?
            .is_none()
    );
    assert_eq!(active_pin_count(&pool.raw_store().snapshot()?)?, 0);
    assert!(branches.list_branches(None)?.is_empty());
    Ok(())
}

#[test]
fn all_pool_object_publication_paths_preserve_branch_cow_history() -> model::Result<()> {
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("all-pub-paths.img");
    let pool = Pool::create_image(&img, 512 << 20, Limits::default())?;
    let objects = pool.user_objects();
    let branches = BranchStore::new(pool.raw_store());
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

    drop(objects);
    drop(branches);
    drop(pool);
    let pool = Pool::open(std::slice::from_ref(&img), Limits::default())?;
    let branches = BranchStore::new(pool.raw_store());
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
        let objects::BranchObjectEntry::LiveReceipt {
            receipt: retained, ..
        } = objects::decode_branch_entry(&raw).unwrap()
        else {
            panic!("lost receipt")
        };
        let mut body = Vec::new();
        pool.blob()
            .read_range(&retained, 0, expected.size, &mut body)
            .unwrap();
        assert_eq!(blake3::hash(&body).as_bytes(), &receipt.content_hash.0);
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
