use super::*;
use crate::test_support::{create_store, open_store};
use std::time::Instant;

fn expected_charge(model: &BTreeMap<Vec<u8>, Option<Vec<u8>>>) -> usize {
    model
        .iter()
        .map(|(k, v)| entry_charge(k.len(), v.as_deref()))
        .sum()
}

fn ptr_of(v: &Option<Arc<[u8]>>) -> Result<*const u8> {
    v.as_ref()
        .map(|b| Arc::as_ptr(b) as *const u8)
        .ok_or_else(|| Error::Corruption("missing value".into()))
}

#[test]
fn bounded_multi_tier_compaction_arc_sharing_and_exact_charge() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let limits = Limits::for_memory_budget(16 << 20)?;
    let store = create_store(dir.path(), "delta-overlay-unit.img", 32 << 20, limits);
    let mut model: BTreeMap<Vec<u8>, Option<Vec<u8>>> = BTreeMap::new();
    let insert_range =
        |model: &mut BTreeMap<Vec<u8>, Option<Vec<u8>>>, r: std::ops::Range<u32>| -> Result<()> {
            for i in r {
                let (k, v) = (
                    format!("k/{i:04}").into_bytes(),
                    format!("v/{i:04}").into_bytes(),
                );
                store.put_kv(&k, &v)?;
                model.insert(k, Some(v));
            }
            Ok(())
        };

    insert_range(&mut model, 0..63)?;
    {
        let s = store.inner.delta_overlay.lock_state(&store.inner)?;
        assert_eq!(
            (
                s.runs.len(),
                s.hot_len(),
                s.active_unique_entries,
                s.charged(),
                s.leased_bytes()
            ),
            (0, 63, 63, expected_charge(&model), expected_charge(&model))
        );
    }
    insert_range(&mut model, 63..64)?;
    let snap_64 = store.snapshot()?;
    let (k0_ptr, v0_ptr) = {
        let s = store.inner.delta_overlay.lock_state(&store.inner)?;
        assert_eq!(
            (s.runs.len(), s.runs[0].len(), s.hot_len(), s.pending_ops()),
            (1, 64, 0, 64)
        );
        let (k0, v0) = s.runs[0].map().get_key_value(b"k/0000".as_slice()).unwrap();
        (Arc::as_ptr(k0), ptr_of(v0)?)
    };

    insert_range(&mut model, 64..127)?;
    {
        let s = store.inner.delta_overlay.lock_state(&store.inner)?;
        assert_eq!((s.runs.len(), s.hot_len(), s.pending_ops()), (1, 63, 127));
    }
    insert_range(&mut model, 127..128)?;
    {
        let s = store.inner.delta_overlay.lock_state(&store.inner)?;
        assert_eq!(
            (s.runs.len(), s.runs[0].len(), s.hot_len(), s.pending_ops()),
            (1, 128, 0, 128)
        );
        let (k0, v0) = s.runs[0].map().get_key_value(b"k/0000".as_slice()).unwrap();
        assert!(std::ptr::eq(Arc::as_ptr(k0), k0_ptr) && std::ptr::eq(ptr_of(v0)?, v0_ptr));
    }
    assert!(
        snap_64.get(b"k/0064")?.is_none()
            && snap_64.get(b"k/0063")?.unwrap().as_slice() == b"v/0063"
    );

    insert_range(&mut model, 128..320)?;
    {
        let s = store.inner.delta_overlay.lock_state(&store.inner)?;
        assert!(s.runs.len() <= MAX_RUNS && s.hot_len() < HOT_CLONE_CAP);
        assert_eq!(
            (s.pending_ops(), s.charged(), s.leased_bytes()),
            (320, expected_charge(&model), expected_charge(&model))
        );
    }

    store.commit_kv_ops(
        &[
            KvOp::Put(b"k/0001", b"base-overwrite-long-value"),
            KvOp::Put(b"k/0001", b"base-overwrite-short"),
            KvOp::Delete(b"k/0002"),
            KvOp::Put(b"k/0319", b"hot-overwrite"),
            KvOp::Delete(b"k/0318"),
        ],
        DEFAULT_KV_COMMIT_TIMEOUT,
    )?;
    model.insert(b"k/0001".to_vec(), Some(b"base-overwrite-short".to_vec()));
    model.insert(b"k/0002".to_vec(), None);
    model.insert(b"k/0319".to_vec(), Some(b"hot-overwrite".to_vec()));
    model.insert(b"k/0318".to_vec(), None);
    let expected_charged = {
        let s = store.inner.delta_overlay.lock_state(&store.inner)?;
        assert!(s.hot_len() < HOT_CLONE_CAP && s.runs.len() <= MAX_RUNS);
        // Physical run+hot charge accounts for shadowed entries still resident in immutable runs.
        assert!(s.charged() >= expected_charge(&model));
        assert_eq!(
            (
                s.pending_ops(),
                s.leased_bytes(),
                store.overlay_pending_ops(),
                store.overlay_pending_bytes()
            ),
            (model.len(), s.charged(), model.len(), s.charged())
        );
        s.charged()
    };

    let stats = store.flush_delta_overlay()?;
    assert_eq!(
        (stats.flushed_ops, stats.flushed_bytes),
        (320, expected_charged)
    );
    {
        let s = store.inner.delta_overlay.lock_state(&store.inner)?;
        assert!(s.is_empty() && s.pending_ops() == 0 && s.charged() == 0 && s.leased_bytes() == 0);
    }
    assert!(store.get(b"k/0002")?.is_none() && store.get(b"k/0318")?.is_none());
    assert_eq!(
        (
            store.get(b"k/0001")?.unwrap().as_slice(),
            store.get(b"k/0319")?.unwrap().as_slice()
        ),
        (
            b"base-overwrite-short".as_slice(),
            b"hot-overwrite".as_slice()
        )
    );
    Ok(())
}

#[test]
fn apply_arena_batch_packs_contiguous_ops_and_preserves_exact_charge() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let limits = Limits::for_memory_budget(16 << 20)?;
    let store = create_store(
        dir.path(),
        "delta-overlay-owned-zero-copy.img",
        32 << 20,
        limits.clone(),
    );
    let mut model: BTreeMap<Vec<u8>, Option<Vec<u8>>> = BTreeMap::new();
    let mut batch1 = group_commit::ArenaBatch::default();
    batch1.push_ops(
        &store.inner.budget,
        &[
            KvOp::Put(b"zc/alpha", b"payload-alpha-zero-copy"),
            KvOp::Put(b"zc/beta", b"payload-beta-zero-copy"),
        ],
    )?;
    assert_eq!(batch1.op_count(), 2);
    model.insert(
        b"zc/alpha".to_vec(),
        Some(b"payload-alpha-zero-copy".to_vec()),
    );
    model.insert(
        b"zc/beta".to_vec(),
        Some(b"payload-beta-zero-copy".to_vec()),
    );
    let added = entry_charge(b"zc/alpha".len(), Some(b"payload-alpha-zero-copy"))
        + entry_charge(b"zc/beta".len(), Some(b"payload-beta-zero-copy"));
    let wal_bytes = crate::transaction::overlay_wal::wal_op_bytes(KvOp::Put(
        b"zc/alpha",
        b"payload-alpha-zero-copy",
    ))
    .unwrap()
        + crate::transaction::overlay_wal::wal_op_bytes(KvOp::Put(
            b"zc/beta",
            b"payload-beta-zero-copy",
        ))
        .unwrap();
    store
        .commit_arena_overlay_epoch(batch1, added, wal_bytes)
        .map_err(KvCommitFailure::into_error)?;
    {
        let s = store.inner.delta_overlay.lock_state(&store.inner)?;
        assert_eq!(
            (s.charged(), s.leased_bytes(), store.overlay_pending_bytes()),
            (
                expected_charge(&model),
                expected_charge(&model),
                expected_charge(&model)
            )
        );
    }

    let mut batch2 = group_commit::ArenaBatch::default();
    batch2.push_ops(
        &store.inner.budget,
        &[
            KvOp::Put(b"zc/alpha", b"updated-alpha"),
            KvOp::Delete(b"zc/beta"),
        ],
    )?;
    model.insert(b"zc/alpha".to_vec(), Some(b"updated-alpha".to_vec()));
    model.insert(b"zc/beta".to_vec(), None);
    let wal_bytes2 =
        crate::transaction::overlay_wal::wal_op_bytes(KvOp::Put(b"zc/alpha", b"updated-alpha"))
            .unwrap()
            + crate::transaction::overlay_wal::wal_op_bytes(KvOp::Delete(b"zc/beta")).unwrap();
    store
        .commit_arena_overlay_epoch(
            batch2,
            entry_charge(b"zc/alpha".len(), Some(b"updated-alpha"))
                + entry_charge(b"zc/beta".len(), None),
            wal_bytes2,
        )
        .map_err(KvCommitFailure::into_error)?;
    {
        let s = store.inner.delta_overlay.lock_state(&store.inner)?;
        assert_eq!(
            (s.pending_ops(), s.charged(), s.leased_bytes()),
            (2, expected_charge(&model), expected_charge(&model))
        );
    }
    assert!(
        store.get(b"zc/alpha")?.unwrap().as_slice() == b"updated-alpha"
            && store.get(b"zc/beta")?.is_none()
    );
    drop(store);

    let reopened = open_store(dir.path(), "delta-overlay-owned-zero-copy.img", limits);
    assert!(
        reopened.get(b"zc/alpha")?.unwrap().as_slice() == b"updated-alpha"
            && reopened.get(b"zc/beta")?.is_none()
    );
    Ok(())
}

#[test]
fn overlay_range_iter_double_ended_and_tombstone_shadowing_across_tiers() -> Result<()> {
    let budget = Budget::new(Limits::for_memory_budget(Limits::min_memory_bytes())?)?;
    let make_run = |items: &[(&[u8], Option<&[u8]>)]| -> Result<Arc<state::OverlayRun>> {
        let map: OverlayMap = items
            .iter()
            .map(|(k, v)| (Arc::from(*k), v.map(Arc::from)))
            .collect();
        let charged: usize = map
            .iter()
            .map(|(k, v)| entry_charge(k.len(), v.as_deref()))
            .sum();
        let lease = state::OverlayLease::from_leases(
            budget.reserve(charged, Class::General)?,
            budget.reserve(0, Class::Control)?,
        );
        Ok(Arc::new(state::OverlayRun::new(map, charged, lease)))
    };
    let run0 = make_run(&[
        (b"a", Some(b"a0")),
        (b"b", Some(b"b0")),
        (b"c", Some(b"c0")),
        (b"d", Some(b"d0")),
        (b"p/1", Some(b"p1-old")),
    ])?;
    let run1 = make_run(&[
        (b"b", None),
        (b"c", Some(b"c1")),
        (b"e", Some(b"e1")),
        (b"p/1", None),
    ])?;
    let hot = make_run(&[(b"b", Some(b"b2")), (b"d", None), (b"f", Some(b"f2"))])?;

    let snap = OverlaySnapshot::from_runs(vec![run0, run1, hot]);
    assert_eq!(snap.get(b"a"), Some(Some(b"a0".as_slice())));
    assert_eq!(snap.get(b"b"), Some(Some(b"b2".as_slice())));
    assert_eq!(snap.get(b"c"), Some(Some(b"c1".as_slice())));
    assert_eq!(snap.get(b"d"), Some(None));
    assert_eq!(snap.get(b"e"), Some(Some(b"e1".as_slice())));
    assert_eq!(snap.get(b"f"), Some(Some(b"f2".as_slice())));
    assert!(!snap.has_live_prefix(b"p/"));
    assert!(snap.has_live_prefix(b"b"));
    assert!(snap.contains_key(b"d"));

    let expected: Vec<(&[u8], &[u8])> = vec![
        (b"a", b"a0"),
        (b"b", b"b2"),
        (b"c", b"c1"),
        (b"e", b"e1"),
        (b"f", b"f2"),
    ];
    let forward: Vec<_> = snap.range_scan(None, false).collect();
    assert_eq!(forward, expected);

    let mut expected_rev = expected.clone();
    expected_rev.reverse();
    let reverse: Vec<_> = snap.range_scan(None, true).collect();
    assert_eq!(reverse, expected_rev);

    // Alternating front and back on DoubleEndedIterator never duplicates, drops, or un-shadows.
    let mut de_iter = snap.range_scan(None, false);
    assert_eq!(de_iter.next(), Some((b"a".as_slice(), b"a0".as_slice())));
    assert_eq!(
        de_iter.next_back(),
        Some((b"f".as_slice(), b"f2".as_slice()))
    );
    assert_eq!(de_iter.next(), Some((b"b".as_slice(), b"b2".as_slice())));
    assert_eq!(
        de_iter.next_back(),
        Some((b"e".as_slice(), b"e1".as_slice()))
    );
    assert_eq!(
        de_iter.next_back(),
        Some((b"c".as_slice(), b"c1".as_slice()))
    );
    assert_eq!(de_iter.next(), None);
    assert_eq!(de_iter.next_back(), None);
    Ok(())
}

#[test]
fn soft_watermark_triggers_nonblocking_bg_flush_and_clean_shutdown() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = create_store(
        dir.path(),
        "delta-overlay-soft-watermark.img",
        32 << 20,
        Limits::for_memory_budget(4 << 20)?,
    );
    store.set_overlay_flush_threshold_bytes(32 * 1024)?;
    assert_eq!(store.overlay_soft_watermark_bytes(), 24 * 1024);

    let (gen0, payload) = (store.generation()?, vec![0xA5u8; 2048]);
    let mut expected = BTreeMap::new();
    for i in 0u32..11 {
        let key = format!("sw/{i:05}").into_bytes();
        store.put_kv(&key, &payload)?;
        expected.insert(key, payload.clone());
    }
    assert!(
        store.generation()? == gen0
            && store.overlay_pending_ops() == 11
            && store.overlay_pending_bytes() < store.overlay_soft_watermark_bytes()
    );

    // Crossing the 75% soft watermark notifies background flush and returns without blocking.
    store.put_kv(b"sw/00011", &payload)?;
    expected.insert(b"sw/00011".to_vec(), payload);

    let deadline = Instant::now() + Duration::from_secs(5);
    while store.overlay_pending_ops() > 0 {
        assert!(
            Instant::now() < deadline,
            "background flusher did not drain soft-watermark overlay in time"
        );
        std::thread::yield_now();
    }
    assert!(store.generation()? > gen0);
    assert_eq!(store.overlay_pending_bytes(), 0);
    {
        let s = store.inner.delta_overlay.lock_state(&store.inner)?;
        assert!(s.is_empty() && s.leased_bytes() == 0);
    }
    for (k, v) in &expected {
        assert_eq!(store.get(k)?.unwrap().as_slice(), v.as_slice());
    }
    store.drain(Duration::from_secs(5))?;
    Ok(())
}

#[test]
fn refused_post_publication_flush_keeps_the_durable_epoch_successful() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let name = "delta-overlay-refused-flush.img";
    let limits = Limits::for_memory_budget(4 << 20)?;
    {
        let store = create_store(dir.path(), name, 32 << 20, limits.clone());
        store.set_overlay_flush_threshold_bytes(1)?;
        super::flush::inject::REFUSE_NEXT_FLUSH.set(true);
        // The WAL frame is synced and published before the flush is refused, so
        // the write is reported as applied and the Store keeps serving.
        store.put_kv(b"refused/k", b"v1")?;
        assert!(!super::flush::inject::REFUSE_NEXT_FLUSH.get());
        assert!(!store.is_fenced());
        assert_eq!(store.overlay_pending_ops(), 1);
        assert_eq!(store.get(b"refused/k")?.unwrap().as_slice(), b"v1");
    }
    let store = open_store(dir.path(), name, limits);
    assert_eq!(store.get(b"refused/k")?.unwrap().as_slice(), b"v1");
    Ok(())
}

#[test]
fn divergent_post_flush_settlement_fences_but_keeps_the_epoch_durable() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let name = "delta-overlay-settle-fault.img";
    let limits = Limits::for_memory_budget(4 << 20)?;
    {
        let store = create_store(dir.path(), name, 32 << 20, limits.clone());
        store.set_overlay_flush_threshold_bytes(1)?;
        super::flush::inject::FAIL_NEXT_SETTLE.set(true);
        store.put_kv(b"settle/k", b"v1")?;
        assert!(!super::flush::inject::FAIL_NEXT_SETTLE.get());
        assert!(
            store.is_fenced(),
            "a settlement failure after the tree commit must fence"
        );
        assert!(store.put_kv(b"settle/other", b"v2").is_err());
    }
    let store = open_store(dir.path(), name, limits);
    assert!(!store.is_fenced());
    assert_eq!(store.get(b"settle/k")?.unwrap().as_slice(), b"v1");
    assert!(store.get(b"settle/other")?.is_none());
    Ok(())
}

#[test]
fn commit_kv_ops_rpo0_wal_recovery_and_oversized_frame_fallback() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let small_limits = Limits::default();
    let rpo_name = "commit-kv-ops-rpo0.img";
    {
        let store = create_store(dir.path(), rpo_name, 32 << 20, small_limits.clone());
        store.commit_kv_ops(&[], DEFAULT_KV_COMMIT_TIMEOUT)?;
        store.put_kv(b"kv/a", b"alpha")?;
        store.put_kv(b"kv/b", b"beta")?;
        store.commit_kv_ops(
            &[
                KvOp::Put(b"kv/c", b"gamma"),
                KvOp::Delete(b"kv/b"),
                KvOp::Put(b"kv/a", b"alpha-v2"),
            ],
            DEFAULT_KV_COMMIT_TIMEOUT,
        )?;
        store.delete_kv(b"kv/missing")?;
        assert!(store.overlay_pending_ops() > 0);
    }
    let reopened = open_store(dir.path(), rpo_name, small_limits);
    assert_eq!(reopened.get(b"kv/a")?.unwrap().as_slice(), b"alpha-v2");
    assert!(reopened.get(b"kv/b")?.is_none());
    assert_eq!(reopened.get(b"kv/c")?.unwrap().as_slice(), b"gamma");
    drop(reopened);

    // Batches beyond the formatted overlay WAL lane transparently fall back to transaction_wait.
    let big_limits = Limits {
        memory_bytes: 256 << 20,
        cache_bytes: 32 << 20,
        max_read_views: 16,
        max_write_waiters: 16,
        max_write_operations: 4096,
        max_write_bytes: 128 << 20,
        max_result_bytes: 16 << 20,
        max_transfer_bytes: 16 << 20,
    };
    let big_name = "commit-kv-ops-oversized.img";
    let big_val = vec![0x5Cu8; crate::tree::MAX_VALUE_BYTES];
    let big_keys: Vec<Vec<u8>> = (0..1030u32)
        .map(|i| format!("big/{i:08}").into_bytes())
        .collect();
    {
        let store = create_store(dir.path(), big_name, 192 << 20, big_limits.clone());
        store.put_kv(b"pre/wal", b"linearized")?;
        let gen_before = store.generation()?;
        let wal_syncs_before = store
            .inner
            .delta_overlay
            .lock_state(&store.inner)?
            .wal
            .syncs();

        let ops: Vec<KvOp<'_>> = big_keys
            .iter()
            .map(|k| KvOp::Put(k.as_slice(), &big_val))
            .collect();
        store.commit_kv_ops(&ops, DEFAULT_KV_COMMIT_TIMEOUT)?;

        assert_eq!(
            store
                .inner
                .delta_overlay
                .lock_state(&store.inner)?
                .wal
                .syncs(),
            wal_syncs_before,
            "oversized batch must bypass OverlayWal and fall back to transaction_wait"
        );
        assert_eq!(store.overlay_pending_ops(), 0);
        assert!(store.generation()? > gen_before);
        assert_eq!(store.get(b"pre/wal")?.unwrap().as_slice(), b"linearized");
        assert_eq!(
            store.get(&big_keys[0])?.unwrap().as_slice(),
            big_val.as_slice()
        );
        assert_eq!(
            store.get(&big_keys[1029])?.unwrap().as_slice(),
            big_val.as_slice()
        );
    }
    let reopened_big = open_store(dir.path(), big_name, big_limits);
    assert_eq!(
        reopened_big.get(b"pre/wal")?.unwrap().as_slice(),
        b"linearized"
    );
    for idx in [0usize, 512, 1029] {
        let got = reopened_big
            .snapshot()?
            .get_with(&big_keys[idx], |v| Ok(v.to_vec()))?
            .expect("oversized fallback key");
        assert_eq!(got.as_slice(), big_val.as_slice());
    }
    Ok(())
}

#[test]
fn b9_pre_wal_budget_exhaustion_fails_cleanly_without_writing_wal() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let name = "b9-pre-wal-budget.img";
    let limits = Limits::for_memory_budget(Limits::min_memory_bytes())?;
    {
        let store = create_store(dir.path(), name, 32 << 20, limits.clone());
        let mut pinned = Vec::new();
        while let Ok(lease) = store.reserve_memory(64) {
            pinned.push(lease);
        }

        let syncs_before = store
            .inner
            .delta_overlay
            .lock_state(&store.inner)?
            .wal
            .syncs();
        let single_err = store.put_kv(b"b9/pre-fail", b"never-durable").unwrap_err();
        assert_eq!(single_err.kind(), model::ErrorKind::ResourceExhausted);
        assert!(!store.is_fenced());

        let barrier = Arc::new(std::sync::Barrier::new(3));
        let handles: Vec<_> = (0..3)
            .map(|tid| {
                let (s, b) = (store.clone(), Arc::clone(&barrier));
                std::thread::spawn(move || {
                    b.wait();
                    s.put_kv(format!("b9/pre-conc/{tid}").as_bytes(), b"never-durable")
                })
            })
            .collect();
        for h in handles {
            let err = h.join().unwrap().unwrap_err();
            assert_eq!(err.kind(), model::ErrorKind::ResourceExhausted);
        }

        assert_eq!(
            store
                .inner
                .delta_overlay
                .lock_state(&store.inner)?
                .wal
                .syncs(),
            syncs_before,
            "pre-WAL budget exhaustion must never sync any WAL frame"
        );
        assert!(!store.is_fenced());
        assert_eq!(store.overlay_pending_ops(), 0);

        drop(pinned);
        store.put_kv(b"b9/after-free", b"ok")?;
    }

    let reopened = open_store(dir.path(), name, limits);
    assert!(reopened.get(b"b9/pre-fail")?.is_none());
    for tid in 0..3 {
        assert!(
            reopened
                .get(format!("b9/pre-conc/{tid}").as_bytes())?
                .is_none()
        );
    }
    assert_eq!(reopened.get(b"b9/after-free")?.unwrap().as_slice(), b"ok");
    Ok(())
}

#[test]
fn b9_post_wal_durability_never_returns_resource_exhausted_and_fences_lease_fault() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let name = "b9-post-wal-lease-fault.img";
    let limits = Limits::for_memory_budget(4 << 20)?;
    {
        let store = create_store(dir.path(), name, 32 << 20, limits.clone());
        // Coalesced group-commit batch: once WAL append_batch succeeds, an injected
        // post-WAL lease.resize failure must publish the committed overlay, fence
        // the Store, and return OutcomeUnknown (never retryable ResourceExhausted).
        let mut ops = group_commit::ArenaBatch::default();
        ops.push_ops(
            &store.inner.budget,
            &[
                KvOp::Put(b"b9/owned/1", b"val-1"),
                KvOp::Put(b"b9/owned/2", b"val-2"),
            ],
        )?;
        let added = entry_charge(b"b9/owned/1".len(), Some(b"val-1"))
            + entry_charge(b"b9/owned/2".len(), Some(b"val-2"));
        let wal_bytes =
            crate::transaction::overlay_wal::wal_op_bytes(KvOp::Put(b"b9/owned/1", b"val-1"))
                .unwrap()
                + crate::transaction::overlay_wal::wal_op_bytes(KvOp::Put(b"b9/owned/2", b"val-2"))
                    .unwrap();

        store
            .inner
            .delta_overlay
            .lock_state(&store.inner)?
            .fail_lease_resize_after = 1;
        let err = store
            .commit_arena_overlay_epoch(ops, added, wal_bytes)
            .unwrap_err();
        assert_eq!(
            store
                .inner
                .delta_overlay
                .lock_state(&store.inner)?
                .fail_lease_resize_after,
            0,
            "injected post-WAL lease fault must be consumed"
        );
        assert!(err.may_be_durable());
        assert_eq!(
            err.error().kind(),
            model::ErrorKind::OutcomeUnknown,
            "post-WAL failure must surface OutcomeUnknown, never ResourceExhausted: {}",
            err.error()
        );
        assert!(store.is_fenced());

        let published = store.inner.delta_overlay.load();
        assert_eq!(
            published.get(b"b9/owned/1"),
            Some(Some(b"val-1".as_slice()))
        );
        assert_eq!(
            published.get(b"b9/owned/2"),
            Some(Some(b"val-2".as_slice()))
        );

        let subsequent = store.put_kv(b"b9/after-fence", b"blocked").unwrap_err();
        assert_eq!(subsequent.kind(), model::ErrorKind::OutcomeUnknown);
    }

    let reopened = open_store(dir.path(), name, limits.clone());
    assert!(!reopened.is_fenced());
    assert_eq!(reopened.get(b"b9/owned/1")?.unwrap().as_slice(), b"val-1");
    assert_eq!(reopened.get(b"b9/owned/2")?.unwrap().as_slice(), b"val-2");
    assert!(reopened.get(b"b9/after-fence")?.is_none());
    drop(reopened);

    // Concurrent GroupCommitter waiters coalesced into one epoch: once WAL append_batch
    // succeeds, neither leader nor waiters ever observe retryable ResourceExhausted.
    let conc_name = "b9-post-wal-waiters.img";
    {
        let store = create_store(dir.path(), conc_name, 32 << 20, limits.clone());
        let mut state_guard = store.inner.delta_overlay.lock_state(&store.inner)?;
        // Arm countdown=2: lead thread consumes 1->succeeds, then the 3 coalesced
        // waiters' epoch consumes 1->0 and fails post-WAL lease adjustment.
        state_guard.fail_lease_resize_after = 2;

        let lead_store = store.clone();
        let lead_handle =
            std::thread::spawn(move || lead_store.put_kv(b"b9/w/lead", b"lead-durable"));
        while !store.inner.delta_overlay.group_committer.is_leader_active() {
            std::thread::yield_now();
        }

        let handles: Vec<_> = (0..3)
            .map(|tid| {
                let s = store.clone();
                std::thread::spawn(move || {
                    s.put_kv(format!("b9/w/{tid}").as_bytes(), b"waiter-durable")
                })
            })
            .collect();
        while store.inner.delta_overlay.group_committer.pending_batches() < 3 {
            std::thread::yield_now();
        }
        drop(state_guard);

        lead_handle.join().unwrap()?;
        for h in handles {
            let err = h.join().unwrap().unwrap_err();
            assert_ne!(
                err.kind(),
                model::ErrorKind::ResourceExhausted,
                "waiters must never see retryable ResourceExhausted after WAL durability: {err}"
            );
            assert_eq!(err.kind(), model::ErrorKind::OutcomeUnknown);
        }
        assert!(store.is_fenced());

        let published = store.inner.delta_overlay.load();
        assert_eq!(
            published.get(b"b9/w/lead"),
            Some(Some(b"lead-durable".as_slice()))
        );
        for tid in 0..3 {
            assert_eq!(
                published.get(format!("b9/w/{tid}").as_bytes()),
                Some(Some(b"waiter-durable".as_slice()))
            );
        }
    }
    let reopened_conc = open_store(dir.path(), conc_name, limits);
    assert_eq!(
        reopened_conc.get(b"b9/w/lead")?.unwrap().as_slice(),
        b"lead-durable"
    );
    for tid in 0..3 {
        assert_eq!(
            reopened_conc
                .get(format!("b9/w/{tid}").as_bytes())?
                .unwrap()
                .as_slice(),
            b"waiter-durable"
        );
    }
    Ok(())
}

#[test]
fn b13_flush_checkpoint_failure_publishes_cleared_overlay_and_fences_with_outcome_unknown()
-> Result<()> {
    let dir = tempfile::tempdir()?;
    let name = "b13-flush-checkpoint-fault.img";
    let limits = Limits::for_memory_budget(4 << 20)?;
    {
        let store = create_store(dir.path(), name, 32 << 20, limits.clone());
        store.put_kv(b"b13/k1", b"v1")?;
        store.put_kv(b"b13/k2", b"v2")?;
        assert_eq!(store.overlay_pending_ops(), 2);
        assert!(store.overlay_pending_bytes() > 0);
        assert!(!store.inner.delta_overlay.load().is_empty());

        store
            .inner
            .delta_overlay
            .lock_state(&store.inner)?
            .wal
            .inject_next_checkpoint_failure();
        let err = store.flush_delta_overlay().unwrap_err();
        assert_eq!(
            err.kind(),
            model::ErrorKind::OutcomeUnknown,
            "post-flush WAL checkpoint failure must surface OutcomeUnknown: {err}"
        );
        assert!(store.is_fenced());

        // Cleared overlay state must be published BEFORE returning the checkpoint error.
        assert_eq!(store.overlay_pending_ops(), 0);
        assert_eq!(store.overlay_pending_bytes(), 0);
        assert!(store.inner.delta_overlay.load().is_empty());

        let view = store.inner.reads.published.load();
        let view = view.as_ref().expect("published tree view");
        let tree = crate::tree::Tree::new(view.reader.root());
        assert_eq!(
            tree.get(&view.reader, b"b13/k1")?.unwrap().as_slice(),
            b"v1"
        );
        assert_eq!(
            tree.get(&view.reader, b"b13/k2")?.unwrap().as_slice(),
            b"v2"
        );

        // Subsequent writes and flushes must fail closed with OutcomeUnknown.
        assert_eq!(
            store.put_kv(b"b13/k3", b"v3").unwrap_err().kind(),
            model::ErrorKind::OutcomeUnknown
        );
        assert_eq!(
            store.flush_delta_overlay().unwrap_err().kind(),
            model::ErrorKind::OutcomeUnknown
        );
    }

    let reopened = open_store(dir.path(), name, limits);
    assert!(!reopened.is_fenced());
    assert_eq!(reopened.get(b"b13/k1")?.unwrap().as_slice(), b"v1");
    assert_eq!(reopened.get(b"b13/k2")?.unwrap().as_slice(), b"v2");
    assert!(reopened.get(b"b13/k3")?.is_none());
    Ok(())
}

#[test]
fn b13_bg_flush_and_drain_checkpoint_failures_publish_cleared_state_and_fence() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let limits = Limits::for_memory_budget(4 << 20)?;

    // 1. Background flush WAL checkpoint failure.
    let bg_name = "b13-bg-flush-fault.img";
    {
        let store = create_store(dir.path(), bg_name, 32 << 20, limits.clone());
        store.set_overlay_flush_threshold_bytes(4096)?;
        let payload = vec![0x7Au8; 1024];
        store.put_kv(b"b13/bg/0", &payload)?;
        store.put_kv(b"b13/bg/1", &payload)?;
        assert_eq!(store.overlay_pending_ops(), 2);

        store
            .inner
            .delta_overlay
            .lock_state(&store.inner)?
            .wal
            .inject_next_checkpoint_failure();
        // Crossing the 75% soft watermark (3072 bytes) triggers bg_flush.
        store.put_kv(b"b13/bg/2", &payload)?;

        let deadline = Instant::now() + Duration::from_secs(5);
        while !store.is_fenced() {
            assert!(
                Instant::now() < deadline,
                "bg_flush did not fence on WAL checkpoint failure in time"
            );
            std::thread::yield_now();
        }
        assert_eq!(store.overlay_pending_ops(), 0);
        assert_eq!(store.overlay_pending_bytes(), 0);
        assert!(store.inner.delta_overlay.load().is_empty());
        assert_eq!(
            store.put_kv(b"b13/bg/after", b"no").unwrap_err().kind(),
            model::ErrorKind::OutcomeUnknown
        );
    }
    let reopened_bg = open_store(dir.path(), bg_name, limits.clone());
    assert_eq!(
        reopened_bg.get(b"b13/bg/2")?.unwrap().as_slice(),
        vec![0x7Au8; 1024].as_slice()
    );
    assert!(reopened_bg.get(b"b13/bg/after")?.is_none());
    drop(reopened_bg);

    // 2. Drain flush WAL checkpoint failure.
    let drain_name = "b13-drain-fault.img";
    {
        let store = create_store(dir.path(), drain_name, 32 << 20, limits.clone());
        store.put_kv(b"b13/drain/k", b"v-drain")?;
        store
            .inner
            .delta_overlay
            .lock_state(&store.inner)?
            .wal
            .inject_next_checkpoint_failure();
        let err = store.drain(Duration::from_secs(5)).unwrap_err();
        assert_eq!(err.kind(), model::ErrorKind::OutcomeUnknown);
        assert!(store.is_fenced());
        assert_eq!(store.overlay_pending_ops(), 0);
        assert_eq!(store.overlay_pending_bytes(), 0);
        assert!(store.inner.delta_overlay.load().is_empty());
    }
    let reopened_drain = open_store(dir.path(), drain_name, limits.clone());
    assert_eq!(
        reopened_drain.get(b"b13/drain/k")?.unwrap().as_slice(),
        b"v-drain"
    );
    drop(reopened_drain);

    // 3. Post-flush lease.resize failure also publishes cleared state and fences with OutcomeUnknown.
    let lease_name = "b13-flush-lease-fault.img";
    {
        let store = create_store(dir.path(), lease_name, 32 << 20, limits.clone());
        store.put_kv(b"b13/lease/k", b"v-lease")?;
        store
            .inner
            .delta_overlay
            .lock_state(&store.inner)?
            .fail_lease_resize_after = 1;
        let err = store.flush_delta_overlay().unwrap_err();
        assert_eq!(err.kind(), model::ErrorKind::OutcomeUnknown);
        assert!(store.is_fenced());
        assert_eq!(store.overlay_pending_ops(), 0);
        assert_eq!(store.overlay_pending_bytes(), 0);
        assert!(store.inner.delta_overlay.load().is_empty());
        assert_eq!(
            store.put_kv(b"b13/lease/after", b"no").unwrap_err().kind(),
            model::ErrorKind::OutcomeUnknown
        );
    }
    let reopened_lease = open_store(dir.path(), lease_name, limits);
    assert_eq!(
        reopened_lease.get(b"b13/lease/k")?.unwrap().as_slice(),
        b"v-lease"
    );
    assert!(reopened_lease.get(b"b13/lease/after")?.is_none());
    Ok(())
}

#[test]
fn embedded_ring_wal_checkpoints_cleanly_and_recovers_without_sidecar_files() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = create_store(dir.path(), "ring-prealloc.img", 32 << 20, Limits::default());
    let ring = store
        .block_container()
        .ring_wal(crate::block_container::RingLane::OverlayWal);
    store.commit_kv_ops(
        &[KvOp::Put(b"sf60/a", &vec![0x5A; 8192])],
        DEFAULT_KV_COMMIT_TIMEOUT,
    )?;
    assert!(ring.used_bytes() > 0);

    store.flush_delta_overlay()?;
    assert_eq!(ring.used_bytes(), 0);
    for entry in std::fs::read_dir(dir.path())? {
        let name = entry?.file_name().to_string_lossy().into_owned();
        assert!(!name.ends_with(".wal"), "unexpected sidecar WAL {name}");
    }
    drop(store);

    let reopened = open_store(dir.path(), "ring-prealloc.img", Limits::default());
    assert_eq!(
        reopened.get(b"sf60/a")?.unwrap().as_slice(),
        vec![0x5A; 8192].as_slice()
    );
    Ok(())
}

#[test]
fn kv_reserve_exhaustion_fails_closed_at_floor_and_recovers_after_reclaim() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("kv-reserve-floor.img");
    let limits = Limits::default();
    let capacity = 10 * (crate::format::DATA_START + 4 * crate::SEGMENT_BYTES);

    // Seed two live KV entries, then exhaust remaining free segments down to the strict
    // 2-segment reserve floor (`ReservePolicy::Standard` on 4-segment `SeparateClasses` volume).
    let live_key_a = b"live/a";
    let live_val_a = vec![0xA1u8; 32 * 1024];
    {
        let group = Group::create_image(&path, capacity)?;
        let store = crate::Store::new(group, limits.clone())?;
        store.commit_kv_ops(
            &[KvOp::Put(live_key_a, &live_val_a)],
            DEFAULT_KV_COMMIT_TIMEOUT,
        )?;
        store.drain(Duration::from_secs(2))?;
    }
    {
        let mut group = Group::open(std::slice::from_ref(&path))?;
        let root = group.root();
        let filler = vec![0u8; (crate::SEGMENT_BYTES as usize - crate::PAGE_BYTES) / 2];
        loop {
            match group.append_bytes(&filler) {
                Ok(_) => {}
                Err(err) if err.is_reserve_exhausted() => {
                    // Drain any remaining partial cursor bytes to hit the strict 2-segment floor.
                    while group.append_page(&[0u8; crate::PAGE_BYTES]).is_ok() {}
                    break;
                }
                Err(err) => return Err(err),
            }
        }
        assert_eq!(group.empty_segment_capacity(crate::PAGE_BYTES)?, 2);
        group.commit(root)?;
    }

    // Reopen at the strict 2-segment reserve floor: both `Store::commit_kv_ops` and
    // `OverlayWriteGuard::commit_kv_ops` MUST fail closed with `is_reserve_exhausted()`.
    let store = open_store(dir.path(), "kv-reserve-floor.img", limits.clone());
    let err = store
        .commit_kv_ops(
            &[KvOp::Put(b"blocked/k", b"blocked/v")],
            DEFAULT_KV_COMMIT_TIMEOUT,
        )
        .unwrap_err();
    assert!(
        err.is_reserve_exhausted(),
        "expected segment_reserve_exhausted from Store::commit_kv_ops, got {err:?}"
    );
    let guard = store.begin_overlay_write_wait(DEFAULT_KV_COMMIT_TIMEOUT)?;
    let guard_err = guard
        .commit_kv_ops(
            &[KvOp::Put(b"blocked/guard", b"blocked/v")],
            DEFAULT_KV_COMMIT_TIMEOUT,
        )
        .unwrap_err();
    assert!(
        !guard_err.may_be_durable() && guard_err.error().is_reserve_exhausted(),
        "expected RejectedBeforeDurability(segment_reserve_exhausted) from OverlayWriteGuard::commit_kv_ops, got {guard_err:?}"
    );
    assert!(store.get(b"blocked/k")?.is_none());
    assert_eq!(
        store.get(live_key_a)?.as_deref(),
        Some(live_val_a.as_slice())
    );

    // Drain and reclaim the unreferenced filler segments -> `reserve_exhausted` resets to false.
    store.drain(Duration::from_secs(2))?;
    let reclaimed = store.collect_segments(|_snap, _mark| Ok(()))?;
    assert!(reclaimed.free_segments >= 1);
    drop(store);

    let recovered = open_store(dir.path(), "kv-reserve-floor.img", limits);
    recovered.commit_kv_ops(
        &[KvOp::Put(b"recovered/k", b"recovered/v")],
        DEFAULT_KV_COMMIT_TIMEOUT,
    )?;
    assert_eq!(
        recovered.get(b"recovered/k")?.as_deref(),
        Some(b"recovered/v".as_slice())
    );
    assert_eq!(
        recovered.get(live_key_a)?.as_deref(),
        Some(live_val_a.as_slice())
    );
    Ok(())
}

#[test]
fn commit_kv_ops_checked_is_atomic_under_concurrent_writers() -> Result<()> {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(create_store(
        dir.path(),
        "kv-cas.img",
        16 << 20,
        Limits::default(),
    ));

    // 8 threads race to claim `guard/key` when absent and write their paired payload key.
    let barrier = Arc::new(std::sync::Barrier::new(8));
    let mut handles = Vec::new();
    for idx in 0..8usize {
        let s = Arc::clone(&store);
        let b = Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
            let pkey = format!("payload/{idx}");
            let val = format!("winner-{idx}");
            b.wait();
            let won = s
                .commit_kv_ops_checked(
                    &[
                        KvGuard::Absent(pkey.as_bytes()),
                        KvGuard::Absent(b"guard/key"),
                    ],
                    &[
                        KvOp::Put(pkey.as_bytes(), val.as_bytes()),
                        KvOp::Put(b"guard/key", val.as_bytes()),
                    ],
                    DEFAULT_KV_COMMIT_TIMEOUT,
                )
                .unwrap();
            (idx, won)
        }));
    }
    let results: Vec<(usize, bool)> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    let winners: Vec<usize> = results
        .iter()
        .filter_map(|&(idx, won)| won.then_some(idx))
        .collect();
    assert_eq!(winners.len(), 1, "exactly one writer must win absent CAS");
    let win = winners[0];
    let expected = format!("winner-{win}");
    assert_eq!(
        store.get(b"guard/key")?.as_deref(),
        Some(expected.as_bytes())
    );
    for idx in 0..8usize {
        let pkey = format!("payload/{idx}");
        let got = store.get(pkey.as_bytes())?;
        if idx == win {
            assert_eq!(got.as_deref(), Some(expected.as_bytes()));
        } else {
            assert!(got.is_none(), "losing writer {idx} must not write payload");
        }
    }

    // Replacement succeeds only when guard matches the current value.
    assert!(!store.commit_kv_ops_checked(
        &[KvGuard::Equal(b"guard/key", b"wrong")],
        &[KvOp::Put(b"guard/key", b"should-not-apply")],
        DEFAULT_KV_COMMIT_TIMEOUT,
    )?);
    assert!(store.commit_kv_ops_checked(
        &[KvGuard::Equal(b"guard/key", expected.as_bytes())],
        &[KvOp::Put(b"guard/key", b"replaced")],
        DEFAULT_KV_COMMIT_TIMEOUT,
    )?);
    assert_eq!(
        store.get(b"guard/key")?.as_deref(),
        Some(b"replaced".as_slice())
    );
    Ok(())
}

fn general_used_bytes(store: &crate::Store) -> usize {
    let stats = store.budget_stats();
    stats.used_bytes - stats.cache_bytes
}

#[test]
fn retained_overlay_snapshots_stay_charged_across_flushes_and_release_on_drop() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let limits = Limits::for_memory_budget(32 << 20)?;
    let store = create_store(dir.path(), "retained-snaps.img", 32 << 20, limits);
    store.set_overlay_flush_threshold_bytes(4 << 20)?;

    let baseline = general_used_bytes(&store);
    let view_bytes = {
        let probe = store.snapshot()?;
        let delta = general_used_bytes(&store) - baseline;
        drop(probe);
        delta
    };
    assert_eq!(general_used_bytes(&store), baseline);

    // Epoch 1: small key count (< HOT_CLONE_CAP) with larger values so data resides only in `hot`.
    let e1_val = vec![0x11u8; 4096];
    for i in 0..10usize {
        store.put_kv(format!("e1/{i:02}").as_bytes(), &e1_val)?;
    }
    let epoch1_bytes = store.overlay_pending_bytes();
    assert!(epoch1_bytes >= 10 * (ENTRY_OVERHEAD_BYTES + 5 + 4096));
    let snap1 = store.snapshot()?;
    let snap1_clone = snap1.try_clone()?;
    // Cloning a snapshot shares the same Arc<OverlaySnapshot> without double-charging overlay bytes.
    assert_eq!(
        general_used_bytes(&store) - baseline,
        epoch1_bytes + 2 * view_bytes
    );

    store.flush_delta_overlay()?;
    assert_eq!(store.overlay_pending_bytes(), 0);
    assert_eq!(
        general_used_bytes(&store) - baseline,
        epoch1_bytes + 2 * view_bytes
    );

    // Epoch 2: > HOT_CLONE_CAP entries to exercise immutable run freezing + overwrite & delete of Epoch 1.
    let e2_val = vec![0x22u8; 2048];
    let e1_overwritten = vec![0x33u8; 3072];
    for i in 0..80usize {
        store.put_kv(format!("e2/{i:03}").as_bytes(), &e2_val)?;
    }
    store.commit_kv_ops(
        &[KvOp::Put(b"e1/00", &e1_overwritten), KvOp::Delete(b"e1/01")],
        DEFAULT_KV_COMMIT_TIMEOUT,
    )?;
    let epoch2_bytes = store.overlay_pending_bytes();
    assert!(epoch2_bytes > 0);
    let snap2 = store.snapshot()?;
    assert_eq!(
        general_used_bytes(&store) - baseline,
        epoch1_bytes + epoch2_bytes + 3 * view_bytes
    );

    store.flush_delta_overlay()?;
    assert_eq!(store.overlay_pending_bytes(), 0);
    assert_eq!(
        general_used_bytes(&store) - baseline,
        epoch1_bytes + epoch2_bytes + 3 * view_bytes
    );

    // Epoch 3: overwrite Epoch 2 key + insert new keys.
    let e3_val = vec![0x44u8; 4096];
    store.commit_kv_ops(
        &[
            KvOp::Put(b"e2/000", &e3_val),
            KvOp::Put(b"e3/000", &e3_val),
            KvOp::Put(b"e3/001", &e3_val),
        ],
        DEFAULT_KV_COMMIT_TIMEOUT,
    )?;
    let epoch3_bytes = store.overlay_pending_bytes();
    assert!(epoch3_bytes > 0);
    let snap3 = store.snapshot()?;
    store.flush_delta_overlay()?;
    assert_eq!(store.overlay_pending_bytes(), 0);
    assert_eq!(
        general_used_bytes(&store) - baseline,
        epoch1_bytes + epoch2_bytes + epoch3_bytes + 4 * view_bytes
    );

    // Verify exact point-in-time isolation across all snapshots after repeated flushes.
    for s in [&snap1, &snap1_clone] {
        assert_eq!(s.get(b"e1/00")?.as_deref(), Some(e1_val.as_slice()));
        assert_eq!(s.get(b"e1/01")?.as_deref(), Some(e1_val.as_slice()));
        assert!(s.get(b"e2/000")?.is_none());
        assert!(s.get(b"e3/000")?.is_none());
    }
    assert_eq!(
        snap2.get(b"e1/00")?.as_deref(),
        Some(e1_overwritten.as_slice())
    );
    assert!(snap2.get(b"e1/01")?.is_none());
    assert_eq!(snap2.get(b"e2/000")?.as_deref(), Some(e2_val.as_slice()));
    assert!(snap2.get(b"e3/000")?.is_none());

    assert_eq!(snap3.get(b"e2/000")?.as_deref(), Some(e3_val.as_slice()));
    assert_eq!(snap3.get(b"e3/000")?.as_deref(), Some(e3_val.as_slice()));
    assert_eq!(store.get(b"e3/001")?.as_deref(), Some(e3_val.as_slice()));

    // Dropping snap1 while snap1_clone still lives releases only VIEW_BYTES, not epoch1_bytes.
    drop(snap1);
    assert_eq!(
        general_used_bytes(&store) - baseline,
        epoch1_bytes + epoch2_bytes + epoch3_bytes + 3 * view_bytes
    );

    // Dropping the final reference to Epoch 1 releases epoch1_bytes promptly.
    drop(snap1_clone);
    assert_eq!(
        general_used_bytes(&store) - baseline,
        epoch2_bytes + epoch3_bytes + 2 * view_bytes
    );

    // Dropping Epoch 2 and Epoch 3 progressively releases all retained overlay bytes back to 0.
    drop(snap2);
    assert_eq!(
        general_used_bytes(&store) - baseline,
        epoch3_bytes + view_bytes
    );
    drop(snap3);
    assert_eq!(general_used_bytes(&store), baseline);
    Ok(())
}

#[test]
fn retained_overlay_snapshots_enforce_store_memory_budget_ceiling() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let mut limits = Limits::for_memory_budget(8 << 20)?;
    // Keep read-view slots strictly above the number of retained epochs needed to
    // exhaust the 8 MiB byte budget so rejection proves byte-budget enforcement.
    limits.max_read_views = 128;
    limits.validate()?;
    let store = create_store(
        dir.path(),
        "retained-budget-cap.img",
        32 << 20,
        limits.clone(),
    );
    store.set_overlay_flush_threshold_bytes(1 << 20)?;

    let baseline = general_used_bytes(&store);
    let payload = vec![0x5Au8; 16 * 1024];
    const KEYS_PER_EPOCH: usize = 16;
    let mut retained = Vec::new();
    let mut exhaustion_msg: Option<String> = None;

    for epoch in 0..256usize {
        let keys: Vec<String> = (0..KEYS_PER_EPOCH)
            .map(|j| format!("cap/{epoch:03}/{j:02}"))
            .collect();
        let ops: Vec<KvOp<'_>> = keys
            .iter()
            .map(|key| KvOp::Put(key.as_bytes(), &payload))
            .collect();
        match store.commit_kv_ops(&ops, DEFAULT_KV_COMMIT_TIMEOUT) {
            Ok(()) => {}
            Err(Error::ResourceExhausted(msg)) => {
                exhaustion_msg = Some(msg.to_string());
                break;
            }
            Err(other) => return Err(other),
        }
        match store.snapshot() {
            Ok(snap) => retained.push(snap),
            Err(Error::ResourceExhausted(msg)) => {
                exhaustion_msg = Some(msg.to_string());
                break;
            }
            Err(other) => return Err(other),
        }
        if let Err(err) = store.flush_delta_overlay() {
            if let Error::ResourceExhausted(msg) = err {
                exhaustion_msg = Some(msg.to_string());
                break;
            }
            return Err(err);
        }
    }

    let exhaustion_msg = exhaustion_msg.expect(
        "repeated write -> snapshot -> flush cycles must hit Store byte-budget limit instead of growing unboundedly",
    );
    assert!(
        exhaustion_msg.contains("memory budget exhausted"),
        "expected byte-budget exhaustion, got: {exhaustion_msg}"
    );
    assert!(
        !retained.is_empty(),
        "at least one retained snapshot should fit before hitting budget"
    );
    assert!(
        retained.len() < limits.max_read_views,
        "must hit byte budget while read-view slots remain available ({} < {})",
        retained.len(),
        limits.max_read_views
    );
    let retained_used = general_used_bytes(&store) - baseline;
    let view_only_bytes = retained.len() * crate::budget::VIEW_BYTES;
    let min_expected_overlay_bytes = retained.len() * KEYS_PER_EPOCH * payload.len();
    assert!(
        retained_used >= view_only_bytes + min_expected_overlay_bytes,
        "retained general budget ({retained_used}) must include charged overlay epoch bytes (>= {}) beyond view-only bytes ({view_only_bytes})",
        view_only_bytes + min_expected_overlay_bytes
    );
    assert!(store.budget_stats().peak_bytes <= limits.memory_bytes);

    // Dropping retained snapshots frees their overlay leases so subsequent writes succeed again.
    let keep = retained.len().min(2);
    retained.truncate(keep);
    store.flush_delta_overlay()?;
    store.put_kv(b"cap/after-release", &payload)?;
    assert_eq!(
        store.get(b"cap/after-release")?.as_deref(),
        Some(payload.as_slice())
    );
    assert_eq!(
        retained[0].get(b"cap/000/00")?.as_deref(),
        Some(payload.as_slice())
    );

    retained.clear();
    store.flush_delta_overlay()?;
    assert_eq!(store.overlay_pending_bytes(), 0);
    assert_eq!(general_used_bytes(&store), baseline);
    Ok(())
}

#[test]
fn empty_overlay_snapshot_and_flush_failure_retry_preserve_exact_budget() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let limits = Limits::for_memory_budget(16 << 20)?;
    let store = create_store(dir.path(), "retained-edge-cases.img", 32 << 20, limits);
    store.set_overlay_flush_threshold_bytes(2 << 20)?;

    let baseline = general_used_bytes(&store);
    let empty1 = store.snapshot()?;
    let view_bytes = general_used_bytes(&store) - baseline;
    let empty2 = empty1.try_clone()?;
    assert_eq!(general_used_bytes(&store) - baseline, 2 * view_bytes);
    drop(empty1);
    drop(empty2);
    assert_eq!(general_used_bytes(&store), baseline);

    // Write an epoch, take a snapshot, fail the first flush, then retry cleanly.
    let val = vec![0x77u8; 8192];
    for i in 0..8usize {
        store.put_kv(format!("retry/{i:02}").as_bytes(), &val)?;
    }
    let epoch_bytes = store.overlay_pending_bytes();
    assert!(epoch_bytes > 0);
    let snap = store.snapshot()?;
    assert_eq!(
        general_used_bytes(&store) - baseline,
        epoch_bytes + view_bytes
    );

    flush::inject::REFUSE_NEXT_FLUSH.set(true);
    let flush_err = store.flush_delta_overlay().unwrap_err();
    assert_eq!(flush_err.kind(), model::ErrorKind::ResourceExhausted);
    // Failed flush must neither leak/double-charge nor prematurely release overlay bytes.
    assert_eq!(store.overlay_pending_bytes(), epoch_bytes);
    assert_eq!(
        general_used_bytes(&store) - baseline,
        epoch_bytes + view_bytes
    );

    // Retry flush succeeds; overlay pending drops to 0 while `snap` keeps its epoch leased.
    store.flush_delta_overlay()?;
    assert_eq!(store.overlay_pending_bytes(), 0);
    assert_eq!(
        general_used_bytes(&store) - baseline,
        epoch_bytes + view_bytes
    );
    assert_eq!(snap.get(b"retry/00")?.as_deref(), Some(val.as_slice()));

    drop(snap);
    assert_eq!(general_used_bytes(&store), baseline);
    Ok(())
}

#[test]
fn stale_bg_flush_wakes_do_not_rewrite_each_new_wal_tail() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let name = "bg-flush-tail.img";
    let limits = Limits::for_memory_budget(8 << 20)?;
    let store = create_store(dir.path(), name, 32 << 20, limits.clone());
    let key = b"queue/message";
    store.put_kv(key, b"first")?;
    store.flush_delta_overlay()?;
    let generation = store.generation()?;

    // Model a wake queued while the preceding epoch was still charged.
    // The next writer has already replaced the value when the worker runs.
    for version in 1..=32u8 {
        store.put_kv(key, &[version])?;
        assert!(!bg_flush::run_one_bg_flush_cycle(&store));
        assert_eq!(store.generation()?, generation);
        assert!(!store.is_fenced());
    }
    assert_eq!(store.overlay_pending_ops(), 1);
    drop(store);

    let reopened = open_store(dir.path(), name, limits);
    assert_eq!(reopened.get(key)?.as_deref(), Some([32].as_slice()));
    reopened.put_kv(key, b"next")?;
    reopened.flush_delta_overlay()?;
    assert_eq!(reopened.get(key)?.as_deref(), Some(b"next".as_slice()));
    Ok(())
}

#[test]
fn bg_flush_pre_mutation_budget_refusal_does_not_fence_and_recovers() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let limits = Limits::for_memory_budget(8 << 20)?;
    let store = create_store(
        dir.path(),
        "bg-flush-budget-refusal.img",
        32 << 20,
        limits.clone(),
    );
    store.set_overlay_flush_threshold_bytes(512 * 1024)?;

    let baseline = general_used_bytes(&store);
    let payload = vec![0x42u8; 16 * 1024];

    // Retain a flushed 64 KiB epoch behind a snapshot so its overlay lease stays charged.
    for i in 0..4usize {
        store.put_kv(format!("bg/retained/{i}").as_bytes(), &payload)?;
    }
    let retained = store.snapshot()?;
    store.flush_delta_overlay()?;
    let retained_bytes = general_used_bytes(&store) - baseline;
    assert!(retained_bytes >= 64 * 1024 + crate::budget::VIEW_BYTES);

    // Stage a small pending epoch for background flush so that dropping `retained`
    // (~80 KiB) frees enough headroom for both WORKING_BYTES and the B+Tree commit.
    let pending_payload = vec![0x43u8; 2048];
    for i in 0..4usize {
        store.put_kv(format!("bg/pending/{i}").as_bytes(), &pending_payload)?;
    }
    let pending_bytes = store.overlay_pending_bytes();
    assert!(pending_bytes >= 8 * 1024);

    // Hold a caller memory lease leaving `working_bytes - 8 KiB` free while `retained` is alive
    // (failing `reserve_working` before any tree mutation), so dropping `retained` (~80 KiB)
    // alone frees enough budget for the background flush to succeed.
    let working_bytes = crate::tree::WORKING_BYTES + crate::budget::BACKEND_WORKING_BYTES;
    let pressure_bytes = limits
        .memory_bytes
        .saturating_sub(store.budget_stats().used_bytes)
        .saturating_sub(working_bytes - 8 * 1024);
    let pressure_lease = store.reserve_memory(pressure_bytes)?;
    let free_with_retained = limits
        .memory_bytes
        .saturating_sub(store.budget_stats().used_bytes);
    assert!(free_with_retained < working_bytes);
    assert!(free_with_retained + retained_bytes >= working_bytes + 64 * 1024);

    // Make the staged epoch eligible without racing an automatic wake.
    store.set_overlay_flush_threshold_bytes(pending_bytes)?;
    let used_before_bg = general_used_bytes(&store);
    let more_work = bg_flush::run_one_bg_flush_cycle(&store);
    assert!(!more_work);
    assert!(
        !store.is_fenced(),
        "pre-mutation budget refusal during background flush must not fence the Store"
    );
    assert_eq!(store.overlay_pending_bytes(), pending_bytes);
    assert_eq!(general_used_bytes(&store), used_before_bg);
    assert_eq!(
        store.get(b"bg/pending/0")?.as_deref(),
        Some(pending_payload.as_slice())
    );

    // Dropping the retained snapshot releases enough budget for background flush to succeed.
    drop(retained);
    let _ = bg_flush::run_one_bg_flush_cycle(&store);
    assert!(!store.is_fenced());
    assert_eq!(store.overlay_pending_bytes(), 0);
    assert_eq!(
        store.get(b"bg/pending/0")?.as_deref(),
        Some(pending_payload.as_slice())
    );

    // Releasing the pressure lease restores full write + flush admission and exact baseline.
    drop(pressure_lease);
    store.put_kv(b"bg/after-recovery", &payload)?;
    store.flush_delta_overlay()?;
    assert!(!store.is_fenced());
    assert_eq!(
        store.get(b"bg/after-recovery")?.as_deref(),
        Some(payload.as_slice())
    );
    assert_eq!(store.overlay_pending_bytes(), 0);
    assert_eq!(general_used_bytes(&store), baseline);
    Ok(())
}

#[test]
fn wal_ring_preflush_refusal_leaves_no_stale_staging_charge() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let limits = Limits::for_memory_budget(16 << 20)?;
    let store = create_store(
        dir.path(),
        "wal-ring-preflush-refusal.img",
        32 << 20,
        limits,
    );
    store.set_overlay_flush_threshold_bytes(8 << 20)?;

    let baseline = general_used_bytes(&store);
    let payload = vec![0x3Cu8; 16 * 1024];
    let trigger_key = b"ring/trigger";
    let trigger_wal_bytes =
        crate::transaction::overlay_wal::wal_op_bytes(KvOp::Put(trigger_key, &payload))
            .unwrap_or(0);

    let fill_payload = vec![0x3Du8; 32 * 1024];
    for i in 0..512usize {
        if store
            .inner
            .delta_overlay
            .lock_state(&store.inner)?
            .wal
            .needs_ring_flush(trigger_wal_bytes)
        {
            break;
        }
        store.put_kv(format!("ring/fill/{i:04}").as_bytes(), &fill_payload)?;
    }
    assert!(
        store
            .inner
            .delta_overlay
            .lock_state(&store.inner)?
            .wal
            .needs_ring_flush(trigger_wal_bytes),
        "WAL ring must be full enough to require preflush on the next write"
    );

    let used_before = general_used_bytes(&store);
    let pending_before = store.overlay_pending_bytes();

    flush::inject::REFUSE_NEXT_FLUSH.set(true);
    let err = store.put_kv(trigger_key, &payload).unwrap_err();
    assert_eq!(err.kind(), model::ErrorKind::ResourceExhausted);
    assert!(
        !flush::inject::REFUSE_NEXT_FLUSH.get(),
        "injected WAL-ring preflush refusal must have been consumed"
    );
    assert!(!store.is_fenced());
    assert_eq!(store.overlay_pending_bytes(), pending_before);
    assert_eq!(
        general_used_bytes(&store),
        used_before,
        "rejected WAL-ring preflush must leave Store budget unchanged with zero stale staging charge"
    );
    assert!(store.get(trigger_key)?.is_none());

    // Subsequent write and flush succeed cleanly and return to exact baseline.
    store.put_kv(trigger_key, &payload)?;
    assert_eq!(store.get(trigger_key)?.as_deref(), Some(payload.as_slice()));
    store.flush_delta_overlay()?;
    assert_eq!(store.overlay_pending_bytes(), 0);
    assert_eq!(general_used_bytes(&store), baseline);
    Ok(())
}

#[test]
fn commit_kv_ops_with_outcome_distinguishes_pre_append_fence_from_post_write_sync_failure()
-> Result<()> {
    let dir = tempfile::tempdir()?;
    let name = "commit-outcome-classification.img";
    let limits = Limits::default();
    {
        let store = create_store(dir.path(), name, 32 << 20, limits.clone());
        let guard_a = store.begin_overlay_write_wait(DEFAULT_KV_COMMIT_TIMEOUT)?;
        let guard_b = store.begin_overlay_write_wait(DEFAULT_KV_COMMIT_TIMEOUT)?;

        // Sync failure after frame write: frame is written to RingWal, so outcome is MayBeDurable.
        store.inject_overlay_wal_sync_failure_after_write()?;
        let sync_fail = guard_a
            .commit_kv_ops(
                &[KvOp::Put(b"outcome/replayed", b"yes")],
                DEFAULT_KV_COMMIT_TIMEOUT,
            )
            .unwrap_err();
        assert!(sync_fail.may_be_durable());
        assert_eq!(sync_fail.error().kind(), model::ErrorKind::OutcomeUnknown);
        assert!(store.is_fenced());

        // Second guard sees the pre-existing fence before WAL append: RejectedBeforeDurability.
        let fenced_fail = guard_b
            .commit_kv_ops(
                &[KvOp::Put(b"outcome/rejected", b"no")],
                DEFAULT_KV_COMMIT_TIMEOUT,
            )
            .unwrap_err();
        assert!(!fenced_fail.may_be_durable());
        assert_eq!(fenced_fail.error().kind(), model::ErrorKind::OutcomeUnknown);
    }

    // Reopen replays `outcome/replayed` while `outcome/rejected` was never written.
    let reopened = open_store(dir.path(), name, limits);
    assert_eq!(
        reopened.get(b"outcome/replayed")?.as_deref(),
        Some(&b"yes"[..])
    );
    assert!(reopened.get(b"outcome/rejected")?.is_none());
    Ok(())
}
