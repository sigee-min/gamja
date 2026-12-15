#![forbid(unsafe_code)]

use super::{AgentSnapshotRuntime, exec::SnapshotCaptureLimits};
use crate::{
    catalog::Catalog,
    lifecycle::dataset::{
        ResolvedDataset, SCHEDULED_SNAPSHOT_SEALED_BY, scheduled_principal_id,
        scheduled_snapshot_id,
    },
};
use contracts::{
    ObjectService,
    containers::{Container, Create, Directory, Kind, UploadActivity},
    ops::SnapshotSchedule,
    security_shield::WormLockTarget,
};
use model::{DatasetId, Error, ObjectCondition, Result};
use pool::{SealWormSnapshotReq, WormLockStore};
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};

struct TestHarness {
    _dir: tempfile::TempDir,
    storage: Arc<volume::Store>,
    router: Arc<pool::MicroStoreRouter>,
    pool_runtime: Arc<pool::approval::Runtime>,
    catalog: Arc<Catalog>,
    objects: Arc<dyn ObjectService>,
    runtime: AgentSnapshotRuntime,
}

impl TestHarness {
    fn open(name: &str) -> Result<Self> {
        let dir = tempfile::tempdir()?;
        let image = dir.path().join(format!("{name}.img"));
        drop(pool::Pool::create_image(
            &image,
            16 << 20,
            volume::Limits::default(),
        )?);
        let owner = Arc::new(pool::approval::Owner::open_for_serving(
            &[image],
            volume::Limits::default(),
        )?);
        struct NoUploads;
        impl UploadActivity for NoUploads {
            fn has_pending(&self, _: DatasetId) -> Result<bool> {
                Ok(false)
            }
        }
        let uploads = Arc::new(NoUploads);
        let router = Arc::new(pool::MicroStoreRouter::for_primary_owner(
            owner.clone(),
            contracts::branch::BranchFrameFormatSource::new_gjbr02(),
        )?);
        let catalog = Catalog::open(
            owner.clone(),
            Arc::clone(&router),
            &toml::from_str("devices = []").unwrap(),
            None,
            uploads,
        )?;
        let storage = owner.raw_store();
        let objects = owner.pool().offline_user_objects();
        let pool_runtime = owner.runtime().clone();
        let runtime = AgentSnapshotRuntime::new(
            Arc::clone(&router),
            Arc::clone(&pool_runtime),
            Arc::clone(&catalog),
            Arc::clone(&objects),
        );
        Ok(Self {
            _dir: dir,
            storage,
            router,
            pool_runtime,
            catalog,
            objects,
            runtime,
        })
    }

    fn create_bucket(&self, name: &str) -> Result<ResolvedDataset> {
        let created = self.catalog.create(Create {
            kind: Kind::Bucket,
            name: name.into(),
            read_only: false,
            uid: None,
            gid: None,
            mode: None,
            creation_token: None,
        })?;
        Ok(ResolvedDataset {
            name: created.name,
            dataset_id: DatasetId(created.dataset),
        })
    }

    fn put_obj(&self, ds: DatasetId, key: &str, payload: &[u8]) -> Result<()> {
        self.objects
            .put_object_bytes(ds, key, payload, ObjectCondition::Missing, b"")?;
        Ok(())
    }
}

fn test_schedule(id: &str, dataset: &str) -> SnapshotSchedule {
    SnapshotSchedule {
        schedule_id: id.into(),
        dataset: dataset.into(),
        interval_secs: 60,
        keep_last: 3,
        max_age_secs: 0,
        enabled: true,
        last_run_ms: None,
    }
}

#[test]
fn snapshot_within_and_at_exact_limits_seals_completely_and_succeeds() -> Result<()> {
    let h = TestHarness::open("exact-limits")?;
    let ds = h.create_bucket("analytics")?;

    // 3 user objects totaling exactly 30 bytes + 1 internal system key (must be excluded).
    h.put_obj(ds.dataset_id, "a.bin", &[b'a'; 10])?;
    h.put_obj(ds.dataset_id, "b.bin", &[b'b'; 10])?;
    h.put_obj(ds.dataset_id, "c.bin", &[b'c'; 10])?;
    h.put_obj(ds.dataset_id, "_gamja_ops/internal.state", &[b'x'; 64])?;

    // Force multi-page pagination (page_limit=2) right across the exact 3-object boundary.
    let limits = SnapshotCaptureLimits {
        max_objects: 3,
        max_fallback_bytes: pool::DEFAULT_WORM_FALLBACK_CAPTURE_BYTES,
        page_limit: 2,
    };

    let worm = pool::WormLockStore::new(Arc::clone(&h.storage));
    let collected = h
        .runtime
        .collect_dataset_objects_with_limits(&worm, ds.dataset_id, limits)?;
    assert_eq!(collected.objects.len(), 3);
    assert!(
        collected
            .objects
            .iter()
            .all(|o| !o.key.starts_with("_gamja_ops/"))
    );
    drop(collected);

    let sched = test_schedule("hourly-analytics", "analytics");
    h.runtime.sync_schedules(&[sched])?;

    let report = h.runtime.tick_at_with_limits(60_000, None, limits)?;
    assert_eq!(report.schedules_evaluated, 1);
    assert_eq!(report.snapshots_created, 1);
    assert_eq!(report.snapshots_failed, 0);

    let stats = h.runtime.stats();
    assert_eq!(stats.snapshots_created_total, 1);
    assert_eq!(stats.snapshots_failed_total, 0);

    let locks = h.runtime.list_schedule_snapshots("hourly-analytics")?;
    assert_eq!(locks.len(), 1);
    let worm = WormLockStore::new(Arc::clone(&h.storage));
    let restored = worm.restore_into_object_service(&locks[0].lock_id, h.objects.as_ref())?;
    assert_eq!(restored.verified_objects, 3);
    assert_eq!(restored.verified_bytes, 30);
    Ok(())
}

#[test]
fn snapshot_exceeding_max_objects_fails_closed_with_zero_worm_seals() -> Result<()> {
    let h = TestHarness::open("exceed-objects")?;
    let ds = h.create_bucket("many")?;

    // 4 user objects; limit is 3.
    for i in 1..=4 {
        h.put_obj(ds.dataset_id, &format!("k{i}.bin"), b"data")?;
    }

    let sched = test_schedule("snap-many", "many");
    let worm = WormLockStore::new(Arc::clone(&h.storage));
    let principal = scheduled_principal_id(&sched.schedule_id);
    let snap_id = scheduled_snapshot_id(&sched.schedule_id, 1);
    let ctx = super::ScheduleEvalContext {
        worm: &worm,
        schedule: &sched,
        target: &ds,
        is_wildcard: false,
        existing_locks: &[],
        now_ms: 60_000,
    };

    // Case 1: Page boundary aligns exactly with max_objects=3, so 4th object is on page 2.
    let multi_page_limits = SnapshotCaptureLimits {
        max_objects: 3,
        max_fallback_bytes: pool::DEFAULT_WORM_FALLBACK_CAPTURE_BYTES,
        page_limit: 3,
    };
    let err = h
        .runtime
        .create_scheduled_snapshot_with_limits(&ctx, &snap_id, &principal, multi_page_limits)
        .unwrap_err();
    assert!(
        matches!(err, Error::ResourceExhausted(ref msg) if msg.contains("MAX_SNAPSHOT_OBJECTS")),
        "expected ResourceExhausted mentioning MAX_SNAPSHOT_OBJECTS, got {err:?}"
    );
    assert!(
        worm.list_worm_locks()?.is_empty(),
        "multi-page object limit breach must create zero WORM snapshot seals"
    );

    // Case 2: All 4 objects returned on a single page (`page_limit=128`), `tick_at_with_limits`
    // records `snapshots_failed == 1` and leaves zero WORM snapshot seals.
    let single_page_limits = SnapshotCaptureLimits {
        max_objects: 3,
        max_fallback_bytes: pool::DEFAULT_WORM_FALLBACK_CAPTURE_BYTES,
        page_limit: 128,
    };
    h.runtime.sync_schedules(&[sched])?;
    let report = h
        .runtime
        .tick_at_with_limits(60_000, None, single_page_limits)?;
    assert_eq!(report.schedules_evaluated, 1);
    assert_eq!(report.snapshots_created, 0);
    assert_eq!(report.snapshots_failed, 1);
    assert_eq!(h.runtime.stats().snapshots_failed_total, 1);
    assert!(h.runtime.list_schedule_snapshots("snap-many")?.is_empty());
    assert!(worm.list_worm_locks()?.is_empty());
    Ok(())
}

#[test]
fn tick_propagates_catalog_errors_without_recording_tick_or_sealing_and_preserves_valid_empty()
-> Result<()> {
    let h = TestHarness::open("catalog-error")?;
    let ds = h.create_bucket("logs")?;
    h.put_obj(ds.dataset_id, "app.log", b"line1\n")?;
    let worm = WormLockStore::new(Arc::clone(&h.storage));

    // Valid empty selector: increments skipped_missing_dataset and records the tick cleanly.
    h.runtime
        .sync_schedules(&[test_schedule("sched-missing", "nonexistent")])?;
    let empty_report = h.runtime.tick_at(60_000, None)?;
    assert_eq!(empty_report.skipped_missing_dataset, 1);
    assert_eq!(empty_report.snapshots_created, 0);
    assert_eq!(h.runtime.stats().ticks_total, 1);
    assert!(worm.list_worm_locks()?.is_empty());

    // Corrupt CatalogKv control row: tick must fail with Corruption without incrementing
    // skipped_missing_dataset or ticks_total and without creating any WORM seal.
    h.runtime
        .sync_schedules(&[test_schedule("sched-logs", "logs")])?;
    let control_key = b"\x81pool/protocol/v1/\x0acontainers\0control";
    let original = h
        .storage
        .snapshot()?
        .get(control_key)?
        .expect("catalog control row must exist")
        .to_vec();
    let mut corrupted = original.clone();
    corrupted[0] ^= 0xFF;
    h.storage
        .transaction_wait(std::time::Duration::from_secs(2), |tx| {
            tx.put(control_key, &corrupted)
        })?;

    let err = h.runtime.tick_at(120_000, None).unwrap_err();
    assert!(
        matches!(err, Error::Corruption(_)),
        "expected catalog Corruption error, got {err:?}"
    );
    assert_eq!(
        h.runtime.stats().ticks_total,
        1,
        "catalog error must not record a completed tick"
    );
    assert!(
        worm.list_worm_locks()?.is_empty(),
        "catalog error must not create any scheduled snapshot seal"
    );

    // After catalog recovery, the next tick seals cleanly.
    h.storage
        .transaction_wait(std::time::Duration::from_secs(2), |tx| {
            tx.put(control_key, &original)
        })?;
    let recovered = h.runtime.tick_at(180_000, None)?;
    assert_eq!(recovered.skipped_missing_dataset, 0);
    assert_eq!(recovered.snapshots_created, 1);
    assert_eq!(h.runtime.stats().ticks_total, 2);
    assert_eq!(worm.list_worm_locks()?.len(), 1);
    Ok(())
}

#[test]
fn tick_later_schedule_catalog_error_aborts_before_earlier_seal_or_retention_prune() -> Result<()> {
    struct FailOnLaterScheduleDirectory {
        inner: Arc<Catalog>,
        fail_after_calls: usize,
        calls: AtomicUsize,
        fault_enabled: AtomicBool,
    }

    impl Directory for FailOnLaterScheduleDirectory {
        fn containers(&self, kind: Kind) -> Result<Vec<Container>> {
            let call = self.calls.fetch_add(1, Ordering::AcqRel) + 1;
            if self.fault_enabled.load(Ordering::Acquire) && call > self.fail_after_calls {
                return Err(Error::Corruption(
                    "injected later schedule catalog failure".into(),
                ));
            }
            self.inner.containers(kind)
        }

        fn create(&self, req: Create) -> Result<Container> {
            self.inner.create(req)
        }

        fn delete(&self, kind: Kind, name: &str, expected_dataset: u64) -> Result<()> {
            self.inner.delete(kind, name, expected_dataset)
        }

        fn enter(&self, dataset: DatasetId) -> Result<Box<dyn Send + Sync>> {
            self.inner.enter(dataset)
        }
    }

    let h = TestHarness::open("later-sched-catalog-err")?;
    let logs = h.create_bucket("logs")?;
    let archive = h.create_bucket("archive")?;
    h.put_obj(logs.dataset_id, "app.log", b"line1\n")?;
    h.put_obj(archive.dataset_id, "old.tar", b"archive\n")?;

    // Pre-seed an expired window-1 scheduled snapshot on `logs` so `sched-logs` (keep_last=1)
    // is due to BOTH seal window-2 AND prune window-1 at now_ms = 120_000.
    let worm = WormLockStore::new(Arc::clone(&h.storage));
    let seeded_lock_id = scheduled_snapshot_id("sched-logs", 1);
    worm.seal_worm_snapshot(&SealWormSnapshotReq {
        lock_id: seeded_lock_id.clone(),
        target: WormLockTarget {
            scope: format!("bucket:{}", logs.name),
            snapshot_id: seeded_lock_id.clone(),
            branch_id: None,
            base_generation: 1,
            principal_id: scheduled_principal_id("sched-logs"),
            reason: "scheduled snapshot sched-logs".into(),
        },
        sealed_at_ms: 60_000,
        retain_secs: 1,
        sealed_by: SCHEDULED_SNAPSHOT_SEALED_BY.into(),
        objects: Vec::new(),
        pinned_receipts: Vec::new(),
    })?;

    // Schedule 1 (`sched-logs`) resolves via 2 Directory::containers calls (Bucket + Share).
    // Schedule 2 (`sched-archive`) fails on call 3.
    let dir = Arc::new(FailOnLaterScheduleDirectory {
        inner: Arc::clone(&h.catalog),
        fail_after_calls: 2,
        calls: AtomicUsize::new(0),
        fault_enabled: AtomicBool::new(true),
    });
    let runtime = AgentSnapshotRuntime::new_with_directory(
        Arc::clone(&h.router),
        Arc::clone(&h.pool_runtime),
        Arc::clone(&dir) as Arc<dyn Directory>,
        Arc::clone(&h.objects),
    );

    let mut sched_logs = test_schedule("sched-logs", "logs");
    sched_logs.keep_last = 1;
    let sched_archive = test_schedule("sched-archive", "archive");
    runtime.sync_schedules(&[sched_logs, sched_archive])?;

    let err = runtime.tick_at(120_000, None).unwrap_err();
    assert!(
        matches!(err, Error::Corruption(_)),
        "expected later schedule Corruption error, got {err:?}"
    );
    assert_eq!(runtime.stats().ticks_total, 0);
    assert_eq!(runtime.stats().snapshots_created_total, 0);
    assert_eq!(runtime.stats().snapshots_pruned_total, 0);

    // Zero new seals and zero retention deletions: only the pre-seeded window-1 lock remains.
    let locks_after_err = worm.list_worm_locks()?;
    assert_eq!(locks_after_err.len(), 1);
    assert_eq!(locks_after_err[0].lock_id, seeded_lock_id);

    // Once the catalog recovers, the next tick seals both schedules and prunes window-1.
    dir.fault_enabled.store(false, Ordering::Release);
    let recovered = runtime.tick_at(120_000, None)?;
    assert_eq!(recovered.snapshots_created, 2);
    assert_eq!(recovered.snapshots_pruned, 1);
    let locks_after_recovery: Vec<String> = worm
        .list_worm_locks()?
        .into_iter()
        .map(|l| l.lock_id)
        .collect();
    assert!(!locks_after_recovery.contains(&seeded_lock_id));
    assert!(locks_after_recovery.contains(&scheduled_snapshot_id("sched-logs", 2)));
    assert!(locks_after_recovery.contains(&scheduled_snapshot_id("sched-archive", 2)));
    Ok(())
}

#[test]
fn snapshot_fallback_capture_enforces_aggregate_byte_budget_boundary_and_failure_cleanup()
-> Result<()> {
    use model::{FileReference, ObjectInfo, ObjectPage, ObjectReference};
    use std::io::{Read, Write};

    /// Benign wrapper presenting objects under `fallback_prefix` as file-backed (`ObjectReference::File`)
    /// so scheduled snapshots exercise the fallback capture path while preserving real native-blob
    /// zero-copy entries for all other keys.
    struct MixedFallbackObjectService {
        inner: Arc<dyn ObjectService>,
        fallback_prefix: &'static str,
        get_range_calls: AtomicUsize,
    }

    impl ObjectService for MixedFallbackObjectService {
        fn head_object(&self, dataset: DatasetId, key: &str) -> Result<ObjectInfo> {
            self.inner.head_object(dataset, key)
        }
        fn put_object(
            &self,
            dataset: DatasetId,
            key: &str,
            input: &mut dyn Read,
            condition: ObjectCondition,
            application_metadata: &[u8],
        ) -> Result<model::PutOutcome> {
            self.inner
                .put_object(dataset, key, input, condition, application_metadata)
        }
        fn get_range(
            &self,
            object: &ObjectInfo,
            offset: u64,
            length: u64,
            output: &mut dyn Write,
        ) -> Result<()> {
            self.get_range_calls.fetch_add(1, Ordering::AcqRel);
            let real = self.inner.head_object(object.dataset_id, &object.key)?;
            self.inner.get_range(&real, offset, length, output)
        }
        fn delete_object(
            &self,
            dataset: DatasetId,
            key: &str,
            condition: ObjectCondition,
        ) -> Result<()> {
            self.inner.delete_object(dataset, key, condition)
        }
        fn list_objects(
            &self,
            dataset: DatasetId,
            prefix: &str,
            after: Option<&str>,
            limit: usize,
        ) -> Result<ObjectPage> {
            let mut page = self.inner.list_objects(dataset, prefix, after, limit)?;
            for (idx, obj) in page.objects.iter_mut().enumerate() {
                if obj.key.starts_with(self.fallback_prefix) {
                    obj.reference = ObjectReference::File(FileReference {
                        export_id: [0x33; 16],
                        inode: (idx as u64) + 1,
                        generation: obj.generation,
                        change: 1,
                    });
                }
            }
            Ok(page)
        }
        fn rename_object(&self, dataset: DatasetId, source: &str, destination: &str) -> Result<()> {
            self.inner.rename_object(dataset, source, destination)
        }
    }

    let h = TestHarness::open("fallback-byte-budget")?;
    let ds = h.create_bucket("mixed")?;

    // 3 benign file-backed fallback objects (3 x 2 KiB = 6 KiB) + 1 large native-blob object (16 KiB)
    // that exceeds the 4 KiB fallback byte limit on its own to prove zero-copy admission is preserved.
    h.put_obj(ds.dataset_id, "file/part-1.bin", &[0x11; 2048])?;
    h.put_obj(ds.dataset_id, "file/part-2.bin", &[0x22; 2048])?;
    h.put_obj(ds.dataset_id, "file/part-3.bin", &[0x33; 2048])?;
    h.put_obj(ds.dataset_id, "native/blob-16k.bin", &[0x44; 16 * 1024])?;

    let wrapped = Arc::new(MixedFallbackObjectService {
        inner: Arc::clone(&h.objects),
        fallback_prefix: "file/",
        get_range_calls: AtomicUsize::new(0),
    });
    let runtime = AgentSnapshotRuntime::new(
        Arc::clone(&h.router),
        Arc::clone(&h.pool_runtime),
        Arc::clone(&h.catalog),
        Arc::clone(&wrapped) as Arc<dyn ObjectService>,
    );
    let sched = test_schedule("snap-mixed", "mixed");
    runtime.sync_schedules(&[sched])?;

    let shard = h.router.shard_for_dataset_healthy(ds.dataset_id)?;
    let worm = shard.worm_lock_store();
    let general_used = |s: &volume::Store| {
        let st = s.budget_stats();
        st.used_bytes.saturating_sub(st.cache_bytes)
    };
    // Warm up slab read cache for all fixture objects so baseline excludes lazy slab-cache leases.
    for key in ["file/part-1.bin", "file/part-2.bin", "file/part-3.bin"] {
        let mut warmup_buf = Vec::new();
        let head = h.objects.head_object(ds.dataset_id, key)?;
        h.objects.get_range(&head, 0, head.size, &mut warmup_buf)?;
    }
    let baseline_used = general_used(&h.storage);

    // 1. Over aggregate fallback limit (4 KiB cap vs 6 KiB total across 2 pages):
    //    object 3 is rejected BEFORE get_range, zero WORM locks/staging are written,
    //    MemoryBudget returns to baseline, and run state is not advanced.
    let tight_limits = SnapshotCaptureLimits {
        max_objects: 64,
        max_fallback_bytes: 4096,
        page_limit: 2,
    };
    let failed_report = runtime.tick_at_with_limits(60_000, None, tight_limits)?;
    assert_eq!(failed_report.schedules_evaluated, 1);
    assert_eq!(failed_report.snapshots_created, 0);
    assert_eq!(failed_report.snapshots_failed, 1);
    assert_eq!(
        wrapped.get_range_calls.load(Ordering::Acquire),
        2,
        "3rd fallback object must be rejected before calling get_range"
    );
    assert!(worm.list_worm_locks()?.is_empty());
    let snap_after_fail = h.storage.snapshot()?;
    assert!(
        snap_after_fail
            .scan_prefix(b"\x82worm_obj/", None, 4)?
            .entries
            .is_empty()
    );
    assert!(
        snap_after_fail
            .scan_prefix(b"\x82worm_rcpt/", None, 4)?
            .entries
            .is_empty()
    );
    assert!(
        snap_after_fail
            .scan_prefix(b"\x82worm_snap/", None, 4)?
            .entries
            .is_empty()
    );
    assert!(
        snap_after_fail
            .scan_prefix(b"\x82worm_pin/", None, 4)?
            .entries
            .is_empty()
    );
    drop(snap_after_fail);
    assert_eq!(
        general_used(&h.storage),
        baseline_used,
        "failed fallback capture must leak zero non-cache MemoryBudget bytes"
    );

    // 2. Store MemoryBudget pressure fails closed with generous per-snapshot cap and cleans up.
    let calls_before_pressure = wrapped.get_range_calls.load(Ordering::Acquire);
    let mut pressure = Vec::new();
    for chunk in [1 << 20, 64 << 10, 4 << 10] {
        while let Ok(lease) = h.storage.reserve_memory(chunk) {
            pressure.push(lease);
        }
    }
    // Release 20 KiB so `worm.snapshot()` (16 KiB view lease) + 1 fallback object (2 KiB) fit,
    // while the 2nd fallback object (2 KiB) exhausts the live store MemoryBudget before get_range.
    let mut freed = 0usize;
    while freed < 20 * 1024 {
        let Some(lease) = pressure.pop() else { break };
        freed += lease.bytes();
    }
    let generous_limits = SnapshotCaptureLimits {
        max_objects: 64,
        max_fallback_bytes: 64 * 1024,
        page_limit: 2,
    };
    let pressure_err = runtime
        .collect_dataset_objects_with_limits(&worm, ds.dataset_id, generous_limits)
        .expect_err("MemoryBudget pressure must reject aggregate fallback capture");
    assert!(matches!(pressure_err, Error::ResourceExhausted(_)));
    assert!(
        wrapped.get_range_calls.load(Ordering::Acquire) < calls_before_pressure + 3,
        "MemoryBudget exhaustion must reject excess fallback object before get_range"
    );
    assert!(worm.list_worm_locks()?.is_empty());
    drop(pressure);
    assert_eq!(
        general_used(&h.storage),
        baseline_used,
        "MemoryBudget pressure failure must release partial fallback leases"
    );

    // 3. Exact aggregate fallback boundary (6 KiB == 3 x 2 KiB) PLUS 16 KiB native-blob zero-copy:
    //    verify exact live accounting during capture, exact release on drop, and complete seal/restore.
    let exact_limits = SnapshotCaptureLimits {
        max_objects: 64,
        max_fallback_bytes: 6 * 1024,
        page_limit: 2,
    };
    {
        let calls_before_collect = wrapped.get_range_calls.load(Ordering::Acquire);
        let collected =
            runtime.collect_dataset_objects_with_limits(&worm, ds.dataset_id, exact_limits)?;
        assert_eq!(collected.objects.len(), 4);
        assert_eq!(collected.budget.used_fallback_bytes(), 6 * 1024);
        assert_eq!(collected.budget.leased_bytes(), 6 * 1024);
        assert_eq!(collected.budget.remaining_fallback_bytes(), 0);
        assert_eq!(
            wrapped.get_range_calls.load(Ordering::Acquire) - calls_before_collect,
            3,
            "only the 3 fallback objects should invoke get_range; 16 KiB native blob stays zero-copy"
        );
        assert_eq!(general_used(&h.storage), baseline_used + 6 * 1024);
        drop(collected);
        assert_eq!(
            general_used(&h.storage),
            baseline_used,
            "dropping captured objects must release all fallback MemoryBudget leases"
        );
    }

    let calls_before_exact = wrapped.get_range_calls.load(Ordering::Acquire);
    let exact_report = runtime.tick_at_with_limits(60_000, None, exact_limits)?;
    assert_eq!(exact_report.snapshots_created, 1);
    assert_eq!(exact_report.snapshots_failed, 0);
    assert_eq!(
        wrapped.get_range_calls.load(Ordering::Acquire) - calls_before_exact,
        3,
        "scheduled seal must keep native blob zero-copy and read only fallback objects"
    );

    let locks = runtime.list_schedule_snapshots("snap-mixed")?;
    assert_eq!(locks.len(), 1);
    let restored = worm.restore_from_worm_lock(&locks[0].lock_id)?;
    assert_eq!(restored.verified_objects, 4);
    assert_eq!(restored.verified_bytes, (6 * 1024 + 16 * 1024) as u64);
    Ok(())
}

#[test]
fn refresh_keeps_last_valid_state_until_recovery() -> Result<()> {
    let fixture = TestHarness::open("refresh")?;
    let rt = &fixture.runtime;
    let apply = |items| {
        crate::lifecycle::refresh(
            "snapshot",
            &rt.counters.controller_sync_errors_total,
            items,
            |items| rt.sync_schedules(items),
        )
    };
    let valid = test_schedule("daily", "logs");
    assert!(apply(Ok(vec![valid.clone()])));

    let last = rt.stats().last_sync_ok_ms;
    assert_ne!(last, 0);
    let invalid = test_schedule("", "logs");
    for (count, input) in [(1, Err(Error::NotFound)), (2, Ok(vec![invalid]))] {
        assert!(!apply(input));
        assert_eq!(rt.stats().controller_sync_errors_total, count);
        assert_eq!(rt.stats().last_sync_ok_ms, last);
        assert_eq!(rt.active_schedules(), std::slice::from_ref(&valid));
    }
    assert!(apply(Ok(vec![])));
    assert!(rt.active_schedules().is_empty());
    assert_eq!(rt.stats().controller_sync_errors_total, 2);

    Ok(())
}
