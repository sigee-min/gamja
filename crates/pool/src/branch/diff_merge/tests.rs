use super::{
    conflicts::{Conflicts, MAX_CONFLICT_KEY_BYTES},
    *,
};
use crate::{
    approval::Runtime,
    branch::{BranchStore, S3MergeApplier},
    test_support::{DispatchWorkers, create_image},
};
use contracts::{
    ObjectService,
    branch::{
        BranchFrameFormatSource, BranchId, BranchMergeApplier, CreateBranchReq, DiffKey,
        TypedChangePayload,
    },
    branch_cow::branch_obj_key,
};
use model::{DatasetId, ObjectCondition};
use std::sync::atomic::{AtomicUsize, Ordering};
use volume::Limits;

#[test]
fn conflict_report_accepts_exact_limits_and_rejects_the_next_key() -> Result<()> {
    let entry = |len| BranchDiffEntry {
        service: MemberService::S3,
        key: DiffKey::S3 {
            bucket: "b".into(),
            key: "x".repeat(len),
            version_id: Some("1".into()),
        },
        change: BranchDiffKind::Modified,
        base_etag: None,
        main_etag: None,
        branch_etag: None,
    };
    let mut count = Conflicts::default();
    for _ in 0..MAX_BRANCH_DIFF_LIMIT {
        assert!(count.retain(entry(1))?);
    }
    assert!(!count.retain(entry(1))?);
    assert_eq!(count.entries.len(), MAX_BRANCH_DIFF_LIMIT);

    let mut bytes = Conflicts::default();
    for _ in 0..MAX_CONFLICT_KEY_BYTES / 1024 {
        assert!(bytes.retain(entry(1022))?);
    }
    assert!(!bytes.retain(entry(1))?);
    assert_eq!(bytes.entries.len(), MAX_CONFLICT_KEY_BYTES / 1024);
    Ok(())
}

const DATASET: DatasetId = DatasetId(77);

#[test]
fn paged_object_diffs_keep_the_effective_bucket_in_both_directions() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let pool =
        crate::Pool::create_image(dir.path().join("diff.img"), 128 << 20, Limits::default())?;
    let objects = pool.user_objects();
    let registry = MergeApplierRegistry::new().with_s3_objects(objects.clone());
    let branches = BranchStore::new(pool.raw_store(), BranchFrameFormatSource::new_gjbr02())
        .with_merge_registry(Arc::new(registry));
    let keys = ["a", "b", "c"];
    for key in keys {
        objects.put_object_bytes(DATASET, key, b"base", ObjectCondition::Any, &[])?;
    }

    for (name, scope, expected) in [
        ("album", BranchScope::Bucket("photos".into()), "photos"),
        (
            "archive",
            BranchScope::Bucket("family-photos".into()),
            "family-photos",
        ),
        ("project", BranchScope::Namespace("team".into()), "77"),
    ] {
        let branch = BranchId::parse(name)?;
        let create = CreateBranchReq {
            branch_id: branch.clone(),
            parent_branch: None,
            scope,
            as_of: None,
            owner: None,
        };
        if matches!(create.scope, BranchScope::Bucket(_)) {
            branches.create_branch_for_dataset(&create, DATASET)?;
        } else {
            branches.create_branch(&create)?;
        }
        let view = branches.open_view(&branch, None)?;
        let deleted = contracts::branch_cow::encode_deleted_object_entry();
        for key in keys {
            view.put(&branch_obj_key(DATASET, key)?, &deleted)?;
        }

        for (source_branch, target_branch, change) in [
            (BranchId::main(), branch.clone(), BranchDiffKind::Added),
            (branch.clone(), BranchId::main(), BranchDiffKind::Deleted),
        ] {
            let mut request = DiffBranchReq {
                source_branch,
                target_branch,
                cursor: None,
                limit: Some(1),
            };
            for (index, expected_key) in keys.iter().enumerate() {
                let page = branches.diff_branches(&request)?;
                let [entry] = page.entries.as_slice() else {
                    panic!("expected one diff entry per page");
                };
                let DiffKey::S3 { bucket, key, .. } = &entry.key else {
                    panic!("expected S3 key");
                };
                assert_eq!(bucket, expected);
                assert_eq!(key, expected_key);
                assert_eq!(entry.change, change);
                assert_eq!(page.next_cursor.is_some(), index + 1 < keys.len());
                request.cursor = page.next_cursor;
            }
        }
    }
    Ok(())
}

struct RaceOnApply(Arc<dyn ObjectService>);

impl BranchMergeApplier for RaceOnApply {
    fn service(&self) -> MemberService {
        MemberService::S3
    }

    fn apply(
        &self,
        entry: &contracts::branch::BranchDiffEntry,
        payload: TypedChangePayload,
        ctx: &MergeCtx,
    ) -> Result<ApplyOutcome> {
        // a and b must skip in the scan. Only c reaches the conditional writer.
        assert_eq!(ctx.cursor, branch_obj_key(DATASET, "c")?);
        self.0
            .put_object_bytes(DATASET, "c", b"winner", ObjectCondition::Any, &[])?;
        S3MergeApplier::new(self.0.clone()).apply(entry, payload, ctx)
    }
}

struct Interrupt {
    runtime: Arc<Runtime>,
    commits: AtomicUsize,
    stop_at: usize,
    after: bool,
}

impl KvDurabilityPort for Interrupt {
    fn before_write(&self, scope: u64) -> Result<()> {
        self.runtime.before_write(scope)
    }
    fn commit_kv_ops(&self, scope: u64, ops: &[u8]) -> Result<bool> {
        let n = self.commits.fetch_add(1, Ordering::SeqCst) + 1;
        if n == self.stop_at && !self.after {
            return Err(Error::OutcomeUnknown("before checkpoint".into()));
        }
        self.runtime.commit_kv_ops(scope, ops)
    }
    fn after_commit(&self, scope: u64, generation: u64) -> Result<()> {
        self.runtime.after_commit(scope, generation)?;
        if self.commits.load(Ordering::SeqCst) == self.stop_at && self.after {
            return Err(Error::OutcomeUnknown("after checkpoint".into()));
        }
        Ok(())
    }
}

fn catalog(runtime: &Arc<Runtime>) -> BranchStore {
    let objects = runtime.user_objects();
    let registry = MergeApplierRegistry::new()
        .with_s3_objects(objects.clone())
        .with_applier(Arc::new(RaceOnApply(objects)));
    BranchStore::with_runtime(
        runtime.pool().raw_store(),
        runtime.clone(),
        BranchFrameFormatSource::new_gjbr02(),
    )
    .with_merge_registry(Arc::new(registry))
}

#[test]
fn paged_conflicts_and_prefer_main_skips_survive_checkpoint_interruptions() -> Result<()> {
    let dir = tempfile::tempdir()?;
    // Commit 1 fences the source, 2 skips a, 3 skips b, 4 skips the writer race on c.
    for (stop_at, after) in [(2, false), (2, true), (4, false), (4, true)] {
        let img = create_image(
            dir.path(),
            &format!("skip-{stop_at}-{after}.img"),
            128 << 20,
            Limits::default(),
        )?;
        let open = || Runtime::open(std::slice::from_ref(&img), Limits::default());
        let mut req = MergeBranchReq {
            source_branch: BranchId::parse("skips")?,
            target_branch: BranchId::main(),
            strategy: MergeStrategy::FailOnConflict,
            merge_id: Some("paged".into()),
        };
        let versions = {
            let runtime = open()?;
            let workers = DispatchWorkers::start(&runtime, 2);
            let objects = runtime.user_objects();
            let branches = catalog(&runtime);
            for key in ["a", "b", "c"] {
                objects.put_object_bytes(DATASET, key, b"base", ObjectCondition::Any, &[])?;
            }
            branches.create_branch(&CreateBranchReq {
                branch_id: req.source_branch.clone(),
                parent_branch: None,
                scope: BranchScope::Bucket("photos".into()),
                as_of: None,
                owner: None,
            })?;
            let view = branches.open_view(&req.source_branch, None)?;
            for key in ["a", "b", "c"] {
                view.delete(&branch_obj_key(DATASET, key)?)?;
            }
            drop(view);
            for key in ["a", "b"] {
                objects.put_object_bytes(DATASET, key, b"main", ObjectCondition::Any, &[])?;
            }
            let report = branches.merge_branch_with_page_size(&req, 1)?.0;
            assert_eq!(report.conflicts.len(), 2);
            assert_eq!(report.conflicts, branches.merge_branch(&req)?.conflicts);
            assert_eq!(
                branches.get_branch(&req.source_branch)?.status,
                BranchStatus::Active
            );
            assert!(
                branches
                    .store()
                    .get(&keys::branch_merge_binding_key(&req.source_branch))?
                    .is_none()
            );
            req.strategy = MergeStrategy::PreferMain;
            let interrupted = branches.with_durability(Arc::new(Interrupt {
                runtime,
                commits: AtomicUsize::new(0),
                stop_at,
                after,
            }));
            assert!(matches!(
                interrupted.merge_branch_with_page_size(&req, 1),
                Err(Error::OutcomeUnknown(_))
            ));
            let versions =
                ["a", "b", "c"].map(|key| objects.head_object(DATASET, key).unwrap().version);
            workers.shutdown()?;
            versions
        };
        let runtime = open()?;
        let workers = DispatchWorkers::start(&runtime, 2);
        let branches = catalog(&runtime);
        let durable = branches
            .store()
            .snapshot()?
            .get_with(&keys::branch_merge_key("paged")?, decode_merge_progress)?
            .unwrap();
        let expected = stop_at - 2 + usize::from(after);
        assert_eq!((durable.applied, durable.skipped), (0, expected as u64));
        assert_eq!(
            durable.next_cursor,
            [None, Some("a"), Some("b"), Some("c")][expected]
                .map(|k| branch_obj_key(DATASET, k))
                .transpose()?
        );
        let resumed = Arc::new(Interrupt {
            runtime: runtime.clone(),
            commits: AtomicUsize::new(0),
            stop_at: 0,
            after: false,
        });
        let branches = branches.with_durability(resumed.clone());
        let done = branches.merge_branch_with_page_size(&req, 1)?.0;
        assert_eq!((done.applied, done.skipped), (0, 3));
        assert_eq!(branches.merge_branch(&req)?, done);
        // One commit per remaining skip, one for completion, none on replay.
        assert_eq!(resumed.commits.load(Ordering::SeqCst), 3 - expected + 1);
        for (key, version) in ["a", "b", "c"].into_iter().zip(versions) {
            let current = runtime.user_objects().head_object(DATASET, key)?.version;
            if key == "c" && stop_at == 2 {
                assert_ne!(current, version);
            } else {
                assert_eq!(current, version);
            }
        }
        workers.shutdown()?;
    }
    Ok(())
}

#[test]
fn long_conflict_keys_overflow_across_pages_before_fencing() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let pool = crate::Pool::create_image(
        dir.path().join("overflow.img"),
        128 << 20,
        Limits::default(),
    )?;
    let objects = pool.user_objects();
    let registry = MergeApplierRegistry::new()
        .with_s3_objects(objects.clone())
        .with_applier(Arc::new(S3MergeApplier::new(objects.clone())));
    let branches = BranchStore::new(pool.raw_store(), BranchFrameFormatSource::new_gjbr02())
        .with_merge_registry(Arc::new(registry));
    let source = BranchId::parse("overflow")?;
    let keys: Vec<_> = (0..=MAX_CONFLICT_KEY_BYTES / 4000)
        .map(|i| format!("{i:x<4000}"))
        .collect();
    for key in &keys {
        objects.put_object_bytes(DATASET, key, b"base", ObjectCondition::Any, &[])?;
    }
    branches.create_branch(&CreateBranchReq {
        branch_id: source.clone(),
        parent_branch: None,
        scope: BranchScope::Bucket("photos".into()),
        as_of: None,
        owner: None,
    })?;
    let view = branches.open_view(&source, None)?;
    for key in &keys {
        view.delete(&branch_obj_key(DATASET, key)?)?;
        objects.put_object_bytes(DATASET, key, b"changed", ObjectCondition::Any, &[])?;
    }
    let req = MergeBranchReq {
        source_branch: source.clone(),
        target_branch: BranchId::main(),
        strategy: MergeStrategy::FailOnConflict,
        merge_id: Some("overflow".into()),
    };
    let before = branches.store().generation()?;
    for page_size in [7, 32] {
        assert!(matches!(
            branches.merge_branch_with_page_size(&req, page_size),
            Err(Error::ResourceExhausted(_))
        ));
        assert_eq!(branches.store().generation()?, before);
        assert_eq!(branches.get_branch(&source)?.status, BranchStatus::Active);
        assert!(
            branches
                .store()
                .get(&keys::branch_merge_binding_key(&source))?
                .is_none()
        );
        assert!(
            branches
                .store()
                .get(&keys::branch_merge_key("overflow")?)?
                .is_none()
        );
    }

    Ok(())
}
