//! #991: a projection becomes visible only after its COW branch and inode tree are usable,
//! every failure between branch creation and catalog publish converges on same-id retry, and
//! a visible catalog row always makes a repeated create a `Conflict`.

use super::*;
use crate::branch::BranchOverlayView;
use contracts::{
    branch::{
        BranchScope, BranchStatus, CreateBranchReq, DeleteBranchReq, MergeBranchReq, MergeStrategy,
    },
    storage::{KvBatchOp, KvCommitStatus, KvDurabilityPort, Tkv1Limits, decode_tkv1_ops},
};
use std::{
    path::Path,
    sync::{
        Barrier,
        atomic::{AtomicBool, AtomicU8, AtomicUsize},
    },
};
use volume::{KvOp, Store};

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum Fault {
    None = 0,
    /// Fail every batch that touches no projection key (the branch catalog writes).
    BranchWrites = 1,
    /// Fail the catalog publish batch without applying it (outcome unknown, lost).
    PublishLost = 2,
    /// Apply the catalog publish batch, then report an unknown outcome (landed).
    PublishLanded = 3,
    /// Reject every write before durability.
    RejectWrites = 4,
}

struct FaultyDurability {
    store: Arc<Store>,
    fault: AtomicU8,
}

impl FaultyDurability {
    fn new(store: Arc<Store>, fault: Fault) -> Arc<Self> {
        Arc::new(Self {
            store,
            fault: AtomicU8::new(fault as u8),
        })
    }

    fn fault(&self) -> Fault {
        match self.fault.load(Ordering::SeqCst) {
            1 => Fault::BranchWrites,
            2 => Fault::PublishLost,
            3 => Fault::PublishLanded,
            4 => Fault::RejectWrites,
            _ => Fault::None,
        }
    }
}

fn op_key<'a>(op: &KvBatchOp<'a>) -> &'a [u8] {
    match *op {
        KvBatchOp::Put(k, _)
        | KvBatchOp::Delete(k)
        | KvBatchOp::AssertAbsent(k)
        | KvBatchOp::AssertEq(k, _) => k,
    }
}

impl KvDurabilityPort for FaultyDurability {
    fn before_write(&self, _scope_id: u64) -> Result<()> {
        if self.fault() == Fault::RejectWrites {
            return Err(Error::resource_exhausted("injected: write rejected"));
        }
        Ok(())
    }

    fn commit_conditional_kv_ops(&self, scope: u64, encoded: &[u8]) -> Result<KvCommitStatus> {
        assert!(!self.commit_kv_ops(scope, encoded)?);
        Ok(KvCommitStatus::Unbridged)
    }

    fn commit_kv_ops(&self, _scope_id: u64, encoded_ops: &[u8]) -> Result<bool> {
        let ops = decode_tkv1_ops(encoded_ops, &Tkv1Limits::default(), |_| true)?;
        let publishes = ops
            .iter()
            .any(|op| matches!(op, KvBatchOp::Put(k, _) if k.starts_with(keys::PROJ_PREFIX)));
        let touches_projection = ops.iter().any(|op| {
            let key = op_key(op);
            key.starts_with(keys::PROJ_PREFIX) || key.starts_with(keys::PROJ_INODE_PREFIX)
        });
        match self.fault() {
            Fault::BranchWrites if !touches_projection => {
                Err(Error::outcome_unknown("injected: branch write failed"))
            }
            Fault::PublishLost if publishes => {
                Err(Error::outcome_unknown("injected: publish lost"))
            }
            Fault::PublishLanded if publishes => {
                let local: Vec<KvOp<'_>> = ops
                    .iter()
                    .filter_map(|op| match *op {
                        KvBatchOp::Put(k, v) => Some(KvOp::Put(k, v)),
                        KvBatchOp::Delete(k) => Some(KvOp::Delete(k)),
                        KvBatchOp::AssertAbsent(_) | KvBatchOp::AssertEq(_, _) => None,
                    })
                    .collect();
                self.store
                    .begin_overlay_write_wait(crate::WRITE_WAIT)?
                    .commit_kv_ops(&local, crate::WRITE_WAIT)
                    .map_err(volume::KvCommitFailure::into_error)?;
                Err(Error::outcome_unknown("injected: publish ack lost"))
            }
            _ => Ok(false),
        }
    }
}

fn faulty_store(pool: &Pool, fault: Fault) -> (ProjectionStore, Arc<FaultyDurability>) {
    let durability = FaultyDurability::new(pool.raw_store(), fault);
    let proj = pool
        .projection_store(contracts::branch::BranchFrameFormatSource::new_gjbr02())
        .with_durability(Arc::clone(&durability) as Arc<dyn KvDurabilityPort>);
    (proj, durability)
}

fn staged_rows(pool: &Pool, pid: &ProjectionId) -> Result<usize> {
    let mut rows = 0usize;
    let mut after: Option<Vec<u8>> = None;
    let prefix = keys::proj_inode_prefix(pid);
    loop {
        let page = pool
            .raw_store()
            .snapshot()?
            .scan_prefix(&prefix, after.as_deref(), 128)?;
        let matched: Vec<_> = page
            .entries
            .iter()
            .take_while(|(k, _)| k.starts_with(&prefix))
            .collect();
        if matched.is_empty() {
            return Ok(rows);
        }
        rows += matched.len();
        after = matched.last().map(|(k, _)| k.clone());
    }
}

/// The invariant under test: a visible projection always opens its branch and root tree.
fn assert_visible_implies_usable(pool: &Pool, pid: &ProjectionId) -> Result<bool> {
    let proj = pool.projection_store(contracts::branch::BranchFrameFormatSource::new_gjbr02());
    match proj.get_projection(pid) {
        Err(Error::NotFound) => Ok(false),
        Err(err) => Err(err),
        Ok(record) => {
            if let ProjectionMode::CowBranchOverlay { branch_id } = &record.mode {
                let branch = BranchStore::new(
                    pool.raw_store(),
                    contracts::branch::BranchFrameFormatSource::new_gjbr02(),
                )
                .get_branch(branch_id)?;
                assert_eq!(branch.status, BranchStatus::Active);
            }
            proj.readdir(pid, 1, "alice", &[])?;
            Ok(true)
        }
    }
}

fn cow_req(pid: &str, branch: &str, entries: Vec<ProjectedSourceObject>) -> CreateProjectionReq {
    mount_spec(
        pid,
        &format!("/{pid}"),
        ProjectionMode::CowBranchOverlay {
            branch_id: BranchId::parse(branch).unwrap_or_else(|_| BranchId::main()),
        },
        false,
        entries,
    )
}

fn multi_batch_entries(pool: &Pool) -> Vec<ProjectedSourceObject> {
    let count = pool.raw_store().limits().max_write_operations + 64;
    (0..count)
        .map(|i| entry(&format!("tree/f{i:05}.bin"), 0, Vec::new()))
        .collect()
}

fn reopen(img: &Path) -> Result<Pool> {
    Pool::open(&[img.to_path_buf()], Limits::default())
}

#[test]
fn branch_create_failure_publishes_nothing_and_same_id_retry_converges_after_restart() -> Result<()>
{
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("branch-fail.img");
    let pid = ProjectionId::parse("branch-fail")?;
    let branch_id = BranchId::parse("proj/branch-fail")?;
    {
        let pool = Pool::create_image(&img, 128 << 20, Limits::default())?;
        let (proj, _) = faulty_store(&pool, Fault::BranchWrites);
        let req = cow_req(
            "branch-fail",
            "proj/branch-fail",
            multi_batch_entries(&pool),
        );
        let err = proj.create_projection(&req).unwrap_err();
        assert!(matches!(err, Error::OutcomeUnknown(ref m) if m.contains("branch write")));
        assert!(!assert_visible_implies_usable(&pool, &pid)?);
        assert_eq!(
            staged_rows(&pool, &pid)?,
            0,
            "nothing is staged before the branch is usable"
        );
        assert!(matches!(
            BranchStore::new(
                pool.raw_store(),
                contracts::branch::BranchFrameFormatSource::new_gjbr02()
            )
            .get_branch(&branch_id),
            Err(Error::NotFound)
        ));
    }

    let pool = reopen(&img)?;
    let req = cow_req(
        "branch-fail",
        "proj/branch-fail",
        multi_batch_entries(&pool),
    );
    let created = pool
        .projection_store(contracts::branch::BranchFrameFormatSource::new_gjbr02())
        .create_projection(&req)?;
    assert!(assert_visible_implies_usable(&pool, &pid)?);
    let rows = staged_rows(&pool, &pid)?;
    assert!(rows > pool.raw_store().limits().max_write_operations);

    // A repeated create of a published projection is a Conflict and leaves it unchanged.
    assert!(matches!(
        pool.projection_store(contracts::branch::BranchFrameFormatSource::new_gjbr02()).create_projection(&req),
        Err(Error::Conflict(ref m)) if m.contains("already exists")
    ));
    assert_eq!(
        pool.projection_store(contracts::branch::BranchFrameFormatSource::new_gjbr02())
            .get_projection(&pid)?,
        created
    );
    assert_eq!(staged_rows(&pool, &pid)?, rows);

    // A different spec under the same id conflicts too.
    let other = cow_req(
        "branch-fail",
        "proj/branch-fail",
        vec![entry("x.bin", 0, Vec::new())],
    );
    assert!(matches!(
        pool.projection_store(contracts::branch::BranchFrameFormatSource::new_gjbr02()).create_projection(&other),
        Err(Error::Conflict(ref m)) if m.contains("already exists")
    ));
    Ok(())
}

#[test]
fn lost_catalog_publish_retains_staging_and_same_id_retry_converges_after_restart() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("publish-lost.img");
    let pid = ProjectionId::parse("publish-lost")?;
    let branch_id = BranchId::parse("proj/publish-lost")?;
    let retained;
    {
        let pool = Pool::create_image(&img, 128 << 20, Limits::default())?;
        let (proj, _) = faulty_store(&pool, Fault::PublishLost);
        let req = cow_req(
            "publish-lost",
            "proj/publish-lost",
            multi_batch_entries(&pool),
        );
        let err = proj.create_projection(&req).unwrap_err();
        assert!(
            matches!(err, Error::OutcomeUnknown(ref m) if m.contains("staged tree retained")),
            "got {err:?}"
        );
        assert!(!assert_visible_implies_usable(&pool, &pid)?);
        // The branch was made usable before the tree was staged.
        let branch = BranchStore::new(
            pool.raw_store(),
            contracts::branch::BranchFrameFormatSource::new_gjbr02(),
        )
        .get_branch(&branch_id)?;
        assert_eq!(branch.status, BranchStatus::Active);
        // An uncertain publish never triggers unconditional staging cleanup.
        retained = staged_rows(&pool, &pid)?;
        assert!(retained > pool.raw_store().limits().max_write_operations);
    }

    let (created, req) = {
        let pool = reopen(&img)?;
        assert!(!assert_visible_implies_usable(&pool, &pid)?);
        assert_eq!(staged_rows(&pool, &pid)?, retained);
        let req = cow_req(
            "publish-lost",
            "proj/publish-lost",
            multi_batch_entries(&pool),
        );
        let created = pool
            .projection_store(contracts::branch::BranchFrameFormatSource::new_gjbr02())
            .create_projection(&req)?;
        assert!(assert_visible_implies_usable(&pool, &pid)?);
        assert_eq!(
            staged_rows(&pool, &pid)?,
            retained,
            "retry rebuilds exactly one tree"
        );
        let tree = pool
            .projection_store(contracts::branch::BranchFrameFormatSource::new_gjbr02())
            .lookup(&pid, 1, "tree", "alice", &[])?;
        pool.projection_store(contracts::branch::BranchFrameFormatSource::new_gjbr02())
            .lookup(&pid, tree.inode, "f00000.bin", "alice", &[])?;
        (created, req)
    };

    let restarted = reopen(&img)?;
    assert!(assert_visible_implies_usable(&restarted, &pid)?);
    assert_eq!(
        restarted
            .projection_store(contracts::branch::BranchFrameFormatSource::new_gjbr02())
            .get_projection(&pid)?,
        created
    );
    assert!(matches!(
        restarted
            .projection_store(contracts::branch::BranchFrameFormatSource::new_gjbr02())
            .create_projection(&req),
        Err(Error::Conflict(_))
    ));
    Ok(())
}

#[test]
fn landed_catalog_publish_with_unknown_ack_is_usable_and_retry_conflicts() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("publish-landed.img");
    let pid = ProjectionId::parse("publish-landed")?;
    {
        let pool = Pool::create_image(&img, 128 << 20, Limits::default())?;
        let (proj, _) = faulty_store(&pool, Fault::PublishLanded);
        let req = cow_req(
            "publish-landed",
            "proj/publish-landed",
            multi_batch_entries(&pool),
        );
        let err = proj.create_projection(&req).unwrap_err();
        assert!(matches!(err, Error::OutcomeUnknown(_)), "got {err:?}");
        // The row landed: it is visible and, by publish order, already fully usable.
        assert!(assert_visible_implies_usable(&pool, &pid)?);
    }

    let pool = reopen(&img)?;
    assert!(assert_visible_implies_usable(&pool, &pid)?);
    let published = pool
        .projection_store(contracts::branch::BranchFrameFormatSource::new_gjbr02())
        .get_projection(&pid)?;
    let rows = staged_rows(&pool, &pid)?;
    let req = cow_req(
        "publish-landed",
        "proj/publish-landed",
        multi_batch_entries(&pool),
    );
    // The landed row is the existence authority: a retry reports Conflict, never a rebuild.
    assert!(matches!(
        pool.projection_store(contracts::branch::BranchFrameFormatSource::new_gjbr02())
            .create_projection(&req),
        Err(Error::Conflict(_))
    ));
    assert_eq!(
        pool.projection_store(contracts::branch::BranchFrameFormatSource::new_gjbr02())
            .get_projection(&pid)?,
        published
    );
    assert_eq!(staged_rows(&pool, &pid)?, rows);
    Ok(())
}

#[test]
fn rejected_atomic_publish_discards_staging_and_retry_converges() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let pool = Pool::create_image(dir.path().join("reject.img"), 128 << 20, Limits::default())?;
    let pid = ProjectionId::parse("publish-rejected")?;
    let branch_id = BranchId::parse("proj/publish-rejected")?;
    BranchStore::new(
        pool.raw_store(),
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    )
    .create_branch(&CreateBranchReq {
        branch_id,
        parent_branch: None,
        scope: BranchScope::Namespace("projection:publish-rejected".into()),
        as_of: None,
        owner: None,
    })?;
    let (proj, durability) = faulty_store(&pool, Fault::RejectWrites);
    let req = cow_req(
        "publish-rejected",
        "proj/publish-rejected",
        vec![entry("docs/a.txt", 0, Vec::new())],
    );
    let err = proj.create_projection(&req).unwrap_err();
    assert!(
        matches!(err, Error::ResourceExhausted(ref m) if m.contains("injected")),
        "a definitive pre-durability rejection is reported as-is, got {err:?}"
    );
    assert!(!assert_visible_implies_usable(&pool, &pid)?);
    assert_eq!(staged_rows(&pool, &pid)?, 0);

    durability.fault.store(Fault::None as u8, Ordering::SeqCst);
    let created = proj.create_projection(&req)?;
    assert!(assert_visible_implies_usable(&pool, &pid)?);
    // root + docs + a.txt inodes, two dentries, next_inode.
    assert_eq!(staged_rows(&pool, &pid)?, 6);
    assert!(matches!(
        proj.create_projection(&req),
        Err(Error::Conflict(_))
    ));
    assert_eq!(proj.get_projection(&pid)?, created);
    Ok(())
}

#[test]
fn duplicate_create_conflicts_for_every_published_mode_without_mutating_state() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let pool = Pool::create_image(dir.path().join("dup.img"), 128 << 20, Limits::default())?;
    let proj = pool.projection_store(contracts::branch::BranchFrameFormatSource::new_gjbr02());
    let cow = cow_req(
        "dup-cow",
        "proj/dup-cow",
        vec![entry("docs/a.txt", 0, Vec::new())],
    );
    let read_only = mount_spec(
        "dup-ro",
        "/dup-ro",
        ProjectionMode::ReadOnly,
        false,
        vec![entry("b.txt", 0, Vec::new())],
    );
    for req in [cow, read_only] {
        let pid = req.spec.projection_id.clone();
        let created = proj.create_projection(&req)?;
        let rows = staged_rows(&pool, &pid)?;
        for _ in 0..2 {
            assert!(matches!(
                proj.create_projection(&req),
                Err(Error::Conflict(ref m)) if m.contains("already exists")
            ));
        }
        assert_eq!(proj.get_projection(&pid)?, created);
        assert_eq!(staged_rows(&pool, &pid)?, rows);
        assert!(assert_visible_implies_usable(&pool, &pid)?);
    }
    Ok(())
}

#[derive(Clone, Copy)]
enum MidStagingAction {
    DeleteBranch,
    MergeBranch,
}

struct MidStagingBranchHook {
    store: Arc<Store>,
    branch_id: BranchId,
    action: MidStagingAction,
    trigger_on_batch: usize,
    staging_batches: AtomicUsize,
    publish_attempts: AtomicUsize,
    triggered: AtomicBool,
}

impl KvDurabilityPort for MidStagingBranchHook {
    fn commit_kv_ops(&self, _scope_id: u64, encoded_ops: &[u8]) -> Result<bool> {
        let ops = decode_tkv1_ops(encoded_ops, &Tkv1Limits::default(), |_| true)?;
        let publishes = ops
            .iter()
            .any(|op| matches!(op, KvBatchOp::Put(k, _) if k.starts_with(keys::PROJ_PREFIX)));
        let stages = ops
            .iter()
            .any(|op| matches!(op, KvBatchOp::Put(k, _) if k.starts_with(keys::PROJ_INODE_PREFIX)));
        if publishes {
            self.publish_attempts.fetch_add(1, Ordering::SeqCst);
        } else if stages {
            let batch_no = self.staging_batches.fetch_add(1, Ordering::SeqCst) + 1;
            if batch_no == self.trigger_on_batch && !self.triggered.swap(true, Ordering::SeqCst) {
                let branches = BranchStore::new(
                    Arc::clone(&self.store),
                    contracts::branch::BranchFrameFormatSource::new_gjbr02(),
                );
                match self.action {
                    MidStagingAction::DeleteBranch => branches.delete_branch(&DeleteBranchReq {
                        branch_id: self.branch_id.clone(),
                    })?,
                    MidStagingAction::MergeBranch => {
                        branches.merge_branch(&MergeBranchReq {
                            source_branch: self.branch_id.clone(),
                            target_branch: BranchId::main(),
                            strategy: MergeStrategy::PreferBranch,
                            merge_id: None,
                        })?;
                    }
                }
            }
        }
        Ok(false)
    }
}

#[test]
fn branch_removed_or_merged_during_staging_aborts_publish_and_discards_staging() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("mid-staging-delete.img");
    let pid = ProjectionId::parse("mid-del")?;
    let branch_id = BranchId::parse("proj/mid-del")?;

    // Subcase 1: branch is deleted after the first staging batch commits, before publish.
    {
        let pool = Pool::create_image(&img, 128 << 20, Limits::default())?;
        let hook = Arc::new(MidStagingBranchHook {
            store: pool.raw_store(),
            branch_id: branch_id.clone(),
            action: MidStagingAction::DeleteBranch,
            trigger_on_batch: 2,
            staging_batches: AtomicUsize::new(0),
            publish_attempts: AtomicUsize::new(0),
            triggered: AtomicBool::new(false),
        });
        let proj = pool
            .projection_store(contracts::branch::BranchFrameFormatSource::new_gjbr02())
            .with_durability(Arc::clone(&hook) as Arc<dyn KvDurabilityPort>);
        let req = cow_req("mid-del", "proj/mid-del", multi_batch_entries(&pool));
        let err = proj.create_projection(&req).unwrap_err();
        assert!(
            matches!(err, Error::NotFound),
            "expected NotFound, got {err:?}"
        );
        assert!(hook.triggered.load(Ordering::SeqCst));
        assert!(hook.staging_batches.load(Ordering::SeqCst) >= 2);
        assert_eq!(
            hook.publish_attempts.load(Ordering::SeqCst),
            0,
            "catalog publish must not run once the branch disappears"
        );
        assert!(!assert_visible_implies_usable(&pool, &pid)?);
        assert_eq!(staged_rows(&pool, &pid)?, 0);
        assert!(matches!(
            BranchStore::new(
                pool.raw_store(),
                contracts::branch::BranchFrameFormatSource::new_gjbr02()
            )
            .get_branch(&branch_id),
            Err(Error::NotFound)
        ));
    }

    // After reopen, state stays clean and a same-id retry recreates the branch and converges.
    let pool = reopen(&img)?;
    assert!(!assert_visible_implies_usable(&pool, &pid)?);
    assert_eq!(staged_rows(&pool, &pid)?, 0);
    let retry_req = cow_req("mid-del", "proj/mid-del", multi_batch_entries(&pool));
    pool.projection_store(contracts::branch::BranchFrameFormatSource::new_gjbr02())
        .create_projection(&retry_req)?;
    assert!(assert_visible_implies_usable(&pool, &pid)?);

    // Subcase 2: branch transitions to Merged (non-Active) mid-staging.
    let merge_pid = ProjectionId::parse("mid-merge")?;
    let merge_branch_id = BranchId::parse("proj/mid-merge")?;
    let hook = Arc::new(MidStagingBranchHook {
        store: pool.raw_store(),
        branch_id: merge_branch_id.clone(),
        action: MidStagingAction::MergeBranch,
        trigger_on_batch: 2,
        staging_batches: AtomicUsize::new(0),
        publish_attempts: AtomicUsize::new(0),
        triggered: AtomicBool::new(false),
    });
    let proj = pool
        .projection_store(contracts::branch::BranchFrameFormatSource::new_gjbr02())
        .with_durability(Arc::clone(&hook) as Arc<dyn KvDurabilityPort>);
    let merge_req = cow_req("mid-merge", "proj/mid-merge", multi_batch_entries(&pool));
    let err = proj.create_projection(&merge_req).unwrap_err();
    assert!(
        matches!(err, Error::Conflict(ref msg) if msg.contains("not active")),
        "expected non-active Conflict, got {err:?}"
    );
    assert!(hook.triggered.load(Ordering::SeqCst));
    assert_eq!(hook.publish_attempts.load(Ordering::SeqCst), 0);
    assert!(!assert_visible_implies_usable(&pool, &merge_pid)?);
    assert_eq!(staged_rows(&pool, &merge_pid)?, 0);
    assert_eq!(
        BranchStore::new(
            pool.raw_store(),
            contracts::branch::BranchFrameFormatSource::new_gjbr02()
        )
        .get_branch(&merge_branch_id)?
        .status,
        BranchStatus::Merged
    );
    Ok(())
}

#[test]
fn concurrent_branch_delete_during_staged_create_never_publishes_unusable_projection() -> Result<()>
{
    struct PublishRaceHook {
        store: Arc<Store>,
        branch_id: BranchId,
        barrier: Arc<Barrier>,
        trigger_on_batch: usize,
        staging_batches: AtomicUsize,
        signaled: AtomicBool,
        publish_attempts: AtomicUsize,
        publish_saw_usable_branch: AtomicBool,
    }

    impl KvDurabilityPort for PublishRaceHook {
        fn commit_kv_ops(&self, _scope_id: u64, encoded_ops: &[u8]) -> Result<bool> {
            let ops = decode_tkv1_ops(encoded_ops, &Tkv1Limits::default(), |_| true)?;
            let publishes = ops
                .iter()
                .any(|op| matches!(op, KvBatchOp::Put(k, _) if k.starts_with(keys::PROJ_PREFIX)));
            let stages = ops.iter().any(
                |op| matches!(op, KvBatchOp::Put(k, _) if k.starts_with(keys::PROJ_INODE_PREFIX)),
            );
            if publishes {
                self.publish_attempts.fetch_add(1, Ordering::SeqCst);
                let meta = BranchStore::new(
                    Arc::clone(&self.store),
                    contracts::branch::BranchFrameFormatSource::new_gjbr02(),
                )
                .get_branch(&self.branch_id)?;
                assert_eq!(
                    meta.status,
                    BranchStatus::Active,
                    "branch must still be Active at exact catalog publish commit time"
                );
                BranchOverlayView::open(
                    Arc::clone(&self.store),
                    &self.branch_id,
                    None,
                    contracts::branch::BranchFrameFormatSource::new_gjbr02(),
                )?;
                self.publish_saw_usable_branch.store(true, Ordering::SeqCst);
            } else if stages {
                let batch_no = self.staging_batches.fetch_add(1, Ordering::SeqCst) + 1;
                if batch_no == self.trigger_on_batch && !self.signaled.swap(true, Ordering::SeqCst)
                {
                    self.barrier.wait();
                }
            }
            Ok(false)
        }
    }

    let dir = tempfile::tempdir()?;
    let pool = Pool::create_image(
        dir.path().join("concurrent-branch-delete.img"),
        128 << 20,
        Limits::default(),
    )?;

    for iter in 0..8usize {
        let pid_str = format!("race-del-{iter}");
        let branch_str = format!("proj/race-del-{iter}");
        let pid = ProjectionId::parse(&pid_str)?;
        let branch_id = BranchId::parse(&branch_str)?;
        let barrier = Arc::new(Barrier::new(2));
        let hook = Arc::new(PublishRaceHook {
            store: pool.raw_store(),
            branch_id: branch_id.clone(),
            barrier: Arc::clone(&barrier),
            trigger_on_batch: if iter % 2 == 0 { 1 } else { 2 },
            staging_batches: AtomicUsize::new(0),
            signaled: AtomicBool::new(false),
            publish_attempts: AtomicUsize::new(0),
            publish_saw_usable_branch: AtomicBool::new(false),
        });
        let proj = pool
            .projection_store(contracts::branch::BranchFrameFormatSource::new_gjbr02())
            .with_durability(Arc::clone(&hook) as Arc<dyn KvDurabilityPort>);
        let req = cow_req(&pid_str, &branch_str, multi_batch_entries(&pool));

        let del_store = pool.raw_store();
        let del_branch_id = branch_id.clone();
        let del_barrier = Arc::clone(&barrier);
        let del_handle = std::thread::spawn(move || {
            del_barrier.wait();
            BranchStore::new(
                del_store,
                contracts::branch::BranchFrameFormatSource::new_gjbr02(),
            )
            .delete_branch(&DeleteBranchReq {
                branch_id: del_branch_id,
            })
        });

        let create_res = proj.create_projection(&req);
        let del_res = del_handle.join().expect("delete_branch thread panicked");
        del_res?;
        assert!(hook.signaled.load(Ordering::SeqCst));

        match create_res {
            Ok(_) => {
                // Publish won the branch lock before delete_branch ran; the hook proved the
                // branch was still Active and openable at the exact publish commit boundary.
                assert_eq!(hook.publish_attempts.load(Ordering::SeqCst), 1);
                assert!(hook.publish_saw_usable_branch.load(Ordering::SeqCst));
            }
            Err(err) => {
                // delete_branch won first: create aborted before publishing and discarded staging.
                assert!(
                    matches!(err, Error::NotFound | Error::Conflict(_)),
                    "unexpected error when branch deleted concurrently: {err:?}"
                );
                assert_eq!(hook.publish_attempts.load(Ordering::SeqCst), 0);
                assert!(!assert_visible_implies_usable(&pool, &pid)?);
                assert_eq!(staged_rows(&pool, &pid)?, 0);
            }
        }
    }
    Ok(())
}

/// A synchronous approval port that verifies the post-commit notification observes the
/// committed batch and distinguishes a projected approval from a standalone WAL write.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RouteOutcome {
    Unbridged,
    Approved,
    Rejected,
    ApprovalLost,
    ApprovalLanded,
    PostCommitFailed,
    ApprovedPostCommitFailed,
}

impl RouteOutcome {
    fn approved(self) -> bool {
        matches!(
            self,
            Self::Approved | Self::ApprovalLanded | Self::ApprovedPostCommitFailed
        )
    }

    fn landed(self) -> bool {
        !matches!(self, Self::Rejected | Self::ApprovalLost)
    }

    fn post_failed(self) -> bool {
        matches!(
            self,
            Self::PostCommitFailed | Self::ApprovedPostCommitFailed
        )
    }

    fn events(self) -> &'static [&'static str] {
        match self {
            Self::Rejected => &["before"],
            Self::ApprovalLost | Self::ApprovalLanded => &["before", "approval"],
            _ => &["before", "approval", "after"],
        }
    }
}

#[derive(Default)]
struct RouteTrace {
    events: Vec<&'static str>,
    batch: Vec<(Vec<u8>, Option<Vec<u8>>)>,
    approved_generation: Option<u64>,
}

struct RoutingProbe {
    store: Arc<Store>,
    outcome: RouteOutcome,
    trace: parking_lot::Mutex<RouteTrace>,
}

impl RoutingProbe {
    fn new(store: Arc<Store>, outcome: RouteOutcome) -> Arc<Self> {
        Arc::new(Self {
            store,
            outcome,
            trace: parking_lot::Mutex::new(RouteTrace::default()),
        })
    }

    fn take_trace(&self) -> RouteTrace {
        std::mem::take(&mut *self.trace.lock())
    }

    fn approve(&self, scope_id: u64, encoded_ops: &[u8], conditional: bool) -> Result<bool> {
        assert_eq!(scope_id, 0);
        let ops = decode_tkv1_ops(
            encoded_ops,
            &Tkv1Limits::default(),
            crate::approval::is_allowed_tkv1_kv_key,
        )?;
        let mut trace = self.trace.lock();
        assert_eq!(trace.events, ["before"]);
        trace.events.push("approval");
        let mutations = if conditional {
            let id = BranchId::parse("route-catalog")?;
            let [
                KvBatchOp::AssertAbsent(meta),
                KvBatchOp::AssertAbsent(stamp),
                rest @ ..,
            ] = ops.as_slice()
            else {
                panic!("catalog create must guard both the frame and reservation");
            };
            assert_eq!(*meta, branch::keys::branch_meta_key(&id));
            assert_eq!(
                *stamp,
                contracts::table::decision::BranchReservation::stamp_key(&id)
            );
            rest
        } else {
            ops.as_slice()
        };
        for op in mutations {
            match *op {
                KvBatchOp::Put(k, v) => trace.batch.push((k.to_vec(), Some(v.to_vec()))),
                KvBatchOp::Delete(k) => trace.batch.push((k.to_vec(), None)),
                _ => panic!("unexpected precondition in mutations"),
            }
        }
        assert!(!trace.batch.is_empty());
        if self.outcome.approved() {
            assert!(crate::approval::table_kv::apply_tkv1_bytes(
                &self.store,
                encoded_ops
            )?);
            // A second local apply after a projected approval would repopulate the WAL
            // overlay or advance the CoW generation. Neither is permitted.
            self.store.flush_delta_overlay()?;
            trace.approved_generation = Some(self.store.generation()?);
        }
        if matches!(
            self.outcome,
            RouteOutcome::ApprovalLost | RouteOutcome::ApprovalLanded
        ) {
            return Err(Error::outcome_unknown("injected approval outcome unknown"));
        }
        Ok(self.outcome.approved())
    }
}

impl KvDurabilityPort for RoutingProbe {
    fn before_write(&self, scope_id: u64) -> Result<()> {
        assert_eq!(scope_id, 0);
        let mut trace = self.trace.lock();
        assert!(trace.events.is_empty());
        trace.events.push("before");
        if self.outcome == RouteOutcome::Rejected {
            return Err(Error::resource_exhausted("injected admission rejection"));
        }
        Ok(())
    }

    fn commit_kv_ops(&self, scope: u64, encoded: &[u8]) -> Result<bool> {
        self.approve(scope, encoded, false)
    }

    fn commit_conditional_kv_ops(&self, scope: u64, encoded: &[u8]) -> Result<KvCommitStatus> {
        Ok(if self.approve(scope, encoded, true)? {
            KvCommitStatus::Committed
        } else {
            KvCommitStatus::Unbridged
        })
    }

    fn after_commit(&self, scope_id: u64, generation: u64) -> Result<()> {
        assert_eq!(scope_id, 0);
        let mut trace = self.trace.lock();
        assert!(
            trace.events == ["before", "approval"] || trace.events == ["before"],
            "notification must follow admission and any approval"
        );
        trace.events.push("after");
        assert_eq!(generation, self.store.generation()?);
        let snap = self.store.snapshot()?;
        for (key, expected) in &trace.batch {
            assert_eq!(snap.get(key)?.as_deref(), expected.as_deref());
        }
        if self.outcome.post_failed() {
            return Err(Error::resource_exhausted("injected post-commit failure"));
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug)]
enum RoutedCaller {
    BranchCatalog,
    BranchOverlay,
    Projection,
}

fn assert_route_result(outcome: RouteOutcome, caller: RoutedCaller, result: Result<()>) {
    match outcome {
        RouteOutcome::Unbridged | RouteOutcome::Approved => result.unwrap(),
        RouteOutcome::Rejected => assert!(
            matches!(result, Err(Error::ResourceExhausted(ref m)) if m.contains("admission")),
            "{caller:?}: {result:?}"
        ),
        _ if matches!(caller, RoutedCaller::Projection) => assert!(
            matches!(result, Err(Error::OutcomeUnknown(ref m)) if m.contains("staged tree retained")),
            "{caller:?}: {result:?}"
        ),
        _ if outcome.post_failed() => assert!(
            matches!(result, Err(Error::ResourceExhausted(ref m)) if m.contains("post-commit")),
            "{caller:?}: {result:?}"
        ),
        _ => assert!(
            matches!(result, Err(Error::OutcomeUnknown(ref m)) if m.contains("approval outcome")),
            "{caller:?}: {result:?}"
        ),
    }
}

#[test]
fn branch_and_projection_share_ordered_durability_routes_and_recovery() -> Result<()> {
    let overlay_id = BranchId::parse("route-overlay")?;
    let catalog_id = BranchId::parse("route-catalog")?;
    let req = mount_spec(
        "route-projection",
        "/route-projection",
        ProjectionMode::ReadOnly,
        false,
        vec![entry("a.txt", 0, Vec::new())],
    );
    let pid = &req.spec.projection_id;
    for outcome in [
        RouteOutcome::Unbridged,
        RouteOutcome::Approved,
        RouteOutcome::Rejected,
        RouteOutcome::ApprovalLost,
        RouteOutcome::ApprovalLanded,
        RouteOutcome::PostCommitFailed,
        RouteOutcome::ApprovedPostCommitFailed,
    ] {
        let dir = tempfile::tempdir()?;
        let img = dir.path().join("shared-route.img");
        {
            let pool = Pool::create_image(&img, 128 << 20, Limits::default())?;
            let store = pool.raw_store();
            BranchStore::new(
                Arc::clone(&store),
                contracts::branch::BranchFrameFormatSource::new_gjbr02(),
            )
            .create_branch(&CreateBranchReq {
                branch_id: overlay_id.clone(),
                parent_branch: None,
                scope: BranchScope::Namespace("route".into()),
                as_of: None,
                owner: None,
            })?;
            store.flush_delta_overlay()?;
            let probe = RoutingProbe::new(Arc::clone(&store), outcome);
            let branches = BranchStore::with_bridge(
                Arc::clone(&store),
                Arc::clone(&probe) as Arc<dyn KvDurabilityPort>,
                contracts::branch::BranchFrameFormatSource::new_gjbr02(),
            );
            let overlay = branches.open_view(&overlay_id, None)?;
            let proj = pool
                .projection_store(contracts::branch::BranchFrameFormatSource::new_gjbr02())
                .with_durability(Arc::clone(&probe) as Arc<dyn KvDurabilityPort>);

            // Run the CoW catalog first so the standalone overlay and projection batches
            // both remain in the WAL when the Store is dropped and reopened.
            for caller in [
                RoutedCaller::BranchCatalog,
                RoutedCaller::BranchOverlay,
                RoutedCaller::Projection,
            ] {
                let generation = store.generation()?;
                let pending = store.overlay_pending_ops();
                let result = match caller {
                    RoutedCaller::BranchCatalog => branches
                        .create_branch(&CreateBranchReq {
                            branch_id: catalog_id.clone(),
                            parent_branch: None,
                            scope: BranchScope::Namespace("route".into()),
                            as_of: None,
                            owner: None,
                        })
                        .map(|_| ()),
                    RoutedCaller::BranchOverlay => overlay.put(b"route/key", b"value"),
                    RoutedCaller::Projection => proj.create_projection(&req).map(|_| ()),
                };
                assert_route_result(outcome, caller, result);
                let trace = probe.take_trace();
                assert_eq!(trace.events, outcome.events(), "{outcome:?} {caller:?}");
                if let Some(approved_generation) = trace.approved_generation {
                    assert_eq!(store.generation()?, approved_generation);
                    assert_eq!(store.overlay_pending_ops(), 0, "must not replay locally");
                } else if !outcome.landed() {
                    assert_eq!(store.generation()?, generation);
                    assert_eq!(store.overlay_pending_ops(), pending, "must not fall back");
                } else if matches!(caller, RoutedCaller::BranchCatalog) {
                    assert!(store.generation()? > generation, "catalog needs CoW");
                    assert_eq!(store.overlay_pending_ops(), 0);
                } else {
                    assert_eq!(store.generation()?, generation, "pure KV must use WAL");
                    assert!(store.overlay_pending_ops() > pending);
                }
            }

            assert_eq!(branches.get_branch(&catalog_id).is_ok(), outcome.landed());
            assert_eq!(overlay.get(b"route/key")?.is_some(), outcome.landed());
            assert_eq!(assert_visible_implies_usable(&pool, pid)?, outcome.landed());
            if !outcome.landed() {
                assert_eq!(staged_rows(&pool, pid)?, 0);
            }
        }

        let pool = reopen(&img)?;
        let branches = BranchStore::new(
            pool.raw_store(),
            contracts::branch::BranchFrameFormatSource::new_gjbr02(),
        );
        assert_eq!(branches.get_branch(&catalog_id).is_ok(), outcome.landed());
        assert_eq!(
            branches.open_view(&overlay_id, None)?.get(b"route/key")?,
            outcome.landed().then(|| b"value".to_vec()),
        );
        assert_eq!(assert_visible_implies_usable(&pool, pid)?, outcome.landed());
        if !outcome.landed() {
            assert_eq!(staged_rows(&pool, pid)?, 0);
        }
    }
    Ok(())
}

#[test]
fn shared_kv_route_preserves_empty_rejected_and_local_only_boundaries() -> Result<()> {
    use contracts::storage::NoopKvDurabilityPort;
    use volume::KvCommitFailure;

    let dir = tempfile::tempdir()?;
    let pool = Pool::create_image(
        dir.path().join("route-boundaries.img"),
        128 << 20,
        Limits::default(),
    )?;
    let store = pool.raw_store();
    store.flush_delta_overlay()?;
    let rejected = RoutingProbe::new(Arc::clone(&store), RouteOutcome::Rejected);
    Pool::commit_pure_kv_ops(&store, rejected.as_ref(), &[])
        .map_err(KvCommitFailure::into_error)?;
    assert!(
        rejected.take_trace().events.is_empty(),
        "empty batch must not call approval"
    );
    let failure = Pool::commit_pure_kv_ops(
        &store,
        rejected.as_ref(),
        &[KvOp::Put(b"route/key", b"value")],
    )
    .unwrap_err();
    assert!(matches!(
        failure,
        KvCommitFailure::RejectedBeforeDurability(Error::ResourceExhausted(_))
    ));
    assert_eq!(rejected.take_trace().events, ["before"]);

    // Standalone Store validation is still definitively pre-durable, not an uncertain
    // approval error. Use the Store key-size boundary rather than an artificial fault.
    let oversized_key = vec![0; Tkv1Limits::default().max_key_bytes + 1];
    let failure = Pool::commit_pure_kv_ops(
        &store,
        &NoopKvDurabilityPort,
        &[KvOp::Put(&oversized_key, b"value")],
    )
    .unwrap_err();
    assert!(matches!(
        failure,
        KvCommitFailure::RejectedBeforeDurability(Error::InvalidArgument(_))
    ));
    assert_eq!(store.overlay_pending_ops(), 0);

    // A branch main mutation outside the eligible namespaces must remain gated local CoW:
    // no TKV1 transfer, even if this durability port would approve a replicated batch.
    let probe = RoutingProbe::new(Arc::clone(&store), RouteOutcome::Approved);
    let branches = BranchStore::with_bridge(
        Arc::clone(&store),
        Arc::clone(&probe) as Arc<dyn KvDurabilityPort>,
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    );
    let generation = store.generation()?;
    branches.put_main(b"route/main", b"local")?;
    assert_eq!(probe.take_trace().events, ["before", "after"]);
    assert!(store.generation()? > generation);
    assert_eq!(
        store.snapshot()?.get(b"route/main")?.as_deref(),
        Some(b"local".as_slice())
    );
    branches.delete_main(b"route/main")?;
    assert_eq!(probe.take_trace().events, ["before", "after"]);
    assert!(store.snapshot()?.get(b"route/main")?.is_none());
    Ok(())
}
