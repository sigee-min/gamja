#![forbid(unsafe_code)]

use crate::{
    Pool,
    branch::{BranchOverlayView, BranchStore, visit_branch_live_receipts},
    projection::keys,
};
use contracts::{
    CreateBranchReq,
    branch::{BranchId, BranchScope},
    files::ROOT_INODE,
    storage::KvDurabilityPort,
    unified_view::{
        CreateProjectionReq, MountProjectionSpec, ProjectionActor, ProjectionId, ProjectionMode,
        ProjectionPort, ProjectionRbacScope, ProjectionSource,
    },
};
use model::{Error, Result};
use std::{
    collections::HashSet,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};
use volume::Limits;

fn rbac() -> ProjectionRbacScope {
    ProjectionRbacScope {
        owner_principal: "alice".into(),
        allowed_principals: Vec::new(),
        allow_read_roles: Vec::new(),
        allow_write_roles: Vec::new(),
        read_only_for_non_owners: true,
    }
}

fn cow_projection_req(id: &str, branch: &str) -> Result<CreateProjectionReq> {
    Ok(CreateProjectionReq::new(MountProjectionSpec {
        projection_id: ProjectionId::parse(id)?,
        export_path: format!("/{id}"),
        source: ProjectionSource::S3Bucket {
            bucket: "b".into(),
            prefix: "p/".into(),
        },
        mode: ProjectionMode::CowBranchOverlay {
            branch_id: BranchId::parse(branch)?,
        },
        rbac: rbac(),
        entries: Vec::new(),
    }))
}

fn mount_incarnation(pool: &Pool, projection_id: &ProjectionId) -> Result<u128> {
    let raw = pool
        .raw_store()
        .snapshot()?
        .get(&keys::proj_meta_key(projection_id))?
        .ok_or(Error::NotFound)?;
    Ok(keys::decode_catalog_record(raw.as_ref())?.incarnation)
}

fn live_overlay_receipt_ops(
    pool: &Pool,
    branch_id: &BranchId,
    projection_id: &ProjectionId,
    inode_id: u64,
) -> Result<Vec<u128>> {
    let inc = mount_incarnation(pool, projection_id)?;
    let view = BranchOverlayView::open(
        pool.raw_store(),
        branch_id,
        None,
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    )?;
    let prefix = keys::proj_overlay_receipt_prefix(projection_id, inc, inode_id);
    let rows = view.scan_merged(&prefix, None, 1024)?;
    let mut ops = Vec::new();
    for (key, _) in rows {
        if let Some(suffix) = key.strip_prefix(prefix.as_slice()) {
            let bytes: [u8; 16] = suffix
                .try_into()
                .map_err(|_| Error::Corruption("invalid overlay receipt key suffix".into()))?;
            ops.push(u128::from_be_bytes(bytes));
        }
    }
    Ok(ops)
}

fn branch_gc_root_ops(pool: &Pool) -> Result<HashSet<u128>> {
    let snap = pool.raw_store().snapshot()?;
    let mut ops = HashSet::new();
    visit_branch_live_receipts(&snap, &mut |root| {
        ops.insert(root.receipt.operation_id.0);
        Ok(())
    })?;
    Ok(ops)
}

fn read_all(pool: &Pool, projection_id: &ProjectionId, inode_id: u64, len: u64) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    pool.projection_store(contracts::branch::BranchFrameFormatSource::new_gjbr02())
        .read_range(
            projection_id,
            inode_id,
            0,
            len,
            ProjectionActor::new("alice", &[]),
            &mut out,
        )?;
    Ok(out)
}

#[test]
fn full_overwrites_retire_superseded_receipts_and_allow_unlink_and_replace_across_restart()
-> Result<()> {
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("retire-overwrite.img");
    let limits = Limits {
        max_write_operations: 20,
        ..Limits::default()
    };
    let pid = ProjectionId::parse("retire-overwrite")?;
    let branch_id = BranchId::parse("retire-overwrite-b1")?;

    let (target_inode, victim_inode, replacement_payload);
    {
        let pool = Pool::create_image(&img, 64 << 20, limits.clone())?;
        let proj = pool.projection_store(contracts::branch::BranchFrameFormatSource::new_gjbr02());
        proj.create_projection(&cow_projection_req(pid.as_str(), branch_id.as_str())?)?;

        target_inode = proj
            .create_overlay_file(&pid, ROOT_INODE, "target.bin", 0o644, "alice", &[])?
            .inode;
        victim_inode = proj
            .create_overlay_file(&pid, ROOT_INODE, "victim.bin", 0o644, "alice", &[])?
            .inode;
        let replacement =
            proj.create_overlay_file(&pid, ROOT_INODE, "replacement.bin", 0o644, "alice", &[])?;
        replacement_payload = vec![0xAB; 64];
        proj.write_overlay(
            &pid,
            replacement.inode,
            0,
            &replacement_payload,
            ProjectionActor::new("alice", &[]),
        )?;

        for round in 0u8..30 {
            let payload = vec![round; 64];
            proj.write_overlay(
                &pid,
                target_inode,
                0,
                &payload,
                ProjectionActor::new("alice", &[]),
            )?;
            proj.write_overlay(
                &pid,
                victim_inode,
                0,
                &payload,
                ProjectionActor::new("alice", &[]),
            )?;
        }

        let target_ops = live_overlay_receipt_ops(&pool, &branch_id, &pid, target_inode)?;
        let victim_ops = live_overlay_receipt_ops(&pool, &branch_id, &pid, victim_inode)?;
        let replacement_ops = live_overlay_receipt_ops(&pool, &branch_id, &pid, replacement.inode)?;
        assert_eq!(target_ops.len(), 1);
        assert_eq!(victim_ops.len(), 1);
        assert_eq!(replacement_ops.len(), 1);

        let gc_roots = branch_gc_root_ops(&pool)?;
        let expected_roots: HashSet<u128> = [target_ops[0], victim_ops[0], replacement_ops[0]]
            .into_iter()
            .collect();
        assert_eq!(gc_roots, expected_roots);
        assert_eq!(read_all(&pool, &pid, target_inode, 64)?, vec![29u8; 64]);
        assert_eq!(read_all(&pool, &pid, victim_inode, 64)?, vec![29u8; 64]);
    }

    let pool = Pool::open(std::slice::from_ref(&img), limits)?;
    let proj = pool.projection_store(contracts::branch::BranchFrameFormatSource::new_gjbr02());
    proj.unlink_overlay(&pid, ROOT_INODE, "target.bin", "alice", &[])?;
    assert!(matches!(
        proj.lookup(&pid, ROOT_INODE, "target.bin", "alice", &[]),
        Err(Error::NotFound)
    ));
    assert!(live_overlay_receipt_ops(&pool, &branch_id, &pid, target_inode)?.is_empty());

    proj.rename_overlay(
        &pid,
        ROOT_INODE,
        "replacement.bin",
        ROOT_INODE,
        "victim.bin",
        ProjectionActor::new("alice", &[]),
    )?;
    let replaced = proj.lookup(&pid, ROOT_INODE, "victim.bin", "alice", &[])?;
    assert_eq!(
        read_all(&pool, &pid, replaced.inode, 64)?,
        replacement_payload
    );
    assert!(live_overlay_receipt_ops(&pool, &branch_id, &pid, victim_inode)?.is_empty());

    let remaining_ops = live_overlay_receipt_ops(&pool, &branch_id, &pid, replaced.inode)?;
    assert_eq!(remaining_ops.len(), 1);
    assert_eq!(
        branch_gc_root_ops(&pool)?,
        HashSet::from([remaining_ops[0]])
    );
    Ok(())
}

#[test]
fn multi_span_overwrite_unlink_and_replace_succeed_under_small_op_cap_across_restart() -> Result<()>
{
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("bounded-cleanup.img");
    let limits = Limits {
        max_write_operations: 20,
        ..Limits::default()
    };
    let pid = ProjectionId::parse("bounded-cleanup")?;
    let branch_id = BranchId::parse("bounded-cleanup-b1")?;
    let span_count = 28usize;
    let total_len = (span_count * 4) as u64;

    let (overwrite_inode, unlink_inode, replace_inode);
    {
        let pool = Pool::create_image(&img, 64 << 20, limits.clone())?;
        let proj = pool.projection_store(contracts::branch::BranchFrameFormatSource::new_gjbr02());
        proj.create_projection(&cow_projection_req(pid.as_str(), branch_id.as_str())?)?;

        overwrite_inode = proj
            .create_overlay_file(&pid, ROOT_INODE, "overwrite.bin", 0o644, "alice", &[])?
            .inode;
        unlink_inode = proj
            .create_overlay_file(&pid, ROOT_INODE, "unlink.bin", 0o644, "alice", &[])?
            .inode;
        replace_inode = proj
            .create_overlay_file(&pid, ROOT_INODE, "replace.bin", 0o644, "alice", &[])?
            .inode;
        let src = proj.create_overlay_file(&pid, ROOT_INODE, "src.bin", 0o644, "alice", &[])?;
        proj.write_overlay(
            &pid,
            src.inode,
            0,
            b"new-body",
            ProjectionActor::new("alice", &[]),
        )?;

        for i in 0..span_count {
            let off = (i * 4) as u64;
            let chunk = [i as u8; 4];
            for inode in [overwrite_inode, unlink_inode, replace_inode] {
                proj.write_overlay(&pid, inode, off, &chunk, ProjectionActor::new("alice", &[]))?;
            }
        }
        assert_eq!(
            live_overlay_receipt_ops(&pool, &branch_id, &pid, overwrite_inode)?.len(),
            span_count
        );

        let full = vec![0x5A; total_len as usize];
        proj.write_overlay(
            &pid,
            overwrite_inode,
            0,
            &full,
            ProjectionActor::new("alice", &[]),
        )?;
        assert_eq!(
            live_overlay_receipt_ops(&pool, &branch_id, &pid, overwrite_inode)?.len(),
            1
        );
        assert_eq!(read_all(&pool, &pid, overwrite_inode, total_len)?, full);
    }

    let pool = Pool::open(std::slice::from_ref(&img), limits)?;
    let proj = pool.projection_store(contracts::branch::BranchFrameFormatSource::new_gjbr02());
    proj.unlink_overlay(&pid, ROOT_INODE, "unlink.bin", "alice", &[])?;
    assert!(live_overlay_receipt_ops(&pool, &branch_id, &pid, unlink_inode)?.is_empty());

    proj.rename_overlay(
        &pid,
        ROOT_INODE,
        "src.bin",
        ROOT_INODE,
        "replace.bin",
        ProjectionActor::new("alice", &[]),
    )?;
    assert!(live_overlay_receipt_ops(&pool, &branch_id, &pid, replace_inode)?.is_empty());
    let replaced = proj.lookup(&pid, ROOT_INODE, "replace.bin", "alice", &[])?;
    assert_eq!(read_all(&pool, &pid, replaced.inode, 8)?, b"new-body");
    Ok(())
}

#[test]
fn partial_overwrite_keeps_split_receipt_live_until_last_span_is_replaced() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let pool = Pool::create_image(
        dir.path().join("split-span.img"),
        64 << 20,
        Limits::default(),
    )?;
    let proj = pool.projection_store(contracts::branch::BranchFrameFormatSource::new_gjbr02());
    let pid = ProjectionId::parse("split-span")?;
    let branch_id = BranchId::parse("split-span-b1")?;
    proj.create_projection(&cow_projection_req(pid.as_str(), branch_id.as_str())?)?;

    let inode = proj
        .create_overlay_file(&pid, ROOT_INODE, "split.bin", 0o644, "alice", &[])?
        .inode;

    proj.write_overlay(
        &pid,
        inode,
        0,
        &[b'A'; 100],
        ProjectionActor::new("alice", &[]),
    )?;
    let op1 = live_overlay_receipt_ops(&pool, &branch_id, &pid, inode)?[0];

    // Splits op1 into [0..20) and [40..100).
    proj.write_overlay(
        &pid,
        inode,
        20,
        &[b'B'; 20],
        ProjectionActor::new("alice", &[]),
    )?;
    let ops_after_split: HashSet<u128> = live_overlay_receipt_ops(&pool, &branch_id, &pid, inode)?
        .into_iter()
        .collect();
    assert_eq!(ops_after_split.len(), 2);
    assert!(ops_after_split.contains(&op1));

    // Drops [0..20) of op1 and trims op2 to [30..40), but [40..100) still references op1.
    proj.write_overlay(
        &pid,
        inode,
        0,
        &[b'C'; 30],
        ProjectionActor::new("alice", &[]),
    )?;
    let ops_after_prefix: HashSet<u128> = live_overlay_receipt_ops(&pool, &branch_id, &pid, inode)?
        .into_iter()
        .collect();
    assert_eq!(ops_after_prefix.len(), 3);
    assert!(ops_after_prefix.contains(&op1));

    // Drops the final [40..100) span of op1 -> op1 must now be retired.
    proj.write_overlay(
        &pid,
        inode,
        40,
        &[b'D'; 60],
        ProjectionActor::new("alice", &[]),
    )?;
    let ops_after_suffix: HashSet<u128> = live_overlay_receipt_ops(&pool, &branch_id, &pid, inode)?
        .into_iter()
        .collect();
    assert_eq!(ops_after_suffix.len(), 3);
    assert!(!ops_after_suffix.contains(&op1));
    assert!(!branch_gc_root_ops(&pool)?.contains(&op1));

    let mut expected = Vec::with_capacity(100);
    expected.extend_from_slice(&[b'C'; 30]);
    expected.extend_from_slice(&[b'B'; 10]);
    expected.extend_from_slice(&[b'D'; 60]);
    assert_eq!(read_all(&pool, &pid, inode, 100)?, expected);
    Ok(())
}

#[test]
fn child_branch_preserves_historical_overlay_receipt_roots_across_parent_overwrites() -> Result<()>
{
    let dir = tempfile::tempdir()?;
    let limits = Limits {
        max_write_operations: 20,
        ..Limits::default()
    };
    let pool = Pool::create_image(dir.path().join("child-history.img"), 64 << 20, limits)?;
    let proj = pool.projection_store(contracts::branch::BranchFrameFormatSource::new_gjbr02());
    let pid = ProjectionId::parse("child-history")?;
    let parent_branch = BranchId::parse("parent-b")?;
    let child_branch = BranchId::parse("child-b")?;
    proj.create_projection(&cow_projection_req(pid.as_str(), parent_branch.as_str())?)?;

    let inode = proj
        .create_overlay_file(&pid, ROOT_INODE, "history.bin", 0o644, "alice", &[])?
        .inode;
    proj.write_overlay(
        &pid,
        inode,
        0,
        b"version-one-data",
        ProjectionActor::new("alice", &[]),
    )?;
    let historical_op = live_overlay_receipt_ops(&pool, &parent_branch, &pid, inode)?[0];

    BranchStore::new(
        pool.raw_store(),
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    )
    .create_branch(&CreateBranchReq {
        branch_id: child_branch.clone(),
        parent_branch: Some(parent_branch.clone()),
        scope: BranchScope::Namespace("history".into()),
        as_of: None,
        owner: None,
    })?;

    for round in 0u8..16 {
        proj.write_overlay(
            &pid,
            inode,
            0,
            &[round; 16],
            ProjectionActor::new("alice", &[]),
        )?;
    }

    let parent_ops = live_overlay_receipt_ops(&pool, &parent_branch, &pid, inode)?;
    assert_eq!(parent_ops.len(), 1);
    assert_ne!(parent_ops[0], historical_op);

    let child_ops = live_overlay_receipt_ops(&pool, &child_branch, &pid, inode)?;
    assert_eq!(child_ops, vec![historical_op]);

    let gc_roots = branch_gc_root_ops(&pool)?;
    assert!(gc_roots.contains(&historical_op));
    assert!(gc_roots.contains(&parent_ops[0]));

    proj.unlink_overlay(&pid, ROOT_INODE, "history.bin", "alice", &[])?;
    assert!(live_overlay_receipt_ops(&pool, &parent_branch, &pid, inode)?.is_empty());
    assert_eq!(
        live_overlay_receipt_ops(&pool, &child_branch, &pid, inode)?,
        vec![historical_op]
    );
    assert!(branch_gc_root_ops(&pool)?.contains(&historical_op));
    Ok(())
}

/// Standalone commit bridge that rejects a subsequent batch deterministically before it
/// is written, or enforces an independent encoded transfer cap.
#[derive(Default)]
struct RetirementBridge {
    committed: AtomicUsize,
    last_encoded_bytes: AtomicUsize,
    fail_after: Option<usize>,
    transfer_limit: Option<usize>,
}

impl KvDurabilityPort for RetirementBridge {
    fn tkv1_transfer_limit(&self) -> Option<usize> {
        self.transfer_limit
    }

    fn before_write(&self, _scope: u64) -> Result<()> {
        if self
            .fail_after
            .is_some_and(|limit| self.committed.load(Ordering::SeqCst) >= limit)
        {
            return Err(Error::Conflict(
                "injected interruption before retirement batch".into(),
            ));
        }
        Ok(())
    }

    fn commit_kv_ops(&self, _scope: u64, encoded: &[u8]) -> Result<bool> {
        if let Some(limit) = self.transfer_limit {
            contracts::storage::check_tkv1_transfer(encoded.len(), limit)?;
        }
        self.last_encoded_bytes
            .store(encoded.len(), Ordering::SeqCst);
        self.committed.fetch_add(1, Ordering::SeqCst);
        Ok(false)
    }
}

#[derive(Clone, Copy)]
enum RetirementKind {
    Overwrite,
    Unlink,
    Replace,
}

fn assert_interrupted_retirement(kind: RetirementKind) -> Result<()> {
    let dir = tempfile::tempdir()?;
    let image = dir.path().join("interruption.img");
    let limits = Limits {
        max_write_operations: 20,
        ..Limits::default()
    };
    let pid = ProjectionId::parse("interrupted-retirement")?;
    let branch = BranchId::parse("interrupted-b1")?;
    let actor = ProjectionActor::new("alice", &[]);
    let full = [b'X'; 112];
    let (inode, source, expected);
    {
        let pool = Pool::create_image(&image, 64 << 20, limits.clone())?;
        let proj = pool.projection_store(contracts::branch::BranchFrameFormatSource::new_gjbr02());
        proj.create_projection(&cow_projection_req(pid.as_str(), branch.as_str())?)?;
        inode = proj
            .create_overlay_file(&pid, ROOT_INODE, "target", 0o644, "alice", &[])?
            .inode;
        source = proj
            .create_overlay_file(&pid, ROOT_INODE, "source", 0o644, "alice", &[])?
            .inode;
        if matches!(kind, RetirementKind::Replace) {
            proj.write_overlay(&pid, source, 0, &full, actor)?;
        }
        for i in 0..28 {
            proj.write_overlay(&pid, inode, i * 4, &[i as u8; 4], actor)?;
        }
        let old = live_overlay_receipt_ops(&pool, &branch, &pid, inode)?;
        assert_eq!(old.len(), 28);
        let bridge = Arc::new(RetirementBridge {
            fail_after: Some(1),
            ..Default::default()
        });
        let interrupted = pool
            .projection_store(contracts::branch::BranchFrameFormatSource::new_gjbr02())
            .with_durability(bridge.clone());
        match kind {
            RetirementKind::Overwrite => {
                assert_eq!(
                    interrupted.write_overlay(&pid, inode, 0, &full, actor)?,
                    full.len() as u64
                );
            }
            RetirementKind::Unlink => {
                interrupted.unlink_overlay(&pid, ROOT_INODE, "target", "alice", &[])?;
            }
            RetirementKind::Replace => {
                interrupted
                    .rename_overlay(&pid, ROOT_INODE, "source", ROOT_INODE, "target", actor)?;
            }
        }
        assert_eq!(bridge.committed.load(Ordering::SeqCst), 1);

        let inc = mount_incarnation(&pool, &pid)?;
        let view = BranchOverlayView::open(
            pool.raw_store(),
            &branch,
            None,
            contracts::branch::BranchFrameFormatSource::new_gjbr02(),
        )?;
        assert_eq!(
            view.get(&keys::proj_retirement_key(&pid, inc, inode))?,
            Some(vec![])
        );
        let remaining = live_overlay_receipt_ops(&pool, &branch, &pid, inode)?;
        let stale_count = remaining.iter().filter(|id| old.contains(id)).count();
        assert!(stale_count > 0 && stale_count < old.len());
        expected = match kind {
            RetirementKind::Overwrite => remaining
                .into_iter()
                .filter(|id| !old.contains(id))
                .collect(),
            RetirementKind::Unlink => HashSet::new(),
            RetirementKind::Replace => live_overlay_receipt_ops(&pool, &branch, &pid, source)?
                .into_iter()
                .collect(),
        };
        assert_eq!(
            expected.len(),
            usize::from(!matches!(kind, RetirementKind::Unlink))
        );
        // Namespace publication, not the success of any later cleanup, determines GC reachability.
        assert_eq!(branch_gc_root_ops(&pool)?, expected);
    }
    let pool = Pool::open(std::slice::from_ref(&image), limits)?;
    assert_eq!(branch_gc_root_ops(&pool)?, expected);
    // A child created AFTER the interrupted overwrite must not pin the already-retired
    // receipt rows that are still physically visible in its parent's index.
    if matches!(kind, RetirementKind::Overwrite) {
        BranchStore::new(
            pool.raw_store(),
            contracts::branch::BranchFrameFormatSource::new_gjbr02(),
        )
        .create_branch(&CreateBranchReq {
            branch_id: BranchId::parse("post-interruption-child")?,
            parent_branch: Some(branch.clone()),
            scope: BranchScope::Namespace("interrupted".into()),
            as_of: None,
            owner: None,
        })?;
    }
    let proj = pool.projection_store(contracts::branch::BranchFrameFormatSource::new_gjbr02());
    proj.get_projection(&pid)?; // Reopen the projection; no retry by the former entry name.
    let inc = mount_incarnation(&pool, &pid)?;
    let view = BranchOverlayView::open(
        pool.raw_store(),
        &branch,
        None,
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    )?;
    assert_eq!(
        view.get(&keys::proj_retirement_key(&pid, inc, inode))?,
        None
    );
    let remaining: HashSet<_> = live_overlay_receipt_ops(&pool, &branch, &pid, inode)?
        .into_iter()
        .collect();
    match kind {
        RetirementKind::Overwrite => {
            assert_eq!(remaining, expected);
            assert_eq!(read_all(&pool, &pid, inode, full.len() as u64)?, full);
        }
        RetirementKind::Unlink => {
            assert!(remaining.is_empty());
            assert!(matches!(
                proj.lookup(&pid, ROOT_INODE, "target", "alice", &[]),
                Err(Error::NotFound)
            ));
        }
        RetirementKind::Replace => {
            assert!(remaining.is_empty());
            assert_eq!(
                proj.lookup(&pid, ROOT_INODE, "target", "alice", &[])?.inode,
                source
            );
            assert!(matches!(
                proj.lookup(&pid, ROOT_INODE, "source", "alice", &[]),
                Err(Error::NotFound)
            ));
            assert_eq!(read_all(&pool, &pid, source, full.len() as u64)?, full);
        }
    }
    assert_eq!(branch_gc_root_ops(&pool)?, expected);
    Ok(())
}

#[test]
fn interrupted_overwrite_retirement_resumes_after_reopen() -> Result<()> {
    assert_interrupted_retirement(RetirementKind::Overwrite)
}

#[test]
fn interrupted_unlink_retirement_resumes_after_reopen() -> Result<()> {
    assert_interrupted_retirement(RetirementKind::Unlink)
}

#[test]
fn interrupted_replacement_retirement_resumes_after_reopen() -> Result<()> {
    assert_interrupted_retirement(RetirementKind::Replace)
}

#[test]
fn child_history_cleanup_obeys_actual_write_bytes_and_transfer_limits() -> Result<()> {
    const CAP: usize = 128 * 1024;
    for transfer_limited in [false, true] {
        let dir = tempfile::tempdir()?;
        let image = dir.path().join("byte-budget.img");
        let pid = ProjectionId::parse("byte-budget")?;
        let parent = BranchId::parse("budget-parent")?;
        let child = BranchId::parse("budget-child")?;
        let (inode, historical);
        {
            let pool = Pool::create_image(&image, 64 << 20, Limits::default())?;
            let proj =
                pool.projection_store(contracts::branch::BranchFrameFormatSource::new_gjbr02());
            proj.create_projection(&cow_projection_req(pid.as_str(), parent.as_str())?)?;
            inode = proj
                .create_overlay_file(&pid, ROOT_INODE, "history", 0o644, "alice", &[])?
                .inode;
            for i in 0..12 {
                proj.write_overlay(
                    &pid,
                    inode,
                    i * 4,
                    &[i as u8; 4],
                    ProjectionActor::new("alice", &[]),
                )?;
            }
            historical = live_overlay_receipt_ops(&pool, &parent, &pid, inode)?;
            let inc = mount_incarnation(&pool, &pid)?;
            let view = BranchOverlayView::open(
                pool.raw_store(),
                &parent,
                None,
                contracts::branch::BranchFrameFormatSource::new_gjbr02(),
            )?;
            let ikey = keys::proj_inode_key(&pid, inc, inode);
            let node = keys::decode_inode(&view.get(&ikey)?.ok_or(Error::NotFound)?)?;
            // Vary pre-image sizes without changing the live spans or operation count.
            // Every receipt fits alone; retiring all 12 with child history cannot fit CAP.
            for (i, receipt) in keys::inode_receipts(&node).enumerate() {
                let receipt = receipt?;
                let key = keys::proj_overlay_receipt_key(&pid, inc, inode, receipt.operation_id.0);
                let payload = crate::branch::keys::encode_receipt_payload(
                    &receipt,
                    &vec![0xA5; 18 * 1024 + i * 1024],
                )?;
                view.put(&key, &payload)?;
            }
            BranchStore::new(
                pool.raw_store(),
                contracts::branch::BranchFrameFormatSource::new_gjbr02(),
            )
            .create_branch(&CreateBranchReq {
                branch_id: child.clone(),
                parent_branch: Some(parent.clone()),
                scope: BranchScope::Namespace("budget".into()),
                as_of: None,
                owner: None,
            })?;
        }
        let limits = Limits {
            max_write_operations: 128,
            max_write_bytes: if transfer_limited {
                Limits::default().max_write_bytes
            } else {
                CAP
            },
            ..Limits::default()
        };
        let pool = Pool::open(std::slice::from_ref(&image), limits)?;
        let bridge = Arc::new(RetirementBridge {
            transfer_limit: transfer_limited.then_some(CAP),
            ..Default::default()
        });
        let proj = pool
            .projection_store(contracts::branch::BranchFrameFormatSource::new_gjbr02())
            .with_durability(bridge.clone());
        let data = [b'Z'; 48];
        assert_eq!(
            proj.write_overlay(&pid, inode, 0, &data, ProjectionActor::new("alice", &[]))?,
            data.len() as u64
        );
        // Even with the child, all 12 retirements plus fixed namespace keys and metadata
        // fit the 128-operation limit; only their actual bytes force multiple batches.
        assert!(bridge.committed.load(Ordering::SeqCst) > 2);
        let parent_ops = live_overlay_receipt_ops(&pool, &parent, &pid, inode)?;
        assert_eq!(parent_ops.len(), 1);
        assert_eq!(
            live_overlay_receipt_ops(&pool, &child, &pid, inode)?,
            historical
        );
        let mut roots: HashSet<_> = historical.iter().copied().collect();
        roots.insert(parent_ops[0]);
        assert_eq!(branch_gc_root_ops(&pool)?, roots);
        assert_eq!(read_all(&pool, &pid, inode, data.len() as u64)?, data);
        let inc = mount_incarnation(&pool, &pid)?;
        let view = BranchOverlayView::open(
            pool.raw_store(),
            &parent,
            None,
            contracts::branch::BranchFrameFormatSource::new_gjbr02(),
        )?;
        assert_eq!(
            view.get(&keys::proj_retirement_key(&pid, inc, inode))?,
            None
        );
    }
    Ok(())
}

#[test]
fn append_across_receipt_pages_publishes_once_without_retirement() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let pool = Pool::create_image(
        dir.path().join("paged-append.img"),
        64 << 20,
        Limits::default(),
    )?;
    let pid = ProjectionId::parse("paged-append")?;
    let branch = BranchId::parse("paged-append-b1")?;
    let proj = pool.projection_store(contracts::branch::BranchFrameFormatSource::new_gjbr02());
    proj.create_projection(&cow_projection_req(pid.as_str(), branch.as_str())?)?;
    let inode = proj
        .create_overlay_file(&pid, ROOT_INODE, "append", 0o644, "alice", &[])?
        .inode;
    let actor = ProjectionActor::new("alice", &[]);
    for i in 0..=crate::SCAN_PAGE {
        proj.write_overlay(&pid, inode, i as u64, &[0xA5], actor)?;
    }
    let before = live_overlay_receipt_ops(&pool, &branch, &pid, inode)?;
    assert_eq!(before.len(), crate::SCAN_PAGE + 1);
    let bridge = Arc::new(RetirementBridge::default());
    let proj = pool
        .projection_store(contracts::branch::BranchFrameFormatSource::new_gjbr02())
        .with_durability(bridge.clone());
    proj.write_overlay(&pid, inode, before.len() as u64, &[0x5A], actor)?;
    assert_eq!(bridge.committed.load(Ordering::SeqCst), 1);
    let after = live_overlay_receipt_ops(&pool, &branch, &pid, inode)?;
    assert_eq!(after.len(), before.len() + 1);
    assert!(before.iter().all(|id| after.contains(id)));
    Ok(())
}

#[test]
fn exact_fixed_batch_op_cap_with_child_history_publishes_and_resumes_cleanup() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let image = dir.path().join("exact-op-cap.img");
    let pid = ProjectionId::parse("exact-op-cap")?;
    let parent = BranchId::parse("exact-op-parent")?;
    let child = BranchId::parse("exact-op-child")?;
    let actor = ProjectionActor::new("alice", &[]);
    // With an active child, 2 required keys (unlink: dkey + ikey; overwrite: ikey + rkey)
    // require 2 overlay puts + 2 history pre-images + 2 fixed metadata puts = 6 ops exactly.
    let exact_limits = Limits {
        max_write_operations: 6,
        ..Limits::default()
    };

    let (unlink_inode, overwrite_inode, unlink_hist, overwrite_hist);
    {
        let pool = Pool::create_image(&image, 64 << 20, Limits::default())?;
        let proj = pool.projection_store(contracts::branch::BranchFrameFormatSource::new_gjbr02());
        proj.create_projection(&cow_projection_req(pid.as_str(), parent.as_str())?)?;
        unlink_inode = proj
            .create_overlay_file(&pid, ROOT_INODE, "target.bin", 0o644, "alice", &[])?
            .inode;
        overwrite_inode = proj
            .create_overlay_file(&pid, ROOT_INODE, "rewrite.bin", 0o644, "alice", &[])?
            .inode;
        for i in 0..5u64 {
            proj.write_overlay(&pid, unlink_inode, i * 4, &[i as u8; 4], actor)?;
            proj.write_overlay(&pid, overwrite_inode, i * 4, &[i as u8; 4], actor)?;
        }
        unlink_hist = live_overlay_receipt_ops(&pool, &parent, &pid, unlink_inode)?;
        overwrite_hist = live_overlay_receipt_ops(&pool, &parent, &pid, overwrite_inode)?;
        BranchStore::new(
            pool.raw_store(),
            contracts::branch::BranchFrameFormatSource::new_gjbr02(),
        )
        .create_branch(&CreateBranchReq {
            branch_id: child.clone(),
            parent_branch: Some(parent.clone()),
            scope: BranchScope::Namespace("exact-op".into()),
            as_of: None,
            owner: None,
        })?;
    }

    let expected_overwrite_op;
    {
        let pool = Pool::open(std::slice::from_ref(&image), exact_limits.clone())?;
        // Overwrite at exact 6-op cap with child history succeeds and retires all stale receipts.
        let full = [b'R'; 20];
        let proj = pool.projection_store(contracts::branch::BranchFrameFormatSource::new_gjbr02());
        assert_eq!(
            proj.write_overlay(&pid, overwrite_inode, 0, &full, actor)?,
            full.len() as u64
        );
        let live_after_overwrite = live_overlay_receipt_ops(&pool, &parent, &pid, overwrite_inode)?;
        assert_eq!(live_after_overwrite.len(), 1);
        expected_overwrite_op = live_after_overwrite[0];
        assert_eq!(read_all(&pool, &pid, overwrite_inode, 20)?, full);
        assert_eq!(
            live_overlay_receipt_ops(&pool, &child, &pid, overwrite_inode)?,
            overwrite_hist
        );

        // Unlink at exact 6-op cap: batch 1 pre-commits intent (4 ops), batch 2 commits
        // unlink (6 ops), and batch 3 is interrupted before cleanup drains stale receipts.
        let bridge = Arc::new(RetirementBridge {
            fail_after: Some(2),
            ..Default::default()
        });
        let interrupted = pool
            .projection_store(contracts::branch::BranchFrameFormatSource::new_gjbr02())
            .with_durability(bridge.clone());
        interrupted.unlink_overlay(&pid, ROOT_INODE, "target.bin", "alice", &[])?;
        assert_eq!(bridge.committed.load(Ordering::SeqCst), 2);
        assert!(matches!(
            interrupted.lookup(&pid, ROOT_INODE, "target.bin", "alice", &[]),
            Err(Error::NotFound)
        ));
        let inc = mount_incarnation(&pool, &pid)?;
        let view = BranchOverlayView::open(
            pool.raw_store(),
            &parent,
            None,
            contracts::branch::BranchFrameFormatSource::new_gjbr02(),
        )?;
        assert_eq!(
            view.get(&keys::proj_retirement_key(&pid, inc, unlink_inode))?,
            Some(vec![])
        );
        assert_eq!(
            live_overlay_receipt_ops(&pool, &parent, &pid, unlink_inode)?,
            unlink_hist
        );
    }

    let pool = Pool::open(std::slice::from_ref(&image), exact_limits)?;
    let proj = pool.projection_store(contracts::branch::BranchFrameFormatSource::new_gjbr02());
    proj.get_projection(&pid)?;
    let inc = mount_incarnation(&pool, &pid)?;
    let view = BranchOverlayView::open(
        pool.raw_store(),
        &parent,
        None,
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    )?;
    assert_eq!(
        view.get(&keys::proj_retirement_key(&pid, inc, unlink_inode))?,
        None
    );
    assert!(live_overlay_receipt_ops(&pool, &parent, &pid, unlink_inode)?.is_empty());
    assert_eq!(
        live_overlay_receipt_ops(&pool, &child, &pid, unlink_inode)?,
        unlink_hist
    );
    assert_eq!(
        live_overlay_receipt_ops(&pool, &child, &pid, overwrite_inode)?,
        overwrite_hist
    );
    let mut expected_roots: HashSet<u128> = unlink_hist.into_iter().chain(overwrite_hist).collect();
    expected_roots.insert(expected_overwrite_op);
    assert_eq!(branch_gc_root_ops(&pool)?, expected_roots);
    Ok(())
}

#[test]
fn exact_fixed_batch_byte_and_transfer_limit_publishes_and_resumes_cleanup() -> Result<()> {
    for transfer_limited in [false, true] {
        let dir = tempfile::tempdir()?;
        let image = dir.path().join("exact-byte-cap.img");
        let pid = ProjectionId::parse("exact-byte-cap")?;
        let parent = BranchId::parse("exact-byte-parent")?;
        let child = BranchId::parse("exact-byte-child")?;
        let actor = ProjectionActor::new("alice", &[]);

        let (probe_inode, target_inode, probe_hist, target_hist);
        {
            let pool = Pool::create_image(&image, 64 << 20, Limits::default())?;
            let proj =
                pool.projection_store(contracts::branch::BranchFrameFormatSource::new_gjbr02());
            proj.create_projection(&cow_projection_req(pid.as_str(), parent.as_str())?)?;
            probe_inode = proj
                .create_overlay_file(&pid, ROOT_INODE, "probe1", 0o644, "alice", &[])?
                .inode;
            target_inode = proj
                .create_overlay_file(&pid, ROOT_INODE, "target", 0o644, "alice", &[])?
                .inode;
            for i in 0..4u64 {
                proj.write_overlay(&pid, probe_inode, i * 4, &[i as u8; 4], actor)?;
                proj.write_overlay(&pid, target_inode, i * 4, &[i as u8; 4], actor)?;
            }
            probe_hist = live_overlay_receipt_ops(&pool, &parent, &pid, probe_inode)?;
            target_hist = live_overlay_receipt_ops(&pool, &parent, &pid, target_inode)?;
            BranchStore::new(
                pool.raw_store(),
                contracts::branch::BranchFrameFormatSource::new_gjbr02(),
            )
            .create_branch(&CreateBranchReq {
                branch_id: child.clone(),
                parent_branch: Some(parent.clone()),
                scope: BranchScope::Namespace("exact-byte".into()),
                as_of: None,
                owner: None,
            })?;
        }

        // Measure the exact encoded size of the 6-op unlink batch on an identical sibling.
        let exact_tkv1_bytes;
        {
            let pool = Pool::open(
                std::slice::from_ref(&image),
                Limits {
                    max_write_operations: 6,
                    ..Limits::default()
                },
            )?;
            let measure = Arc::new(RetirementBridge {
                fail_after: Some(2),
                ..Default::default()
            });
            pool.projection_store(contracts::branch::BranchFrameFormatSource::new_gjbr02())
                .with_durability(measure.clone())
                .unlink_overlay(&pid, ROOT_INODE, "probe1", "alice", &[])?;
            assert_eq!(measure.committed.load(Ordering::SeqCst), 2);
            exact_tkv1_bytes = measure.last_encoded_bytes.load(Ordering::SeqCst);
        }
        let exact_logical_bytes = exact_tkv1_bytes - contracts::storage::tkv1_put_batch_bytes(6, 0);

        // Drain probe1's intent cleanly before enforcing the exact byte/transfer cap on target.
        {
            let pool = Pool::open(std::slice::from_ref(&image), Limits::default())?;
            pool.projection_store(contracts::branch::BranchFrameFormatSource::new_gjbr02())
                .get_projection(&pid)?;
            assert!(live_overlay_receipt_ops(&pool, &parent, &pid, probe_inode)?.is_empty());
        }

        // Ample operation headroom (128 ops), but zero spare byte/transfer capacity beyond the
        // fixed unlink batch itself.
        let byte_limits = Limits {
            max_write_operations: 128,
            max_write_bytes: if transfer_limited {
                Limits::default().max_write_bytes
            } else {
                exact_logical_bytes
            },
            ..Limits::default()
        };
        {
            let pool = Pool::open(std::slice::from_ref(&image), byte_limits.clone())?;
            let bridge = Arc::new(RetirementBridge {
                fail_after: Some(2),
                transfer_limit: transfer_limited.then_some(exact_tkv1_bytes),
                ..Default::default()
            });
            let interrupted = pool
                .projection_store(contracts::branch::BranchFrameFormatSource::new_gjbr02())
                .with_durability(bridge.clone());
            interrupted.unlink_overlay(&pid, ROOT_INODE, "target", "alice", &[])?;
            assert_eq!(bridge.committed.load(Ordering::SeqCst), 2);
            assert!(matches!(
                interrupted.lookup(&pid, ROOT_INODE, "target", "alice", &[]),
                Err(Error::NotFound)
            ));
            let inc = mount_incarnation(&pool, &pid)?;
            let view = BranchOverlayView::open(
                pool.raw_store(),
                &parent,
                None,
                contracts::branch::BranchFrameFormatSource::new_gjbr02(),
            )?;
            assert_eq!(
                view.get(&keys::proj_retirement_key(&pid, inc, target_inode))?,
                Some(vec![])
            );
            assert_eq!(
                live_overlay_receipt_ops(&pool, &parent, &pid, target_inode)?,
                target_hist
            );
        }

        let pool = Pool::open(std::slice::from_ref(&image), byte_limits)?;
        let resume_bridge = Arc::new(RetirementBridge {
            transfer_limit: transfer_limited.then_some(exact_tkv1_bytes),
            ..Default::default()
        });
        pool.projection_store(contracts::branch::BranchFrameFormatSource::new_gjbr02())
            .with_durability(resume_bridge)
            .get_projection(&pid)?;
        let inc = mount_incarnation(&pool, &pid)?;
        let view = BranchOverlayView::open(
            pool.raw_store(),
            &parent,
            None,
            contracts::branch::BranchFrameFormatSource::new_gjbr02(),
        )?;
        assert_eq!(
            view.get(&keys::proj_retirement_key(&pid, inc, target_inode))?,
            None
        );
        assert!(live_overlay_receipt_ops(&pool, &parent, &pid, target_inode)?.is_empty());
        assert_eq!(
            live_overlay_receipt_ops(&pool, &child, &pid, target_inode)?,
            target_hist
        );
        let expected_roots: HashSet<u128> = probe_hist.into_iter().chain(target_hist).collect();
        assert_eq!(branch_gc_root_ops(&pool)?, expected_roots);
    }
    Ok(())
}

#[test]
fn branch_history_gc_refuses_pre_incarnation_projection_inode_roots() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let pool = Pool::create_image(
        dir.path().join("legacy-branch.img"),
        128 << 20,
        Limits::default(),
    )?;
    let proj = pool.projection_store(contracts::branch::BranchFrameFormatSource::new_gjbr02());
    let pid = ProjectionId::parse("legacy-branch")?;
    let branch = BranchId::parse("legacy-b")?;
    proj.create_projection(&cow_projection_req(pid.as_str(), branch.as_str())?)?;
    let inode = proj
        .create_overlay_file(&pid, ROOT_INODE, "data.bin", 0o644, "alice", &[])?
        .inode;
    proj.write_overlay(
        &pid,
        inode,
        0,
        b"legacy-root-data",
        ProjectionActor::new("alice", &[]),
    )?;
    let live_op = live_overlay_receipt_ops(&pool, &branch, &pid, inode)?[0];
    assert!(branch_gc_root_ops(&pool)?.contains(&live_op));

    // Reproduce a pre-incarnation `<id>\0i<inode>` overlay row holding the receipt root.
    let inc = mount_incarnation(&pool, &pid)?;
    let view = BranchOverlayView::open(
        pool.raw_store(),
        &branch,
        None,
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    )?;
    let current = keys::proj_inode_key(&pid, inc, inode);
    let value = view.get(&current)?.ok_or(Error::NotFound)?;
    let mut legacy = keys::proj_inode_prefix(&pid);
    legacy.push(b'i');
    legacy.extend_from_slice(&inode.to_be_bytes());
    view.write_batch(&[
        (current.as_slice(), None),
        (legacy.as_slice(), Some(value.as_slice())),
    ])?;

    assert!(matches!(
        branch_gc_root_ops(&pool),
        Err(Error::Corruption(_))
    ));
    pool.raw_store().seal_active_data_segments()?;
    assert!(matches!(
        crate::gc::OnlineGcEngine::for_pool(&pool, crate::gc::OnlineGcConfig::default())?
            .run_once(contracts::agent::OnlineGcRequest::default()),
        Err(Error::Corruption(_))
    ));
    Ok(())
}
