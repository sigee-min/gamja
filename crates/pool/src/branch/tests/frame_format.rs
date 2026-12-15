//! GJBR01/GJBR02 format-latch, owner-preservation, and `seed_fixture_owner` coverage across
//! all Pool branch encoders: overlay write + receipt retirement, create/delete, fenced stack
//! create/delete, merge (source + target), block COW clone/open/write, and projection overlay
//! write + receipt retirement.

use super::*;
use crate::{Pool, block::NativeBlockShard};
use contracts::{
    BlobPort,
    block::{SECTOR_BYTES, VolumeId},
    branch::{
        AsOfPoint, BranchFrameFormat, BranchFrameFormatSource, BranchId, BranchOwner, BranchScope,
        BranchStatus, CreateBranchReq, DeleteBranchReq, MergeBranchReq, MergeStrategy,
    },
    files::ROOT_INODE,
    routing::{OwnerEpoch, ShardId},
    unified_view::{
        CreateProjectionReq, MountProjectionSpec, ProjectionActor, ProjectionId, ProjectionMode,
        ProjectionPort, ProjectionRbacScope, ProjectionSource,
    },
};
use model::{DatasetId, Error, OperationId, Result};
use std::{io::Cursor, sync::Arc};
use volume::{Limits, Store};

fn bucket_branches(pool: &Pool, source: &BranchFrameFormatSource) -> BranchStore {
    let objects = pool.user_objects();
    let registry = MergeApplierRegistry::new()
        .with_applier(Arc::new(S3MergeApplier::new(objects.clone())))
        .with_s3_objects(objects);
    BranchStore::new(pool.raw_store(), source.clone()).with_merge_registry(Arc::new(registry))
}

fn raw_ref_bytes(store: &Store, id: &BranchId) -> Result<Vec<u8>> {
    let snap = store.snapshot()?;
    let raw = snap
        .get(&branch::keys::branch_meta_key(id))?
        .ok_or(Error::NotFound)?;
    Ok(raw.to_vec())
}

pub(super) fn seed_legacy_branch(
    store: &Arc<Store>,
    req: &CreateBranchReq,
) -> Result<contracts::branch::BranchRef> {
    let meta = BranchStore::new(Arc::clone(store), BranchFrameFormatSource::new_gjbr02())
        .create_branch(req)?;
    let legacy = branch::codec::encode_branch_ref(&meta, BranchFrameFormat::Gjbr01)?;
    store.commit_kv_ops(
        &[volume::KvOp::Put(
            &branch::keys::branch_meta_key(&meta.branch_id),
            &legacy,
        )],
        volume::DEFAULT_KV_COMMIT_TIMEOUT,
    )?;
    Ok(meta)
}

fn assert_gjbr01_frame(raw: &[u8], expected_id: &BranchId) {
    assert_eq!(
        &raw[..6],
        model::binary::Magic::BranchRef.as_bytes(),
        "expected GJBR01 magic for {expected_id}"
    );
    let decoded_v1 = branch::codec::decode_ref_v1(raw)
        .expect("old-format GJBR01 reader must decode every pre-activation frame");
    assert_eq!(&decoded_v1.branch_id, expected_id);
    assert_eq!(decoded_v1.owner, None);
    let decoded = branch::codec::decode_ref(raw).expect("current decoder accepts GJBR01");
    assert_eq!(decoded, decoded_v1);
}

fn assert_gjbr02_frame(raw: &[u8], expected_id: &BranchId, expected_owner: Option<&BranchOwner>) {
    assert_eq!(
        &raw[..6],
        model::binary::Magic::BranchRefV2.as_bytes(),
        "expected GJBR02 magic for {expected_id}"
    );
    assert!(
        branch::codec::decode_ref_v1(raw).is_err(),
        "GJBR01-only reader must reject GJBR02 frame"
    );
    let decoded = branch::codec::decode_ref(raw).expect("current decoder accepts GJBR02");
    assert_eq!(&decoded.branch_id, expected_id);
    assert_eq!(decoded.owner.as_ref(), expected_owner);
}

fn owner(s: &str) -> BranchOwner {
    BranchOwner::parse(format!("v1 https://issuer.test root sub {s}"))
        .expect("valid test BranchOwner")
}

fn make_projection_req(id: &str, branch: &BranchId) -> Result<CreateProjectionReq> {
    Ok(CreateProjectionReq::new(MountProjectionSpec {
        projection_id: ProjectionId::parse(id)?,
        export_path: format!("/{id}"),
        source: ProjectionSource::S3Bucket {
            bucket: "b".into(),
            prefix: "p/".into(),
        },
        mode: ProjectionMode::CowBranchOverlay {
            branch_id: branch.clone(),
        },
        rbac: ProjectionRbacScope {
            owner_principal: "alice".into(),
            allowed_principals: Vec::new(),
            allow_read_roles: Vec::new(),
            allow_write_roles: Vec::new(),
            read_only_for_non_owners: true,
        },
        entries: Vec::new(),
    }))
}

#[test]
fn seed_fixture_owner_is_cas_idempotent_and_gated_by_gjbr02() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = open_test_store(&dir.path().join("adopt.img"), 64 << 20);
    let source = BranchFrameFormatSource::new_gjbr01();
    let branches = BranchStore::new(Arc::clone(&store), source.clone());
    let id = BranchId::parse("legacy/adopt-me")?;
    let alice = owner("alice");
    let bob = owner("bob");

    // Pre-activation: creates with and without an owner are refused.
    assert!(matches!(
        branches.create_branch(&CreateBranchReq {
            branch_id: id.clone(),
            parent_branch: None,
            scope: BranchScope::Bucket("b".into()),
            as_of: None,
            owner: Some(alice.clone()),
        }),
        Err(Error::FeatureNotActive)
    ));
    let ownerless = CreateBranchReq {
        branch_id: id.clone(),
        parent_branch: None,
        scope: BranchScope::Bucket("b".into()),
        as_of: None,
        owner: None,
    };
    assert!(matches!(
        branches.create_branch(&ownerless),
        Err(Error::FeatureNotActive)
    ));
    let created = seed_legacy_branch(&store, &ownerless)?;
    assert_eq!(created.owner, None);
    assert_gjbr01_frame(&raw_ref_bytes(&store, &id)?, &id);
    assert!(matches!(
        branches.seed_fixture_owner(&id, &alice),
        Err(Error::FeatureNotActive)
    ));

    // Latch GJBR02: adopt sets owner once, same owner is no-op, different owner conflicts.
    source.latch_gjbr02();
    assert_eq!(branches.branch_frame_format()?, BranchFrameFormat::Gjbr02);

    assert!(matches!(
        branches.seed_fixture_owner(&id, &alice),
        Err(Error::FeatureNotActive)
    ));
    assert_gjbr01_frame(&raw_ref_bytes(&store, &id)?, &id);
    source.observe_features(&[
        contracts::controller::BRANCH_FRAME_V2.into(),
        contracts::controller::BRANCH_QUALIFIED_OWNER_V1.into(),
    ]);
    branches.seed_fixture_owner(&id, &alice)?;
    assert_eq!(branches.get_branch(&id)?.owner.as_ref(), Some(&alice));
    assert_gjbr02_frame(&raw_ref_bytes(&store, &id)?, &id, Some(&alice));

    branches.seed_fixture_owner(&id, &alice)?;
    assert_eq!(branches.get_branch(&id)?.owner.as_ref(), Some(&alice));

    let conflict = branches.seed_fixture_owner(&id, &bob);
    assert!(matches!(conflict, Err(Error::Conflict(_))));
    assert_gjbr02_frame(&raw_ref_bytes(&store, &id)?, &id, Some(&alice));

    assert!(matches!(
        branches.seed_fixture_owner(&BranchId::parse("missing/branch")?, &alice),
        Err(Error::NotFound)
    ));
    Ok(())
}

#[test]
fn gjbr01_mutates_legacy_frames_and_refuses_new_branches() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let pool = Pool::create_image(dir.path().join("gjbr01.img"), 128 << 20, Limits::default())?;
    let store = pool.raw_store();
    let source = BranchFrameFormatSource::new_gjbr01();
    let branches = bucket_branches(&pool, &source);
    assert_eq!(branches.branch_frame_format()?, BranchFrameFormat::Gjbr01);

    // 1. Delete an existing GJBR01 branch.
    let b_life = BranchId::parse("sys/v1-life")?;
    seed_legacy_branch(
        &store,
        &CreateBranchReq {
            branch_id: b_life.clone(),
            parent_branch: None,
            scope: BranchScope::Bucket("b".into()),
            as_of: None,
            owner: None,
        },
    )?;
    assert_gjbr01_frame(&raw_ref_bytes(&store, &b_life)?, &b_life);
    branches.delete_branch(&DeleteBranchReq {
        branch_id: b_life.clone(),
    })?;
    assert!(matches!(branches.get_branch(&b_life), Err(Error::NotFound)));

    // 2. Overlay write + receipt retirement path.
    let b_ov = BranchId::parse("sys/v1-overlay")?;
    seed_legacy_branch(
        &store,
        &CreateBranchReq {
            branch_id: b_ov.clone(),
            parent_branch: None,
            scope: BranchScope::Bucket("b".into()),
            as_of: None,
            owner: None,
        },
    )?;
    let ds = DatasetId(501);
    let r1 = pool
        .blob()
        .prepare(ds, OperationId(1), &mut Cursor::new(vec![0x11; 64]))?;
    let r2 = pool
        .blob()
        .prepare(ds, OperationId(2), &mut Cursor::new(vec![0x22; 64]))?;
    let view = BranchOverlayView::open(Arc::clone(&store), &b_ov, None, source.clone())?;
    let key = contracts::branch_cow::branch_obj_key(ds, "k/1")?;
    view.put_receipt(&key, &r1, b"v1")?;
    assert_gjbr01_frame(&raw_ref_bytes(&store, &b_ov)?, &b_ov);
    view.put_receipt(&key, &r2, b"v2")?;
    assert_gjbr01_frame(&raw_ref_bytes(&store, &b_ov)?, &b_ov);

    // 3. The fenced path shares the admission rule, and can still delete legacy members.
    let b_stk = BranchId::parse("stk/v1-member")?;
    let anchor = branches.anchor_snapshot_cut("stack-v1", AsOfPoint::Latest, None, 1)?;
    let mut member = CreateBranchReq {
        branch_id: b_stk.clone(),
        parent_branch: None,
        scope: BranchScope::Bucket("b".into()),
        as_of: Some(AsOfPoint::Generation(anchor.base_generation)),
        owner: None,
    };
    for candidate in [Some(owner("alice")), None] {
        member.owner = candidate;
        assert!(matches!(
            branches.fenced_create_branch_for_dataset(&member, "stack-v1", 1, None),
            Err(Error::FeatureNotActive)
        ));
    }
    let seeded = BranchStore::new(store.clone(), BranchFrameFormatSource::new_gjbr02())
        .fenced_create_branch(&member, "stack-v1", 1)?;
    store.put_kv(
        &branch::keys::branch_meta_key(&b_stk),
        &branch::codec::encode_branch_ref(&seeded, BranchFrameFormat::Gjbr01)?,
    )?;
    branches.fence_snapshot_anchor("stack-v1", 2, crate::branch::AnchorPhase::Deleting)?;
    branches.fenced_delete_branch(
        &DeleteBranchReq {
            branch_id: b_stk.clone(),
        },
        "stack-v1",
        2,
        crate::branch::AnchorPhase::Deleting,
    )?;

    // 4. Merge path (both source and target metadata stay GJBR01).
    let b_tgt = BranchId::parse("sys/v1-tgt")?;
    let b_src = BranchId::parse("sys/v1-src")?;
    seed_legacy_branch(
        &store,
        &CreateBranchReq {
            branch_id: b_tgt.clone(),
            parent_branch: None,
            scope: BranchScope::Bucket("b".into()),
            as_of: None,
            owner: None,
        },
    )?;
    seed_legacy_branch(
        &store,
        &CreateBranchReq {
            branch_id: b_src.clone(),
            parent_branch: Some(b_tgt.clone()),
            scope: BranchScope::Bucket("b".into()),
            as_of: None,
            owner: None,
        },
    )?;
    branches.merge_branch(&MergeBranchReq {
        source_branch: b_src.clone(),
        target_branch: BranchId::main(),
        strategy: MergeStrategy::FailOnConflict,
        merge_id: None,
    })?;
    assert_gjbr01_frame(&raw_ref_bytes(&store, &b_src)?, &b_src);
    assert_gjbr01_frame(&raw_ref_bytes(&store, &b_tgt)?, &b_tgt);

    // 5. Block clones are gated. Existing block branches still open and write.
    let block =
        NativeBlockShard::new_for_test_with_format(Arc::clone(&store), ShardId(1), source.clone());
    let vol = VolumeId([0x41; 16]);
    block.create_volume(vol, OwnerEpoch(1), (SECTOR_BYTES * 8) as u64)?;
    let b_blk = BranchId::parse("sys/v1-block")?;
    assert!(matches!(
        block.clone_volume_cow_branch(vol, b_blk.clone(), None),
        Err(Error::FeatureNotActive)
    ));
    seed_legacy_branch(
        &store,
        &CreateBranchReq {
            branch_id: b_blk.clone(),
            parent_branch: None,
            scope: BranchScope::Volume(model::hex::encode(&vol.0)),
            as_of: None,
            owner: None,
        },
    )?;
    assert_gjbr01_frame(&raw_ref_bytes(&store, &b_blk)?, &b_blk);
    let opened = block.open_volume_cow_branch(vol, b_blk.clone(), None)?;
    opened.write(0, &vec![0x5A; SECTOR_BYTES])?;
    assert_gjbr01_frame(&raw_ref_bytes(&store, &b_blk)?, &b_blk);

    // 6. Projection overlay write + receipt retirement.
    let b_proj = BranchId::parse("sys/v1-proj")?;
    let proj = pool.projection_store(source.clone());
    let pid = ProjectionId::parse("v1-proj")?;
    let request = make_projection_req(pid.as_str(), &b_proj)?;
    assert!(matches!(
        proj.create_projection(&request),
        Err(Error::FeatureNotActive)
    ));
    assert!(matches!(branches.get_branch(&b_proj), Err(Error::NotFound)));
    assert!(matches!(proj.get_projection(&pid), Err(Error::NotFound)));

    seed_legacy_branch(
        &store,
        &CreateBranchReq {
            branch_id: b_proj.clone(),
            parent_branch: None,
            scope: BranchScope::Namespace(format!("projection:{pid}")),
            as_of: None,
            owner: None,
        },
    )?;
    proj.create_projection(&request)?;
    assert_gjbr01_frame(&raw_ref_bytes(&store, &b_proj)?, &b_proj);
    let file = proj.create_overlay_file(&pid, ROOT_INODE, "f.bin", 0o644, "alice", &[])?;
    proj.write_overlay(
        &pid,
        file.inode,
        0,
        &[0xAA; 64],
        ProjectionActor::new("alice", &[]),
    )?;
    assert_gjbr01_frame(&raw_ref_bytes(&store, &b_proj)?, &b_proj);
    // Second full overwrite triggers superseded receipt retirement.
    proj.write_overlay(
        &pid,
        file.inode,
        0,
        &[0xBB; 64],
        ProjectionActor::new("alice", &[]),
    )?;
    assert_gjbr01_frame(&raw_ref_bytes(&store, &b_proj)?, &b_proj);
    Ok(())
}

#[test]
fn gjbr02_writes_v2_frames_and_preserves_adopted_owner_across_all_paths() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let pool = Pool::create_image(dir.path().join("gjbr02.img"), 128 << 20, Limits::default())?;
    let store = pool.raw_store();
    let source = BranchFrameFormatSource::new_gjbr01();
    let branches = bucket_branches(&pool, &source);
    let alice = owner("alice");
    let bob = owner("bob");

    // Pre-seed legacy GJBR01 branches for overlay, merge, block, and projection so we verify
    // owner adoption + preservation across every write path once GJBR02 is latched.
    let b_ov = BranchId::parse("legacy/v2-overlay")?;
    let b_tgt = BranchId::parse("legacy/v2-tgt")?;
    let b_src = BranchId::parse("legacy/v2-src")?;
    for (id, parent) in [(&b_ov, None), (&b_tgt, None), (&b_src, Some(b_tgt.clone()))] {
        seed_legacy_branch(
            &store,
            &CreateBranchReq {
                branch_id: id.clone(),
                parent_branch: parent,
                scope: BranchScope::Bucket("b".into()),
                as_of: None,
                owner: None,
            },
        )?;
        assert_gjbr01_frame(&raw_ref_bytes(&store, id)?, id);
    }

    // Latch GJBR02 via the single shared source handle.
    source.observe_features(&[
        contracts::controller::BRANCH_FRAME_V2.into(),
        contracts::controller::BRANCH_QUALIFIED_OWNER_V1.into(),
    ]);
    branches.seed_fixture_owner(&b_ov, &alice)?;
    branches.seed_fixture_owner(&b_tgt, &bob)?;
    branches.seed_fixture_owner(&b_src, &alice)?;

    // 1. Overlay write + receipt retirement preserves adopted owner as GJBR02.
    let ds = DatasetId(502);
    let r1 = pool
        .blob()
        .prepare(ds, OperationId(11), &mut Cursor::new(vec![0x33; 64]))?;
    let r2 = pool
        .blob()
        .prepare(ds, OperationId(12), &mut Cursor::new(vec![0x44; 64]))?;
    let view = BranchOverlayView::open(Arc::clone(&store), &b_ov, None, source.clone())?;
    let key = contracts::branch_cow::branch_obj_key(ds, "k/ov")?;
    view.put_receipt(&key, &r1, b"v1")?;
    assert_gjbr02_frame(&raw_ref_bytes(&store, &b_ov)?, &b_ov, Some(&alice));
    view.put_receipt(&key, &r2, b"v2")?;
    assert_gjbr02_frame(&raw_ref_bytes(&store, &b_ov)?, &b_ov, Some(&alice));

    // 2. Create / delete writes GJBR02 with owner.
    let b_life = BranchId::parse("user/v2-life")?;
    let created = branches.create_branch(&CreateBranchReq {
        branch_id: b_life.clone(),
        parent_branch: None,
        scope: BranchScope::Bucket("b".into()),
        as_of: None,
        owner: Some(alice.clone()),
    })?;
    assert_eq!(created.owner.as_ref(), Some(&alice));
    assert_gjbr02_frame(&raw_ref_bytes(&store, &b_life)?, &b_life, Some(&alice));
    branches.delete_branch(&DeleteBranchReq {
        branch_id: b_life.clone(),
    })?;
    assert!(matches!(branches.get_branch(&b_life), Err(Error::NotFound)));

    // 3. Fenced stack create / delete writes GJBR02 with owner.
    let b_stk = BranchId::parse("stk/v2-member")?;
    branches.anchor_snapshot_cut("stack-v2", AsOfPoint::Latest, None, 1)?;
    let stk_created = branches.fenced_create_branch_for_dataset(
        &CreateBranchReq {
            branch_id: b_stk.clone(),
            parent_branch: None,
            scope: BranchScope::Bucket("b".into()),
            as_of: None,
            owner: Some(alice.clone()),
        },
        "stack-v2",
        1,
        Some(ds),
    )?;
    assert_eq!(stk_created.owner.as_ref(), Some(&alice));
    assert_gjbr02_frame(&raw_ref_bytes(&store, &b_stk)?, &b_stk, Some(&alice));
    branches
        .open_view(&b_stk, None)?
        .put(b"protected", b"replacement")?;
    let key = branch::keys::branch_meta_key(&b_stk);
    let original = raw_ref_bytes(&store, &b_stk)?;
    let mut replacement = branch::codec::decode_ref(&original)?;
    replacement.created_at_ms += 1;
    store.put_kv(
        &key,
        &branch::codec::encode_branch_ref(&replacement, BranchFrameFormat::Gjbr02)?,
    )?;
    branches.fence_snapshot_anchor("stack-v2", 2, crate::branch::AnchorPhase::Deleting)?;
    let pins = crate::branch::active_pin_count(&store.snapshot()?)?;
    let req = DeleteBranchReq {
        branch_id: b_stk.clone(),
    };
    assert!(matches!(
        branches.fenced_delete_branch(&req, "stack-v2", 2, crate::branch::AnchorPhase::Deleting),
        Err(Error::Conflict(_))
    ));
    assert_eq!(branches.get_branch(&b_stk)?, replacement);
    assert_eq!(
        branches.open_view(&b_stk, None)?.get(b"protected")?,
        Some(b"replacement".to_vec())
    );
    assert_eq!(crate::branch::active_pin_count(&store.snapshot()?)?, pins);
    store.put_kv(&key, &original)?;
    // The reverse pin entry binds the dataset as well as the branch incarnation.
    let owner = branch::keys::member_key(&stk_created);
    let binding = store.get(&owner)?.unwrap();
    assert_eq!(
        branch::keys::branch_pin_datasets(&binding)?,
        ds.0.to_be_bytes()
    );
    let mut swapped = binding.to_vec();
    *swapped.last_mut().unwrap() ^= 1;
    store.put_kv(&owner, &swapped)?;
    assert!(matches!(
        branches.fenced_delete_branch(&req, "stack-v2", 2, crate::branch::AnchorPhase::Deleting),
        Err(Error::Conflict(_))
    ));
    assert_eq!(crate::branch::active_pin_count(&store.snapshot()?)?, pins);
    store.put_kv(&owner, &binding)?;
    branches.fenced_delete_branch(
        &DeleteBranchReq {
            branch_id: b_stk.clone(),
        },
        "stack-v2",
        2,
        crate::branch::AnchorPhase::Deleting,
    )?;

    assert!(store.get(&owner)?.is_none());
    assert_eq!(
        crate::branch::active_pin_count(&store.snapshot()?)?,
        pins - 1
    );
    // 4. Merge preserves BOTH source (Merged) and target adopted owners as GJBR02.
    branches.merge_branch(&MergeBranchReq {
        source_branch: b_src.clone(),
        target_branch: BranchId::main(),
        strategy: MergeStrategy::FailOnConflict,
        merge_id: None,
    })?;
    let src_raw = raw_ref_bytes(&store, &b_src)?;
    assert_gjbr02_frame(&src_raw, &b_src, Some(&alice));
    assert_eq!(
        branch::codec::decode_ref(&src_raw)?.status,
        BranchStatus::Merged
    );
    assert_gjbr02_frame(&raw_ref_bytes(&store, &b_tgt)?, &b_tgt, Some(&bob));

    // 5. Block API clone + open + overlay write writes GJBR02 (and stays ownerless).
    let block =
        NativeBlockShard::new_for_test_with_format(Arc::clone(&store), ShardId(2), source.clone());
    let vol = VolumeId([0x42; 16]);
    block.create_volume(vol, OwnerEpoch(1), (SECTOR_BYTES * 8) as u64)?;
    let b_blk = BranchId::parse("sys/v2-block")?;
    let cloned = block.clone_volume_cow_branch(vol, b_blk.clone(), None)?;
    drop(cloned);
    assert_gjbr02_frame(&raw_ref_bytes(&store, &b_blk)?, &b_blk, None);
    let before = raw_ref_bytes(&store, &b_blk)?;
    assert!(matches!(
        branches.seed_fixture_owner(&b_blk, &alice),
        Err(Error::Conflict(_))
    ));
    assert_eq!(raw_ref_bytes(&store, &b_blk)?, before);
    let opened = block.open_volume_cow_branch(vol, b_blk.clone(), None)?;
    opened.write(0, &vec![0x7C; SECTOR_BYTES])?;
    assert_gjbr02_frame(&raw_ref_bytes(&store, &b_blk)?, &b_blk, None);

    // 6. Projection overlay write + receipt retirement keeps the projection ownerless.
    let b_proj = BranchId::parse("user/v2-proj")?;
    let proj = pool.projection_store(source.clone());
    let pid = ProjectionId::parse("v2-proj")?;
    proj.create_projection(&make_projection_req(pid.as_str(), &b_proj)?)?;
    assert_gjbr02_frame(&raw_ref_bytes(&store, &b_proj)?, &b_proj, None);
    let before = raw_ref_bytes(&store, &b_proj)?;
    assert!(matches!(
        branches.seed_fixture_owner(&b_proj, &alice),
        Err(Error::Conflict(_))
    ));
    assert_eq!(raw_ref_bytes(&store, &b_proj)?, before);
    let file = proj.create_overlay_file(&pid, ROOT_INODE, "f.bin", 0o644, "alice", &[])?;
    proj.write_overlay(
        &pid,
        file.inode,
        0,
        &[0xCC; 64],
        ProjectionActor::new("alice", &[]),
    )?;
    assert_gjbr02_frame(&raw_ref_bytes(&store, &b_proj)?, &b_proj, None);
    // Full overwrite retires the first receipt and updates branch metadata again.
    proj.write_overlay(
        &pid,
        file.inode,
        0,
        &[0xDD; 64],
        ProjectionActor::new("alice", &[]),
    )?;
    assert_gjbr02_frame(&raw_ref_bytes(&store, &b_proj)?, &b_proj, None);
    Ok(())
}

#[test]
fn v2_rewrites_retain_legacy_frames_until_qualified_activation() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let pool = Pool::create_image(dir.path().join("pending.img"), 64 << 20, Limits::default())?;
    let store = pool.raw_store();
    let source = BranchFrameFormatSource::new_gjbr01();
    let branches = bucket_branches(&pool, &source);
    let target = BranchId::parse("pending-target")?;
    let child = BranchId::parse("pending-child")?;
    let plain = BranchId::parse("pending-delete")?;
    let member = BranchId::parse("pending-member")?;
    for id in [&target, &child, &plain, &member] {
        seed_legacy_branch(
            &store,
            &CreateBranchReq {
                branch_id: id.clone(),
                parent_branch: (id == &child).then(|| target.clone()),
                scope: BranchScope::Bucket("b".into()),
                as_of: None,
                owner: None,
            },
        )?;
    }
    let meta = branches.get_branch(&member)?;
    store.put_kv(
        &branch::keys::member_key(&meta),
        &branch::keys::member_identity("pending", &meta, &[])?,
    )?;
    source.latch_gjbr02();
    branches.open_view(&target, None)?.put(b"key", b"v")?;
    assert_gjbr01_frame(&raw_ref_bytes(&store, &child)?, &child);
    branches.merge_branch(&MergeBranchReq {
        source_branch: child.clone(),
        target_branch: BranchId::main(),
        strategy: MergeStrategy::FailOnConflict,
        merge_id: None,
    })?;
    assert_eq!(branches.get_branch(&child)?.status, BranchStatus::Merged);
    assert_eq!(branches.get_branch(&target)?.overlay_key_count, 1);

    let phase = crate::branch::AnchorPhase::Deleting;
    branches.anchor_snapshot_cut("pending", AsOfPoint::Latest, None, 1)?;
    branches.fence_snapshot_anchor("pending", 2, phase)?;
    let bridge = Arc::new(contracts::test_support::LocalDurability::default());
    bridge
        .after
        .arm(|| Err(Error::backend_message("interrupt after durable fence")));
    let interrupted = BranchStore::with_bridge(store.clone(), bridge, source.clone());
    let delete = |id: &BranchId| DeleteBranchReq {
        branch_id: id.clone(),
    };
    assert!(interrupted.delete_branch(&delete(&plain)).is_err());
    assert!(
        interrupted
            .fenced_delete_branch(&delete(&member), "pending", 2, phase)
            .is_err()
    );
    for id in [&plain, &member] {
        assert_eq!(branches.get_branch(id)?.status, BranchStatus::Deleted);
    }
    let alice = owner("alice");
    assert!(matches!(
        branches.seed_fixture_owner(&target, &alice),
        Err(Error::FeatureNotActive)
    ));
    source.observe_features(&[
        contracts::controller::BRANCH_FRAME_V2.into(),
        contracts::controller::BRANCH_QUALIFIED_OWNER_V1.into(),
    ]);
    for id in [&child, &plain, &member] {
        let before = raw_ref_bytes(&store, id)?;
        assert_gjbr01_frame(&before, id);
        assert!(matches!(
            branches.seed_fixture_owner(id, &alice),
            Err(Error::Conflict(_))
        ));
        assert_eq!(raw_ref_bytes(&store, id)?, before);
    }
    assert_gjbr01_frame(&raw_ref_bytes(&store, &target)?, &target);
    branches.seed_fixture_owner(&target, &alice)?;
    assert_gjbr02_frame(&raw_ref_bytes(&store, &target)?, &target, Some(&alice));
    branches.open_view(&target, None)?.put(b"key", b"new")?;
    assert_gjbr02_frame(&raw_ref_bytes(&store, &target)?, &target, Some(&alice));
    branches.delete_branch(&delete(&plain))?;
    branches.fenced_delete_branch(&delete(&member), "pending", 2, phase)?;
    for id in [&plain, &member] {
        assert!(matches!(raw_ref_bytes(&store, id), Err(Error::NotFound)));
    }
    Ok(())
}
