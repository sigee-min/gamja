use super::*;
use crate::{Pool, block::NativeBlockShard};
use contracts::{
    BlobPort,
    block::{SECTOR_BYTES, VolumeId},
    branch::{
        AsOfPoint, BranchId, BranchOwner, BranchScope, BranchStatus, CreateBranchReq,
        DeleteBranchReq, MergeBranchReq, MergeStrategy,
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

fn bucket_branches(pool: &Pool) -> BranchStore {
    let objects = pool.user_objects();
    let registry = MergeApplierRegistry::new()
        .with_applier(Arc::new(S3MergeApplier::new(objects.clone())))
        .with_s3_objects(objects);
    BranchStore::new(pool.raw_store()).with_merge_registry(Arc::new(registry))
}

fn raw_ref_bytes(store: &Store, id: &BranchId) -> Result<Vec<u8>> {
    let snap = store.snapshot()?;
    let raw = snap
        .get(&branch::keys::branch_meta_key(id))?
        .ok_or(Error::NotFound)?;
    Ok(raw.to_vec())
}

fn assert_gjbr02_frame(raw: &[u8], expected_id: &BranchId, expected_owner: Option<&BranchOwner>) {
    assert_eq!(
        &raw[..6],
        model::binary::Magic::BranchRef.as_bytes(),
        "expected GJBR02 magic for {expected_id}"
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
fn gjbr02_writes_v2_frames_and_preserves_qualified_owner_across_all_paths() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let pool = Pool::create_image(dir.path().join("gjbr02.img"), 128 << 20, Limits::default())?;
    let store = pool.raw_store();
    let branches = bucket_branches(&pool);
    let alice = owner("alice");
    let bob = owner("bob");

    let b_ov = BranchId::parse("owned/overlay")?;
    let b_tgt = BranchId::parse("owned/tgt")?;
    let b_src = BranchId::parse("owned/src")?;
    for (id, parent) in [(&b_ov, None), (&b_tgt, None), (&b_src, Some(b_tgt.clone()))] {
        branches.create_branch(&CreateBranchReq {
            branch_id: id.clone(),
            parent_branch: parent,
            scope: BranchScope::Bucket("b".into()),
            as_of: None,
            owner: Some(if id == &b_tgt {
                bob.clone()
            } else {
                alice.clone()
            }),
        })?;
    }

    // 1. Overlay write + receipt retirement preserves owner as GJBR02.
    let ds = DatasetId(502);
    let r1 = pool
        .blob()
        .prepare(ds, OperationId(11), &mut Cursor::new(vec![0x33; 64]))?;
    let r2 = pool
        .blob()
        .prepare(ds, OperationId(12), &mut Cursor::new(vec![0x44; 64]))?;
    let view = BranchOverlayView::open(Arc::clone(&store), &b_ov, None)?;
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
    store.put_kv(&key, &branch::codec::encode_branch_ref(&replacement)?)?;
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
        branch::keys::branch_pin_scopes(&binding)?,
        contracts::branch_cow::pins::encode_scopes(false, &[ds])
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
    // 4. Merge preserves BOTH source (Merged) and target owners as GJBR02.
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
    let block = NativeBlockShard::new_for_test(Arc::clone(&store), ShardId(2));
    let vol = VolumeId([0x42; 16]);
    block.create_volume(vol, OwnerEpoch(1), (SECTOR_BYTES * 8) as u64)?;
    let b_blk = BranchId::parse("sys/v2-block")?;
    let cloned = block.clone_volume_cow_branch(vol, b_blk.clone(), None)?;
    drop(cloned);
    assert_gjbr02_frame(&raw_ref_bytes(&store, &b_blk)?, &b_blk, None);
    let opened = block.open_volume_cow_branch(vol, b_blk.clone(), None)?;
    opened.write(0, &vec![0x7C; SECTOR_BYTES])?;
    assert_gjbr02_frame(&raw_ref_bytes(&store, &b_blk)?, &b_blk, None);

    // 6. Projection overlay write + receipt retirement keeps the projection ownerless.
    let b_proj = BranchId::parse("user/v2-proj")?;
    let proj = pool.projection_store();
    let pid = ProjectionId::parse("v2-proj")?;
    proj.create_projection(&make_projection_req(pid.as_str(), &b_proj)?)?;
    assert_gjbr02_frame(&raw_ref_bytes(&store, &b_proj)?, &b_proj, None);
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
    let corrupt_key = branch::keys::branch_meta_key(&b_proj);
    store.transaction(|tx| tx.put(&corrupt_key, b"NOPE01"))?;
    assert!(matches!(
        branches.get_branch(&b_proj),
        Err(Error::Corruption(_))
    ));
    assert!(matches!(
        branches.delete_branch(&DeleteBranchReq {
            branch_id: b_proj.clone()
        }),
        Err(Error::Corruption(_))
    ));
    assert_eq!(
        store.get(&corrupt_key)?.as_deref(),
        Some(b"NOPE01".as_slice())
    );
    Ok(())
}
