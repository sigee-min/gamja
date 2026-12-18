#![allow(clippy::disallowed_methods)]
use crate::replication_support::*;
use crate::support::create_image;
use contracts::files::{FileKind, FileSetAttributes};
use contracts::{
    block::{Access, Attachment, BlockAdmin, BlockOwner, SECTOR_BYTES, VolumeId},
    replication::{AuthorityTerm, QuorumReplica, ReadFenceReply, ReadFenceRequest},
    routing::{OwnerEpoch, ShardId},
};
use filesystem::BLOCK_BYTES;
use model::{DatasetId, Error, ObjectCondition, ObjectReference, Result};
use replication::*;
use std::{
    sync::Arc,
    thread,
    time::{Duration, Instant},
};
use volume::Limits;

#[test]
fn tier1_quorum_3node_deterministic_apply_1_of_3_down_backfill_and_reopen_parity() -> Result<()> {
    const FILES_DS: DatasetId = DatasetId(10);
    const S3_DS: DatasetId = DatasetId(11);
    let dir = tempfile::tempdir()?;
    let group = grp_id(1);
    let shard = ShardId(1);
    let access = Access {
        volume: VolumeId([7; 16]),
        shard,
        owner_epoch: OwnerEpoch(1),
        attachment: Attachment {
            generation: 1,
            writer: [8; 16],
        },
    };

    let cluster_slab = make_cluster_slab(&dir.path().join("cluster.slab"))?;
    let mut inodes = Vec::new();
    for tag in ["p", "f1", "f2"] {
        let img = create_image(
            dir.path(),
            &format!("{tag}.img"),
            128 << 20,
            Limits::default(),
        )?;
        let rt = open_shared_runtime_with_fabric(&img, Arc::clone(&cluster_slab))?;
        let w = DispatchWorkers::start(&rt, 1);
        let blk = rt.block_owner(shard);
        blk.create(
            access.volume,
            access.owner_epoch,
            (16 * SECTOR_BYTES) as u64,
        )?;
        blk.grant(access.volume, access.owner_epoch, access.attachment)?;
        let fs = rt.filesystem(FILES_DS, true)?;
        inodes.push(fs.create_node(
            fs.root(),
            "shared.bin",
            FileKind::File,
            &FileSetAttributes::default(),
            None,
        )?);
        drop((blk, fs));
        w.shutdown()?;
    }
    assert_eq!((inodes[0], inodes[1]), (inodes[1], inodes[2]));
    let file_inode = inodes[0];

    let p = ReplicaNode::open_with_slab(
        dir.path(),
        "p",
        group,
        1,
        false,
        Some(Arc::clone(&cluster_slab)),
    )?;
    let f1 = ReplicaNode::open_with_slab(
        dir.path(),
        "f1",
        group,
        2,
        false,
        Some(Arc::clone(&cluster_slab)),
    )?;
    let f2 = ReplicaNode::open_with_slab(
        dir.path(),
        "f2",
        group,
        3,
        false,
        Some(Arc::clone(&cluster_slab)),
    )?;
    let coord = start_quorum(group, 1, 1, &p, &[&f1, &f2])?;
    let workers_p = DispatchWorkers::start(&p.rt, 2);

    f2.peer.set_offline(true);
    let block_data = vec![0xB1; 2 * SECTOR_BYTES];
    p.rt.block_owner(shard).write(access, 0, &block_data)?;
    let s3_data = b"replicated-s3-object-payload-v1";
    let obj_p =
        p.rt.user_objects()
            .put_object_bytes(S3_DS, "alpha", s3_data, ObjectCondition::Missing, b"meta")?
            .into_info();
    let file_data = vec![0xF2; BLOCK_BYTES];
    assert_eq!(
        p.rt.filesystem(FILES_DS, false)?
            .write(file_inode, 0, &file_data)?,
        BLOCK_BYTES
    );

    p.rt.read_fence()?;
    assert_eq!(f2.rt.last_order(), 0);
    let obj_f1 = f1.rt.head_object(S3_DS, "alpha")?;
    let (ObjectReference::Blob(rp), ObjectReference::Blob(rf)) =
        (&obj_p.reference, &obj_f1.reference)
    else {
        panic!("expected blob ref");
    };
    assert_eq!(rp.operation_id, rf.operation_id);
    assert_eq!(obj_p, obj_f1);

    f2.peer.set_delay_ms(400);
    f2.peer.set_offline(false);
    let slow_start = Instant::now();
    let obj_p2 =
        p.rt.user_objects()
            .put_object_bytes(
                S3_DS,
                "beta",
                b"after-recovery",
                ObjectCondition::Missing,
                &[],
            )?
            .into_info();
    assert!(slow_start.elapsed() < Duration::from_millis(350));
    f2.peer.set_delay_ms(0);

    // Backfill can make beta durable before the primary commits it. Send the
    // committed order through the fence before waiting for visibility on f2.
    p.rt.read_fence()?;
    let deadline = Instant::now() + Duration::from_secs(3);
    while (f2.rt.last_order() < p.rt.last_order()
        || f2.rt.visible_sequences() != p.rt.visible_sequences())
        && Instant::now() < deadline
    {
        thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(f2.rt.last_order(), p.rt.last_order());
    assert_eq!(f2.rt.visible_sequences(), p.rt.visible_sequences());
    assert_eq!(f2.rt.head_object(S3_DS, "alpha")?, obj_p);
    assert_eq!(f2.rt.head_object(S3_DS, "beta")?, obj_p2);

    let batch = p.rt.checkpoint_batch_limit();
    for rt in [&p.rt, &f1.rt, &f2.rt] {
        while rt.checkpoint(batch)? != 0 {}
    }
    let imgs = [p.img.clone(), f1.img.clone(), f2.img.clone()];
    workers_p.shutdown()?;
    coord.shutdown();
    drop((coord, p, f1, f2));

    for img in &imgs {
        let rt = open_shared_runtime_with_fabric(img, Arc::clone(&cluster_slab))?;
        let mut blk_out = vec![0u8; block_data.len()];
        rt.block_owner(shard).read(access, 0, &mut blk_out)?;
        assert_eq!(blk_out, block_data);
        let mut fs_out = vec![0u8; file_data.len()];
        assert_eq!(
            rt.filesystem(FILES_DS, false)?
                .read(file_inode, 0, &mut fs_out)?,
            file_data.len()
        );
        assert_eq!(fs_out, file_data);
        assert_eq!(rt.head_object(S3_DS, "alpha")?, obj_p);
        let mut s3_out = Vec::new();
        rt.copy_object(S3_DS, "alpha", &mut s3_out)?;
        assert_eq!(s3_out, s3_data);
    }
    Ok(())
}

#[test]
fn tier1_2_of_3_down_fences_outcome_unknown_without_advancing_visible() -> Result<()> {
    const S3_DS: DatasetId = DatasetId(20);
    let dir = tempfile::tempdir()?;
    let group = grp_id(2);
    let cluster_slab = make_cluster_slab(&dir.path().join("cluster.slab"))?;
    let p = ReplicaNode::open_with_slab(
        dir.path(),
        "p",
        group,
        1,
        true,
        Some(Arc::clone(&cluster_slab)),
    )?;
    let f1 = ReplicaNode::open_with_slab(
        dir.path(),
        "f1",
        group,
        2,
        true,
        Some(Arc::clone(&cluster_slab)),
    )?;
    let f2 = ReplicaNode::open_with_slab(
        dir.path(),
        "f2",
        group,
        3,
        true,
        Some(Arc::clone(&cluster_slab)),
    )?;
    let coord = start_quorum(group, 1, 1, &p, &[&f1, &f2])?;
    let workers = DispatchWorkers::start(&p.rt, 1);

    let objs = p.rt.user_objects();
    objs.put_object_bytes(S3_DS, "ok", b"committed", ObjectCondition::Missing, &[])?;
    let visible_after_first = p.rt.visible_sequences();
    assert_eq!(visible_after_first, [1, 0]);

    f1.peer.set_offline(true);
    f2.peer.set_offline(true);
    assert!(matches!(p.rt.read_fence(), Err(Error::Conflict(_))));
    assert!(matches!(
        objs.put_object_bytes(S3_DS, "uncommitted", b"lost", ObjectCondition::Missing, &[]),
        Err(Error::OutcomeUnknown(_))
    ));
    assert_eq!(p.rt.visible_sequences(), visible_after_first);
    assert!(p.rt.require_healthy().is_err());

    drop(objs);
    workers.shutdown()?;
    coord.shutdown();
    Ok(())
}

#[test]
fn tier1_stale_term_rejection_and_durable_step_down_for_read_fence_and_writes() -> Result<()> {
    const S3_DS: DatasetId = DatasetId(21);
    let dir = tempfile::tempdir()?;
    let group = grp_id(3);
    let cluster_slab = make_cluster_slab(&dir.path().join("cluster.slab"))?;
    let p = ReplicaNode::open_with_slab(
        dir.path(),
        "p",
        group,
        1,
        true,
        Some(Arc::clone(&cluster_slab)),
    )?;
    let f1 = ReplicaNode::open_with_slab(
        dir.path(),
        "f1",
        group,
        2,
        true,
        Some(Arc::clone(&cluster_slab)),
    )?;
    let f2 = ReplicaNode::open_with_slab(
        dir.path(),
        "f2",
        group,
        3,
        true,
        Some(Arc::clone(&cluster_slab)),
    )?;
    let coord = start_quorum(group, 1, 2, &p, &[&f1, &f2])?;
    let workers = DispatchWorkers::start(&p.rt, 1);

    f2.peer.set_offline(true);
    f1.peer.set_force_stale_term(5);
    assert!(matches!(p.rt.read_fence(), Err(Error::Conflict(_))));
    assert!(coord.is_stepped_down());
    assert_eq!(coord.current_term(), AuthorityTerm(5));
    assert_eq!(p.state.load_meta()?.unwrap().current_term, AuthorityTerm(5));

    let objs = p.rt.user_objects();
    let visible_before = p.rt.visible_sequences();
    assert!(matches!(
        objs.put_object_bytes(S3_DS, "dep", b"nope", ObjectCondition::Missing, &[]),
        Err(Error::Conflict(_))
    ));
    assert_eq!(p.rt.visible_sequences(), visible_before);
    assert_eq!(p.rt.last_order(), 0);
    assert!(matches!(
        QuorumCoordinator::new(
            QuorumConfig::new(group, rep_id(1), AuthorityTerm(4)),
            vec![],
            p.state.clone(),
            p.applier.replicated_log().clone(),
        ),
        Err(Error::Conflict(_))
    ));
    drop(objs);
    workers.shutdown()?;
    coord.shutdown();

    let dir2 = tempfile::tempdir()?;
    let p2 = ReplicaNode::open(dir2.path(), "p2", group, 1, true)?;
    let f2b = ReplicaNode::open(dir2.path(), "f2b", group, 2, true)?;
    f2b.peer.set_force_stale_term(9);
    let coord2 = start_quorum(group, 1, 3, &p2, &[&f2b])?;
    let workers2 = DispatchWorkers::start(&p2.rt, 1);
    let objs2 = p2.rt.user_objects();
    assert!(matches!(
        objs2.put_object_bytes(S3_DS, "k", b"v", ObjectCondition::Missing, &[]),
        Err(Error::OutcomeUnknown(_))
    ));
    assert_eq!(p2.rt.visible_sequences(), [0, 0]);
    assert!(coord2.is_stepped_down());
    assert_eq!(
        p2.state.load_meta()?.unwrap().current_term,
        AuthorityTerm(9)
    );
    drop(objs2);
    workers2.shutdown()?;
    coord2.shutdown();
    Ok(())
}

#[test]
fn tier1_planned_step_down_and_promote_to_term_handoff() -> Result<()> {
    const S3_DS: DatasetId = DatasetId(23);
    let dir = tempfile::tempdir()?;
    let group = grp_id(6);
    let cluster_slab = make_cluster_slab(&dir.path().join("cluster.slab"))?;
    let p = ReplicaNode::open_with_slab(
        dir.path(),
        "p",
        group,
        1,
        true,
        Some(Arc::clone(&cluster_slab)),
    )?;
    let f1 = ReplicaNode::open_with_slab(
        dir.path(),
        "f1",
        group,
        2,
        true,
        Some(Arc::clone(&cluster_slab)),
    )?;
    let f2 = ReplicaNode::open_with_slab(
        dir.path(),
        "f2",
        group,
        3,
        true,
        Some(Arc::clone(&cluster_slab)),
    )?;
    let coord = start_quorum(group, 1, 1, &p, &[&f1, &f2])?;
    let workers_p = DispatchWorkers::start(&p.rt, 1);

    let objs_p = p.rt.user_objects();
    for i in 1..=3u32 {
        objs_p.put_object_bytes(
            S3_DS,
            &format!("k-{i}"),
            format!("v-{i}").as_bytes(),
            ObjectCondition::Missing,
            &[],
        )?;
    }
    assert!(matches!(
        coord.planned_step_down(AuthorityTerm(9), Duration::from_secs(2)),
        Err(Error::Conflict(_))
    ));
    assert!(!coord.is_stepped_down());

    f2.peer.set_offline(true);
    objs_p.put_object_bytes(S3_DS, "k-4", b"v-4", ObjectCondition::Missing, &[])?;
    let (fenced_term, final_order) =
        coord.planned_step_down(AuthorityTerm(1), Duration::from_secs(5))?;
    assert_eq!((fenced_term, final_order), (AuthorityTerm(1), 4));
    assert!(coord.is_stepped_down());
    assert_eq!(p.state.load_meta()?.unwrap().committed_order, 4);
    assert_eq!(
        coord.planned_step_down(AuthorityTerm(1), Duration::from_secs(5))?,
        (AuthorityTerm(1), 4)
    );
    assert!(matches!(
        objs_p.put_object_bytes(S3_DS, "k-after", b"no", ObjectCondition::Missing, &[]),
        Err(Error::Conflict(_))
    ));
    assert_eq!(p.rt.last_order(), 4);

    assert!(matches!(
        f2.applier.promote_to_term(AuthorityTerm(2), final_order),
        Err(Error::Conflict(_))
    ));
    assert_eq!(
        f2.state.load_meta()?.unwrap().current_term,
        AuthorityTerm(1)
    );
    assert!(matches!(
        f1.applier.promote_to_term(AuthorityTerm(1), final_order),
        Err(Error::Conflict(_))
    ));
    let promoted_order = f1.applier.promote_to_term(AuthorityTerm(2), final_order)?;
    assert_eq!(promoted_order, 4);
    let meta_f1 = f1.state.load_meta()?.unwrap();
    assert_eq!(
        (
            meta_f1.current_term,
            meta_f1.voted_for,
            f1.applier.committed_order()
        ),
        (AuthorityTerm(2), Some(rep_id(2)), 4)
    );
    assert_eq!(
        f1.applier.read_fence(ReadFenceRequest {
            group,
            term: AuthorityTerm(1),
            leader: rep_id(1),
            read_order: 4
        })?,
        ReadFenceReply::StaleTerm {
            current_term: AuthorityTerm(2)
        }
    );

    f2.peer.set_offline(false);
    let coord_f1 = start_quorum(group, 2, 2, &f1, &[&p, &f2])?;
    let workers_f1 = DispatchWorkers::start(&f1.rt, 1);
    let objs_f1 = f1.rt.user_objects();
    objs_f1.put_object_bytes(S3_DS, "k-5", b"v-5", ObjectCondition::Missing, &[])?;
    assert_eq!(f1.rt.last_order(), 5);
    assert_eq!(
        coord_f1.planned_step_down(AuthorityTerm(2), Duration::from_secs(5))?,
        (AuthorityTerm(2), 5)
    );

    for (name, rt) in [("p", &p.rt), ("f1", &f1.rt), ("f2", &f2.rt)] {
        for i in 1..=5u32 {
            let mut out = Vec::new();
            rt.copy_object(S3_DS, &format!("k-{i}"), &mut out)?;
            assert_eq!(out, format!("v-{i}").as_bytes(), "replica {name} key k-{i}");
        }
    }
    drop((objs_p, objs_f1));
    workers_p.shutdown()?;
    workers_f1.shutdown()?;
    coord.shutdown();
    coord_f1.shutdown();
    Ok(())
}
