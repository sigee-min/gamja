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
        let blk = rt.block_owner(
            shard,
            contracts::branch::BranchFrameFormatSource::new_gjbr02(),
        );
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
    p.rt.block_owner(
        shard,
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    )
    .write(access, 0, &block_data)?;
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

    let deadline = Instant::now() + Duration::from_secs(3);
    while (f2.rt.last_order() < p.rt.last_order()
        || f2.rt.visible_sequences() != p.rt.visible_sequences())
        && Instant::now() < deadline
    {
        thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(f2.rt.last_order(), p.rt.last_order());
    assert_eq!(f2.rt.visible_sequences(), p.rt.visible_sequences());
    p.rt.read_fence()?;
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
        rt.block_owner(
            shard,
            contracts::branch::BranchFrameFormatSource::new_gjbr02(),
        )
        .read(access, 0, &mut blk_out)?;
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
fn tier1_fetch_log_catchup_after_restart_and_bounded_pruning_fail_closed() -> Result<()> {
    const S3_DS: DatasetId = DatasetId(22);
    let dir = tempfile::tempdir()?;
    let group = grp_id(4);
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
    let f2_init = ReplicaNode::open_with_slab(
        dir.path(),
        "f2",
        group,
        3,
        true,
        Some(Arc::clone(&cluster_slab)),
    )?;
    f2_init.peer.set_offline(true);

    let coord = start_quorum(group, 1, 1, &p, &[&f1, &f2_init])?;
    let workers = DispatchWorkers::start(&p.rt, 1);
    let objs = p.rt.user_objects();
    for i in 0..10u32 {
        objs.put_object_bytes(
            S3_DS,
            &format!("obj-{i:02}"),
            format!("payload-{i:02}").as_bytes(),
            ObjectCondition::Missing,
            &[],
        )?
        .into_info();
    }
    let batch = p.rt.checkpoint_batch_limit();
    while p.rt.checkpoint(batch)? != 0 {}

    f2_init.peer.detach();
    drop(f2_init);
    let f2 = ReplicaNode::open_with_slab(
        dir.path(),
        "f2",
        group,
        3,
        false,
        Some(Arc::clone(&cluster_slab)),
    )?;
    let report = f2.applier.catch_up_from(p.applier.as_ref())?;
    assert_eq!(
        (
            report.applied_entries,
            report.durable_order,
            f2.rt.last_order()
        ),
        (10, 10, 10)
    );
    for i in 0..10u32 {
        let mut out = Vec::new();
        f2.rt.copy_object(S3_DS, &format!("obj-{i:02}"), &mut out)?;
        assert_eq!(out, format!("payload-{i:02}").as_bytes());
    }

    let small_log = CatchupLog::open(
        dir.path().join("small-clog"),
        p.rt.pool()
            .raw_store_with_cap(volume::RawStoreTestCapability::acquire()),
        64 * 1024,
    )?;
    for order in 1..=8u64 {
        small_log.append(&dummy_batch(
            group,
            1,
            order,
            u64::from(order > 1),
            bytes::Bytes::from(vec![order as u8; 20 * 1024]),
        ))?;
    }
    assert!(small_log.earliest_retained_order() > 1);
    assert!(matches!(
        small_log.fetch(0, 16, 1 << 20),
        Err(Error::Conflict(_))
    ));
    drop(objs);
    workers.shutdown()?;
    coord.shutdown();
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

#[test]
fn tier1_multishard_k4_uniform_replication_fencing_restart_and_failover() -> Result<()> {
    use contracts::{
        block::{Access, Attachment, BlockAdmin, BlockOwner, SECTOR_BYTES, VolumeId},
        branch::{AsOfPoint, BranchId},
        replication::ReplicaGroupId,
        routing::{OwnerEpoch, ShardId},
        storage::{KvBatchOp, KvDurabilityPort, encode_tkv1_ops},
    };
    use pool::{DiskSpec, MicroStoreConfig, MicroStoreRouter};

    fn pref_key(prefix: &[u8], suffix: &str) -> Vec<u8> {
        let mut out = prefix.to_vec();
        out.extend_from_slice(suffix.as_bytes());
        out
    }

    struct MultiShardReplica {
        router: Arc<MicroStoreRouter>,
        state: Arc<ReplState>,
        applier: Arc<ReplicaApplier>,
        peer: Arc<FaultyQuorumPeer>,
    }

    fn open_k4_node(
        dir: &std::path::Path,
        tag: &str,
        group: ReplicaGroupId,
        idx: u8,
        fabric: Arc<replication::slab::SlabFabric>,
    ) -> Result<MultiShardReplica> {
        let disks: Vec<DiskSpec> = (0..4u32)
            .map(|s| DiskSpec {
                disk_id: format!("{tag}-disk-{s}"),
                control_path: dir.join(format!("{tag}-shard-{s}.img")),
                devices: Vec::new(),
                media_class: placement::MediaClass::Nvme,
                shards_override: Some(1),
            })
            .collect();
        let router = Arc::new(MicroStoreRouter::open_with_fabric(
            MicroStoreConfig::default(),
            disks,
            32 << 20,
            Some(fabric),
            contracts::branch::BranchFrameFormatSource::new_gjbr02(),
        )?);
        assert_eq!(router.shards().len(), 4);
        router.project_secondary_tails()?;
        router.install_shard_replication_router();
        let primary_shard = router.primary_shard();
        let rt0 = primary_shard.owner.runtime().clone();
        let state = Arc::new(primary_shard.repl_state());
        let archive = Arc::new(
            primary_shard
                .open_catchup_log(dir.join(format!("clog-{tag}")), DEFAULT_MAX_CATCHUP_BYTES)?,
        );
        let applier = Arc::new(ReplicaApplier::new(
            group,
            rep_id(idx),
            rt0,
            state.clone(),
            archive,
        )?);
        let peer = FaultyQuorumPeer::new(applier.clone());
        Ok(MultiShardReplica {
            router,
            state,
            applier,
            peer,
        })
    }

    fn start_all_workers(router: &MicroStoreRouter) -> Vec<DispatchWorkers> {
        router
            .shards()
            .iter()
            .map(|s| DispatchWorkers::start(s.owner.runtime(), 1))
            .collect()
    }

    fn start_k4_quorum(
        group: ReplicaGroupId,
        primary_idx: u8,
        term: u64,
        primary: &MultiShardReplica,
        followers: &[&MultiShardReplica],
    ) -> Result<Arc<QuorumCoordinator>> {
        let peers = followers
            .iter()
            .map(|f| QuorumPeer {
                replica: f.peer.replica,
                node: format!("node-{}", f.peer.replica.0[15]),
                client: f.peer.clone(),
            })
            .collect();
        let cfg = QuorumConfig::new(group, rep_id(primary_idx), AuthorityTerm(term));
        let coord = QuorumCoordinator::new(
            cfg,
            peers,
            primary.state.clone(),
            primary.applier.replicated_log().clone(),
        )?;
        primary.applier.attach_coordinator(&coord);
        primary.router.attach_quorum_all(&coord)?;
        for f in followers {
            f.router.set_all_follower_mode();
        }
        Ok(coord)
    }

    let dir = tempfile::tempdir()?;
    let group = grp_id(14);
    let cluster_slab = make_cluster_slab(&dir.path().join("cluster-k4-slab"))?;

    const COW_CUT_MS: u64 = 1_000;

    let kv_namespaces: [&[u8]; 7] = [
        b"\x82tbl/k4/",
        b"\x82br/k4/",
        b"\x82rag/k4/",
        b"\x82rdb/k4/",
        b"\x82sqs/k4/",
        b"\x82proj/k4/",
        b"\x82cat/k4/",
    ];

    // Phase 1: Provision Block volumes on all 4 shards of both replicas (control-plane setup),
    // then boot K=4 Primary + Follower, replicate Objects + Block + all 7 TKV1 namespaces
    // across EVERY shard (0..4), and verify uniform Follower fencing on all 4 shards.
    let final_order_phase1 = {
        let p = open_k4_node(dir.path(), "p", group, 1, Arc::clone(&cluster_slab))?;
        let f = open_k4_node(dir.path(), "f", group, 2, Arc::clone(&cluster_slab))?;
        for node in [&p, &f] {
            let setup_workers = start_all_workers(&node.router);
            for s in 0..4u32 {
                let shard = node.router.shard_by_id(s).expect("shard");
                let blk_shard = ShardId(10 + s);
                let vol = VolumeId([s as u8 + 1; 16]);
                let epoch = OwnerEpoch(1);
                let att = Attachment {
                    generation: 1,
                    writer: [0x55; 16],
                };
                let blk = shard.block_owner(blk_shard);
                BlockAdmin::create(&blk, vol, epoch, (2 * SECTOR_BYTES) as u64)?;
                BlockAdmin::grant(&blk, vol, epoch, att)?;
            }
            for w in setup_workers {
                w.shutdown()?;
            }
        }
        drop((p, f));

        let p = open_k4_node(dir.path(), "p", group, 1, Arc::clone(&cluster_slab))?;
        let f = open_k4_node(dir.path(), "f", group, 2, Arc::clone(&cluster_slab))?;
        let coord = start_k4_quorum(group, 1, 1, &p, &[&f])?;
        let workers = start_all_workers(&p.router);

        for s in 0..4u32 {
            let p_shard = p.router.shard_by_id(s).expect("primary shard");
            let f_shard = f.router.shard_by_id(s).expect("follower shard");

            // Follower must fence local Object and TKV1 writes on EVERY shard (0..3).
            let f_objs = f_shard.owner.user_objects();
            assert!(
                matches!(
                    f_objs.put_object_bytes(
                        DatasetId(100 + u64::from(s)),
                        "fenced-obj",
                        b"denied",
                        ObjectCondition::Missing,
                        &[],
                    ),
                    Err(Error::Conflict(_))
                ),
                "follower shard {s} must fence direct Object writes"
            );
            let denied_key = pref_key(b"\x82tbl/fenced/", &s.to_string());
            let denied_tkv1 = encode_tkv1_ops([KvBatchOp::Put(&denied_key, b"denied")], 64)?;
            assert!(
                matches!(
                    f_shard
                        .owner
                        .runtime()
                        .commit_kv_ops(u64::from(s), &denied_tkv1),
                    Err(Error::Conflict(_))
                ),
                "follower shard {s} must fence direct TKV1 writes"
            );

            // Primary writes Object + Block + TKV1 across all 7 engine namespaces on shard `s`.
            let ds = DatasetId(100 + u64::from(s));
            let obj_payload = format!("k4-obj-shard-{s}").into_bytes();
            p_shard.owner.user_objects().put_object_bytes(
                ds,
                "item",
                &obj_payload,
                ObjectCondition::Missing,
                b"meta",
            )?;

            // Materialize the base on both replicas before recording the replicated cut.
            p_shard.owner.runtime().read_fence()?;
            p_shard.owner.runtime().settle_all_pending_objects()?;
            f_shard.owner.runtime().settle_all_pending_objects()?;
            p_shard.branch_store().record_timestamp(COW_CUT_MS)?;
            let overwritten_payload = format!("k4-cow-shard-{s}");
            p_shard.owner.user_objects().put_object_bytes(
                ds,
                "item",
                overwritten_payload.as_bytes(),
                ObjectCondition::Any,
                b"meta-cow",
            )?;

            let blk_shard = ShardId(10 + s);
            let vol = VolumeId([s as u8 + 1; 16]);
            let epoch = OwnerEpoch(1);
            let att = Attachment {
                generation: 1,
                writer: [0x55; 16],
            };
            let blk_access = Access {
                volume: vol,
                shard: blk_shard,
                owner_epoch: epoch,
                attachment: att,
            };
            let blk = p_shard.block_owner(blk_shard);
            let sector = vec![0xA0 + s as u8; SECTOR_BYTES];
            BlockOwner::write_and_flush(&blk, blk_access, 0, &sector)?;

            let mut kv_keys = Vec::with_capacity(kv_namespaces.len());
            let mut kv_vals = Vec::with_capacity(kv_namespaces.len());
            for (ns_idx, prefix) in kv_namespaces.iter().enumerate() {
                kv_keys.push(pref_key(prefix, &format!("s{s}-{ns_idx}")));
                kv_vals.push(format!("val-s{s}-ns{ns_idx}").into_bytes());
            }
            let ops = kv_keys
                .iter()
                .zip(kv_vals.iter())
                .map(|(k, v)| KvBatchOp::Put(k, v));
            let encoded = encode_tkv1_ops(ops, 512)?;
            assert!(
                p_shard
                    .owner
                    .runtime()
                    .commit_kv_ops(u64::from(s), &encoded)?
            );
            // Advance leader_commit on Follower via linearizable read_fence on shard `s`.
            p_shard.owner.runtime().read_fence()?;

            // Verify Follower immediately has projected Object, Block, and all 7 TKV1 keys on shard `s`.
            let mut got_obj = Vec::new();
            f_shard
                .owner
                .runtime()
                .copy_object(ds, "item", &mut got_obj)?;
            assert_eq!(
                got_obj,
                overwritten_payload.as_bytes(),
                "follower shard {s} object mismatch"
            );

            let mut got_blk = vec![0u8; SECTOR_BYTES];
            let f_blk = f_shard.block_owner(blk_shard);
            BlockOwner::read(&f_blk, blk_access, 0, &mut got_blk)?;
            assert_eq!(got_blk, sector, "follower shard {s} block mismatch");

            for (k, v) in kv_keys.iter().zip(kv_vals.iter()) {
                let actual = f_shard
                    .snapshot()?
                    .get(k)?
                    .expect("follower shard missing replicated TKV1 key");
                assert_eq!(actual.as_slice(), v.as_slice());
            }
        }

        let (_, final_order) = coord.planned_step_down(AuthorityTerm(1), Duration::from_secs(5))?;
        assert_eq!(final_order, 20);
        for w in workers {
            w.shutdown()?;
        }
        coord.shutdown();
        final_order
    };

    // Verify ZERO legacy sidecar files exist (100% 4-region BlockContainer format).
    for entry in std::fs::read_dir(dir.path())? {
        let name = entry?.file_name().to_string_lossy().into_owned();
        assert!(
            !name.ends_with(".overlay.wal")
                && !name.ends_with(".slab")
                && !name.ends_with(".store-approval"),
            "unexpected legacy sidecar {name}"
        );
    }

    // Phase 2 & 3: Restart BOTH 4-shard nodes, verify full persistence across all 4 shards,
    // promote Follower -> Primary (Term 2) and demote old Primary -> Follower, then verify
    // bidirectional replication and fencing across all 4 shards!
    {
        let old_p = open_k4_node(dir.path(), "p", group, 1, Arc::clone(&cluster_slab))?;
        let new_p = open_k4_node(dir.path(), "f", group, 2, Arc::clone(&cluster_slab))?;

        for (label, node) in [("restarted-p", &old_p), ("restarted-f", &new_p)] {
            for s in 0..4u32 {
                let shard = node.router.shard_by_id(s).expect("restarted shard");
                let ds = DatasetId(100 + u64::from(s));
                let mut got_obj = Vec::new();
                shard
                    .owner
                    .runtime()
                    .copy_object(ds, "item", &mut got_obj)?;
                assert_eq!(
                    got_obj,
                    format!("k4-cow-shard-{s}").as_bytes(),
                    "{label} shard {s} object lost across restart"
                );
                for (ns_idx, prefix) in kv_namespaces.iter().enumerate() {
                    let mut k = prefix.to_vec();
                    k.extend_from_slice(format!("s{s}-{ns_idx}").as_bytes());
                    let actual = shard
                        .snapshot()?
                        .get(&k)?
                        .unwrap_or_else(|| panic!("{label} shard {s} missing key ns={ns_idx}"));
                    assert_eq!(actual.as_slice(), format!("val-s{s}-ns{ns_idx}").as_bytes());
                }
            }
        }

        // Failover: Promote Follower (replica 2) to Term 2 Primary; fence old Primary (replica 1).
        let promoted_order = new_p
            .applier
            .promote_to_term(AuthorityTerm(2), final_order_phase1)?;
        assert_eq!(promoted_order, final_order_phase1);
        let coord2 = start_k4_quorum(group, 2, 2, &new_p, &[&old_p])?;
        let workers2 = start_all_workers(&new_p.router);

        for s in 0..4u32 {
            let new_shard = new_p.router.shard_by_id(s).expect("new primary shard");
            let old_shard = old_p.router.shard_by_id(s).expect("old primary shard");

            let runtime = new_shard.owner.runtime();
            runtime.settle_all_pending_objects()?;
            let ds = DatasetId(100 + u64::from(s));
            let mut body = Vec::new();
            runtime.copy_object(ds, "item", &mut body)?;
            assert_eq!(body, format!("k4-cow-shard-{s}").as_bytes());

            let historical = new_shard
                .branch_store()
                .open_view(&BranchId::main(), Some(AsOfPoint::TimestampMs(COW_CUT_MS)))?;
            let key = contracts::branch_cow::branch_obj_key(ds, "item")?;
            let bytes = historical
                .get(&key)?
                .expect("COW pre-image survived promotion");
            let (receipt, _) =
                pool::branch::keys::decode_receipt_payload(&bytes)?.expect("COW blob receipt");
            body.clear();
            contracts::BlobPort::read_range(
                runtime.pool().blob().as_ref(),
                &receipt,
                0,
                receipt.logical_bytes,
                &mut body,
            )?;
            assert_eq!(body, format!("k4-obj-shard-{s}").as_bytes());

            // Old Primary is now fenced across ALL 4 shards.
            let stale_key = pref_key(b"\x82rdb/stale/", &s.to_string());
            let stale_tkv1 = encode_tkv1_ops([KvBatchOp::Put(&stale_key, b"stale")], 64)?;
            assert!(
                matches!(
                    old_shard
                        .owner
                        .runtime()
                        .commit_kv_ops(u64::from(s), &stale_tkv1),
                    Err(Error::Conflict(_))
                ),
                "old primary shard {s} must be fenced after failover"
            );

            // New Primary writes to ALL 4 shards and replicates back to old Primary!
            let post_key = pref_key(b"\x82cat/failover/s", &s.to_string());
            let post_val = format!("term2-shard-{s}").into_bytes();
            let encoded = encode_tkv1_ops([KvBatchOp::Put(&post_key, &post_val)], 64)?;
            assert!(
                new_shard
                    .owner
                    .runtime()
                    .commit_kv_ops(u64::from(s), &encoded)?
            );
            new_shard.owner.runtime().read_fence()?;

            let replicated = old_shard
                .snapshot()?
                .get(&post_key)?
                .expect("old primary must receive term-2 writes on every shard");
            assert_eq!(replicated.as_slice(), post_val.as_slice());
        }

        for w in workers2 {
            w.shutdown()?;
        }
        coord2.shutdown();
    }

    Ok(())
}

/// Phase 1 (G1 / #604) regression proof: live block COW snapshot creation, branch overlay writes,
/// snapshot restore, and branch deletion replicate deterministically across a K=3 replica group
/// (1 Primary + 2 Followers) with shard_count=4 via owner-scoped Raft `KvDurabilityPort`,
/// while Followers fail closed on snapshot create/restore and deletion leaves zero residual keys.
#[test]
fn replicated_block_snapshot_create_overlay_restore_and_delete_across_k3_replicas() -> Result<()> {
    use contracts::{
        block::{Access, Attachment, BlockAdmin, BlockOwner, SECTOR_BYTES, VolumeId},
        branch::BranchId,
        routing::{OwnerEpoch, ShardId},
        slab::SlabPort,
    };

    let dir = tempfile::tempdir()?;
    let group = grp_id(77);
    let cluster_slab = make_cluster_slab(dir.path())?;
    let slab_port: Arc<dyn SlabPort> = Arc::clone(&cluster_slab) as Arc<dyn SlabPort>;

    let p = crate::k4_harness::K4PoolReplica::open(
        dir.path(),
        "p",
        group,
        1,
        Arc::clone(&cluster_slab),
    )?;
    let f1 = crate::k4_harness::K4PoolReplica::open(
        dir.path(),
        "f1",
        group,
        2,
        Arc::clone(&cluster_slab),
    )?;
    let f2 = crate::k4_harness::K4PoolReplica::open(
        dir.path(),
        "f2",
        group,
        3,
        Arc::clone(&cluster_slab),
    )?;
    let target_shard = 2u32;
    let p_shard = p.router.shard_by_id(target_shard).expect("primary shard");
    let f1_shard = f1
        .router
        .shard_by_id(target_shard)
        .expect("follower1 shard");
    let f2_shard = f2
        .router
        .shard_by_id(target_shard)
        .expect("follower2 shard");

    let block_shard = ShardId(11);
    let vol = VolumeId([0x42; 16]);
    let epoch = OwnerEpoch(1);
    let att = Attachment {
        generation: 1,
        writer: [0x24; 16],
    };
    let access = Access {
        volume: vol,
        shard: block_shard,
        owner_epoch: epoch,
        attachment: att,
    };

    // Provision the volume on followers before attaching quorum (mirrors controller CreateVolume).
    for shard in [&f1_shard, &f2_shard] {
        pool::block::NativeBlockShard::new(
            shard.engine_composition_store().0,
            block_shard,
            Arc::clone(&slab_port),
            contracts::branch::BranchFrameFormatSource::new_gjbr02(),
        )
        .create(vol, epoch, (8 * SECTOR_BYTES) as u64)?;
    }

    let coord = crate::k4_harness::attach_k4_quorum(group, 1, 1, &p, &[&f1, &f2])?;
    let workers = p.start_workers();

    // 1. Create, attach, write sectors 0 & 1 on Primary, flush, and detach.
    let p_blk = p_shard.block_owner(block_shard);
    p_blk.create(vol, epoch, (8 * SECTOR_BYTES) as u64)?;
    p_blk.grant(vol, epoch, att)?;
    let s0_orig = vec![0xA1u8; SECTOR_BYTES];
    let s1_orig = vec![0xB2u8; SECTOR_BYTES];
    BlockOwner::write(&p_blk, access, 0, &s0_orig)?;
    BlockOwner::write(&p_blk, access, SECTOR_BYTES as u64, &s1_orig)?;
    BlockOwner::flush(&p_blk, access)?;
    p_blk.revoke(vol, epoch, att)?;
    while p_shard.runtime().checkpoint(16)? != 0 {}
    p_shard.runtime().read_fence()?;

    // 2. Create COW block snapshot through MicroStoreShard (Raft-replicated BranchStore).
    let snap_id = BranchId::parse("snap-k3-1")?;
    let cloned = p_shard
        .clone_volume_cow_branch(
            block_shard,
            vol,
            snap_id.clone(),
            None,
            Arc::clone(&slab_port),
        )
        .expect("primary clone_volume_cow_branch");
    p_shard.runtime().read_fence()?;

    // Verify quorum Followers received the replicated snapshot branch metadata.
    let mut synced_followers = 0usize;
    for f_shard in [&f1_shard, &f2_shard] {
        if let Ok(f_ref) = f_shard.branch_store().get_branch(&snap_id) {
            assert_eq!(f_ref.base_generation, cloned.base_generation());
            synced_followers += 1;
        }
    }
    assert!(
        synced_followers >= 1,
        "at least quorum follower must hold replicated snapshot branch"
    );

    // Followers MUST fail closed on snapshot creation and restore (writer fencing).
    assert!(matches!(
        f1_shard.clone_volume_cow_branch(
            block_shard,
            vol,
            BranchId::parse("follower-forbidden")?,
            None,
            Arc::clone(&slab_port),
        ),
        Err(Error::Conflict(_))
    ));
    assert!(matches!(
        f1_shard.restore_volume_cow_branch(Some(block_shard), vol, &snap_id),
        Err(Error::Conflict(_))
    ));

    // 3. Write sector 2 into snapshot overlay and mutate sector 0 on `main`.
    let s2_overlay = vec![0xC3u8; SECTOR_BYTES];
    cloned
        .write((2 * SECTOR_BYTES) as u64, &s2_overlay)
        .expect("branch overlay write");
    let att2 = Attachment {
        generation: 2,
        writer: [0x24; 16],
    };
    let access2 = Access {
        attachment: att2,
        ..access
    };
    p_blk.grant(vol, epoch, att2)?;
    let s0_mutated = vec![0x99u8; SECTOR_BYTES];
    BlockOwner::write(&p_blk, access2, 0, &s0_mutated)?;
    BlockOwner::flush(&p_blk, access2)?;
    p_blk.revoke(vol, epoch, att2)?;
    while p_shard.runtime().checkpoint(16)? != 0 {}
    p_shard.runtime().read_fence()?;

    // 4. Restore detached volume from snapshot on Primary; verify deterministic replication to K=3!
    let resp = p_shard
        .restore_volume_cow_branch(Some(block_shard), vol, &snap_id)
        .expect("primary restore_volume_cow_branch");
    assert_eq!(resp.restored_sectors, 2);
    assert_eq!(resp.deleted_sectors, 0);
    p_shard.runtime().read_fence()?;

    // Verify Primary via BlockOwner::read AND verify quorum Followers hold the exact restored
    // sector bytes in their replicated Stores!
    let att3 = Attachment {
        generation: 3,
        writer: [0x24; 16],
    };
    let access3 = Access {
        attachment: att3,
        ..access
    };
    p_blk.grant(vol, epoch, att3)?;
    while p_shard.runtime().checkpoint(16)? != 0 {}
    p_shard.runtime().read_fence()?;

    let mut p_buf = vec![0u8; 3 * SECTOR_BYTES];
    BlockOwner::read(&p_blk, access3, 0, &mut p_buf).expect("primary block read");
    assert_eq!(&p_buf[..SECTOR_BYTES], s0_orig.as_slice());
    assert_eq!(&p_buf[SECTOR_BYTES..2 * SECTOR_BYTES], s1_orig.as_slice());
    assert_eq!(
        &p_buf[2 * SECTOR_BYTES..3 * SECTOR_BYTES],
        s2_overlay.as_slice()
    );

    let sector_key = |idx: u64| {
        let mut k = contracts::storage::BLOCK_KEY_PREFIX.to_vec();
        k.extend_from_slice(&block_shard.0.to_be_bytes());
        k.extend_from_slice(&vol.0);
        k.extend_from_slice(&idx.to_be_bytes());
        k
    };
    let p_snap = p_shard.snapshot()?;
    let p_s0 = p_snap.get(&sector_key(0))?.expect("primary s0").to_vec();
    let p_s2 = p_snap.get(&sector_key(2))?.expect("primary s2").to_vec();
    drop(p_snap);
    assert_eq!(p_s2.as_slice(), s2_overlay.as_slice());

    let mut verified_followers = 0usize;
    for f_shard in [&f1_shard, &f2_shard] {
        let snap = f_shard.snapshot()?;
        if snap.get(&sector_key(0))?.as_deref() == Some(p_s0.as_slice())
            && snap.get(&sector_key(2))?.as_deref() == Some(p_s2.as_slice())
        {
            verified_followers += 1;
        }
    }
    assert!(
        verified_followers >= 1,
        "at least quorum follower must match Primary restored sectors bit-for-bit"
    );

    // 5. Delete snapshot branch and verify deletion replicates with zero residual overlay/pin keys.
    cloned.delete()?;
    p_shard.runtime().read_fence()?;
    let _ = coord.planned_step_down(AuthorityTerm(1), Duration::from_secs(5))?;
    let p_snap_after = p_shard.snapshot()?;
    assert_eq!(pool::branch::active_pin_count(&p_snap_after)?, 0);
    assert_eq!(pool::branch::overlay_entry_count(&p_snap_after)?, 0);
    let mut clean_followers = 0usize;
    for f_shard in [&f1_shard, &f2_shard] {
        let snap = f_shard.snapshot()?;
        if pool::branch::active_pin_count(&snap)? == 0
            && pool::branch::overlay_entry_count(&snap)? == 0
        {
            clean_followers += 1;
        }
    }
    assert!(
        clean_followers >= 1,
        "at least quorum follower must converge to zero residual pins & overlays after delete"
    );

    for w in workers {
        w.shutdown()?;
    }
    coord.shutdown();
    Ok(())
}
