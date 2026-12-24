//! Real-process `SIGKILL` crash recovery and shared-approval linearizability tests.
#![allow(clippy::disallowed_methods)]

use super::{
    ProcessGuard,
    asymmetric_replication::{QuorumTcpCluster, open_shared_rt},
    base_cfg, gid, test_pki,
};
use contracts::{
    ObjectService,
    block::{Access, Attachment, BlockAdmin, BlockOwner, SECTOR_BYTES, VolumeId},
    containers::{Create, Directory, Kind as ContainerKind},
    files::{
        FileKind, FileSetAttributes, FilesNamespaceReadPort, FilesNamespaceWritePort,
        FilesReadIoPort, FilesWriteIoPort,
    },
    replication::AuthorityTerm,
    routing::{OwnerEpoch, ShardId},
    table::{
        AttributeValue, GetItemReq, KeyScalar, PlatformTableClient, PutItemReq, ReturnValues,
        TableKey, platform_specs::s3_multipart_spec,
    },
};
use gamja_agent::config::{BlockConfig, NfsRootConfig};
use model::{DatasetId, Error, ObjectCondition, binary::Magic};
use replication::ApprovalApplyPort;
use std::{
    collections::BTreeMap,
    fs::{self, TryLockError},
    path::Path,
    sync::Arc,
    thread,
    time::{Duration, Instant},
};

const VOL_ID: VolumeId = VolumeId([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]);

/// Wait until the kernel finishes releasing the killed process's exclusive
/// `flock` on the backing image (e.g. Linux `io_uring` `delayed_fput` work).
fn wait_for_device_lock_release(path: &Path) {
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let probe = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .unwrap();
        match probe.try_lock() {
            Ok(()) => {
                drop(probe);
                return;
            }
            Err(TryLockError::WouldBlock) if Instant::now() < deadline => {
                drop(probe);
                thread::sleep(Duration::from_millis(10));
            }
            Err(err) => panic!(
                "device image lock on {} did not release after SIGKILL: {err}",
                path.display()
            ),
        }
    }
}

#[test]
fn sigkill_recovery_across_block_files_objects_and_state_on_one_agent() {
    let dir = tempfile::tempdir().unwrap();
    let img = dir.path().join("shared.img");
    let pki = test_pki();
    let att = Attachment {
        generation: 1,
        writer: pki.csi_writer_id(),
    };
    {
        let p = pool::Pool::create_image(&img, 64 << 20, volume::Limits::default()).unwrap();
        let blk = p.offline_block_owner(ShardId(1));
        blk.create(VOL_ID, OwnerEpoch(1), ((1 << 16) * SECTOR_BYTES) as u64)
            .unwrap();
        blk.grant(VOL_ID, OwnerEpoch(1), att).unwrap();
    }
    let mut cfg = base_cfg(&img, false);
    cfg.identity.node_id = "sigkill-agent-1".into();
    cfg.network.rpc_bind = std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 0));
    cfg.network.max_blocking_workers = 4;
    cfg.datasets.buckets_enabled = true;
    cfg.datasets.shares_enabled = true;
    cfg.nfs_root = Some(NfsRootConfig {
        dataset: 20,
        create: true,
        read_only: false,
        root_mode: Some(0o755),
        root_uid: Some(0),
        root_gid: Some(0),
    });
    cfg.block = Some(BlockConfig {
        shard: 1,
        local_writer: None,
        admin_identity: None,
        cold: None,
        standalone_attachment_recovery: false,
    });
    let cfg_p = dir.path().join("agent.toml");
    fs::write(&cfg_p, toml::to_string_pretty(&cfg).unwrap()).unwrap();

    let acc = Access {
        volume: VOL_ID,
        shard: ShardId(1),
        owner_epoch: OwnerEpoch(1),
        attachment: att,
    };
    let blk_d: Vec<u8> = (0..(8 * SECTOR_BYTES))
        .map(|i| ((i * 29 + 7) % 251) as u8)
        .collect();
    let (obj_d, file_d) = (
        b"ack-before-sigkill-obj",
        b"durable-posix-file-before-sigkill",
    );

    let mut p1 = ProcessGuard::spawn(&cfg_p);
    let addr = p1.wait_ready_ephemeral(pki.ctrl_tls());
    let blk = pki.block(addr).unwrap();
    for round in 0..300 {
        blk.write(acc, 0, &[round as u8; 8 * SECTOR_BYTES]).unwrap();
    }
    blk.write(acc, 0, &blk_d).unwrap();
    blk.flush(acc).unwrap();
    let dyn_b = pki
        .catalog(addr)
        .unwrap()
        .create(Create {
            kind: ContainerKind::Bucket,
            name: "durable-logs".into(),
            read_only: false,
            uid: None,
            gid: None,
            mode: None,
            creation_token: None,
        })
        .unwrap();
    let oinfo = pki
        .objects(addr, 1, "user")
        .unwrap()
        .put_object_bytes(
            DatasetId(dyn_b.dataset),
            "logs/e1.txt",
            obj_d,
            ObjectCondition::Missing,
            b"",
        )
        .unwrap()
        .into_info();
    let pt1 = PlatformTableClient::from_unified(Arc::new(pki.platform_table(addr).unwrap()));
    let tid1 = pt1.ensure_table(&s3_multipart_spec()).unwrap();
    pt1.tables()
        .put_item(&PutItemReq {
            table_id: tid1,
            item: BTreeMap::from([
                ("pk".into(), AttributeValue::S("approval-test".into())),
                ("sk".into(), AttributeValue::S("marker".into())),
                ("val".into(), AttributeValue::B(b"v1".to_vec())),
            ]),
            condition: None,
            return_values: ReturnValues::None,
        })
        .unwrap();
    let fs1 = pki.files(addr, Some(DatasetId(20))).unwrap();
    let ino = fs1
        .create(
            fs1.export_info().unwrap().root,
            "report.dat",
            FileKind::File,
            &FileSetAttributes {
                mode: Some(0o644),
                ..Default::default()
            },
            None,
        )
        .unwrap();
    assert_eq!(fs1.write(ino, 0, file_d).unwrap(), file_d.len());
    fs1.commit(ino, 0, file_d.len() as u32).unwrap();
    p1.kill_and_wait();
    wait_for_device_lock_release(&img);

    let mut p2 = ProcessGuard::spawn(&cfg_p);
    let addr = p2.wait_ready_ephemeral(pki.ctrl_tls());
    let mut got_b = vec![0u8; blk_d.len()];
    pki.block(addr).unwrap().read(acc, 0, &mut got_b).unwrap();
    assert_eq!(got_b, blk_d);
    assert!(
        pki.catalog(addr)
            .unwrap()
            .containers(ContainerKind::Bucket)
            .unwrap()
            .iter()
            .any(|b| b.name == "durable-logs" && b.dataset == dyn_b.dataset)
    );
    let objs2 = pki.objects(addr, 1, "user").unwrap();
    let hd = objs2
        .head_object(DatasetId(dyn_b.dataset), "logs/e1.txt")
        .unwrap();
    let mut got_o = Vec::new();
    objs2.get_range(&hd, 0, hd.size, &mut got_o).unwrap();
    assert!(hd.size == oinfo.size && got_o == obj_d);
    let pt2 = PlatformTableClient::from_unified(Arc::new(pki.platform_table(addr).unwrap()));
    let tid2 = pt2.ensure_table(&s3_multipart_spec()).unwrap();
    let got_item = pt2
        .tables()
        .get_item(&GetItemReq {
            table_id: tid2,
            key: TableKey {
                pk: KeyScalar::String("approval-test".into()),
                sk: Some(KeyScalar::String("marker".into())),
            },
            consistent_read: true,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
        })
        .unwrap()
        .item
        .unwrap();
    assert_eq!(
        got_item.get("val"),
        Some(&AttributeValue::B(b"v1".to_vec()))
    );

    let fs2 = pki.files(addr, Some(DatasetId(20))).unwrap();
    let r2 = fs2.export_info().unwrap().root;
    let i2 = fs2.lookup(r2, "report.dat").unwrap();
    let mut got_f = vec![0u8; file_d.len()];
    assert!(fs2.read(i2, 0, &mut got_f).unwrap() == file_d.len() && got_f == file_d);
    fs2.setattr(
        i2,
        &FileSetAttributes {
            size: Some(12),
            ..Default::default()
        },
    )
    .unwrap();
    let mut tr = vec![0u8; 16];
    let n = fs2.read(i2, 0, &mut tr).unwrap();
    assert_eq!(&tr[..n], &file_d[..12]);
    fs2.remove(r2, "report.dat").unwrap();
    assert!(fs2.lookup(r2, "report.dat").is_err());
    // A full image refuses a write it cannot keep, then serves on and reopens.
    let blk = pki.block(addr).unwrap();
    let full = vec![3; 128 * SECTOR_BYTES];
    let (end, error) = (1..)
        .map(|n| n * full.len() as u64)
        .find_map(|at| blk.write(acc, at, &full).err().map(|e| (at, e)))
        .unwrap();
    assert!(matches!(error, Error::ResourceExhausted(_)));
    p2.kill_and_wait();
    wait_for_device_lock_release(&img);
    let mut p3 = ProcessGuard::spawn(&cfg_p);
    let addr = p3.wait_ready_ephemeral(pki.ctrl_tls());
    let (blk, mut got) = (pki.block(addr).unwrap(), full.clone());
    blk.read(acc, end - got.len() as u64, &mut got).unwrap();
    assert_eq!(got, full);
    p3.terminate_and_wait();
}

/// Replicas reuse their own journals; an older read snapshot holds a payload until it closes.
#[test]
fn replicas_reuse_their_journals_and_an_open_reader_holds_one() {
    let dir = tempfile::tempdir().unwrap();
    let (term, token) = (AuthorityTerm(1), "gamja-journal-reuse-test-token-32");
    let c = QuorumTcpCluster::start(dir.path(), gid(9), term, token, 64 << 20, true).unwrap();
    let acc = Access {
        volume: VOL_ID,
        shard: ShardId(1),
        owner_epoch: OwnerEpoch(1),
        attachment: Attachment {
            generation: 1,
            writer: [7; 16],
        },
    };
    let mut expected = vec![0u8; 4 * 32 * SECTOR_BYTES];
    let size = (expected.len() + SECTOR_BYTES) as u64;
    for rt in [&c.rt_p, &c.rt_f1, &c.rt_f2] {
        let admin = rt.pool().offline_block_owner(ShardId(1));
        admin.create(VOL_ID, OwnerEpoch(1), size).unwrap();
        admin.grant(VOL_ID, OwnerEpoch(1), acc.attachment).unwrap();
    }
    // Each follower's Store writer is mostly taken: its checkpoint has to wait, not refuse.
    for rt in [&c.rt_f1, &c.rt_f2].map(Arc::downgrade) {
        thread::spawn(move || {
            while let Some(store) = rt.upgrade().map(|rt| rt.pool().raw_store()) {
                thread::sleep(Duration::from_millis(1));
                let _writer = store.begin_write();
                thread::sleep(Duration::from_millis(50));
            }
        });
    }
    let blk = c.rt_p.block_owner(ShardId(1));
    let mut held = Some(c.rt_p.pool().raw_store().snapshot().unwrap());
    for (round, piece) in (1..=70).zip((0..4).cycle()) {
        let value = vec![round; 32 * SECTOR_BYTES];
        let offset = piece * value.len();
        match blk.write(acc, offset as u64, &value) {
            Ok(()) => expected[offset..][..value.len()].copy_from_slice(&value),
            Err(Error::ResourceExhausted(_)) if held.take().is_some() => {
                let mut got = vec![0u8; expected.len()];
                blk.read(acc, 0, &mut got).unwrap();
                assert_eq!(got, expected);
            }
            Err(error) => panic!("{error}"),
        }
    }
    assert!(held.is_none(), "payload was reused under an open reader");
    blk.write(acc, expected.len() as u64, &[255; SECTOR_BYTES])
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    while c.rt_f1.last_order().min(c.rt_f2.last_order()) < c.rt_p.last_order() {
        assert!(Instant::now() < deadline, "a follower fell behind");
        thread::sleep(Duration::from_millis(10));
    }
    for rt in [&c.rt_p, &c.rt_f1, &c.rt_f2] {
        while !matches!(rt.checkpoint(rt.checkpoint_batch_limit()), Ok(0)) {}
    }
    drop(blk);
    c.shutdown().unwrap();
    // With older cursors, one damaged referring row keeps that journal read-only and unled.
    for (node, hold) in [("p.img", 4), ("f2.img", 0)] {
        unmark(&dir.path().join(node), hold != 0);
        let rt = open_shared_rt(&dir.path().join(node)).unwrap();
        assert_eq!(rt.pending_status().unwrap().hold as u8, hold, "{node}");
        assert_eq!(rt.require_leadable().is_ok(), hold == 0, "{node}");
        let (blk, weak) = (rt.clone().block_owner(ShardId(1)), Arc::downgrade(&rt));
        thread::spawn(move || {
            while let Some(rt) = weak.upgrade() {
                let _ = rt.dispatch_batch(Duration::from_millis(10));
            }
        });
        assert!(hold == 0 || blk.write(acc, 0, &[0; SECTOR_BYTES]).is_err());
    }
}

/// Cut an image's cursors to their old length and, if asked, damage the sector of 255s.
fn unmark(image: &Path, damage: bool) {
    wait_for_device_lock_release(image);
    let group = volume::device::Group::open(&[image.to_path_buf()]).unwrap();
    let store = pool::Pool::open_store(group, volume::Limits::default()).unwrap();
    let snap = store.snapshot().unwrap();
    let cut = |tx: &mut volume::Transaction<'_>| {
        for (key, value) in snap.scan_prefix_iter(b"", 128).map(Result::unwrap) {
            if value.len() == 40 && value[32..] == 1u64.to_be_bytes() {
                tx.put(&key, &value[..32])?;
            } else if damage && value == [255; SECTOR_BYTES] {
                tx.put(&key, &Magic::PoolBlockApprovalRef.as_4())?;
            }
        }
        Ok(())
    };
    store.transaction(cut).unwrap();
}
