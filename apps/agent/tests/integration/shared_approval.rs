//! Real-process `SIGKILL` crash recovery and shared-approval linearizability tests.
#![allow(clippy::disallowed_methods)]

use super::{ProcessGuard, base_cfg, test_pki};
use contracts::{
    ObjectService,
    block::{Access, Attachment, BlockAdmin, BlockOwner, SECTOR_BYTES, VolumeId},
    containers::{Create, Directory, Kind as ContainerKind},
    files::{
        FileKind, FileSetAttributes, FilesNamespaceReadPort, FilesNamespaceWritePort,
        FilesReadIoPort, FilesWriteIoPort,
    },
    routing::{OwnerEpoch, ShardId},
    table::{
        AttributeValue, GetItemReq, KeyScalar, PlatformTableClient, PutItemReq, ReturnValues,
        TableKey, platform_specs::s3_buckets_spec,
    },
};
use gamja_agent::config::{BlockConfig, NfsRootConfig};
use model::{DatasetId, ObjectCondition};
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
        let blk = p.offline_block_owner(
            ShardId(1),
            contracts::branch::BranchFrameFormatSource::new_gjbr02(),
        );
        blk.create(VOL_ID, OwnerEpoch(1), (32 * SECTOR_BYTES) as u64)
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
    let tid1 = pt1.ensure_table(&s3_buckets_spec()).unwrap();
    pt1.tables()
        .put_item(&PutItemReq {
            table_id: tid1,
            item: BTreeMap::from([
                ("bucket".into(), AttributeValue::S("approval-test".into())),
                ("record_key".into(), AttributeValue::S("marker".into())),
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
    let tid2 = pt2.ensure_table(&s3_buckets_spec()).unwrap();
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
    p2.terminate_and_wait();
}
