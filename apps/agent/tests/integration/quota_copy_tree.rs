//! End-to-end integration tests for recursive `CopyTree` quota admission and replacement accounting.

use super::{base_cfg, test_pki};
use contracts::{
    containers::{Create, Directory, Kind as ContainerKind},
    files::{
        EntryCondition, FileKind, FileSetAttributes, FilesError, FilesNamespaceReadPort,
        FilesNamespaceWritePort, FilesTreePort, FilesWriteIoPort, TreeEditKind, TreeEditRequest,
        TreeEntrySpec,
    },
    ops::{QuotaRule, TenantQuota},
};
use gamja_agent::AgentNode;
use model::{DatasetId, Result};
use pool::{Pool, QuotaScope};
use std::sync::atomic::AtomicBool;
use volume::Limits;

fn quota(tenant_id: &str, soft_bytes: u64, hard_bytes: u64) -> TenantQuota {
    TenantQuota {
        tenant_id: tenant_id.into(),
        limits: QuotaRule {
            soft_bytes,
            hard_bytes,
            max_iops: 0,
            max_bandwidth_bps: 0,
            warn_at_pct: 80,
        },
    }
}

#[test]
fn file_quota_enforces_recursive_copy_tree_and_replacement() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("quota-copy-tree.img");
    drop(Pool::create_image(&img, 32 << 20, Limits::default())?);

    let mut cfg = base_cfg(&img, false);
    cfg.datasets.shares_enabled = true;
    let node = AgentNode::start(cfg)?;

    let pki = test_pki();
    let share = pki.catalog(node.rpc_addr())?.create(Create {
        kind: ContainerKind::Share,
        name: "trees".into(),
        read_only: false,
        uid: None,
        gid: None,
        mode: None,
        creation_token: None,
    })?;
    let ds = DatasetId(share.dataset);
    let scope = QuotaScope::volume("trees");
    node.quota_runtime()
        .sync_from_quotas(&[quota("share:trees", 800, 1_000)])?;

    let files = pki.files(node.rpc_addr(), Some(ds))?;
    let root = files.export_info().unwrap().root;
    let d_attr = FileSetAttributes {
        mode: Some(0o755),
        ..Default::default()
    };
    let f_attr = FileSetAttributes {
        mode: Some(0o644),
        ..Default::default()
    };

    // Build nested source tree: src/a.bin (300B) + src/sub/b.bin (250B) = 550B.
    let src = files
        .create(root, "src", FileKind::Directory, &d_attr, None)
        .unwrap();
    let sub = files
        .create(src, "sub", FileKind::Directory, &d_attr, None)
        .unwrap();
    let fa = files
        .create(src, "a.bin", FileKind::File, &f_attr, None)
        .unwrap();
    let fb = files
        .create(sub, "b.bin", FileKind::File, &f_attr, None)
        .unwrap();
    assert_eq!(files.write(fa, 0, &[0x11u8; 300]).unwrap(), 300);
    assert_eq!(files.write(fb, 0, &[0x22u8; 250]).unwrap(), 250);
    assert_eq!(node.quota_enforcer().usage(&scope)?.logical_bytes, 550);

    let copy_req =
        |src_name: &str, dst_name: &str, cond: EntryCondition, epoch: u64| TreeEditRequest {
            kind: TreeEditKind::CopyTree,
            source: TreeEntrySpec {
                parent: root,
                name: src_name.into(),
                condition: EntryCondition::Any,
            },
            target: TreeEntrySpec {
                parent: root,
                name: dst_name.into(),
                condition: cond,
            },
            epoch,
            recursive: true,
        };
    let cancel = AtomicBool::new(false);

    // 1. Over hard quota (550 + 550 = 1100 > 1000): rejected before copying, nothing created.
    let ep = files.tree_epoch().unwrap();
    assert_eq!(
        files.tree_edit(
            &copy_req("src", "dst", EntryCondition::Missing, ep),
            &cancel
        ),
        Err(FilesError::NoSpace)
    );
    assert_eq!(files.lookup(root, "dst"), Err(FilesError::NotFound));
    assert_eq!(node.quota_enforcer().usage(&scope)?.logical_bytes, 550);

    // 2. Exactly at hard limit (550 + 550 = 1100 == 1100): succeeds with exact +550 delta.
    node.quota_runtime()
        .sync_from_quotas(&[quota("share:trees", 800, 1_100)])?;
    let ep = files.tree_epoch().unwrap();
    files
        .tree_edit(
            &copy_req("src", "dst", EntryCondition::Missing, ep),
            &cancel,
        )
        .unwrap();
    assert_eq!(node.quota_enforcer().usage(&scope)?.logical_bytes, 1_100);
    let dst = files.lookup(root, "dst").unwrap();
    let dst_sub = files.lookup(dst, "sub").unwrap();
    assert_eq!(
        files
            .getattr(files.lookup(dst_sub, "b.bin").unwrap())
            .unwrap()
            .size,
        250
    );

    // 3. Replacement credits removed target descendants and charges copied descendants accurately.
    node.quota_runtime()
        .sync_from_quotas(&[quota("share:trees", 1_000, 1_300)])?;
    let small = files
        .create(root, "small", FileKind::Directory, &d_attr, None)
        .unwrap();
    let fs_file = files
        .create(small, "s.bin", FileKind::File, &f_attr, None)
        .unwrap();
    assert_eq!(files.write(fs_file, 0, &[0x33u8; 200]).unwrap(), 200);
    assert_eq!(node.quota_enforcer().usage(&scope)?.logical_bytes, 1_300);

    // Replace dst (550B) with small (200B): net delta = -350 -> usage 950.
    let ep = files.tree_epoch().unwrap();
    files
        .tree_edit(&copy_req("small", "dst", EntryCondition::Any, ep), &cancel)
        .unwrap();
    assert_eq!(node.quota_enforcer().usage(&scope)?.logical_bytes, 950);

    // Lower hard_bytes to 1299: replacing dst (200B) with src (550B) needs +350 -> 1300 > 1299.
    node.quota_runtime()
        .sync_from_quotas(&[quota("share:trees", 1_000, 1_299)])?;
    let ep = files.tree_epoch().unwrap();
    assert_eq!(
        files.tree_edit(&copy_req("src", "dst", EntryCondition::Any, ep), &cancel),
        Err(FilesError::NoSpace)
    );
    assert_eq!(node.quota_enforcer().usage(&scope)?.logical_bytes, 950);
    assert!(
        files
            .lookup(files.lookup(root, "dst").unwrap(), "s.bin")
            .is_ok()
    );

    // Raise hard_bytes back to 1300 (exact limit): replacing dst (200B) with src (550B) succeeds.
    node.quota_runtime()
        .sync_from_quotas(&[quota("share:trees", 1_000, 1_300)])?;
    let ep = files.tree_epoch().unwrap();
    files
        .tree_edit(&copy_req("src", "dst", EntryCondition::Any, ep), &cancel)
        .unwrap();
    assert_eq!(node.quota_enforcer().usage(&scope)?.logical_bytes, 1_300);

    node.shutdown()
}
