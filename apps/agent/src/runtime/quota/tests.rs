use super::{files_port::subtree_copy_bytes, *};
use contracts::{
    files::{
        FileKind, FileSetAttributes, FilesError, FilesNamespaceReadPort, FilesNamespaceWritePort,
        FilesWriteIoPort,
    },
    test_support::MemFiles,
};
use pool::QuotaScope;
use std::sync::atomic::AtomicBool;

#[test]
fn parse_quota_scope_maps_prefixed_and_plain_identifiers() {
    assert_eq!(
        parse_quota_scope("bucket:analytics"),
        QuotaScope::Bucket("analytics".into())
    );
    assert_eq!(
        parse_quota_scope("volume:docs"),
        QuotaScope::Volume("docs".into())
    );
    assert_eq!(
        parse_quota_scope("share:team"),
        QuotaScope::Volume("team".into())
    );
    assert_eq!(
        parse_quota_scope("tenant:acme"),
        QuotaScope::Tenant("acme".into())
    );
    assert_eq!(
        parse_quota_scope("analytics"),
        QuotaScope::Tenant("analytics".into())
    );
    assert_eq!(parse_quota_scope("*"), QuotaScope::Tenant("*".into()));
}

#[test]
fn signed_delta_handles_growth_shrink_and_equality() {
    assert_eq!(signed_delta(500, 200), 300);
    assert_eq!(signed_delta(200, 500), -300);
    assert_eq!(signed_delta(200, 200), 0);
}

#[test]
fn subtree_copy_bytes_walks_nested_paginated_trees_and_respects_bounds() {
    let mem = MemFiles::new(1);
    let root = mem.export_info().unwrap().root;
    let dir_attr = FileSetAttributes {
        mode: Some(0o755),
        ..Default::default()
    };
    let file_attr = FileSetAttributes {
        mode: Some(0o644),
        ..Default::default()
    };
    let src = mem
        .create(root, "src", FileKind::Directory, &dir_attr, None)
        .unwrap();
    let sub = mem
        .create(src, "nested", FileKind::Directory, &dir_attr, None)
        .unwrap();

    // Create 70 files (> 64-entry page size) across root and nested dir so multi-page walk runs.
    let mut expected = 0u64;
    for i in 0..70u64 {
        let parent = if i % 2 == 0 { src } else { sub };
        let f = mem
            .create(
                parent,
                &format!("f{i}.bin"),
                FileKind::File,
                &file_attr,
                None,
            )
            .unwrap();
        let bytes = vec![0xABu8; (i as usize) + 1];
        mem.write(f, 0, &bytes).unwrap();
        expected += bytes.len() as u64;
    }

    // Add a symlink (counts as 0 bytes) and a hard-linked file (copied as a new file).
    mem.create(
        src,
        "link",
        FileKind::Symlink,
        &FileSetAttributes {
            symlink_target: Some("f0.bin".into()),
            ..Default::default()
        },
        None,
    )
    .unwrap();
    let shared = mem
        .create(root, "outside.bin", FileKind::File, &file_attr, None)
        .unwrap();
    mem.write(shared, 0, &[0xCCu8; 123]).unwrap();
    mem.link(shared, sub, "hardlink.bin").unwrap();

    let cancel = AtomicBool::new(false);
    assert_eq!(
        subtree_copy_bytes(&mem, src, &cancel).unwrap(),
        expected + 123
    );

    // Cancelled walk fails closed with Conflict.
    let cancelled = AtomicBool::new(true);
    assert!(matches!(
        subtree_copy_bytes(&mem, src, &cancelled),
        Err(FilesError::Conflict { .. })
    ));

    // Depth exceeding TREE_WALK_MAX_DEPTH (64) fails closed with Resource.
    let mut cur = mem
        .create(root, "deep", FileKind::Directory, &dir_attr, None)
        .unwrap();
    for depth in 0..64 {
        cur = mem
            .create(
                cur,
                &format!("d{depth}"),
                FileKind::Directory,
                &dir_attr,
                None,
            )
            .unwrap();
    }
    let deep_root = mem.lookup(root, "deep").unwrap();
    assert!(matches!(
        subtree_copy_bytes(&mem, deep_root, &cancel),
        Err(FilesError::Resource { .. })
    ));
}
