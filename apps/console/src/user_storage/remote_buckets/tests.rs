#![allow(
    clippy::unwrap_used,
    clippy::disallowed_methods,
    clippy::disallowed_types
)]

use super::*;
use contracts::{
    containers::Kind as CK,
    test_support::{MemCatalog, MemObjects},
};
use parking_lot::RwLock;
use std::collections::BTreeSet;

fn test_objects() -> Arc<MemObjects> {
    Arc::new(MemObjects::new().with_strict_delete(true))
}

fn ctr(kind: CK, name: &str, dataset: u64, slot: u32, read_only: bool) -> Container {
    Container {
        kind,
        name: name.into(),
        id: name.into(),
        dataset,
        revision: 1,
        slot,
        read_only,
        creation_token: None,
    }
}

#[test]
fn mkdir_refuses_when_root_share_lookup_fails() {
    let fail_share_list = Arc::new(AtomicBool::new(true));
    let fail_hook = Arc::clone(&fail_share_list);
    let catalog = Arc::new(
        MemCatalog::read_only(vec![
            ctr(CK::Bucket, "bucket", 1, 0, false),
            ctr(CK::Share, "root", 1, 0, false),
        ])
        .with_strict_enter(true)
        .on_containers(move |kind| {
            if kind == CK::Share && fail_hook.load(Ordering::Acquire) {
                return Err(Error::ResourceExhausted("share catalog unavailable".into()));
            }
            Ok(())
        }),
    );
    let objects = test_objects();
    let storage = RemoteBucketStorage::new(Arc::clone(&catalog) as _, Arc::clone(&objects) as _);

    assert!(!storage.supports_mkdir("bucket"));
    assert!(matches!(
        storage.mkdir("bucket", "folder"),
        Err(Error::ResourceExhausted(message)) if message == "share catalog unavailable"
    ));
    assert!(objects.is_empty());

    fail_share_list.store(false, Ordering::Release);
    assert!(!storage.supports_mkdir("bucket"));
    assert!(matches!(
        storage.mkdir("bucket", "folder"),
        Err(Error::InvalidArgument(_))
    ));
    assert!(objects.is_empty());
}

#[cfg(feature = "user")]
#[test]
fn preview_reads_only_the_first_four_kib() {
    let cat = Arc::new(
        MemCatalog::read_only(vec![ctr(CK::Bucket, "src", 1, 0, false)]).with_strict_enter(true),
    );
    let objs = test_objects();
    objs.put_bytes_with_mtime(DatasetId(1), "data", [255; 8192], Some(1))
        .unwrap();
    let storage = RemoteBucketStorage::new(cat, objs);
    let (entry, bytes) = storage.preview("src", "data").unwrap();
    assert_eq!(entry.size, 8192);
    assert_eq!(bytes, vec![255; 4096]);
}

#[test]
fn upload_replace_copy_move_delete_and_metadata_roundtrip() {
    let cat = Arc::new(
        MemCatalog::read_only(vec![
            ctr(CK::Bucket, "src", 1, 0, false),
            ctr(CK::Bucket, "dst", 2, 1, false),
            ctr(CK::Share, "root", 99, 0, false),
        ])
        .with_strict_enter(true),
    );
    let objs = test_objects();
    let storage = RemoteBucketStorage::new(Arc::clone(&cat) as _, Arc::clone(&objs) as _);

    assert!(storage.supports_mkdir("src"));
    storage.mkdir("src", "folder").unwrap();
    assert_eq!(storage.stat("src", "folder/").unwrap().size, 0);

    let uploaded = storage
        .upload_typed("src", "doc.txt", &mut &b"hello"[..], "text/plain")
        .unwrap();
    assert_eq!(uploaded.size, 5);
    assert!(matches!(
        storage.upload("src", "doc.txt", &mut &b"dup"[..]),
        Err(Error::Conflict(_))
    ));

    let replaced = storage
        .replace(
            "src",
            "doc.txt",
            &uploaded.version,
            &mut &b"hello world"[..],
            "text/markdown",
        )
        .unwrap();
    assert_eq!(replaced.size, 11);
    // Stale CAS fails without mutating the object; dataset namespaces remain isolated.
    assert!(matches!(
        storage.replace(
            "src",
            "doc.txt",
            &uploaded.version,
            &mut &b"stale-overwrite"[..],
            "text/plain",
        ),
        Err(Error::Conflict(_))
    ));
    assert!(matches!(
        storage.stat("dst", "doc.txt"),
        Err(Error::NotFound)
    ));

    let mut downloaded = Vec::new();
    storage
        .download("src", "doc.txt", &replaced.version, &mut downloaded)
        .unwrap();
    assert_eq!(downloaded, b"hello world");

    let cancel = AtomicBool::new(false);
    let copied = storage
        .copy(
            "src",
            "doc.txt",
            &replaced.version,
            "dst",
            "copy.txt",
            &cancel,
        )
        .unwrap();
    assert_eq!(copied.size, 11);
    let copied_info = objs.head_object(DatasetId(2), "copy.txt").unwrap();
    let decoded = object_meta::decode_object(&copied_info).unwrap();
    assert_eq!(decoded.content_type, "text/markdown");

    let outcome = storage
        .move_item(
            "src",
            "doc.txt",
            &replaced.version,
            "dst",
            "moved.txt",
            &cancel,
        )
        .unwrap();
    assert!(outcome.source_removed);
    assert!(matches!(
        storage.stat("src", "doc.txt"),
        Err(Error::NotFound)
    ));
    assert_eq!(storage.stat("dst", "moved.txt").unwrap().size, 11);

    let page = UserCatalog::list(&storage, "dst", "", None, 16).unwrap();
    assert_eq!(page.objects.len(), 2);
    assert!(page.objects[0].content_hash.is_some());
}

#[test]
fn cache_invalidation_stale_retry_and_usage_scan_cap() {
    let fail_enter = Arc::new(RwLock::new(BTreeSet::from([3])));
    let fail_hook = Arc::clone(&fail_enter);
    let cat = Arc::new(
        MemCatalog::read_only(vec![
            ctr(CK::Bucket, "empty", 1, 0, false),
            ctr(CK::Bucket, "large", 2, 1, false),
            ctr(CK::Bucket, "offline", 3, 2, true),
        ])
        .with_strict_enter(true)
        .on_enter(move |ds| {
            if fail_hook.read().contains(&ds.0) {
                return Err(Error::ResourceExhausted("busy".into()));
            }
            Ok(())
        }),
    );
    let objs = test_objects();
    objs.put_bytes_with_mtime(DatasetId(2), "k1", [0u8; 100], Some(10))
        .unwrap();
    objs.put_bytes_with_mtime(DatasetId(2), "k2", [0u8; 200], Some(20))
        .unwrap();
    objs.put_bytes_with_mtime(DatasetId(2), "k3", [0u8; 300], Some(30))
        .unwrap();

    let st = RemoteBucketStorage::new(Arc::clone(&cat) as _, Arc::clone(&objs) as _);
    let (spaces, list_truncated) = st.collect_usage(None, 2).unwrap();
    assert!(!list_truncated);
    assert_eq!(spaces.len(), 3);
    let get = |name: &str| spaces.iter().find(|s| s.name == name).unwrap();
    assert_eq!(get("empty").logical_bytes, Some(0));
    assert!(!get("empty").truncated);
    assert_eq!(get("large").logical_bytes, Some(300));
    assert_eq!(get("large").item_count, Some(2));
    assert_eq!(get("large").updated_at_ms, Some(20_000));
    assert!(get("large").truncated);
    assert_eq!(get("offline").logical_bytes, None);
    assert!(get("offline").truncated);

    assert_eq!(cat.calls().0, 1);
    st.invalidate_cache();
    st.set_cache_ttl(Duration::ZERO);
    assert_eq!(st.buckets().len(), 3);
    assert_eq!(cat.calls().0, 2);
}
