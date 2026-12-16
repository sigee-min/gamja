use super::{MemFiles, MemObjects};
use crate::{
    FileProperty, ObjectPublication, ObjectService,
    files::{
        EntryCondition, FileKind, FileSetAttributes, FilesError, FilesPort, PropertyChange,
        TreeEditKind, TreeEditRequest, TreeEntrySpec, WriteGroupError, WriteOp, WritePrecondition,
        WriteSlice,
    },
    shard::{ReadRequest, read},
};
use model::{ChunkId, DatasetId, Error, ObjectCondition, PublicationRequest, Result};
use std::sync::{Arc, atomic::AtomicBool};

#[test]
fn mem_objects_crud_conditions_pagination_and_publication() -> Result<()> {
    let store = Arc::new(MemObjects::new().with_export_id([9; 16]));
    let ds = DatasetId(10);

    let v1 = store
        .put_object_bytes(ds, "a.txt", b"hello", ObjectCondition::Missing, b"m1")?
        .into_info();
    assert_eq!(v1.size, 5);
    assert_eq!(v1.application_metadata, b"m1");
    assert_eq!(
        store.get_bytes(ds, "a.txt").as_deref(),
        Some(b"hello".as_slice())
    );

    // Missing condition fails when object exists.
    assert!(matches!(
        store.put_object_bytes(ds, "a.txt", b"dup", ObjectCondition::Missing, &[]),
        Err(Error::Conflict(_))
    ));

    // Version condition succeeds on match and fails on stale version.
    let v2 = store
        .put_object_bytes(
            ds,
            "a.txt",
            b"hello world",
            ObjectCondition::Version(v1.version),
            b"m2",
        )?
        .into_info();
    assert_ne!(v1.version, v2.version);
    assert!(matches!(
        store.put_object_bytes(
            ds,
            "a.txt",
            b"stale",
            ObjectCondition::Version(v1.version),
            &[]
        ),
        Err(Error::Conflict(_))
    ));

    // Range read + shard::read fallback work end-to-end.
    let mut slice = Vec::new();
    store.get_range(&v2, 6, 5, &mut slice)?;
    assert_eq!(slice, b"world");

    let svc: Arc<dyn ObjectService> = store.clone();
    let reply = read(
        &svc,
        ReadRequest {
            dataset: ds,
            key: "a.txt",
            expected_version: Some(v2.version),
        },
    )?;
    let mut body = Vec::new();
    reply.body.copy(0, 5, &mut body)?;
    assert_eq!(body, b"hello");

    // Pagination.
    store.put_bytes(ds, "b.txt", b"2")?;
    store.put_bytes(ds, "c.txt", b"3")?;
    let p1 = store.list_objects(ds, "", None, 2)?;
    assert_eq!(p1.objects.len(), 2);
    assert_eq!(p1.next_cursor.as_deref(), Some("b.txt"));
    let p2 = store.list_objects(ds, "", p1.next_cursor.as_deref(), 2)?;
    assert_eq!(p2.objects.len(), 1);
    assert_eq!(p2.objects[0].key, "c.txt");
    assert!(p2.next_cursor.is_none());

    // Rename.
    store.rename_object(ds, "c.txt", "d.txt")?;
    assert!(matches!(
        store.head_object(ds, "c.txt"),
        Err(Error::NotFound)
    ));
    assert_eq!(store.head_object(ds, "d.txt")?.key, "d.txt");

    // Idempotent publication.
    let req = PublicationRequest {
        dataset_id: ds,
        request_id: ChunkId::from_bytes(b"pub-1"),
        key: "once.txt".into(),
        condition: ObjectCondition::Missing,
        application_metadata: b"meta".to_vec(),
        signature: ChunkId::from_bytes(b"sig-1"),
    };
    assert!(store.lookup_publication(&req)?.is_none());
    let first = store.put_object_once(&req, &mut &b"first"[..])?.into_info();
    let second = store
        .put_object_once(&req, &mut &b"second"[..])?
        .into_info();
    assert_eq!(first.version, second.version);
    assert_eq!(
        store.get_bytes(ds, "once.txt").as_deref(),
        Some(b"first".as_slice())
    );
    assert_eq!(
        store.lookup_publication(&req)?.unwrap().version,
        first.version
    );
    let mismatched = PublicationRequest {
        signature: ChunkId::from_bytes(b"sig-other"),
        ..req.clone()
    };
    assert!(matches!(
        store.lookup_publication(&mismatched),
        Err(Error::Conflict(_))
    ));
    assert!(matches!(
        store.put_object_once(&mismatched, &mut &b"other"[..]),
        Err(Error::Conflict(_))
    ));
    // Stale CAS leaves stored bytes unchanged; distinct dataset namespaces remain isolated.
    assert_eq!(
        store.get_bytes(ds, "a.txt").as_deref(),
        Some(b"hello world".as_slice())
    );
    let other_ds = DatasetId(11);
    assert!(matches!(
        store.head_object(other_ds, "a.txt"),
        Err(Error::NotFound)
    ));
    assert!(
        store
            .list_objects(other_ds, "", None, 10)?
            .objects
            .is_empty()
    );

    // Opt-in cloning and composition stay isolated per dataset and export domain.
    let cloning_store = MemObjects::new().with_export_id([7; 16]).with_cloning(true);
    let p1 = cloning_store.put_bytes(ds, "p1", b"alpha-")?;
    let p2 = cloning_store.put_bytes(ds, "p2", b"beta")?;
    let cloner = cloning_store.cloning().expect("cloning enabled");
    assert_eq!(cloner.domain_id(), [7; 16]);
    let cloned = cloner.clone_object([7; 16], &p1, "copy", ObjectCondition::Missing, b"cm")?;
    assert_eq!(
        cloning_store.get_bytes(ds, &cloned.key).as_deref(),
        Some(b"alpha-".as_slice())
    );
    let composed =
        cloner.compose_objects([7; 16], &[p1, p2], "joined", ObjectCondition::Missing, &[])?;
    assert_eq!(
        cloning_store.get_bytes(ds, &composed.key).as_deref(),
        Some(b"alpha-beta".as_slice())
    );
    assert!(matches!(
        cloner.clone_object([8; 16], &composed, "bad-domain", ObjectCondition::Any, &[]),
        Err(Error::InvalidArgument(_))
    ));

    // Default delete is idempotent; strict_delete returns NotFound.
    store.delete_object(ds, "never-existed", ObjectCondition::Any)?;
    let strict = MemObjects::new().with_strict_delete(true);
    assert!(matches!(
        strict.delete_object(ds, "never-existed", ObjectCondition::Any),
        Err(Error::NotFound)
    ));
    Ok(())
}

#[test]
fn mem_objects_branch_envelopes_isolate_and_fallback_to_main() -> Result<()> {
    let store = MemObjects::new().with_branch_envelopes(true);
    let ds = DatasetId(20);
    store.put_bytes(ds, "k.txt", b"main-v1")?;
    store.put_bytes(ds, "shared.txt", b"from-main")?;

    let feat_k = "\x1ebr\x1efeat-a\x1e\x1ek.txt";
    let feat_shared = "\x1ebr\x1efeat-a\x1e\x1eshared.txt";

    // Branch reads fall back to main before any branch write.
    let inherited = store.head_object(ds, feat_k)?;
    assert_eq!(inherited.key, feat_k);
    assert_eq!(
        store.get_bytes(ds, feat_k).as_deref(),
        Some(b"main-v1".as_slice())
    );

    // Branch write overrides only on the branch.
    store.put_bytes(ds, feat_k, b"feat-v2")?;
    assert_eq!(
        store.get_bytes(ds, "k.txt").as_deref(),
        Some(b"main-v1".as_slice())
    );
    assert_eq!(
        store.get_bytes(ds, feat_k).as_deref(),
        Some(b"feat-v2".as_slice())
    );

    // Branch delete tombstones inherited key without affecting main.
    store.delete_object(ds, feat_shared, ObjectCondition::Any)?;
    assert!(matches!(
        store.head_object(ds, feat_shared),
        Err(Error::NotFound)
    ));
    assert_eq!(
        store.get_bytes(ds, "shared.txt").as_deref(),
        Some(b"from-main".as_slice())
    );

    // Branch listing merges main + overlay while omitting tombstones.
    let page = store.list_objects(ds, "\x1ebr\x1efeat-a\x1e\x1e", None, 10)?;
    assert_eq!(page.objects.len(), 1);
    assert_eq!(page.objects[0].key, feat_k);
    Ok(())
}

#[test]
fn mem_files_supports_full_files_port_surface() {
    let files = MemFiles::new(42)
        .with_export_id([0x33; 16])
        .with_write_batch_limit(Some(8))
        .with_root_mode(0o777);
    let port: &dyn FilesPort = &files;

    let info = port.export_info().unwrap();
    assert_eq!(info.dataset, 42);
    assert_eq!(info.export_id, [0x33; 16]);
    assert_eq!(info.root, 1);
    assert_eq!(info.write_batch_limit, Some(8));

    let dir = files.seed_dir(1, "docs").unwrap();
    assert_eq!(port.lookup(1, "docs").unwrap(), dir);
    assert_eq!(port.parent(dir).unwrap(), 1);
    assert_eq!(port.lookup(dir, "..").unwrap(), 1);
    assert_eq!(port.lookup(dir, ".").unwrap(), dir);

    let attrs = files.seed_file(dir, "a.txt", b"hello").unwrap();
    assert_eq!(attrs.size, 5);
    assert_eq!(files.read_all(attrs.inode).unwrap(), b"hello");

    // write + read_version + write_checked.
    assert_eq!(port.write(attrs.inode, 5, b" world").unwrap(), 6);
    let updated = port.getattr(attrs.inode).unwrap();
    assert_eq!(updated.size, 11);
    let mut buf = [0u8; 16];
    let n = port
        .read_version(attrs.inode, updated.generation, updated.change, 0, &mut buf)
        .unwrap();
    assert_eq!(&buf[..n], b"hello world");
    assert!(
        port.read_version(attrs.inode, updated.generation, 0, 0, &mut buf)
            .is_err()
    );
    assert_eq!(
        port.write_checked(attrs.inode, updated.generation + 1, updated.change, 0, b"x"),
        Err(FilesError::Stale)
    );

    // Atomic write_group_slices rejection leaves file unmodified.
    let bad = port.write_group_slices(&[
        WriteSlice {
            inode: attrs.inode,
            offset: 0,
            data: b"NOPE",
            precondition: None,
        },
        WriteSlice {
            inode: attrs.inode,
            offset: 0,
            data: b"!",
            precondition: Some(&WritePrecondition {
                expected_generation: Some(999),
                require_regular_file: true,
                caller_uid: None,
                caller_gids: Vec::new(),
            }),
        },
    ]);
    assert!(matches!(
        bad,
        Err(WriteGroupError::Rejected {
            error: FilesError::Stale,
            ..
        })
    ));
    assert_eq!(files.read_all(attrs.inode).unwrap(), b"hello world");

    let ok_wg = port
        .write_group(&[WriteOp {
            inode: attrs.inode,
            offset: 0,
            data: b"HELLO".to_vec(),
            precondition: Some(WritePrecondition {
                expected_generation: Some(updated.generation),
                require_regular_file: true,
                caller_uid: None,
                caller_gids: Vec::new(),
            }),
        }])
        .unwrap();
    assert_eq!(ok_wg, vec![5]);
    assert_eq!(files.read_all(attrs.inode).unwrap(), b"HELLO world");

    // Properties patch & get (including "." target on directory).
    let prop = FileProperty {
        namespace: "DAV:".into(),
        name: "author".into(),
        value: b"alice".to_vec(),
    };
    port.properties_patch(
        dir,
        ".",
        EntryCondition::Any,
        &[PropertyChange {
            set: true,
            property: prop.clone(),
        }],
    )
    .unwrap();
    assert_eq!(port.properties_get(dir).unwrap(), vec![prop]);

    // Symlink + hardlink + readdir_names pagination.
    let sym = port
        .create(
            dir,
            "link.txt",
            FileKind::Symlink,
            &FileSetAttributes {
                symlink_target: Some("a.txt".into()),
                ..FileSetAttributes::default()
            },
            None,
        )
        .unwrap();
    assert_eq!(port.readlink(sym).unwrap(), "a.txt");
    port.link(attrs.inode, dir, "hard.txt").unwrap();
    assert_eq!(port.getattr(attrs.inode).unwrap().nlink, 2);

    let page1 = port.readdir_names(dir, None, 2).unwrap();
    assert_eq!(page1.entries.len(), 2);
    assert!(!page1.eof);
    let page2 = port
        .readdir_names(dir, Some(&page1.entries[1].name), 2)
        .unwrap();
    assert_eq!(page2.entries.len(), 1);
    assert!(page2.eof);
    let directory = port.getattr(dir).unwrap();
    assert_eq!(page1.directory, directory);
    assert_eq!(page2.directory, directory);
    for entry in page1.entries.iter().chain(&page2.entries) {
        assert_eq!(entry.attrs, Some(port.getattr(entry.inode).unwrap()));
    }

    // Non-empty directory cannot be removed.
    assert_eq!(port.remove(1, "docs"), Err(FilesError::NotEmpty));

    // Tree edit: CopyTree + epoch verification.
    let epoch = port.tree_epoch().unwrap();
    let copied = port
        .tree_edit(
            &TreeEditRequest {
                kind: TreeEditKind::CopyTree,
                source: TreeEntrySpec {
                    parent: 1,
                    name: "docs".into(),
                    condition: EntryCondition::Any,
                },
                target: TreeEntrySpec {
                    parent: 1,
                    name: "docs-copy".into(),
                    condition: EntryCondition::Missing,
                },
                epoch,
                recursive: true,
            },
            &AtomicBool::new(false),
        )
        .unwrap();
    assert_eq!(copied.kind, FileKind::Directory);
    let copied_file = port.lookup(copied.inode, "a.txt").unwrap();
    assert_eq!(files.read_all(copied_file).unwrap(), b"HELLO world");
    assert!(port.tree_epoch().unwrap() > epoch);
}
