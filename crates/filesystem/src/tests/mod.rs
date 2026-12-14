use crate::{FileSystem, model::*};
use ::model::DatasetId;
use contracts::NamespacePort;
use contracts::files::{EntryCondition, FileKind, FileSetAttributes};
use metadata::MetadataStore;
use std::sync::Arc;

pub(crate) mod blob;

pub(crate) type Fs = FileSystem<MetadataStore, blob::TestBlob>;

pub(crate) fn setup_sized(path: &std::path::Path, bytes: u64) -> Fs {
    let grp = volume::device::Group::create_image(path.join("pool.img"), bytes).unwrap();
    let store = Arc::new(volume::Store::new(grp, volume::Limits::default()).unwrap());
    let meta = Arc::new(
        MetadataStore::initialize(kv::Database::raw(store.clone(), b"metadata").unwrap()).unwrap(),
    );
    let blob = Arc::new(blob::TestBlob::new(path));
    FileSystem::initialize(
        kv::Database::raw(store, b"filesystem").unwrap(),
        DatasetId(2),
        meta,
        blob,
    )
    .unwrap()
}
pub(crate) fn setup(path: &std::path::Path) -> Fs {
    setup_sized(path, 64 << 20)
}
fn reopen(path: &std::path::Path) -> Fs {
    let grp = volume::device::Group::open(&[path.join("pool.img")]).unwrap();
    let store = Arc::new(volume::Store::new(grp, volume::Limits::default()).unwrap());
    let meta = Arc::new(
        MetadataStore::open_database(kv::Database::raw(store.clone(), b"metadata").unwrap())
            .unwrap(),
    );
    let blob = Arc::new(blob::TestBlob::new(path));
    FileSystem::open_database(
        kv::Database::raw(store, b"filesystem").unwrap(),
        DatasetId(2),
        meta,
        blob,
    )
    .unwrap()
}
fn mk(fs: &Fs, parent: u64, name: &str, kind: FileKind) -> u64 {
    fs.create_node(parent, name, kind, &Default::default(), None)
        .unwrap()
}

#[test]
fn sparse_ranges_truncate_reextension_and_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let fs = setup(dir.path());
    let inode = mk(&fs, 1, "file", FileKind::File);
    fs.write(inode, 65530, b"abcdefghijklmnop").unwrap();
    let mut read = vec![9; 65560];
    assert_eq!(fs.read(inode, 0, &mut read).unwrap(), 65546);
    assert!(read[..65530].iter().all(|&v| v == 0) && &read[65530..65546] == b"abcdefghijklmnop");
    for sz in [65533, 65560] {
        fs.setattr(
            inode,
            &FileSetAttributes {
                size: Some(sz),
                ..Default::default()
            },
        )
        .unwrap();
    }
    let mut tail = [9; 30];
    fs.read(inode, 65530, &mut tail).unwrap();
    assert!(&tail[..3] == b"abc" && tail[3..].iter().all(|&v| v == 0));
    let export = fs.export_id().unwrap();
    drop(fs);
    let fs = reopen(dir.path());
    assert_eq!(
        (fs.export_id().unwrap(), fs.lookup(1, "file").unwrap()),
        (export, inode)
    );
    fs.read(inode, 65530, &mut tail).unwrap();
    assert!(&tail[..3] == b"abc" && tail[3..].iter().all(|&v| v == 0));
}

#[test]
fn stable_inode_rename_hardlink_unlink_open_and_receipt_scan() {
    use crate::format::{BLOCK_BYTES, BLOCKS, block_key};
    let dir = tempfile::tempdir().unwrap();
    let fs = setup(dir.path());
    let (a, b) = (
        mk(&fs, 1, "dir", FileKind::Directory),
        mk(&fs, 1, "dest", FileKind::Directory),
    );
    let (child, replaced) = (
        mk(&fs, a, "child", FileKind::Directory),
        mk(&fs, b, "empty", FileKind::Directory),
    );
    let inode = mk(&fs, child, "file", FileKind::File);
    fs.write(inode, 0, b"payload").unwrap();
    let g = fs.getattr(inode).unwrap().generation;
    let nl = |fs: &Fs, i| fs.getattr(i).unwrap().nlink;

    assert_eq!((nl(&fs, 1), nl(&fs, a), nl(&fs, b)), (4, 3, 3));
    fs.rename(a, "child", b, "empty").unwrap();
    assert_eq!(
        (fs.parent(child).unwrap(), nl(&fs, a), nl(&fs, b)),
        (b, 2, 3)
    );
    assert!(matches!(fs.getattr(replaced), Err(Error::Stale)));
    assert!(fs.rename(1, "dest", child, "cycle").is_err());

    fs.link(inode, a, "alias").unwrap();
    fs.rename(child, "file", a, "alias").unwrap();
    assert_eq!(
        (
            fs.lookup(child, "file").unwrap(),
            fs.lookup(a, "alias").unwrap(),
            nl(&fs, inode)
        ),
        (inode, inode, 2)
    );

    drop(fs);
    let fs = reopen(dir.path());
    fs.resume_reclamation();
    let got = (
        fs.parent(child).unwrap(),
        fs.lookup(b, "empty").unwrap(),
        fs.lookup(child, "file").unwrap(),
        fs.getattr(inode).unwrap().generation,
    );
    assert_eq!(got, (b, child, inode, g));

    fs.open_inode(inode).unwrap();
    fs.remove(child, "file").unwrap();
    fs.remove(a, "alias").unwrap();
    assert_eq!(nl(&fs, inode), 0);
    let mut bytes = [0; 7];
    assert_eq!(
        (fs.read(inode, 0, &mut bytes).unwrap(), &bytes),
        (7, b"payload")
    );
    fs.close_inode(inode).unwrap();
    assert!(matches!(fs.getattr(inode), Err(Error::Stale)));

    // Dirty block for missing inode is rejected by snapshot receipt scan.
    let scanned = mk(&fs, 1, "scanned", FileKind::File);
    fs.write(scanned, 0, b"first").unwrap();
    fs.write(scanned, BLOCK_BYTES as u64, b"second").unwrap();
    let tx = fs.database.begin_write().unwrap();
    {
        let mut blks = tx.open_table(BLOCKS).unwrap();
        let rec = blks
            .get(block_key(scanned, 0).as_slice())
            .unwrap()
            .unwrap()
            .value()
            .to_vec();
        blks.insert(block_key(scanned + 1, 0).as_slice(), rec.as_slice())
            .unwrap();
    }
    tx.commit().unwrap();
    let tx = fs.database.begin_read().unwrap();
    let mut emitted = Vec::new();
    let res = crate::roots::visit_snapshot_receipts(&tx, DatasetId(2), &mut |r| {
        emitted.push(r.receipt.content_hash);
        Ok(())
    });
    assert!(
        matches!(res, Err(::model::Error::Corruption(m)) if m == "dirty block points to missing inode")
    );
    assert!(emitted.len() == 2 && emitted[0] != emitted[1]);
}

#[test]
fn directory_symlinks_export_identity_and_recovery_backlog_validation() {
    use crate::format::{NODES, PREPARING, STAGES, SYSTEM, block_key, operation_key};
    let dir = tempfile::tempdir().unwrap();
    let grp =
        volume::device::Group::create_image(dir.path().join("identity.img"), 64 << 20).unwrap();
    let store = Arc::new(volume::Store::new(grp, volume::Limits::default()).unwrap());
    let meta = Arc::new(
        MetadataStore::initialize(kv::Database::raw(store.clone(), b"metadata").unwrap()).unwrap(),
    );
    let blob = Arc::new(blob::TestBlob::new(dir.path()));
    let db = || kv::Database::raw(store.clone(), b"identity-test").unwrap();
    let fs = Fs::initialize_with_commit(db(), DatasetId(2), meta.clone(), blob.clone(), |tx| {
        let mut t = tx.open_table(SYSTEM)?;
        t.insert("export_hi", 11)?;
        t.insert("export_lo", 22)?;
        Ok(())
    })
    .unwrap();

    let mut expected = [0; 16];
    expected[..8].copy_from_slice(&11u64.to_be_bytes());
    expected[8..].copy_from_slice(&22u64.to_be_bytes());
    let (w0, g0) = (store.telemetry().writes, store.generation().unwrap());
    assert_eq!(
        crate::read_export_identity(&db(), DatasetId(2)).unwrap(),
        expected
    );
    assert!(matches!(
        crate::read_export_identity(&db(), DatasetId(3)),
        Err(Error::Storage(::model::Error::Corruption(_)))
    ));
    assert_eq!(
        (store.telemetry().writes, store.generation().unwrap()),
        (w0, g0)
    );

    let reopened = Fs::open_database(db(), DatasetId(2), meta.clone(), blob.clone()).unwrap();
    for inst in [&fs, &reopened] {
        let (r, w, g) = (
            store.telemetry().reads,
            store.telemetry().writes,
            store.generation().unwrap(),
        );
        for _ in 0..64 {
            assert_eq!(inst.export_id().unwrap(), expected);
        }
        assert_eq!(
            (
                store.telemetry().reads,
                store.telemetry().writes,
                store.generation().unwrap(),
                store.activity().read_views
            ),
            (r, w, g, 0)
        );
    }
    drop(reopened);

    let sa = FileSetAttributes {
        symlink_target: Some("../target".into()),
        ..Default::default()
    };
    let sym = fs
        .create_node(1, "sym", FileKind::Symlink, &sa, None)
        .unwrap();
    assert_eq!(fs.readlink(sym).unwrap(), "../target");
    let excl = fs
        .create_node(
            1,
            "exclusive",
            FileKind::File,
            &Default::default(),
            Some([7; 8]),
        )
        .unwrap();
    assert_eq!(
        fs.create_node(
            1,
            "exclusive",
            FileKind::File,
            &Default::default(),
            Some([7; 8])
        )
        .unwrap(),
        excl
    );
    assert!(
        fs.create_node(
            1,
            "exclusive",
            FileKind::File,
            &Default::default(),
            Some([8; 8])
        )
        .is_err()
    );
    assert!(
        fs.create_node(1, "../escape", FileKind::File, &Default::default(), None)
            .is_err()
    );

    for i in 0..35 {
        mk(&fs, 1, &format!("entry-{i:02}"), FileKind::File);
    }
    let (mut cursor, mut ids) = (0, Vec::new());
    loop {
        let page = fs.readdir(1, cursor, 11).unwrap();
        assert!(page.entries.len() <= 11);
        for e in page.entries {
            assert!(e.cookie > cursor);
            cursor = e.cookie;
            ids.push(e.inode);
        }
        if page.eof {
            break;
        }
    }
    ids.sort_unstable();
    ids.dedup();
    assert_eq!(ids.len(), 37);
    assert!(
        fs.allocator.allocate_operation(DatasetId(2)).unwrap()
            < fs.allocator.allocate_operation(DatasetId(2)).unwrap()
    );

    // Full recovery backlog rejects prepare/replace before staging or creating nodes.
    let nodes_before = fs
        .database
        .begin_read()
        .unwrap()
        .open_table(NODES)
        .unwrap()
        .len()
        .unwrap();
    for chunk in (1u128..=4096).collect::<Vec<_>>().chunks(128) {
        let tx = fs.database.begin_write().unwrap();
        {
            let mut p = tx.open_table(PREPARING).unwrap();
            for &op in chunk {
                p.insert(
                    operation_key(DatasetId(2), ::model::OperationId(op)).as_slice(),
                    block_key(1, op as u64).as_slice(),
                )
                .unwrap();
            }
        }
        tx.commit().unwrap();
    }
    assert!(matches!(
        fs.prepare_block(1, 0, b"blocked"),
        Err(Error::Resource)
    ));
    assert!(matches!(
        fs.replace_object(
            1,
            "blocked",
            &mut std::io::Cursor::new(b"x"),
            EntryCondition::Any,
            &[]
        ),
        Err(Error::Resource)
    ));
    let rtx = fs.database.begin_read().unwrap();
    assert_eq!(
        (
            rtx.open_table(STAGES).unwrap().len().unwrap(),
            rtx.open_table(NODES).unwrap().len().unwrap()
        ),
        (0, nodes_before)
    );
    drop((rtx, fs));

    // Missing or malformed export identity values fail closed on reopen.
    for name in ["export_hi", "export_lo"] {
        let d = db();
        let tx = d.begin_write().unwrap();
        let old = tx
            .open_table(SYSTEM)
            .unwrap()
            .remove(name)
            .unwrap()
            .unwrap()
            .value();
        tx.commit().unwrap();
        let g = store.generation().unwrap();
        assert!(matches!(
            crate::read_export_identity(&db(), DatasetId(2)),
            Err(Error::Storage(::model::Error::Corruption(_)))
        ));
        assert!(matches!(
            Fs::open_database(db(), DatasetId(2), meta.clone(), blob.clone()),
            Err(Error::Storage(::model::Error::Corruption(_)))
        ));
        assert_eq!(store.generation().unwrap(), g);
        let tx = d.begin_write().unwrap();
        tx.open_table(SYSTEM).unwrap().insert(name, old).unwrap();
        tx.commit().unwrap();
    }
    let mut cur = store.export(None).unwrap();
    let key = loop {
        let row = cur.next_row().unwrap().unwrap();
        if row.key().ends_with(b"export_hi") {
            break row.key().to_vec();
        }
    };
    drop(cur);
    store.transaction(|tx| tx.put(&key, &[0; 7])).unwrap();
    let g = store.generation().unwrap();
    assert!(matches!(
        Fs::open_database(db(), DatasetId(2), meta, blob),
        Err(Error::Storage(::model::Error::Corruption(_)))
    ));
    assert_eq!(store.generation().unwrap(), g);
}

#[test]
fn unclassified_filesystem_error_defaults_to_failed_write_group() {
    use contracts::files::{FilesError, WriteGroupError};
    let failed = WriteGroupError::from(Error::Permission);
    assert!(matches!(
        failed,
        WriteGroupError::Failed {
            error: Error::Permission
        }
    ));
    assert_eq!(
        failed.map_error(FilesError::from),
        WriteGroupError::Failed {
            error: FilesError::Permission
        }
    );
    let rejected = WriteGroupError::rejected(4, Error::Stale).map_error(FilesError::from);
    assert_eq!(rejected, WriteGroupError::rejected(4, FilesError::Stale));
}

#[test]
fn readdir_plus_populates_attributes_in_single_snapshot_and_paginates() {
    use contracts::files::FilesNamespaceReadPort;

    let dir = tempfile::tempdir().unwrap();
    let fs = setup(dir.path());
    let parent = mk(&fs, 1, "batch-dir", FileKind::Directory);
    for i in 0..10u64 {
        let ino = mk(&fs, parent, &format!("file-{i:02}.bin"), FileKind::File);
        let payload = vec![i as u8; (i as usize + 1) * 32];
        fs.write(ino, 0, &payload).unwrap();
    }
    let _sub = mk(&fs, parent, "nested-dir", FileKind::Directory);
    let _sym = fs
        .create_node(
            parent,
            "link-entry",
            FileKind::Symlink,
            &FileSetAttributes {
                symlink_target: Some("/target/path".into()),
                ..Default::default()
            },
            None,
        )
        .unwrap();

    // Plain readdir omits entry attrs.
    let plain = fs.readdir(parent, 0, 128).unwrap();
    assert!(plain.eof && plain.entries.len() == 12);
    assert!(plain.entries.iter().all(|e| e.attrs.is_none()));

    // Single-snapshot readdir_plus populates exact attrs for every entry.
    let plus = FilesNamespaceReadPort::readdir_plus(&fs, parent, 0, 128).unwrap();
    assert!(plus.eof && plus.entries.len() == 12);
    for entry in &plus.entries {
        let expected = fs.getattr(entry.inode).unwrap();
        assert_eq!(entry.attrs.as_ref(), Some(&expected));
    }

    // Paginated readdir_plus walks all 12 entries across 3 pages of size 4.
    let mut collected = Vec::new();
    let mut cookie = 0u64;
    let mut pages = 0usize;
    loop {
        let page = fs.readdir_plus(parent, cookie, 4).unwrap();
        pages += 1;
        assert!(page.entries.len() <= 4);
        for entry in &page.entries {
            assert_eq!(
                entry.attrs.as_ref(),
                Some(&fs.getattr(entry.inode).unwrap())
            );
            cookie = entry.cookie;
        }
        collected.extend(page.entries);
        if page.eof {
            break;
        }
    }
    assert_eq!(pages, 3);
    assert_eq!(collected, plus.entries);
}

#[test]
fn readdir_names_returns_snapshot_attrs_with_strict_cursor_and_fails_on_stale_child() {
    use contracts::files::MAX_DIR_PAGE_LIMIT;
    let dir = tempfile::tempdir().unwrap();
    let fs = setup(dir.path());
    let parent = mk(&fs, 1, "names", FileKind::Directory);
    let z = mk(&fs, parent, "z", FileKind::File);
    let a = mk(&fs, parent, "a", FileKind::File);
    let m = mk(&fs, parent, "m", FileKind::Directory);
    fs.write(z, 0, b"payload").unwrap();

    let version = fs.getattr(parent).unwrap();
    let first = fs.readdir_names(parent, None, 2).unwrap();
    assert_eq!(first.directory, version);
    assert!(!first.eof);
    assert_eq!(
        first
            .entries
            .iter()
            .map(|e| e.name.as_str())
            .collect::<Vec<_>>(),
        ["a", "m"]
    );
    for entry in &first.entries {
        assert_eq!(entry.attrs, Some(fs.getattr(entry.inode).unwrap()));
    }
    let exact = fs.readdir_names(parent, Some("a"), 2).unwrap();
    assert!(exact.eof);
    assert_eq!(exact.directory, version);
    assert_eq!(
        exact
            .entries
            .iter()
            .map(|e| e.name.as_str())
            .collect::<Vec<_>>(),
        ["m", "z"]
    );
    let tail = fs.readdir_names(parent, Some("n"), 2).unwrap();
    assert!(tail.eof);
    assert_eq!(tail.directory, version);
    assert_eq!(tail.entries[0].attrs, Some(fs.getattr(z).unwrap()));
    let empty = fs
        .readdir_names(parent, Some("z"), MAX_DIR_PAGE_LIMIT)
        .unwrap();
    assert!(empty.eof && empty.entries.is_empty());
    assert_eq!(empty.directory, version);
    assert_eq!(
        fs.readdir_names(m, None, 1).unwrap().directory,
        fs.getattr(m).unwrap()
    );
    for (after, limit) in [(None, 0), (None, MAX_DIR_PAGE_LIMIT + 1), (Some("a/b"), 1)] {
        assert!(matches!(
            fs.readdir_names(parent, after, limit),
            Err(Error::Invalid)
        ));
    }
    assert!(matches!(
        fs.readdir_names(a, None, 1),
        Err(Error::NotDirectory)
    ));

    let zz = mk(&fs, parent, "zz", FileKind::File);
    let later = fs.readdir_names(parent, Some("z"), 1).unwrap();
    assert!(later.eof);
    assert_eq!(later.directory, fs.getattr(parent).unwrap());
    assert_ne!(later.directory.change, version.change);
    assert_eq!(later.entries[0].attrs, Some(fs.getattr(zz).unwrap()));

    // Inject a dangling directory row (only in the disposable fixture).
    // The failure is not swallowed as a successful partial page.
    let tx = fs.database.begin_write().unwrap();
    tx.open_table(crate::format::NODES)
        .unwrap()
        .remove(z)
        .unwrap();
    tx.commit().unwrap();
    assert!(matches!(
        fs.readdir_names(parent, Some("m"), 1),
        Err(Error::Stale)
    ));
    // The dangling lookahead is not part of this page; cookie listing still permits missing attrs.
    assert!(!fs.readdir_names(parent, None, 2).unwrap().eof);
    let plain = fs.readdir(parent, 0, 8).unwrap();
    assert!(plain.entries.iter().all(|e| e.attrs.is_none()));
    let plus = fs.readdir_plus(parent, 0, 8).unwrap();
    assert!(
        plus.entries
            .iter()
            .find(|e| e.inode == z)
            .unwrap()
            .attrs
            .is_none()
    );
}

mod approval;
mod projection;
mod properties_trees;
mod tree_accounting;
