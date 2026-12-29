use super::objects_support::*;
use contracts::files::{FileKind, FileSetAttributes, FilesHandlePort, FilesNamespaceReadPort};

use filesystem::objects::FileObjects;

fn create_fs(dir: &Path) -> Arc<Fs> {
    open_fs(&dir.join("pool.img"), true).1
}
fn reopen_fs(dir: &Path) -> Arc<Fs> {
    open_fs(&dir.join("pool.img"), false).1
}

#[test]
fn shared_fs_view_hash_invalidation_aba_replacement_listing_and_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let fs = create_fs(dir.path());
    let objs = FileObjects::new(fs.clone()).unwrap();

    // 1. Shared view, setattr keeps hash, native write invalidates hash/attrs, stale version conflicts.
    let obj = objs
        .put_object(
            DATASET,
            "dir/file",
            &mut &b"hello"[..],
            ObjectCondition::Missing,
            b"attrs",
        )
        .unwrap()
        .into_info();
    assert_eq!(
        (
            obj.size,
            obj.content_hash,
            obj.application_metadata.as_slice()
        ),
        (5, Some(ChunkId::from_bytes(b"hello")), b"attrs".as_slice())
    );
    let inode = fs.lookup(fs.lookup(1, "dir").unwrap(), "file").unwrap();
    let mut b = [0u8; 5];
    assert_eq!((fs.read(inode, 0, &mut b).unwrap(), &b), (5, b"hello"));

    fs.setattr(
        inode,
        &FileSetAttributes {
            mode: Some(0o640),
            ..Default::default()
        },
    )
    .unwrap();
    let chmod = objs.head_object(DATASET, "dir/file").unwrap();
    assert!(
        chmod.version != obj.version
            && chmod.content_hash == obj.content_hash
            && chmod.application_metadata == obj.application_metadata
    );

    fs.write(inode, 0, b"world").unwrap();
    let changed = objs.head_object(DATASET, "dir/file").unwrap();
    assert!(
        changed.version != chmod.version
            && changed.content_hash.is_none()
            && changed.application_metadata.is_empty()
    );
    assert_eq!(read_all(&objs, "dir/file").unwrap(), b"world");
    let stale = ObjectCondition::Version(obj.version);
    assert!(matches!(
        objs.put_object(DATASET, "dir/file", &mut &b"no"[..], stale, b""),
        Err(Error::Conflict(_))
    ));
    assert!(matches!(
        objs.delete_object(DATASET, "dir/file", stale),
        Err(Error::Conflict(_))
    ));
    assert!(matches!(
        objs.get_range(&obj, 0, 5, &mut Vec::new()),
        Err(Error::Conflict(_))
    ));
    assert!(matches!(
        objs.head_object(DatasetId(999), "dir/file"),
        Err(Error::NotFound)
    ));

    // 2. Opaque version prevents ABA across remove+recreate; atomic replacement keeps old open inode readable.
    let f1 = fs
        .create_node(1, "aba", FileKind::File, &Default::default(), None)
        .unwrap();
    fs.write(f1, 0, b"old").unwrap();
    let old_aba = objs.head_object(DATASET, "aba").unwrap();
    fs.remove(1, "aba").unwrap();
    let f2 = fs
        .create_node(1, "aba", FileKind::File, &Default::default(), None)
        .unwrap();
    fs.write(f2, 0, b"new").unwrap();
    let new_aba = objs.head_object(DATASET, "aba").unwrap();
    assert!(
        f1 != f2 && old_aba.generation == new_aba.generation && old_aba.version != new_aba.version
    );
    assert!(matches!(
        objs.delete_object(DATASET, "aba", ObjectCondition::Version(old_aba.version)),
        Err(Error::Conflict(_))
    ));

    struct BrokenReader(bool);
    impl Read for BrokenReader {
        fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
            if self.0 {
                return Err(std::io::Error::other("fail"));
            }
            self.0 = true;
            out[..3].copy_from_slice(b"bad");
            Ok(3)
        }
    }
    let old = put_any(&objs, "rep", b"old", b"a1");
    let ObjectReference::File(r) = &old.reference else {
        panic!()
    };
    FilesHandlePort::open(fs.as_ref(), r.inode).unwrap();
    assert!(
        objs.put_object(
            DATASET,
            "rep",
            &mut BrokenReader(false),
            ObjectCondition::Any,
            b"bad"
        )
        .is_err()
    );
    assert_eq!(objs.head_object(DATASET, "rep").unwrap(), old);
    let repl = objs
        .put_object(
            DATASET,
            "rep",
            &mut &b"new"[..],
            ObjectCondition::Version(old.version),
            b"a2",
        )
        .unwrap()
        .into_info();
    let ObjectReference::File(nr) = &repl.reference else {
        panic!()
    };
    let mut rb = [0u8; 3];
    assert!(nr.inode != r.inode && fs.read(r.inode, 0, &mut rb).unwrap() == 3 && &rb == b"old");
    assert_eq!(read_all(&objs, "rep").unwrap(), b"new");
    FilesHandlePort::close(fs.as_ref(), r.inode).unwrap();

    // 3. Lexical listing across prefixes + path-alias rejection + reopen durability.
    let keys = ["a/x", "a-", "a.", "b", "a--/q"];
    for k in keys {
        put_any(&objs, k, b"x", b"");
    }
    for (pfx, exp) in [
        ("a-", &["a-", "a--/q"][..]),
        ("a/", &["a/x"]),
        ("a//", &[]),
        ("b/", &[]),
    ] {
        let got: Vec<_> = objs
            .list_objects(DATASET, pfx, None, 128)
            .unwrap()
            .objects
            .into_iter()
            .map(|o| o.key)
            .collect();
        assert_eq!(got, exp);
    }
    for bad in ["/abs", "../esc", "dir/../esc", "dir//empty", "trailing/"] {
        assert!(matches!(
            objs.put_object(DATASET, bad, &mut &b"x"[..], ObjectCondition::Any, b""),
            Err(Error::InvalidArgument(_))
        ));
    }
    for conf in ["a", "b/child"] {
        assert!(matches!(
            objs.put_object(DATASET, conf, &mut &b"x"[..], ObjectCondition::Any, b""),
            Err(Error::Conflict(_))
        ));
    }

    let persisted = put_any(&objs, "dir/persisted", b"persisted", b"attrs");
    let export = FilesNamespaceReadPort::export_info(fs.as_ref())
        .unwrap()
        .export_id;
    drop((objs, fs));
    let fs = reopen_fs(dir.path());
    assert_eq!(
        FilesNamespaceReadPort::export_info(fs.as_ref())
            .unwrap()
            .export_id,
        export
    );
    assert_eq!(
        FileObjects::new(fs)
            .unwrap()
            .head_object(DATASET, "dir/persisted")
            .unwrap(),
        persisted
    );
}
