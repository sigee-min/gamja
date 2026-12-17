use super::objects_support::*;
use contracts::files::{FileKind, FileSetAttributes};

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
    fs.open_inode(r.inode).unwrap();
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
    fs.close_inode(r.inode).unwrap();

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
    let export = fs.export_id().unwrap();
    drop((objs, fs));
    let fs = reopen_fs(dir.path());
    assert_eq!(fs.export_id().unwrap(), export);
    assert_eq!(
        FileObjects::new(fs)
            .unwrap()
            .head_object(DATASET, "dir/persisted")
            .unwrap(),
        persisted
    );
}

#[test]
fn concurrent_write_conflict_owned_read_and_idempotent_publication_reopen() {
    struct MutatingWriter {
        fs: Arc<Fs>,
        inode: u64,
        bytes: Vec<u8>,
        mutated: bool,
    }
    impl Write for MutatingWriter {
        fn write(&mut self, input: &[u8]) -> std::io::Result<usize> {
            self.bytes.extend_from_slice(input);
            if !self.mutated {
                self.mutated = true;
                self.fs.write(self.inode, 64 * 1024, b"new").unwrap();
            }
            Ok(input.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    for owned in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let fs = create_fs(dir.path());
        let objs = FileObjects::new(fs.clone()).unwrap();
        let obj = put_any(&objs, "file", &vec![7u8; 128 * 1024], b"");
        let mut out = MutatingWriter {
            fs: fs.clone(),
            inode: fs.lookup(1, "file").unwrap(),
            bytes: Vec::new(),
            mutated: false,
        };
        let res = if owned {
            let r = objs.open_read(DATASET, "file").unwrap().unwrap();
            r.body.copy(0, r.object.size, &mut out)
        } else {
            objs.get_range(&obj, 0, obj.size, &mut out)
        };
        assert!(matches!(res, Err(Error::Conflict(_))) && out.bytes.len() == 64 * 1024);
    }

    // Publication idempotency across delete+recreate+reopen, conflict detection, and concurrent race.
    struct Unreadable;
    impl Read for Unreadable {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            panic!("must not read")
        }
    }
    let req = PublicationRequest {
        dataset_id: DATASET,
        key: "dir/published".into(),
        request_id: ChunkId::from_bytes(b"request"),
        signature: ChunkId::from_bytes(b"sig"),
        condition: ObjectCondition::Missing,
        application_metadata: b"orig".to_vec(),
    };
    let dir = tempfile::tempdir().unwrap();
    let orig = {
        let objs = FileObjects::new(create_fs(dir.path())).unwrap();
        let recv = objs.publication().unwrap();
        let o = recv
            .put_object_once(&req, &mut &b"original"[..])
            .unwrap()
            .into_info();
        assert_eq!(o.mutation, Some(ObjectMutation::Created));
        objs.delete_object(DATASET, &req.key, ObjectCondition::Any)
            .unwrap();
        let recreated = objs
            .put_object(
                DATASET,
                &req.key,
                &mut &b"replacement"[..],
                ObjectCondition::Missing,
                b"repl",
            )
            .unwrap()
            .into_info();
        assert_eq!(recreated.mutation, Some(ObjectMutation::Created));
        let replay = recv
            .put_object_once(&req, &mut Unreadable)
            .unwrap()
            .into_info();
        assert_eq!(replay, o);
        assert_eq!(replay.mutation, Some(ObjectMutation::Replayed));
        let replaced = objs
            .put_object(
                DATASET,
                &req.key,
                &mut &b"replacement"[..],
                ObjectCondition::Any,
                b"repl",
            )
            .unwrap()
            .into_info();
        assert_eq!(replaced.mutation, Some(ObjectMutation::Replaced));
        o
    };
    let objs = FileObjects::new(reopen_fs(dir.path())).unwrap();
    let recv = objs.publication().unwrap();
    assert_eq!(recv.lookup_publication(&req).unwrap(), Some(orig.clone()));
    let replay = recv
        .put_object_once(&req, &mut Unreadable)
        .unwrap()
        .into_info();
    assert_eq!(replay, orig);
    assert_eq!(replay.mutation, Some(ObjectMutation::Replayed));
    assert_eq!(read_all(&objs, &req.key).unwrap(), b"replacement");
    for m in 0..4 {
        let mut ch = req.clone();
        match m {
            0 => ch.key = "other".into(),
            1 => ch.signature = ChunkId::from_bytes(b"diff"),
            2 => ch.application_metadata.push(0),
            _ => ch.condition = ObjectCondition::Any,
        }
        assert!(matches!(
            recv.lookup_publication(&ch),
            Err(Error::Conflict(_))
        ));
        assert!(matches!(
            recv.put_object_once(&ch, &mut Unreadable),
            Err(Error::Conflict(_))
        ));
    }
}

#[test]
fn list_objects_after_inside_leaf_directory_without_subdirs_succeeds() {
    let dir = tempfile::tempdir().unwrap();
    let fs = create_fs(dir.path());
    let objs = FileObjects::new(fs).unwrap();

    for i in 0..12usize {
        let key = format!("a/leaf/item-{i:02}");
        put_any(&objs, &key, format!("body-{i}").as_bytes(), b"");
    }

    let first_page = objs
        .list_objects(DATASET, "a/leaf/", Some("a/leaf/item-04"), 4)
        .unwrap();
    let first_keys: Vec<&str> = first_page.objects.iter().map(|o| o.key.as_str()).collect();
    assert_eq!(
        first_keys,
        vec![
            "a/leaf/item-05",
            "a/leaf/item-06",
            "a/leaf/item-07",
            "a/leaf/item-08",
        ]
    );
    assert_eq!(first_page.next_cursor.as_deref(), Some("a/leaf/item-08"));

    let tail_page = objs
        .list_objects(DATASET, "a/leaf/", first_page.next_cursor.as_deref(), 10)
        .unwrap();
    let tail_keys: Vec<&str> = tail_page.objects.iter().map(|o| o.key.as_str()).collect();
    assert_eq!(
        tail_keys,
        vec!["a/leaf/item-09", "a/leaf/item-10", "a/leaf/item-11"]
    );
    assert!(tail_page.next_cursor.is_none());
}
