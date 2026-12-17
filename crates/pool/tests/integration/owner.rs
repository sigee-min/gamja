use contracts::files::{FileKind, FileSetAttributes};

use model::{DatasetId, ObjectCondition};
use pool::{Pool, SYSTEM_DATASET};
use std::{io::Cursor, time::Duration};

#[test]
fn one_raw_image_owns_objects_and_inode_blocks() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("volume.img");
    {
        let pool = Pool::create_image(&path, 32 << 20, volume::Limits::default()).unwrap();
        let objects = pool.offline_user_objects();
        let body = vec![b'a'; 200_000];
        let object = objects
            .put_object(
                DatasetId(1),
                "object",
                &mut Cursor::new(&body),
                ObjectCondition::Missing,
                b"attributes",
            )
            .unwrap()
            .into_info();
        assert_eq!(object.application_metadata, b"attributes");
        let mut range = Vec::new();
        objects.get_range(&object, 65530, 40, &mut range).unwrap();
        assert!(
            range == body[65530..65570] && objects.head_object(SYSTEM_DATASET, "private").is_err()
        );

        let fs = pool.filesystem(DatasetId(2), true).unwrap();
        let inode = fs
            .create_node(1, "file", FileKind::File, &Default::default(), None)
            .unwrap();
        fs.write(inode, 65530, b"abcdefghijklmnop").unwrap();
        fs.setattr(
            inode,
            &FileSetAttributes {
                size: Some(65533),
                ..Default::default()
            },
        )
        .unwrap();
        fs.setattr(
            inode,
            &FileSetAttributes {
                size: Some(65560),
                ..Default::default()
            },
        )
        .unwrap();

        let mut entries: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        entries.sort();
        assert_eq!(entries, vec![std::ffi::OsString::from("volume.img")]);
    }
    let pool = Pool::open(&[path], volume::Limits::default()).unwrap();
    let fs = pool.filesystem(DatasetId(2), false).unwrap();
    let mut bytes = [9; 30];
    fs.read(fs.lookup(1, "file").unwrap(), 65530, &mut bytes)
        .unwrap();
    assert!(&bytes[..3] == b"abc" && bytes[3..].iter().all(|v| *v == 0));
}

#[test]
fn drained_local_expansion_retains_identity_without_rehashing_existing_objects() {
    let dir = tempfile::tempdir().unwrap();
    let (first, second) = (dir.path().join("first.img"), dir.path().join("second.img"));
    let id;
    {
        let pool = Pool::create_image(&first, 16 << 20, volume::Limits::default()).unwrap();
        id = pool.id();
        let objects = pool.offline_user_objects();
        objects
            .put_object(
                DatasetId(1),
                "before",
                &mut Cursor::new(b"payload"),
                ObjectCondition::Missing,
                &[],
            )
            .unwrap();
        let snapshot = pool
            .raw_store_with_cap(volume::RawStoreTestCapability::acquire())
            .snapshot()
            .unwrap();
        assert!(
            pool.drain(Duration::from_millis(1)).is_err()
                && objects.head_object(DatasetId(1), "before").is_err()
        );
        drop(snapshot);
        pool.drain(Duration::from_secs(2)).unwrap();
        assert_eq!(
            (pool.join_image(&second, 16 << 20).unwrap(), pool.id()),
            (1, id)
        );
    }
    let pool = Pool::open(&[second.clone(), first.clone()], volume::Limits::default()).unwrap();
    assert_eq!(pool.id(), id);
    let objects = pool.offline_user_objects();
    let object = objects.head_object(DatasetId(1), "before").unwrap();
    let mut bytes = Vec::new();
    objects
        .get_range(&object, 0, object.size, &mut bytes)
        .unwrap();
    assert_eq!(bytes, b"payload");
    drop(objects);
    pool.drain(Duration::from_secs(2)).unwrap();
    pool.grow_image(1, 192 * 1024 * 1024).unwrap();
    drop(pool);
    let pool = Pool::open(&[first, second], volume::Limits::default()).unwrap();
    assert_eq!(pool.stats().unwrap().devices[1].capacity, 192 * 1024 * 1024);

    let dataset = DatasetId(3);
    let (mut namespace, mut catalogue) =
        (b"filesystem/".to_vec(), b"\x80pool/filesystem/".to_vec());
    namespace.extend(dataset.0.to_be_bytes());
    catalogue.extend(dataset.0.to_be_bytes());
    let db = volume::kv::Database::raw(
        pool.raw_store_with_cap(volume::RawStoreTestCapability::acquire()),
        &namespace,
    )
    .unwrap();
    let res =
        pool::Files::initialize_with_commit(db, dataset, pool.metadata(), pool.blob(), |tx| {
            tx.with_native(|raw| raw.put(&catalogue, b"v1"))?;
            Err(filesystem::model::Error::Resource)
        });
    assert!(
        matches!(res, Err(filesystem::model::Error::Resource))
            && pool
                .raw_store_with_cap(volume::RawStoreTestCapability::acquire())
                .get(&catalogue)
                .unwrap()
                .is_none()
    );
    assert!(matches!(
        pool.filesystem(dataset, false),
        Err(model::Error::NotFound)
    ));

    let files = pool.filesystem(dataset, true).unwrap();
    let inode = files
        .create_node(
            files.root(),
            "kept",
            FileKind::File,
            &Default::default(),
            None,
        )
        .unwrap();
    files.write(inode, 0, b"do not reset").unwrap();
    let export = files.export_id().unwrap();
    let db = volume::kv::Database::raw(
        pool.raw_store_with_cap(volume::RawStoreTestCapability::acquire()),
        &namespace,
    )
    .unwrap();
    assert!(matches!(
        pool::Files::initialize(db, dataset, pool.metadata(), pool.blob()),
        Err(filesystem::model::Error::Exists)
    ));
    assert_eq!(
        (
            files.export_id().unwrap(),
            files.lookup(files.root(), "kept").unwrap()
        ),
        (export, inode)
    );
    let mut readback = [0; 12];
    assert_eq!(
        (files.read(inode, 0, &mut readback).unwrap(), &readback[..]),
        (12, b"do not reset".as_slice())
    );
}
