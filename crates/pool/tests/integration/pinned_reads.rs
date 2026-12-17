use crate::support::{CountingSink, create_image, pattern_bytes as input};
use contracts::files::{EntryCondition, FileKind, FileSetAttributes};
use contracts::{
    ObjectService,
    frames::{FrameCredit, FrameSink},
};
use filesystem::BLOCK_BYTES;
use model::{DatasetId, Error, ObjectCondition};
use pool::Pool;
use std::time::Duration;

#[test]
fn pinned_files_listing_unaligned_overlay_and_owned_frames_survive_mutations() {
    let dir = tempfile::tempdir().unwrap();
    let dataset = DatasetId(7);

    {
        let path =
            create_image(dir.path(), "files.img", 32 << 20, volume::Limits::default()).unwrap();
        let mut expected = input(15 * BLOCK_BYTES, 91);
        let (inode, previous);
        {
            let pool = Pool::open(std::slice::from_ref(&path), volume::Limits::default()).unwrap();
            let files = pool.filesystem(dataset, true).unwrap();
            let shared = filesystem::objects::FileObjects::new(files.clone()).unwrap();
            for key in ["dense/a/x", "dense/a-", "dense/a.", "dense/a0", "dense/aé"] {
                shared
                    .put_object(
                        dataset,
                        key,
                        &mut &b"data"[..],
                        ObjectCondition::Missing,
                        b"meta",
                    )
                    .unwrap();
            }
            let dense = files.lookup(files.root(), "dense").unwrap();
            let a0 = files.lookup(dense, "a0").unwrap();
            for index in (0..112).rev() {
                files.link(a0, dense, &format!("z{index:03}")).unwrap();
            }
            let sparse = files
                .create_node(
                    files.root(),
                    "sparse",
                    FileKind::Directory,
                    &FileSetAttributes::default(),
                    None,
                )
                .unwrap();
            for index in 0..64 {
                files
                    .create_node(
                        sparse,
                        &format!("a{index:03}"),
                        FileKind::Directory,
                        &FileSetAttributes::default(),
                        None,
                    )
                    .unwrap();
            }
            shared
                .put_object(
                    dataset,
                    "sparse/z",
                    &mut &b"last"[..],
                    ObjectCondition::Missing,
                    &[],
                )
                .unwrap();

            let nested = files
                .create_node(
                    files.root(),
                    "nested",
                    FileKind::Directory,
                    &FileSetAttributes::default(),
                    None,
                )
                .unwrap();
            inode = files
                .replace_object(
                    nested,
                    "mixed",
                    &mut expected.as_slice(),
                    EntryCondition::Any,
                    &[],
                )
                .unwrap()
                .0
                .inode;
            previous = files.getattr(inode).unwrap();
            let changed = [23; BLOCK_BYTES];
            files
                .write(inode, 4 * BLOCK_BYTES as u64, &changed)
                .unwrap();
            expected[4 * BLOCK_BYTES..5 * BLOCK_BYTES].copy_from_slice(&changed);
            expected.resize(17 * BLOCK_BYTES, 0);
            files
                .setattr(
                    inode,
                    &FileSetAttributes {
                        size: Some(expected.len() as u64),
                        ..Default::default()
                    },
                )
                .unwrap();
        }

        let pool = Pool::open(
            &[path],
            volume::Limits {
                max_read_views: 1,
                ..Default::default()
            },
        )
        .unwrap();
        let (store, files) = (
            pool.raw_store_with_cap(volume::RawStoreTestCapability::acquire()),
            pool.filesystem(dataset, false).unwrap(),
        );
        let shared = filesystem::objects::FileObjects::new(files.clone()).unwrap();

        let before = store.telemetry().reads;
        let page = shared
            .list_objects(dataset, "dense/", Some("dense/a-"), 2)
            .unwrap();
        let first_reads = store.telemetry().reads - before;
        let next = shared
            .list_objects(dataset, "dense/", page.next_cursor.as_deref(), 2)
            .unwrap();
        let all = shared.list_objects(dataset, "dense/", None, 128).unwrap();
        assert_eq!(
            page.objects
                .iter()
                .map(|o| o.key.as_str())
                .collect::<Vec<_>>(),
            ["dense/a.", "dense/a/x"]
        );
        assert_eq!(
            next.objects
                .iter()
                .map(|o| o.key.as_str())
                .collect::<Vec<_>>(),
            ["dense/a0", "dense/aé"]
        );
        assert!(all.objects.len() == 117 && first_reads < all.objects.len() as u64);

        let sparse_page = shared
            .list_objects(
                dataset,
                "sparse/",
                Some(&format!("sparse/{}", "a".repeat(256))),
                1,
            )
            .unwrap();
        assert_eq!(
            (
                sparse_page.objects.len(),
                sparse_page.objects[0].key.as_str(),
                sparse_page.next_cursor,
                store.activity().read_views
            ),
            (1, "sparse/z", None, 0)
        );

        let current = files.getattr(inode).unwrap();
        let mut output = vec![9; 16 * BLOCK_BYTES];
        assert!(matches!(
            files.read_version(inode, previous.generation, previous.change, 1, &mut output),
            Err(filesystem::model::Error::Conflict)
        ));
        assert!(output.iter().all(|b| *b == 9));
        assert_eq!(
            files
                .read_version(inode, current.generation, current.change, 1, &mut output)
                .unwrap(),
            output.len()
        );
        assert_eq!(output, expected[1..=output.len()]);

        let key = "nested/mixed";
        assert_eq!(shared.head_object(dataset, key).unwrap().size, current.size);
        assert!(matches!(
            shared.head_object(dataset, "nested"),
            Err(Error::NotFound)
        ));
        assert!(matches!(
            shared.head_object(dataset, "nested/mixed/child"),
            Err(Error::Conflict(_))
        ));
        assert!(matches!(
            shared.head_object(dataset, "nested//mixed"),
            Err(Error::InvalidArgument(_))
        ));

        let selected = shared.open_read(dataset, key).unwrap().unwrap();
        assert!(
            !selected.body.supports_frames()
                && store.activity().read_views == 1
                && pool.drain(Duration::from_millis(5)).is_err()
        );
        output.clear();
        selected
            .body
            .copy(1, (16 * BLOCK_BYTES) as u64, &mut output)
            .unwrap();
        assert!(output == expected[1..=output.len()] && store.activity().read_views == 0);
        pool.drain(Duration::from_secs(1)).unwrap();
    }

    {
        let path = create_image(
            dir.path(),
            "frames.img",
            32 << 20,
            volume::Limits::default(),
        )
        .unwrap();
        let pool = Pool::open(&[path], volume::Limits::default()).unwrap();
        let (objects, other) = (
            pool.tenant_protocol_objects("frames").unwrap(),
            pool.tenant_protocol_objects("other").unwrap(),
        );
        let data = vec![5; 800000];
        let obj = objects
            .put_object(
                dataset,
                "blob",
                &mut &data[..],
                ObjectCondition::Missing,
                &[],
            )
            .unwrap()
            .into_info();
        let mut sink = CountingSink::default();
        objects
            .verified_frames(&obj)
            .unwrap()
            .get_range_frames(&obj, 0, obj.size, &mut sink)
            .unwrap();
        assert!(
            (&sink.data, sink.copied) == (&data, 0)
                && matches!(other.head_object(dataset, "blob"), Err(Error::NotFound))
        );

        let files = pool.filesystem(dataset, true).unwrap();
        let shared = filesystem::objects::FileObjects::new(files.clone()).unwrap();
        let shared_obj = shared
            .put_object(
                dataset,
                "shared",
                &mut &data[..],
                ObjectCondition::Missing,
                &[],
            )
            .unwrap()
            .into_info();
        let before = pool.blob().frame_read_stats();
        let mut sink = CountingSink::default();
        shared
            .verified_frames(&shared_obj)
            .unwrap()
            .get_range_frames(&shared_obj, 0, shared_obj.size, &mut sink)
            .unwrap();
        assert!(
            (&sink.data, sink.copied) == (&data, 0)
                && pool.blob().frame_read_stats().chunks > before.chunks
        );

        let opened_before_patch = shared.open_read(dataset, "shared").unwrap().unwrap();
        assert!(opened_before_patch.body.supports_frames());
        let inode = files.lookup(files.root(), "shared").unwrap();
        files.write(inode, 100, b"patched").unwrap();
        let mut sel = CountingSink::default();
        opened_before_patch
            .body
            .frames(0, opened_before_patch.object.size, &mut sel)
            .unwrap();
        assert_eq!((&sel.data, sel.copied), (&data, 0));

        let pinned_overlay = shared.open_read(dataset, "shared").unwrap().unwrap();
        assert!(!pinned_overlay.body.supports_frames());
        let patched = shared.head_object(dataset, "shared").unwrap();
        let mut sink = CountingSink::default();
        shared
            .verified_frames(&patched)
            .unwrap()
            .get_range_frames(&patched, 0, patched.size, &mut sink)
            .unwrap();
        let mut expected = data;
        expected[100..107].copy_from_slice(b"patched");
        assert_eq!((sink.data, sink.copied), (expected.clone(), expected.len()));

        let mut wrong = patched;
        if let model::ObjectReference::File(ref mut r) = wrong.reference {
            r.export_id[0] ^= 1;
        }
        let mut bad_sink = CountingSink::default();
        assert!(
            shared
                .verified_frames(&wrong)
                .unwrap()
                .get_range_frames(&wrong, 0, 1, &mut bad_sink)
                .is_err()
                && bad_sink.data.is_empty()
        );

        files.write(inode, 100, b"mutated").unwrap();
        shared
            .put_object(
                dataset,
                "shared",
                &mut &b"replacement"[..],
                ObjectCondition::Any,
                b"new",
            )
            .unwrap();
        shared
            .delete_object(dataset, "shared", ObjectCondition::Any)
            .unwrap();
        let mut overlay_out = Vec::new();
        pinned_overlay
            .body
            .copy(0, pinned_overlay.object.size, &mut overlay_out)
            .unwrap();
        assert!(
            overlay_out == expected
                && pool
                    .raw_store_with_cap(volume::RawStoreTestCapability::acquire())
                    .activity()
                    .read_views
                    == 0
        );
    }
}

struct LastFrame {
    store: std::sync::Arc<volume::Store>,
    last: Option<bytes::Bytes>,
    seen: usize,
    peak_views: usize,
}
impl FrameSink for LastFrame {
    fn frame_bytes(&self) -> usize {
        65536
    }
    fn reserve_credit(&mut self) -> model::Result<FrameCredit> {
        Ok(Box::new(()))
    }
    fn push(&mut self, _: FrameCredit, bytes: bytes::Bytes) -> model::Result<()> {
        self.peak_views = self.peak_views.max(self.store.activity().read_views);
        self.seen += bytes.len();
        self.last = Some(bytes);
        Ok(())
    }
    fn push_copy(&mut self, _: FrameCredit, _: &[u8]) -> model::Result<()> {
        panic!("must not copy")
    }
}

#[test]
fn pinned_native_object_reads_and_frames_survive_overwrite_drain_gc_and_reject_bad_stage() {
    let dir = tempfile::tempdir().unwrap();
    {
        let path = create_image(
            dir.path(),
            "native.img",
            32 << 20,
            volume::Limits {
                max_read_views: 2,
                ..Default::default()
            },
        )
        .unwrap();
        let bytes = input(400000, 91);
        {
            let pool = Pool::open(
                std::slice::from_ref(&path),
                volume::Limits {
                    max_read_views: 2,
                    ..Default::default()
                },
            )
            .unwrap();
            let (service, other) = (
                pool.protocol_objects("pinned").unwrap(),
                pool.protocol_objects("other").unwrap(),
            );
            let source = service
                .put_object(
                    pool::SYSTEM_DATASET,
                    "source",
                    &mut &bytes[..],
                    ObjectCondition::Missing,
                    b"original",
                )
                .unwrap()
                .into_info();
            let cloning = service.cloning().unwrap();
            let alias = cloning
                .clone_object(
                    cloning.domain_id(),
                    &source,
                    "alias",
                    ObjectCondition::Missing,
                    b"alias",
                )
                .unwrap();
            service
                .delete_object(pool::SYSTEM_DATASET, "source", ObjectCondition::Any)
                .unwrap();

            let store = pool.raw_store_with_cap(volume::RawStoreTestCapability::acquire());
            let reads = store.telemetry().reads;
            let reply = service
                .open_read(pool::SYSTEM_DATASET, "alias")
                .unwrap()
                .unwrap();
            assert_eq!(
                (
                    store.telemetry().reads - reads,
                    reply.object.clone(),
                    store.activity().read_views
                ),
                (2, alias, 1)
            );
            service
                .put_object(
                    pool::SYSTEM_DATASET,
                    "alias",
                    &mut &bytes[..],
                    ObjectCondition::Any,
                    b"kept",
                )
                .unwrap();
            assert!(matches!(
                other.open_read(pool::SYSTEM_DATASET, "alias").unwrap(),
                Err(Error::NotFound)
            ));

            let unrelated = store.snapshot().unwrap();
            let mut sink = LastFrame {
                store: store.clone(),
                last: None,
                seen: 0,
                peak_views: 0,
            };
            assert!(reply.body.supports_frames());
            reply.body.frames(0, reply.object.size, &mut sink).unwrap();
            assert_eq!((sink.seen, sink.peak_views), (bytes.len(), 2));
            drop(unrelated);
            assert!(
                store.activity().read_views == 1 && pool.drain(Duration::from_millis(5)).is_err()
            );
            let retained = store.budget_stats().used_bytes;
            drop(sink.last.take());
            assert!(
                store.activity().read_views == 0
                    && retained - store.budget_stats().used_bytes >= 2 * 1024 * 1024
            );
            drop((sink, other, service, store));
            pool.drain(Duration::from_secs(1)).unwrap();
            pool::gc::sweep_indexed(&pool).unwrap();
        }
        let reopened = Pool::open(
            &[path],
            volume::Limits {
                max_read_views: 2,
                ..Default::default()
            },
        )
        .unwrap();
        let reply = reopened
            .protocol_objects("pinned")
            .unwrap()
            .open_read(pool::SYSTEM_DATASET, "alias")
            .unwrap()
            .unwrap();
        let mut actual = Vec::new();
        reply.body.copy(0, reply.object.size, &mut actual).unwrap();
        assert_eq!(actual, bytes);
    }

    {
        let img = create_image(
            dir.path(),
            "one-view.img",
            32 << 20,
            volume::Limits {
                max_read_views: 1,
                ..Default::default()
            },
        )
        .unwrap();
        let pool = Pool::open(
            &[img],
            volume::Limits {
                max_read_views: 1,
                ..Default::default()
            },
        )
        .unwrap();
        let service = pool.protocol_objects("one-view").unwrap();
        service
            .put_object(
                pool::SYSTEM_DATASET,
                "data",
                &mut &b"selected bytes"[..],
                ObjectCondition::Missing,
                &[],
            )
            .unwrap();
        let mut output = Vec::new();
        let bad = service
            .open_read(pool::SYSTEM_DATASET, "data")
            .unwrap()
            .unwrap();
        assert!(
            matches!(
                bad.body.copy(u64::MAX, 1, &mut output),
                Err(Error::InvalidArgument(_))
            ) && output.is_empty()
                && pool
                    .raw_store_with_cap(volume::RawStoreTestCapability::acquire())
                    .activity()
                    .read_views
                    == 0
        );

        let reply = service
            .open_read(pool::SYSTEM_DATASET, "data")
            .unwrap()
            .unwrap();
        assert!(!reply.body.supports_frames() && pool.drain(Duration::from_millis(5)).is_err());
        reply.body.copy(2, 5, &mut output).unwrap();
        assert!(
            output == b"lecte"
                && pool
                    .raw_store_with_cap(volume::RawStoreTestCapability::acquire())
                    .activity()
                    .read_views
                    == 0
        );

        let bad_img = create_image(
            dir.path(),
            "bad-stage.img",
            32 << 20,
            volume::Limits::default(),
        )
        .unwrap();
        let bad_pool = Pool::open(&[bad_img], volume::Limits::default()).unwrap();
        let bad_svc = bad_pool.protocol_objects("bad-stage").unwrap();
        let bad_obj = bad_svc
            .put_object(
                pool::SYSTEM_DATASET,
                "data",
                &mut &b"body"[..],
                ObjectCondition::Missing,
                &[],
            )
            .unwrap()
            .into_info();
        let model::ObjectReference::Blob(bad_receipt) = bad_obj.reference else {
            panic!()
        };
        let mut key = pool::blob::PREFIX.to_vec();
        key.push(b's');
        key.extend(bad_receipt.dataset_id.0.to_be_bytes());
        key.extend(bad_receipt.operation_id.0.to_be_bytes());
        bad_pool
            .raw_store_with_cap(volume::RawStoreTestCapability::acquire())
            .transaction(|tx| {
                let mut b = tx.get(&key)?.unwrap().to_vec();
                b[29] ^= 1;
                tx.put(&key, &b)
            })
            .unwrap();
        let reply = bad_svc
            .open_read(pool::SYSTEM_DATASET, "data")
            .unwrap()
            .unwrap();
        let mut out = Vec::new();
        assert!(
            matches!(
                reply.body.copy(0, reply.object.size, &mut out),
                Err(Error::Corruption(_))
            ) && out.is_empty()
                && bad_pool
                    .raw_store_with_cap(volume::RawStoreTestCapability::acquire())
                    .activity()
                    .read_views
                    == 0
        );
    }
}
