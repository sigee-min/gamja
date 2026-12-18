use crate::support::{create_image, pattern_bytes as input};
use contracts::frames::{FrameCredit, FrameSink};
use model::{Error, ObjectCondition};
use pool::Pool;
use std::time::Duration;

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
