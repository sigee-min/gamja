use crate::support::{create_image, pattern_bytes as input, raw_store};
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
    let lim2 = volume::Limits {
        max_read_views: 2,
        ..Default::default()
    };
    let path = create_image(dir.path(), "native.img", 32 << 20, lim2.clone()).unwrap();
    let bytes = input(400_000, 91);
    {
        let pool = Pool::open(std::slice::from_ref(&path), lim2.clone()).unwrap();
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
                b"orig",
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

        let store = raw_store(&pool);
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
        assert!(store.activity().read_views == 1 && pool.drain(Duration::from_millis(5)).is_err());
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
    let reopened = Pool::open(&[path], lim2).unwrap();
    let reply = reopened
        .protocol_objects("pinned")
        .unwrap()
        .open_read(pool::SYSTEM_DATASET, "alias")
        .unwrap()
        .unwrap();
    let mut actual = Vec::new();
    reply.body.copy(0, reply.object.size, &mut actual).unwrap();
    assert_eq!(actual, bytes);

    // One-view limit + bad range + corrupt stage fail closed.
    let lim1 = volume::Limits {
        max_read_views: 1,
        ..Default::default()
    };
    let img = create_image(dir.path(), "one-view.img", 32 << 20, lim1.clone()).unwrap();
    let pool = Pool::open(&[img], lim1).unwrap();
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
    let mut out = Vec::new();
    let bad = service
        .open_read(pool::SYSTEM_DATASET, "data")
        .unwrap()
        .unwrap();
    assert!(
        matches!(
            bad.body.copy(u64::MAX, 1, &mut out),
            Err(Error::InvalidArgument(_))
        ) && out.is_empty()
            && raw_store(&pool).activity().read_views == 0
    );
    let reply = service
        .open_read(pool::SYSTEM_DATASET, "data")
        .unwrap()
        .unwrap();
    assert!(!reply.body.supports_frames() && pool.drain(Duration::from_millis(5)).is_err());
    reply.body.copy(2, 5, &mut out).unwrap();
    assert!(out == b"lecte" && raw_store(&pool).activity().read_views == 0);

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
    let model::ObjectReference::Blob(r) = bad_obj.reference else {
        panic!()
    };
    let mut key = [pool::blob::PREFIX, b"s"].concat();
    key.extend(r.dataset_id.0.to_be_bytes());
    key.extend(r.operation_id.0.to_be_bytes());
    raw_store(&bad_pool)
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
    out.clear();
    assert!(
        matches!(
            reply.body.copy(0, reply.object.size, &mut out),
            Err(Error::Corruption(_))
        ) && out.is_empty()
            && raw_store(&bad_pool).activity().read_views == 0
    );
}
