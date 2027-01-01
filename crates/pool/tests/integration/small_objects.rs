use crate::support::{Unreadable, create_pool as create, read_object as read};
use contracts::{MetadataPort, ObjectService, puts::PutPreparation};
use model::{
    log::{LogCapture, LogLevel},
    *,
};
use pool::{Pool, approval::Owner};
use std::{
    io::Cursor,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};
use volume::{
    device::{FaultAction, FaultInjection},
    kv::{PublicationPolicy, Retained},
};

#[test]
fn small_objects_publish_payload_namespace_and_terminal_decision_in_one_root() {
    let (_dir, path, pool) = create("small.img", 32 << 20);
    let service = pool.offline_user_objects();
    for size in [0, 4096, 65536, 1024 * 1024] {
        let bytes = vec![size as u8; size];
        let object = service
            .put_object(
                DatasetId(2),
                &format!("key-{size}"),
                &mut Cursor::new(&bytes),
                ObjectCondition::Missing,
                b"attributes",
            )
            .unwrap()
            .into_info();
        assert_eq!(
            (
                read(service.as_ref(), &object),
                object.application_metadata.as_slice()
            ),
            (bytes, b"attributes".as_slice())
        );
        let ObjectReference::Blob(receipt) = &object.reference else {
            panic!()
        };
        assert!(matches!(
            pool.metadata()
                .decision(DatasetId(2), receipt.operation_id)
                .unwrap(),
            OperationDecision::Committed(_)
        ));
    }
    drop((service, pool));
    let reopened = Pool::open(&[path], volume::Limits::default()).unwrap();
    let svc = reopened.offline_user_objects();
    assert_eq!(
        read(
            svc.as_ref(),
            &svc.head_object(DatasetId(2), "key-4096").unwrap()
        ),
        vec![0; 4096]
    );
}

#[test]
fn protocol_publication_put_object_once_is_idempotent_and_durable_across_reopen() {
    let (_dir, path, pool) = create("small.img", 32 << 20);
    let system = pool.protocol_objects("protocol-a").unwrap();
    let request = PublicationRequest {
        dataset_id: pool::SYSTEM_DATASET,
        key: "published".into(),
        request_id: ChunkId::from_bytes(b"request"),
        signature: ChunkId::from_bytes(b"input"),
        condition: ObjectCondition::Missing,
        application_metadata: b"ledger".to_vec(),
    };
    let pub_obj = system
        .publication()
        .unwrap()
        .put_object_once(&request, &mut Cursor::new(b"receiver-body"))
        .unwrap()
        .into_info();
    assert_eq!(
        system
            .publication()
            .unwrap()
            .put_object_once(&request, &mut Unreadable)
            .unwrap()
            .into_info(),
        pub_obj
    );
    drop((system, pool));

    let reopened = Pool::open(&[path], volume::Limits::default()).unwrap();
    assert_eq!(
        reopened
            .protocol_objects("protocol-a")
            .unwrap()
            .publication()
            .unwrap()
            .lookup_publication(&request)
            .unwrap(),
        Some(pub_obj)
    );
}

#[test]
fn every_atomic_append_cow_flush_and_publication_failure_recovers_only_complete_graph() {
    let publish = |service: &Arc<dyn ObjectService>| {
        let bytes = b"new body".to_vec();
        let Some(PutPreparation::Buffered(plan)) = service
            .clone()
            .prepare_put(DatasetId(2), "candidate", bytes.len())
            .unwrap()
        else {
            panic!()
        };
        plan.publish(bytes, ObjectCondition::Missing, b"attrs")
    };
    let (_dir, _path, pool) = create("small.img", 32 << 20);
    let service = pool.offline_user_objects();
    service
        .put_object(
            DatasetId(2),
            "seed",
            &mut Cursor::new(b"seed"),
            ObjectCondition::Any,
            &[],
        )
        .unwrap();
    let tx = pool.raw_store_with_cap(volume::RawStoreTestCapability::acquire());
    {
        let mut w = tx.begin_write().unwrap();
        w.inject_fault(None).unwrap();
        w.abort().unwrap();
    }
    publish(&service).unwrap();
    pool.raw_store_with_cap(volume::RawStoreTestCapability::acquire())
        .flush_delta_overlay()
        .unwrap();
    drop(service);
    pool.drain(Duration::from_secs(1)).unwrap();
    let events = tx.maintenance(|s| Ok(s.group().io_events())).unwrap() - 5;
    drop((tx, pool));

    for event in 1..=events {
        let (_dir, path, pool) = create("small.img", 32 << 20);
        let service = pool.offline_user_objects();
        let seed = service
            .put_object(
                DatasetId(2),
                "seed",
                &mut Cursor::new(b"seed"),
                ObjectCondition::Any,
                &[],
            )
            .unwrap()
            .into_info();
        {
            let store = pool.raw_store_with_cap(volume::RawStoreTestCapability::acquire());
            let mut w = store.begin_write().unwrap();
            w.inject_fault(Some(FaultInjection {
                event,
                action: if event % 2 == 0 {
                    FaultAction::Tear { bytes: 211 }
                } else {
                    FaultAction::FailAfter
                },
            }))
            .unwrap();
            w.abort().unwrap();
        }
        assert!(
            publish(&service)
                .and_then(|_| pool
                    .raw_store_with_cap(volume::RawStoreTestCapability::acquire())
                    .flush_delta_overlay()
                    .map(|_| ()))
                .is_err(),
            "event {event} should inject failure"
        );
        drop((service, pool));

        let pool = Pool::open(&[path], volume::Limits::default()).unwrap();
        let service = pool.offline_user_objects();
        assert_eq!(read(service.as_ref(), &seed), b"seed");
        match service.head_object(DatasetId(2), "candidate") {
            Err(Error::NotFound) => {}
            Ok(object) => {
                assert_eq!(
                    (
                        read(service.as_ref(), &object),
                        object.application_metadata.as_slice()
                    ),
                    (b"new body".to_vec(), b"attrs".as_slice())
                );
                let ObjectReference::Blob(receipt) = object.reference else {
                    panic!()
                };
                assert!(matches!(
                    pool.metadata()
                        .decision(DatasetId(2), receipt.operation_id)
                        .unwrap(),
                    OperationDecision::Committed(_)
                ));
            }
            Err(error) => panic!("event {event}: {error}"),
        }
    }
}

/// Fails the checkpoint of the next enrolled change.
#[derive(Default)]
struct FailCheckpoint(AtomicBool);

impl PublicationPolicy for FailCheckpoint {
    fn retain(&self, _: [u8; 16], _: &[(DatasetId, u64)]) -> Result<Retained> {
        Ok(Retained::default())
    }
    fn release(&self, _: &volume::Store, _: &[u8]) -> Result<Option<Retained>> {
        Ok(None)
    }
    fn enroll(
        &self,
        store: [u8; 16],
        image: contracts::storage::Replacement,
    ) -> Result<Option<Box<dyn volume::CommitGuard>>> {
        if self.0.swap(false, Ordering::SeqCst) {
            let key = contracts::storage::quota_dataset_bytes_key(image.dataset);
            pool::inject_next_guarded_counter_failure(store, &key);
        }
        Ok(None)
    }
}

#[test]
fn a_decided_delete_is_answered_when_its_checkpoint_fails() {
    const D: DatasetId = DatasetId(2);
    let (_dir, path, pool) = create("approval.img", 64 << 20);
    drop(pool);
    let open = || {
        Owner::open_for_serving(std::slice::from_ref(&path), volume::Limits::default())
            .unwrap()
            .into_runtime()
    };
    let rt = open();
    let cap = volume::RawStoreTestCapability::acquire();
    let store = rt.pool().raw_store_with_cap(cap);
    let trap = Arc::new(FailCheckpoint::default());
    store.attach_publication_policy(trap.clone()).unwrap();
    let stop = AtomicBool::new(false);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            while !stop.load(Ordering::SeqCst) {
                let _ = rt.dispatch_batch(Duration::from_millis(5));
            }
        });
        let objects = rt.user_objects();
        objects
            .put_object_bytes(D, "a", b"body", ObjectCondition::Missing, &[])
            .unwrap();
        let log = LogCapture::new(LogLevel::Error);
        trap.0.store(true, Ordering::SeqCst);
        let answer = objects.delete_object(D, "a", ObjectCondition::Any);
        let fenced = rt.require_healthy().is_err();
        stop.store(true, Ordering::SeqCst);
        answer.unwrap();
        assert!(fenced);
        assert_eq!(log.snapshot().matches("decided but not settled").count(), 1);
    });
    drop((store, trap, rt));
    assert!(open().head_object(D, "a").is_err());
}

/// With nothing dispatching, one dataset's deletes pile up behind each other.
/// They hold one entry each and stop short of the room other work needs.
#[test]
fn waiting_deletes_of_one_dataset_leave_room_for_another() {
    const FLOOD: DatasetId = DatasetId(2);
    const OTHER: DatasetId = DatasetId(3);
    let (_dir, path, pool) = create("approval.img", 64 << 20);
    drop(pool);
    let rt = Owner::open_for_serving(std::slice::from_ref(&path), volume::Limits::default())
        .unwrap()
        .into_runtime();
    let (answered, stop) = (AtomicUsize::new(0), AtomicBool::new(false));
    let dispatch = || {
        while !stop.load(Ordering::SeqCst) {
            rt.dispatch_batch(Duration::from_millis(5)).unwrap();
        }
    };
    let objects = rt.user_objects();
    std::thread::scope(|scope| {
        let dispatcher = scope.spawn(dispatch);
        for n in 0..70 {
            objects
                .put_object_bytes(FLOOD, &n.to_string(), b"x", ObjectCondition::Missing, &[])
                .unwrap();
        }
        stop.store(true, Ordering::SeqCst);
        dispatcher.join().unwrap();
        stop.store(false, Ordering::SeqCst);

        let deletes: Vec<_> = (0..70)
            .map(|n| {
                let (objects, answered) = (&objects, &answered);
                scope.spawn(move || {
                    let result = objects.delete_object(FLOOD, &n.to_string(), ObjectCondition::Any);
                    answered.fetch_add(1, Ordering::SeqCst);
                    result
                })
            })
            .collect();
        while answered.load(Ordering::SeqCst) < 30 {
            std::thread::sleep(Duration::from_millis(5));
        }
        let other = scope
            .spawn(|| objects.put_object_bytes(OTHER, "a", b"x", ObjectCondition::Missing, &[]));
        let dispatcher = scope.spawn(dispatch);
        other.join().unwrap().unwrap();
        let refused = deletes
            .into_iter()
            .map(|delete| delete.join().unwrap())
            .filter(|result| matches!(result, Err(Error::ResourceExhausted(_))))
            .count();
        assert_eq!(refused, 30);
        // Every place came back: a refused key can be deleted now.
        let left = objects.list_objects(FLOOD, "", None, 100).unwrap();
        for object in left.objects {
            objects
                .delete_object(FLOOD, &object.key, ObjectCondition::Any)
                .unwrap();
        }
        // Only the protocol's own handle deletes a protocol object.
        const SYSTEM: DatasetId = pool::SYSTEM_DATASET;
        let any = ObjectCondition::Any;
        let system = rt.approved_protocol_objects("p", |_| Ok(())).unwrap();
        system
            .put_object_bytes(SYSTEM, "row", b"body", ObjectCondition::Missing, &[])
            .unwrap();
        let row = system.head_object(SYSTEM, "row").unwrap();
        let bytes = || rt.durable_dataset_bytes_all().unwrap();
        let credit = bytes();
        let refused = [
            objects.delete_object(SYSTEM, "p/row", any),
            system.rename_object(SYSTEM, "row", "moved"),
        ];
        let kept = (system.head_object(SYSTEM, "row"), bytes());
        let deleted = [(); 2].map(|()| system.delete_object(SYSTEM, "row", any));
        let gone = (system.head_object(SYSTEM, "row"), bytes());
        stop.store(true, Ordering::SeqCst);
        dispatcher.join().unwrap();
        assert!(
            refused
                .iter()
                .all(|r| matches!(r, Err(Error::InvalidArgument(_))))
        );
        assert_eq!((kept.0.unwrap(), kept.1), (row, credit.clone()));
        deleted.into_iter().for_each(|result| result.unwrap());
        assert!(matches!(gone.0, Err(Error::NotFound)));
        assert_eq!(gone.1, credit);
        assert!(!credit.contains_key(&SYSTEM));
    });
}
