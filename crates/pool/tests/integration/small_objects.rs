use crate::support::{Unreadable, create_pool as create, read_object as read};
use contracts::{DecisionOutbox, MetadataPort, ObjectService, puts::PutPreparation};
use model::*;
use pool::Pool;
use std::{io::Cursor, sync::Arc, time::Duration};
use volume::device::{FaultAction, FaultInjection};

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
        assert!(pool.metadata().scan_outbox(None, 128).unwrap().is_empty());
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
        assert!(pool.metadata().scan_outbox(None, 128).unwrap().is_empty());
    }
}
