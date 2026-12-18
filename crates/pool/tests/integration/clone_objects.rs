use crate::support::{pattern_bytes, raw_store, read_object, run_online_gc};
use contracts::ObjectService;
use model::*;
use pool::Pool;
use std::io::Cursor;

fn receipt(object: &ObjectInfo) -> &PreparedReceipt {
    let ObjectReference::Blob(r) = &object.reference else {
        panic!("native Blob expected")
    };
    r
}

fn put(service: &dyn ObjectService, key: &str, body: &[u8]) -> ObjectInfo {
    service
        .put_object(
            DatasetId(7),
            key,
            &mut Cursor::new(body),
            ObjectCondition::Any,
            b"source-meta",
        )
        .unwrap()
        .into_info()
}

fn pin_store_headroom(store: &volume::Store, headroom_bytes: usize) -> volume::budget::MemoryLease {
    let mut lease = store.reserve_memory(0).unwrap();
    loop {
        let tel = store.memory_telemetry();
        let avail =
            (tel.budget.budget_bytes as usize).saturating_sub(tel.budget.used_bytes as usize);
        if avail <= headroom_bytes {
            break;
        }
        let mut step = avail - headroom_bytes;
        while step > 0 && lease.resize(lease.bytes() + step).is_err() {
            step /= 2;
        }
        if step == 0 {
            break;
        }
    }
    lease
}

#[test]
fn bounded_budget_multi_source_compose_accounts_pins_and_rolls_back_cleanly() {
    let dir = tempfile::tempdir().unwrap();
    let image = dir.path().join("compose-budget.img");
    let dataset = DatasetId(7);
    let pool = Pool::create_image(
        &image,
        128 << 20,
        volume::Limits::for_memory_budget(4 << 20).unwrap(),
    )
    .unwrap();
    let (service, blob, store) = (pool.offline_user_objects(), pool.blob(), raw_store(&pool));
    let fabric = blob.fabric().cloned().expect("native blob has SlabFabric");
    let (cloning, publication) = (service.cloning().unwrap(), service.publication().unwrap());

    let bodies: Vec<Vec<u8>> = (0u64..3)
        .map(|i| pattern_bytes(256 * 1024, 17 + i))
        .collect();
    let sources = [
        put(service.as_ref(), "part-a", &bodies[0]),
        put(service.as_ref(), "part-b", &bodies[1]),
        put(service.as_ref(), "part-c", &bodies[2]),
    ];
    let mut all_ids = Vec::new();
    for src in &sources {
        let mut cur = blob.manifest(receipt(src)).unwrap();
        while let Some((_, ptr)) = cur.next_extent().unwrap() {
            if let Some(p) = ptr {
                all_ids.push(p.content_id);
            }
        }
    }
    assert!(all_ids.len() >= 6);
    let expected_body: Vec<u8> = bodies.into_iter().flatten().collect();

    let composed_clone = cloning
        .compose_objects(
            cloning.domain_id(),
            &sources,
            "composed-clone",
            ObjectCondition::Missing,
            b"clone-meta",
        )
        .unwrap();
    assert_eq!(
        read_object(service.as_ref(), &composed_clone),
        expected_body
    );

    let pub_req = |key: &str, tag: &[u8]| PublicationRequest {
        dataset_id: dataset,
        key: key.into(),
        request_id: ChunkId::from_bytes(tag),
        signature: ChunkId::from_bytes(tag),
        condition: ObjectCondition::Missing,
        application_metadata: b"pub-meta".to_vec(),
    };
    let composed_pub = publication
        .put_composed_once(
            &pub_req("composed-pub", b"ok"),
            cloning.domain_id(),
            &sources,
        )
        .unwrap();
    assert_eq!(read_object(service.as_ref(), &composed_pub), expected_body);

    let snapshot_cas = || {
        all_ids
            .iter()
            .map(|id| fabric.cas_index().inspect_entry(*id))
            .collect::<Vec<_>>()
    };
    let cas_before = snapshot_cas();

    // Tight budget rejection: both entry points fail with ResourceExhausted and 0 leaked pins.
    {
        let _pressure = pin_store_headroom(&store, 1024);
        assert!(matches!(
            cloning.compose_objects(
                cloning.domain_id(),
                &sources,
                "rejected-clone",
                ObjectCondition::Missing,
                &[]
            ),
            Err(Error::ResourceExhausted(_))
        ));
        assert!(matches!(
            publication.put_composed_once(
                &pub_req("rejected-pub", b"rej"),
                cloning.domain_id(),
                &sources
            ),
            Err(Error::ResourceExhausted(_))
        ));
    }
    assert!(
        service.head_object(dataset, "rejected-clone").is_err()
            && service.head_object(dataset, "rejected-pub").is_err()
    );
    assert_eq!(snapshot_cas(), cas_before);

    // Collision rollback & retry for compose_objects + reservation mismatch rollback for put_composed_once.
    contracts::MetadataPort::begin_upload(
        pool.metadata().as_ref(),
        &UploadRequest {
            dataset_id: dataset,
            operation_id: OperationId(receipt(&composed_pub).operation_id.0 + 1),
            key: "collision-slot".into(),
            expected_generation: 0,
        },
    )
    .unwrap();
    let retried = cloning
        .compose_objects(
            cloning.domain_id(),
            &sources,
            "retry-clone",
            ObjectCondition::Missing,
            b"retry",
        )
        .unwrap();
    assert_eq!(read_object(service.as_ref(), &retried), expected_body);

    let cas_before_rb = snapshot_cas();
    let rb_req = pub_req("rollback-pub", b"rb");
    contracts::NamespacePublication::reserve_publication(pool.metadata().as_ref(), &rb_req)
        .unwrap();
    assert!(matches!(
        publication.put_composed_once(&rb_req, cloning.domain_id(), &sources),
        Err(Error::InvalidArgument(_))
    ));
    assert!(service.head_object(dataset, "rollback-pub").is_err());
    assert_eq!(snapshot_cas(), cas_before_rb);

    for key in [
        "part-a",
        "part-b",
        "part-c",
        "composed-clone",
        "composed-pub",
        "retry-clone",
    ] {
        service
            .delete_object(dataset, key, ObjectCondition::Any)
            .unwrap();
    }
    drop((service, blob, store));
    assert!(run_online_gc(&pool).unwrap().ran);
    assert_eq!(fabric.cas_index().live_bytes(), 0);
}
