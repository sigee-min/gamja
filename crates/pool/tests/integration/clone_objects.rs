use crate::support::read_object;
use contracts::ObjectService;
use model::*;
use pool::Pool;
use std::io::Cursor;

fn bytes(size: usize) -> Vec<u8> {
    let mut seed = 17u64;
    (0..size)
        .map(|_| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed as u8
        })
        .collect()
}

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
        let step = avail - headroom_bytes;
        if lease.resize(lease.bytes() + step).is_err() {
            let mut delta = step / 2;
            while delta > 0 {
                if lease.resize(lease.bytes() + delta).is_ok() {
                    break;
                }
                delta /= 2;
            }
            if delta == 0 {
                break;
            }
        }
    }
    lease
}

fn manifest_content_ids(
    blob: &pool::blob::NativeBlob,
    receipt: &PreparedReceipt,
) -> Vec<contracts::slab::ContentId> {
    let mut cursor = blob.manifest(receipt).unwrap();
    let mut ids = Vec::new();
    while let Some((_, ptr)) = cursor.next_extent().unwrap() {
        if let Some(ptr) = ptr {
            ids.push(ptr.content_id);
        }
    }
    ids
}

#[test]
fn bounded_budget_multi_source_compose_accounts_pins_and_rolls_back_cleanly() {
    let dir = tempfile::tempdir().unwrap();
    let image = dir.path().join("compose-budget.img");
    let dataset = DatasetId(7);
    let limits = volume::Limits::for_memory_budget(4 << 20).unwrap();
    let pool = Pool::create_image(&image, 128 << 20, limits).unwrap();
    let service = pool.offline_user_objects();
    let blob = pool.blob();
    let fabric = blob.fabric().cloned().expect("native blob has SlabFabric");
    let store = pool.raw_store_with_cap(volume::RawStoreTestCapability::acquire());
    let cloning = service.cloning().unwrap();
    let publication = service.publication().unwrap();

    let body_a = bytes(256 * 1024);
    let body_b = bytes(256 * 1024)
        .into_iter()
        .map(|b| b.wrapping_add(1))
        .collect::<Vec<_>>();
    let body_c = bytes(256 * 1024)
        .into_iter()
        .map(|b| b.wrapping_add(2))
        .collect::<Vec<_>>();
    let src_a = put(service.as_ref(), "part-a", &body_a);
    let src_b = put(service.as_ref(), "part-b", &body_b);
    let src_c = put(service.as_ref(), "part-c", &body_c);
    let sources = [src_a.clone(), src_b.clone(), src_c.clone()];

    let mut all_ids = Vec::new();
    for src in &sources {
        all_ids.extend(manifest_content_ids(&blob, receipt(src)));
    }
    assert!(all_ids.len() >= 6, "expected multi-extent sources");

    let mut expected_body = Vec::with_capacity(body_a.len() + body_b.len() + body_c.len());
    expected_body.extend_from_slice(&body_a);
    expected_body.extend_from_slice(&body_b);
    expected_body.extend_from_slice(&body_c);

    // 1. Both native compose entry points succeed under the bounded Store budget.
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

    let pub_req = PublicationRequest {
        dataset_id: dataset,
        key: "composed-pub".into(),
        request_id: ChunkId::from_bytes(b"compose-budget-pub-ok"),
        signature: ChunkId::from_bytes(b"compose-budget-sig-ok"),
        condition: ObjectCondition::Missing,
        application_metadata: b"pub-meta".to_vec(),
    };
    let composed_pub = publication
        .put_composed_once(&pub_req, cloning.domain_id(), &sources)
        .unwrap();
    assert_eq!(read_object(service.as_ref(), &composed_pub), expected_body);

    // Snapshot exact CAS entry states before testing rejection & rollback paths.
    let snapshot_cas = || -> Vec<_> {
        all_ids
            .iter()
            .map(|id| fabric.cas_index().inspect_entry(*id))
            .collect()
    };
    let cas_before_reject = snapshot_cas();

    // 2. Tight budget rejection for both entry points: leave less headroom than needed for
    //    `compose_receipts_kv` pin scratch; both must fail with ResourceExhausted and 0 leaked pins.
    {
        let _pressure = pin_store_headroom(&store, 1024);
        let err_clone = cloning
            .compose_objects(
                cloning.domain_id(),
                &sources,
                "rejected-clone",
                ObjectCondition::Missing,
                &[],
            )
            .expect_err("compose_objects must fail under exhausted Store budget");
        assert!(
            matches!(err_clone, Error::ResourceExhausted(_)),
            "expected ResourceExhausted, got {err_clone:?}"
        );

        let rejected_pub_req = PublicationRequest {
            dataset_id: dataset,
            key: "rejected-pub".into(),
            request_id: ChunkId::from_bytes(b"compose-budget-pub-reject"),
            signature: ChunkId::from_bytes(b"compose-budget-sig-reject"),
            condition: ObjectCondition::Missing,
            application_metadata: Vec::new(),
        };
        let err_pub = publication
            .put_composed_once(&rejected_pub_req, cloning.domain_id(), &sources)
            .expect_err("put_composed_once must fail under exhausted Store budget");
        assert!(
            matches!(err_pub, Error::ResourceExhausted(_)),
            "expected ResourceExhausted, got {err_pub:?}"
        );
    }
    assert!(service.head_object(dataset, "rejected-clone").is_err());
    assert!(service.head_object(dataset, "rejected-pub").is_err());
    assert_eq!(
        snapshot_cas(),
        cas_before_reject,
        "budget-rejected compose must not leak CAS pins"
    );

    // 3. Deterministic rollback & retry paths for both entry points:
    //    (a) Pre-occupy the next operation ID so `compose_objects` hits `OperationCollision`
    //        after `pin_batch`, rolls back attempt 1's pins + lease, allocates a new operation,
    //        and succeeds on attempt 2 with exact refcount delta (+1 per extent, not +2).
    let next_op = OperationId(receipt(&composed_pub).operation_id.0 + 1);
    contracts::MetadataPort::begin_upload(
        pool.metadata().as_ref(),
        &UploadRequest {
            dataset_id: dataset,
            operation_id: next_op,
            key: "collision-slot".into(),
            expected_generation: 0,
        },
    )
    .unwrap();
    let retried_clone = cloning
        .compose_objects(
            cloning.domain_id(),
            &sources,
            "retry-clone",
            ObjectCondition::Missing,
            b"retry-meta",
        )
        .unwrap();
    assert_eq!(read_object(service.as_ref(), &retried_clone), expected_body);

    //    (b) Pre-reserve a pending publication so `put_composed_once` runs `compose_receipts_kv`
    //        (pinning extents into `ComposePinGuard`), fails post-prepare with operation ID
    //        mismatch, and rolls back every pinned extent and its `MemoryLease`.
    let cas_before_pub_rollback = snapshot_cas();
    let rollback_pub_req = PublicationRequest {
        dataset_id: dataset,
        key: "rollback-pub".into(),
        request_id: ChunkId::from_bytes(b"compose-budget-pub-rollback"),
        signature: ChunkId::from_bytes(b"compose-budget-sig-rollback"),
        condition: ObjectCondition::Missing,
        application_metadata: Vec::new(),
    };
    contracts::NamespacePublication::reserve_publication(
        pool.metadata().as_ref(),
        &rollback_pub_req,
    )
    .unwrap();
    let rollback_pub_err = publication
        .put_composed_once(&rollback_pub_req, cloning.domain_id(), &sources)
        .expect_err("put_composed_once must fail and roll back on reserved operation mismatch");
    assert!(
        matches!(rollback_pub_err, Error::InvalidArgument(_)),
        "expected InvalidArgument rollback, got {rollback_pub_err:?}"
    );
    assert!(service.head_object(dataset, "rollback-pub").is_err());
    assert_eq!(
        snapshot_cas(),
        cas_before_pub_rollback,
        "put_composed_once rollback must release every pinned extent"
    );

    // 4. Delete all objects and verify zero residual leaked extents in CasIndex after GC.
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
    assert!(crate::support::run_online_gc(&pool).unwrap().ran);
    assert_eq!(
        fabric.cas_index().live_bytes(),
        0,
        "all extents must reclaim cleanly with zero leaked pins"
    );
}
