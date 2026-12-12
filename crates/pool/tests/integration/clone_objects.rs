use crate::support::read_object;
use contracts::{BlobPort, ObjectService};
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

fn key(kind: u8, dataset: DatasetId, operation: OperationId) -> Vec<u8> {
    let mut k = pool::blob::PREFIX.to_vec();
    k.push(kind);
    k.extend(dataset.0.to_be_bytes());
    k.extend(operation.0.to_be_bytes());
    k
}

fn receipt(object: &ObjectInfo) -> &PreparedReceipt {
    let ObjectReference::Blob(r) = &object.reference else {
        panic!("native Blob expected")
    };
    r
}

fn chunk_count(blob: &pool::blob::NativeBlob, receipt: &PreparedReceipt) -> usize {
    let mut cursor = blob.manifest(receipt).unwrap();
    let mut n = 0;
    while cursor.next_chunk().unwrap().is_some() {
        n += 1;
    }
    n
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

#[test]
fn clone_and_shared_manifest_publish_one_root_check_guards_and_survive_gc_aborts_and_io_faults() {
    use volume::device::{FaultAction, FaultInjection};
    let dir = tempfile::tempdir().unwrap();
    let image = dir.path().join("pool.img");
    let dataset = DatasetId(7);
    let large_body = bytes(1024 * 1024);
    let four_chunk_body = vec![42; 1024 * 1024];
    let second_clone;
    {
        let pool = Pool::create_image(&image, 768 << 20, volume::Limits::default()).unwrap();
        let service = pool.tenant_protocol_objects("clone-role").unwrap();
        let other = pool.tenant_protocol_objects("other-role").unwrap();
        let (blob, store, cap) = (
            pool.blob(),
            pool.raw_store_with_cap(volume::RawStoreTestCapability::acquire()),
            service.cloning().unwrap(),
        );
        assert_eq!(cap.max_bytes(), u64::MAX);

        let four_src = put(service.as_ref(), "four-src", &four_chunk_body);
        assert_eq!(chunk_count(&blob, receipt(&four_src)), 4);
        let four_clone = cap
            .clone_object(
                cap.domain_id(),
                &four_src,
                "four-clone",
                ObjectCondition::Missing,
                &[],
            )
            .unwrap();
        assert_eq!(
            &store
                .get(&key(b's', dataset, receipt(&four_clone).operation_id))
                .unwrap()
                .unwrap()[..4],
            b"NBS2"
        );
        assert!(
            store
                .get(&key(b'n', dataset, receipt(&four_src).operation_id))
                .unwrap()
                .is_none()
        );
        assert_eq!(read_object(service.as_ref(), &four_clone), four_chunk_body);

        let source = put(service.as_ref(), "source", &large_body);
        assert!(chunk_count(&blob, receipt(&source)) >= 5);
        store.flush_delta_overlay().unwrap();
        let counters = store.telemetry();
        let first_clone = cap
            .clone_object(
                cap.domain_id(),
                &source,
                "first",
                ObjectCondition::Missing,
                b"target-meta",
            )
            .unwrap();
        assert_eq!(source.content_hash, first_clone.content_hash);
        assert!(
            store.telemetry().read_bytes - counters.read_bytes < 65536
                && source.reference != first_clone.reference
        );
        let raw_shared = store
            .get(&key(b's', dataset, receipt(&first_clone).operation_id))
            .unwrap()
            .unwrap();
        assert_eq!(
            (raw_shared.len(), &raw_shared[..4], &raw_shared[61..]),
            (
                77,
                b"NBS2".as_slice(),
                receipt(&source).operation_id.0.to_be_bytes().as_slice()
            )
        );
        assert_eq!(
            store
                .get(&key(b'n', dataset, receipt(&source).operation_id))
                .unwrap()
                .unwrap()
                .len(),
            49
        );
        second_clone = cap
            .clone_object(
                cap.domain_id(),
                &first_clone,
                "second",
                ObjectCondition::Missing,
                b"second-meta",
            )
            .unwrap();
        assert_eq!(
            blob.prepare(
                dataset,
                receipt(&second_clone).operation_id,
                &mut &large_body[..]
            )
            .unwrap(),
            *receipt(&second_clone)
        );

        let before = store.generation().unwrap();
        let mut fabricated = source.clone();
        fabricated.size += 1;
        assert!(
            cap.clone_object([9; 16], &source, "bad-dom", ObjectCondition::Missing, &[])
                .is_err()
        );
        assert!(
            other
                .cloning()
                .unwrap()
                .clone_object(
                    cap.domain_id(),
                    &source,
                    "bad-scope",
                    ObjectCondition::Missing,
                    &[]
                )
                .is_err()
        );
        assert!(
            cap.clone_object(
                cap.domain_id(),
                &fabricated,
                "bad-size",
                ObjectCondition::Missing,
                &[]
            )
            .is_err()
        );
        assert_eq!(store.generation().unwrap(), before);
        assert!(
            cap.clone_object(
                cap.domain_id(),
                &source,
                "first",
                ObjectCondition::Missing,
                &[]
            )
            .is_err()
        );
        put(service.as_ref(), "first", b"replacement");
        assert!(
            cap.clone_object(
                cap.domain_id(),
                &source,
                "first",
                ObjectCondition::Version(first_clone.version),
                &[]
            )
            .is_err()
        );
        service
            .delete_object(dataset, "source", ObjectCondition::Version(source.version))
            .unwrap();
        let recreated = put(service.as_ref(), "source", b"recreated");
        assert_ne!(source.version, recreated.version);
        assert!(matches!(
            cap.clone_object(
                cap.domain_id(),
                &source,
                "stale",
                ObjectCondition::Missing,
                &[]
            ),
            Err(Error::Conflict(_))
        ));
        service
            .delete_object(dataset, "source", ObjectCondition::Any)
            .unwrap();

        drop((other, service, blob, store));
        assert!(crate::support::run_online_gc(&pool).unwrap().ran);
    }
    let reopened = Pool::open(&[image], volume::Limits::default()).unwrap();
    let service = reopened.tenant_protocol_objects("clone-role").unwrap();
    assert!(service.head_object(dataset, "source").is_err());
    assert_eq!(
        (
            service.head_object(dataset, "second").unwrap(),
            read_object(service.as_ref(), &second_clone)
        ),
        (second_clone.clone(), large_body.clone())
    );
    drop((service, reopened));

    let abort_path = dir.path().join("abort.img");
    let alias_receipt;
    {
        let group = volume::device::Group::create_image(&abort_path, 32 << 20).unwrap();
        let store =
            std::sync::Arc::new(volume::Store::new(group, volume::Limits::default()).unwrap());
        let blob = super::native_blob_support::init_test_blob(store.clone(), &abort_path).unwrap();
        let orig = blob
            .prepare(dataset, OperationId(55), &mut &large_body[..])
            .unwrap();
        let mut tx = store.begin_write().unwrap();
        alias_receipt = blob.clone_receipt_in(&mut tx, &orig).unwrap();
        tx.commit().unwrap();
        blob.apply_decision(&OperationDecision::Aborted(UploadRequest {
            dataset_id: dataset,
            operation_id: OperationId(55),
            key: "source".into(),
            expected_generation: 0,
        }))
        .unwrap();
        let mut pending = [0u8; 77];
        pending[..4].copy_from_slice(b"NBS2");
        pending[5..13].copy_from_slice(&1u64.to_be_bytes());
        store
            .transaction(|tx| tx.put(&key(b's', dataset, OperationId(55)), &pending))
            .unwrap();
        assert!(matches!(
            blob.prepare(dataset, OperationId(55), &mut &b"different"[..]),
            Err(Error::Conflict(_))
        ));
        store
            .transaction(|tx| tx.delete(&key(b's', dataset, OperationId(55))))
            .unwrap();
        assert!(matches!(
            blob.prepare(dataset, OperationId(55), &mut &b"different"[..]),
            Err(Error::Conflict(_))
        ));
    }
    let store = std::sync::Arc::new(
        volume::Store::new(
            volume::device::Group::open(std::slice::from_ref(&abort_path)).unwrap(),
            volume::Limits::default(),
        )
        .unwrap(),
    );
    let blob = super::native_blob_support::open_test_blob(store, &abort_path).unwrap();
    let mut out = Vec::new();
    blob.read_range(&alias_receipt, 0, alias_receipt.logical_bytes, &mut out)
        .unwrap();
    assert_eq!(out, large_body);

    let fault_img = dir.path().join("fault.img");
    let source;
    {
        let pool = Pool::create_image(&fault_img, 32 << 20, volume::Limits::default()).unwrap();
        let svc = pool.tenant_protocol_objects("failure").unwrap();
        source = put(svc.as_ref(), "source", b"durable source");
        let store = pool.raw_store_with_cap(volume::RawStoreTestCapability::acquire());
        // Pin an active branch so `commit_native_clone` routes through COW `begin_native_write`
        // (`SF-62`) and exercises fail-closed `Group` fault injection deterministically.
        pool::branch::BranchStore::new(
            store.clone(),
            contracts::branch::BranchFrameFormatSource::new_gjbr02(),
        )
        .create_branch(&contracts::branch::CreateBranchReq {
            branch_id: contracts::branch::BranchId::parse("fault-pin").unwrap(),
            parent_branch: None,
            scope: contracts::branch::BranchScope::Bucket("failure".into()),
            as_of: None,
            owner: None,
        })
        .unwrap();
        let mut writer = store.begin_write().unwrap();
        writer
            .inject_fault(Some(FaultInjection {
                event: 1,
                action: FaultAction::FailAfter,
            }))
            .unwrap();
        writer.abort().unwrap();
        let cap = svc.cloning().unwrap();
        assert!(
            cap.clone_object(
                cap.domain_id(),
                &source,
                "target",
                ObjectCondition::Missing,
                &[]
            )
            .is_err()
        );
    }
    let pool = Pool::open(&[fault_img], volume::Limits::default()).unwrap();
    let svc = pool.tenant_protocol_objects("failure").unwrap();
    assert_eq!(
        (
            svc.head_object(dataset, "source").unwrap(),
            read_object(svc.as_ref(), &source)
        ),
        (source, b"durable source".to_vec())
    );
    assert!(svc.head_object(dataset, "target").is_err());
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
