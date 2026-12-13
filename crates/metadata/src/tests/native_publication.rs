use super::{create_store, open_store, rcpt, req};
use crate::{
    NativeCommit,
    format::*,
    namespace::publication::{PUBLICATIONS, decode as decode_pub, encode_mapping, key as pub_key},
};
use contracts::*;
use model::*;
use std::sync::{
    Arc, Barrier,
    atomic::{AtomicUsize, Ordering},
};

fn pub_request(ds: u64, key: &str, req_tag: &[u8]) -> PublicationRequest {
    PublicationRequest {
        dataset_id: DatasetId(ds),
        key: key.into(),
        request_id: ChunkId::from_bytes(req_tag),
        signature: ChunkId::from_bytes(b"native-pub-signature"),
        condition: ObjectCondition::Missing,
        application_metadata: b"native-meta".to_vec(),
    }
}

fn mapped_operation(
    store: &crate::MetadataStore,
    request: &PublicationRequest,
) -> Result<Option<OperationId>> {
    let tx = store.database.begin_read()?;
    let table = tx.open_table(PUBLICATIONS)?;
    let Some(raw) = table.get(pub_key(request).as_slice())? else {
        return Ok(None);
    };
    Ok(Some(decode_pub(raw.value(), request.fingerprint()?)?))
}

#[test]
fn commit_native_publication_completes_reserved_pending_operation_and_replays_idempotently()
-> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("native-pub-match.img");
    let request = pub_request(7, "composed/match", b"req-match");

    let (reserved_op, committed) = {
        let store = create_store(&path)?;
        let owner = store.database.raw_store().id();
        let reserved = store.reserve_publication(&request)?;
        assert_eq!(
            store.decision(request.dataset_id, reserved.operation_id)?,
            OperationDecision::Pending(reserved.clone())
        );
        assert_eq!(
            mapped_operation(&store, &request)?,
            Some(reserved.operation_id)
        );

        let receipt = rcpt(&reserved, b"composed-body");
        let NativeCommit::Published(committed) =
            store.commit_native_publication(owner, &request, |_| Ok(receipt.clone()))?
        else {
            panic!("expected matching reserved pending publication to commit");
        };
        assert_eq!(committed.receipt, receipt);
        assert_eq!(committed.generation, 1);
        assert_eq!(
            store.decision(request.dataset_id, reserved.operation_id)?,
            OperationDecision::Committed(committed.clone())
        );
        assert_eq!(
            mapped_operation(&store, &request)?,
            Some(reserved.operation_id)
        );
        assert_eq!(store.head(request.dataset_id, &request.key)?, committed);
        assert_eq!(
            store.lookup_publication(&request)?,
            Some(ObjectInfo::from_blob(
                committed.clone(),
                request.application_metadata.clone(),
            )?)
        );

        // Retry must return the committed object idempotently without re-running prepare.
        let prepare_calls = AtomicUsize::new(0);
        let NativeCommit::Published(replayed) =
            store.commit_native_publication(owner, &request, |_| {
                prepare_calls.fetch_add(1, Ordering::SeqCst);
                Err(Error::InvalidArgument(
                    "prepare must not run on replay".into(),
                ))
            })?
        else {
            panic!("expected idempotent replay");
        };
        assert_eq!(prepare_calls.load(Ordering::SeqCst), 0);
        assert_eq!(replayed, committed);
        (reserved.operation_id, committed)
    };

    let reopened = open_store(&path)?;
    assert_eq!(
        reopened.decision(request.dataset_id, reserved_op)?,
        OperationDecision::Committed(committed.clone())
    );
    assert_eq!(mapped_operation(&reopened, &request)?, Some(reserved_op));
    assert_eq!(
        reopened.lookup_publication(&request)?,
        Some(ObjectInfo::from_blob(
            committed,
            request.application_metadata.clone(),
        )?)
    );
    Ok(())
}

#[test]
fn commit_native_publication_rejects_mismatched_reserved_op_and_preserves_pending_state()
-> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("native-pub-mismatch.img");
    let store = create_store(&path)?;
    let owner = store.database.raw_store().id();
    let request = pub_request(7, "composed/mismatch", b"req-mismatch");

    let reserved = store.reserve_publication(&request)?;
    let mismatched_op = OperationId(reserved.operation_id.0 + 99);
    let mismatched_receipt = PreparedReceipt {
        dataset_id: request.dataset_id,
        operation_id: mismatched_op,
        content_hash: ChunkId::from_bytes(b"wrong-op"),
        logical_bytes: 8,
    };

    let err = store.commit_native_publication(owner, &request, |_| Ok(mismatched_receipt.clone()));
    assert!(matches!(err, Err(Error::InvalidArgument(_))));

    // Mismatched op must not be written, object must not be published, and reserved op N
    // must remain intact in Pending with the request-ID mapping still pointing to N.
    assert!(matches!(
        store.decision(request.dataset_id, mismatched_op),
        Err(Error::NotFound)
    ));
    assert!(matches!(
        store.head(request.dataset_id, &request.key),
        Err(Error::NotFound)
    ));
    assert_eq!(
        store.decision(request.dataset_id, reserved.operation_id)?,
        OperationDecision::Pending(reserved.clone())
    );
    assert_eq!(
        mapped_operation(&store, &request)?,
        Some(reserved.operation_id)
    );
    assert!(store.lookup_publication(&request)?.is_none());

    // Subsequent retry with the matching reserved operation ID still succeeds.
    let matching_receipt = rcpt(&reserved, b"right-op");
    let NativeCommit::Published(committed) =
        store.commit_native_publication(owner, &request, |_| Ok(matching_receipt.clone()))?
    else {
        panic!("expected retry with matching operation ID to commit");
    };
    assert_eq!(committed.receipt, matching_receipt);
    assert_eq!(
        store.decision(request.dataset_id, reserved.operation_id)?,
        OperationDecision::Committed(committed)
    );
    assert_eq!(
        mapped_operation(&store, &request)?,
        Some(reserved.operation_id)
    );
    Ok(())
}

#[test]
fn commit_native_publication_rejects_reserved_pending_when_generation_changed() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("native-pub-gen-changed.img");
    let store = create_store(&path)?;
    let owner = store.database.raw_store().id();
    let mut request = pub_request(7, "composed/gen", b"req-gen");
    request.condition = ObjectCondition::Any;

    let reserved = store.reserve_publication(&request)?;
    let competing = req(7, 500, &request.key, 0);
    store.begin_upload(&competing)?;
    let competing_obj = store
        .commit_upload(&competing, &rcpt(&competing, b"other"))?
        .object;

    let prepare_calls = AtomicUsize::new(0);
    let err = store.commit_native_publication(owner, &request, |_| {
        prepare_calls.fetch_add(1, Ordering::SeqCst);
        Ok(rcpt(&reserved, b"late"))
    });
    assert!(matches!(err, Err(Error::Conflict(_))));
    assert_eq!(prepare_calls.load(Ordering::SeqCst), 0);
    assert_eq!(
        store.decision(request.dataset_id, reserved.operation_id)?,
        OperationDecision::Pending(reserved)
    );
    assert_eq!(store.head(request.dataset_id, &request.key)?, competing_obj);
    Ok(())
}

#[test]
fn commit_native_publication_revalidates_mapping_atomically_on_race_during_prepare() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("native-pub-race.img");
    let store = create_store(&path)?;
    let owner = store.database.raw_store().id();

    // Case 1: Mapping transitions to Committed inside prepare -> fails closed, no double-publish.
    let req_committed = pub_request(7, "race/committed", b"race-committed");
    let fp_committed = req_committed.fingerprint()?;
    let err = store.commit_native_publication(owner, &req_committed, |tx| {
        let winner_req = req(7, 701, &req_committed.key, 0);
        let winner_rcpt = rcpt(&winner_req, b"winner");
        let winner_rec = OperationRecord {
            request: winner_req,
            outcome: Outcome::Committed {
                generation: 1,
                receipt: winner_rcpt,
            },
            application_metadata: req_committed.application_metadata.clone(),
        };
        tx.open_table(OPERATIONS)?.insert(
            operation_key(DatasetId(7), OperationId(701)).as_slice(),
            winner_rec.encode()?.as_slice(),
        )?;
        tx.open_table(PUBLICATIONS)?.insert(
            pub_key(&req_committed).as_slice(),
            encode_mapping(fp_committed, OperationId(701)).as_slice(),
        )?;
        Ok(rcpt(&req(7, 702, &req_committed.key, 0), b"loser"))
    });
    assert!(matches!(err, Err(Error::Conflict(_))));
    assert!(matches!(
        store.decision(DatasetId(7), OperationId(702)),
        Err(Error::NotFound)
    ));
    assert!(matches!(
        store.head(DatasetId(7), &req_committed.key),
        Err(Error::NotFound)
    ));

    // Case 2: Mapping transitions to Aborted inside prepare -> fails closed, no publish.
    let req_aborted = pub_request(7, "race/aborted", b"race-aborted");
    let fp_aborted = req_aborted.fingerprint()?;
    let err = store.commit_native_publication(owner, &req_aborted, |tx| {
        let mut aborted_rec = OperationRecord::pending(req(7, 711, &req_aborted.key, 0));
        aborted_rec.outcome = Outcome::Aborted;
        tx.open_table(OPERATIONS)?.insert(
            operation_key(DatasetId(7), OperationId(711)).as_slice(),
            aborted_rec.encode()?.as_slice(),
        )?;
        tx.open_table(PUBLICATIONS)?.insert(
            pub_key(&req_aborted).as_slice(),
            encode_mapping(fp_aborted, OperationId(711)).as_slice(),
        )?;
        Ok(rcpt(&req(7, 712, &req_aborted.key, 0), b"after-abort"))
    });
    assert!(matches!(err, Err(Error::Conflict(_))));
    assert!(matches!(
        store.decision(DatasetId(7), OperationId(712)),
        Err(Error::NotFound)
    ));
    assert!(matches!(
        store.head(DatasetId(7), &req_aborted.key),
        Err(Error::NotFound)
    ));

    // Case 3: Pending mapping for a different op inserted inside prepare -> fails closed.
    let req_pending = pub_request(7, "race/pending", b"race-pending");
    let fp_pending = req_pending.fingerprint()?;
    let err = store.commit_native_publication(owner, &req_pending, |tx| {
        let pending_rec = OperationRecord::pending(req(7, 721, &req_pending.key, 0));
        tx.open_table(OPERATIONS)?.insert(
            operation_key(DatasetId(7), OperationId(721)).as_slice(),
            pending_rec.encode()?.as_slice(),
        )?;
        tx.open_table(PUBLICATIONS)?.insert(
            pub_key(&req_pending).as_slice(),
            encode_mapping(fp_pending, OperationId(721)).as_slice(),
        )?;
        Ok(rcpt(&req(7, 722, &req_pending.key, 0), b"mismatch"))
    });
    assert!(matches!(err, Err(Error::Conflict(_))));
    assert!(matches!(
        store.decision(DatasetId(7), OperationId(722)),
        Err(Error::NotFound)
    ));

    // Case 4: Existing reservation removed inside prepare -> fails closed, persisted Pending intact.
    let req_removed = pub_request(7, "race/removed", b"race-removed");
    let reserved = store.reserve_publication(&req_removed)?;
    let err = store.commit_native_publication(owner, &req_removed, |tx| {
        tx.open_table(PUBLICATIONS)?
            .remove(pub_key(&req_removed).as_slice())?;
        Ok(rcpt(&reserved, b"after-remove"))
    });
    assert!(matches!(err, Err(Error::Conflict(_))));
    assert_eq!(
        store.decision(DatasetId(7), reserved.operation_id)?,
        OperationDecision::Pending(reserved.clone())
    );
    assert_eq!(
        mapped_operation(&store, &req_removed)?,
        Some(reserved.operation_id)
    );
    Ok(())
}

#[test]
fn commit_native_publication_serializes_concurrent_unreserved_writers_without_overwriting()
-> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("native-pub-concurrent.img");
    let store = Arc::new(create_store(&path)?);
    let owner = store.database.raw_store().id();
    let request = Arc::new(pub_request(7, "concurrent/key", b"req-concurrent"));
    let barrier = Arc::new(Barrier::new(2));

    let s1 = Arc::clone(&store);
    let r1 = Arc::clone(&request);
    let b1 = Arc::clone(&barrier);
    let t1 = std::thread::spawn(move || {
        b1.wait();
        s1.commit_native_publication(owner, &r1, |_| {
            Ok(rcpt(&req(7, 801, &r1.key, 0), b"writer-1"))
        })
    });

    let s2 = Arc::clone(&store);
    let r2 = Arc::clone(&request);
    let b2 = Arc::clone(&barrier);
    let t2 = std::thread::spawn(move || {
        b2.wait();
        s2.commit_native_publication(owner, &r2, |_| {
            Ok(rcpt(&req(7, 802, &r2.key, 0), b"writer-2"))
        })
    });

    let NativeCommit::Published(c1) = t1.join().unwrap()? else {
        panic!("thread 1 expected Published");
    };
    let NativeCommit::Published(c2) = t2.join().unwrap()? else {
        panic!("thread 2 expected Published");
    };
    assert_eq!(c1, c2);
    let winner = c1.receipt.operation_id;
    let loser = if winner == OperationId(801) {
        OperationId(802)
    } else {
        OperationId(801)
    };
    assert_eq!(mapped_operation(&store, &request)?, Some(winner));
    assert_eq!(
        store.decision(DatasetId(7), winner)?,
        OperationDecision::Committed(c1)
    );
    assert!(matches!(
        store.decision(DatasetId(7), loser),
        Err(Error::NotFound)
    ));
    Ok(())
}

#[test]
fn commit_native_publication_preserves_committed_aborted_and_fingerprint_conflict_rules()
-> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("native-pub-states.img");
    let store = create_store(&path)?;
    let owner = store.database.raw_store().id();

    // Aborted reservation rejects commit_native_publication without calling prepare.
    let req_aborted = pub_request(7, "state/aborted", b"req-aborted");
    let reserved = store.reserve_publication(&req_aborted)?;
    store.abort_upload(DatasetId(7), reserved.operation_id)?;
    let prepare_calls = AtomicUsize::new(0);
    let err = store.commit_native_publication(owner, &req_aborted, |_| {
        prepare_calls.fetch_add(1, Ordering::SeqCst);
        Ok(rcpt(&reserved, b"should-not-run"))
    });
    assert!(matches!(err, Err(Error::Conflict(_))));
    assert_eq!(prepare_calls.load(Ordering::SeqCst), 0);
    assert!(matches!(
        store.head(DatasetId(7), &req_aborted.key),
        Err(Error::NotFound)
    ));

    // Unreserved commit succeeds, replays idempotently, and rejects reused request_id with different fingerprint.
    let req_ok = pub_request(7, "state/committed", b"req-committed");
    let receipt = rcpt(&req(7, 901, &req_ok.key, 0), b"committed-body");
    let NativeCommit::Published(committed) =
        store.commit_native_publication(owner, &req_ok, |_| Ok(receipt.clone()))?
    else {
        panic!("expected unreserved native publication to commit");
    };
    assert_eq!(mapped_operation(&store, &req_ok)?, Some(OperationId(901)));

    let NativeCommit::Published(replayed) =
        store.commit_native_publication(owner, &req_ok, |_| {
            panic!("prepare must not run for already committed publication")
        })?
    else {
        panic!("expected idempotent replay");
    };
    assert_eq!(replayed, committed);

    let mut different_req = req_ok.clone();
    different_req.signature = ChunkId::from_bytes(b"different-signature");
    let err = store.commit_native_publication(owner, &different_req, |_| {
        panic!("prepare must not run on request-ID fingerprint conflict")
    });
    assert!(matches!(err, Err(Error::Conflict(_))));
    Ok(())
}

#[test]
fn checkpoint_settles_only_matching_committed_operation_after_an_overwrite() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = create_store(&dir.path().join("checkpoint-replay.img"))?;
    let raw_store = store.database.raw_store();
    let dataset = DatasetId(7);
    let first_receipt = rcpt(&req(dataset.0, 11, "item", 0), b"first");
    let second_receipt = rcpt(&req(dataset.0, 12, "item", 1), b"second version");
    let publish = |receipt: &PreparedReceipt| -> Result<ObjectInfo> {
        let NativeCommit::Published(object) = store.commit_native_object(
            raw_store.id(),
            dataset,
            "item",
            ObjectCondition::Any,
            b"metadata",
            |_| Ok(receipt.clone()),
        )?
        else {
            panic!("fresh operation should publish");
        };
        ObjectInfo::from_blob(object, b"metadata".to_vec())
    };
    let first = publish(&first_receipt)?;
    let second = publish(&second_receipt)?;
    assert_eq!((first.generation, second.generation), (1, 2));

    let checkpoint = |object: &ObjectInfo| {
        store.stage_native_object(
            raw_store.begin_write()?,
            object,
            None,
            &mut Vec::new(),
            |_| panic!("replay must not prepare or publish Blob data"),
        )
    };
    checkpoint(&first)?.commit()?;
    let head = store.head(dataset, "item")?;
    assert_eq!(head.receipt, second_receipt);
    assert_eq!(head.generation, 2);
    assert_eq!(
        store.object_metadata(dataset, first_receipt.operation_id)?,
        b"metadata"
    );

    let wrong_key = ObjectInfo {
        key: "different".into(),
        ..first.clone()
    };
    let wrong_generation = ObjectInfo {
        generation: 3,
        ..first.clone()
    };
    let wrong_receipt = PreparedReceipt {
        content_hash: ChunkId::from_bytes(b"wrong receipt"),
        ..first_receipt.clone()
    };
    let wrong_reference = ObjectInfo {
        reference: ObjectReference::Blob(wrong_receipt),
        ..first.clone()
    };
    for object in [&wrong_key, &wrong_generation, &wrong_reference] {
        assert!(matches!(
            checkpoint(object),
            Err(Error::Corruption(message)) if message == "checkpoint has an occupied operation identity"
        ));
    }

    let unknown = ObjectInfo {
        reference: ObjectReference::Blob(PreparedReceipt {
            operation_id: OperationId(13),
            ..first_receipt
        }),
        ..first
    };
    assert!(matches!(
        checkpoint(&unknown),
        Err(Error::Corruption(message)) if message == "checkpoint changed an acknowledged generation"
    ));
    Ok(())
}
