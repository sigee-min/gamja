use contracts::*;
use filesystem::metadata::MetadataStore;
use model::*;
use std::sync::Arc;
use volume::kv::Database;
fn rcpt(r: &UploadRequest, content: &[u8]) -> PreparedReceipt {
    PreparedReceipt {
        dataset_id: r.dataset_id,
        operation_id: r.operation_id,
        content_hash: ChunkId::from_bytes(content),
        logical_bytes: content.len() as u64,
    }
}
use contracts::s3_events::{
    ObjectCreatedKind, ObjectRemovedKind, S3_EVENT_KEY_PREFIX, S3EventSubscriberLookup,
    S3ObjectEvent, S3ObjectEventKind, decode_s3_event_key, decode_s3_object_event,
    encode_s3_event_cursor_key, encode_s3_event_cursor_value,
};
use std::collections::BTreeMap;

struct StaticSubscribers {
    buckets: BTreeMap<DatasetId, Arc<str>>,
    principal: Option<String>,
}

impl StaticSubscribers {
    fn single(dataset: DatasetId, bucket: &str, principal: Option<&str>) -> Arc<Self> {
        let mut buckets = BTreeMap::new();
        buckets.insert(dataset, Arc::from(bucket));
        Arc::new(Self {
            buckets,
            principal: principal.map(ToOwned::to_owned),
        })
    }
}

impl S3EventSubscriberLookup for StaticSubscribers {
    fn subscribed_bucket_name(&self, dataset: DatasetId) -> Result<Option<Arc<str>>> {
        Ok(self.buckets.get(&dataset).cloned())
    }

    fn current_principal(&self) -> Option<String> {
        self.principal.clone()
    }
}

fn collect_s3_events(store: &volume::Store) -> Result<Vec<(u64, S3ObjectEvent)>> {
    let snap = store.snapshot()?;
    let mut out = Vec::new();
    for entry in snap.scan_prefix_iter(S3_EVENT_KEY_PREFIX, 256) {
        let (k, v) = entry?;
        let seq = decode_s3_event_key(&k).expect("valid s3evt key");
        let evt = decode_s3_object_event(v.as_slice())?;
        assert_eq!(evt.seq, seq);
        out.push((seq, evt));
    }
    Ok(out)
}

fn pub_req(
    dataset: DatasetId,
    key: &str,
    req_byte: u8,
    cond: ObjectCondition,
) -> PublicationRequest {
    PublicationRequest {
        dataset_id: dataset,
        request_id: ChunkId::from_bytes(&[req_byte; 8]),
        signature: ChunkId::from_bytes(b"s3-events-test-sig"),
        key: key.to_owned(),
        condition: cond,
        application_metadata: contracts::object_meta::encode(&contracts::object_meta::ObjectMeta {
            version: contracts::object_meta::S3_METADATA_VERSION,
            etag: format!("etag-{req_byte:02x}"),
            content_type: "text/plain".into(),
            content_encoding: None,
            metadata: BTreeMap::new(),
            modified: 1_700_000_000,
            sse_kms: None,
            checksums: BTreeMap::new(),
        })
        .unwrap(),
    }
}

#[test]
fn unsubscribed_bucket_writes_zero_s3_event_keys() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("unsub.img");
    let grp = volume::device::Group::create_image(&path, 64 << 20)?;
    let raw = Arc::new(volume::Store::new(grp, volume::Limits::default())?);
    let meta = MetadataStore::initialize(Database::raw(Arc::clone(&raw), b"metadata")?)?;
    // Subscribe dataset 99 only; dataset 7 is unsubscribed.
    meta.attach_s3_event_subscribers(StaticSubscribers::single(
        DatasetId(99),
        "subscribed-bucket",
        Some("static:AKIA0000000000000001"),
    ));

    let p = pub_req(DatasetId(7), "a.txt", 1, ObjectCondition::Any);
    let up = meta.reserve_publication(&p)?;
    let receipt = rcpt(&up, b"hello");
    meta.commit_publication(&p, &up, &receipt)?;
    meta.delete_object(DatasetId(7), "a.txt", ObjectCondition::Any)?;

    assert!(
        collect_s3_events(&raw)?.is_empty(),
        "unsubscribed bucket must write zero \\x82s3evt/ keys"
    );
    Ok(())
}

#[test]
fn subscribed_publication_replay_rejection_and_delete_emit_exact_events() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("sub.img");
    let grp = volume::device::Group::create_image(&path, 64 << 20)?;
    let raw = Arc::new(volume::Store::new(grp, volume::Limits::default())?);
    let meta = MetadataStore::initialize(Database::raw(Arc::clone(&raw), b"metadata")?)?;
    meta.attach_s3_event_subscribers(StaticSubscribers::single(
        DatasetId(7),
        "photos",
        Some("static:AKIA0000000000000007"),
    ));

    // 1. Put via commit_publication -> emits seq 1.
    let p1 = pub_req(DatasetId(7), "in/a.jpg", 1, ObjectCondition::Any);
    let up1 = meta.reserve_publication(&p1)?;
    let r1 = rcpt(&up1, b"hello");
    let c1 = meta.commit_publication(&p1, &up1, &r1)?;
    assert_eq!(c1.mutation, ObjectMutation::Created);

    // 2. Replay exact same publication -> idempotent, emits NO duplicate event.
    let c1_replay = meta.commit_publication(&p1, &up1, &r1)?;
    assert_eq!(c1_replay.mutation, ObjectMutation::Replayed);

    // 3. Precondition rejection -> aborts pending, emits NO event.
    let p2 = pub_req(DatasetId(7), "in/a.jpg", 2, ObjectCondition::Missing);
    assert!(meta.reserve_publication(&p2).is_err());

    // 3b. Unsupported framed S3 metadata version -> canonical decoder error, no object, no event,
    //     and no event sequence number allocated.
    let mut bad_pub = pub_req(DatasetId(7), "in/bad-version.jpg", 3, ObjectCondition::Any);
    let payload = std::str::from_utf8(
        bad_pub
            .application_metadata
            .strip_prefix(contracts::object_meta::S3_METADATA_MAGIC)
            .expect("framed S3 metadata"),
    )
    .expect("valid UTF-8 JSON");
    let expected_ver = format!(
        "\"version\":{}",
        contracts::object_meta::S3_METADATA_VERSION
    );
    let unsupported_ver = format!(
        "\"version\":{}",
        contracts::object_meta::S3_METADATA_VERSION + 1
    );
    assert!(payload.contains(&expected_ver));
    let mut bad_bytes = contracts::object_meta::S3_METADATA_MAGIC.to_vec();
    bad_bytes.extend_from_slice(
        payload
            .replacen(&expected_ver, &unsupported_ver, 1)
            .as_bytes(),
    );
    bad_pub.application_metadata = bad_bytes;
    let bad_up = meta.reserve_publication(&bad_pub)?;
    let bad_r = rcpt(&bad_up, b"bad-framed-version");
    let bad_err = meta
        .commit_publication(&bad_pub, &bad_up, &bad_r)
        .expect_err("unsupported framed metadata version must fail commit_publication");
    assert!(
        matches!(
            &bad_err,
            Error::InvalidArgument(msg) if msg.contains("unsupported object metadata version")
        ),
        "expected canonical unsupported-version decoder error, got {bad_err:?}"
    );
    assert!(
        matches!(
            meta.head(DatasetId(7), "in/bad-version.jpg"),
            Err(Error::NotFound)
        ),
        "rejected framed metadata publication must not commit an object"
    );
    assert_eq!(
        collect_s3_events(&raw)?.len(),
        1,
        "rejected framed metadata publication must not commit an S3 event"
    );

    // 4. Delete existing key -> emits seq 2 (proving no sequence was burned by 3b).
    meta.delete_object(DatasetId(7), "in/a.jpg", ObjectCondition::Any)?;

    // 5. Delete already-absent key -> emits NO event.
    meta.delete_object(DatasetId(7), "in/a.jpg", ObjectCondition::Any)?;

    // 6. Untagged object and valid empty-ETag framed object retain content-hash ETag fallback.
    let mut untagged_pub = pub_req(DatasetId(7), "in/untagged.bin", 4, ObjectCondition::Any);
    untagged_pub.application_metadata = b"raw-untagged".to_vec();
    let untagged_up = meta.reserve_publication(&untagged_pub)?;
    let untagged_r = rcpt(&untagged_up, b"untagged-body");
    meta.commit_publication(&untagged_pub, &untagged_up, &untagged_r)?;

    let mut empty_etag_pub = pub_req(DatasetId(7), "in/empty-etag.txt", 5, ObjectCondition::Any);
    empty_etag_pub.application_metadata =
        contracts::object_meta::encode(&contracts::object_meta::ObjectMeta {
            version: contracts::object_meta::S3_METADATA_VERSION,
            etag: String::new(),
            content_type: "text/plain".into(),
            content_encoding: None,
            metadata: BTreeMap::new(),
            modified: 1_700_000_000,
            sse_kms: None,
            checksums: BTreeMap::new(),
        })?;
    let empty_etag_up = meta.reserve_publication(&empty_etag_pub)?;
    let empty_etag_r = rcpt(&empty_etag_up, b"empty-etag-body");
    meta.commit_publication(&empty_etag_pub, &empty_etag_up, &empty_etag_r)?;

    let events = collect_s3_events(&raw)?;
    assert_eq!(events.len(), 4);
    assert_eq!(events[0].0, 1);
    assert_eq!(events[0].1.bucket, "photos");
    assert_eq!(events[0].1.key, "in/a.jpg");
    assert_eq!(events[0].1.etag.as_deref(), Some("etag-01"));
    assert_eq!(events[0].1.size, 5);
    assert_eq!(
        events[0].1.event,
        S3ObjectEventKind::ObjectCreated(ObjectCreatedKind::Put)
    );
    assert_eq!(events[0].1.principal, "static:AKIA0000000000000007");

    assert_eq!(events[1].0, 2);
    assert_eq!(events[1].1.bucket, "photos");
    assert_eq!(events[1].1.key, "in/a.jpg");
    assert_eq!(
        events[1].1.event,
        S3ObjectEventKind::ObjectRemoved(ObjectRemovedKind::Delete)
    );

    assert_eq!(events[2].0, 3);
    assert_eq!(events[2].1.key, "in/untagged.bin");
    assert_eq!(
        events[2].1.etag.as_deref(),
        Some(model::hex::encode(&untagged_r.content_hash.0).as_str())
    );
    assert_eq!(events[2].1.content_type, None);

    assert_eq!(events[3].0, 4);
    assert_eq!(events[3].1.key, "in/empty-etag.txt");
    assert_eq!(
        events[3].1.etag.as_deref(),
        Some(model::hex::encode(&empty_etag_r.content_hash.0).as_str())
    );
    assert_eq!(events[3].1.content_type.as_deref(), Some("text/plain"));
    Ok(())
}

#[test]
fn reopen_recovers_monotonic_sequence_past_events_and_cursors() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("reopen_seq.img");
    {
        let grp = volume::device::Group::create_image(&path, 64 << 20)?;
        let raw = Arc::new(volume::Store::new(grp, volume::Limits::default())?);
        let meta = MetadataStore::initialize(Database::raw(Arc::clone(&raw), b"metadata")?)?;
        // Persist a cursor at seq 50 even if all events <= 50 were pruned.
        let cursor_key = encode_s3_event_cursor_key("function-trigger");
        let cursor_val = encode_s3_event_cursor_value(50);
        raw.commit_kv_ops(
            &[volume::KvOp::Put(&cursor_key, &cursor_val)],
            std::time::Duration::from_secs(5),
        )?;
        drop(meta);
        drop(raw);
    }

    let grp = volume::device::Group::open(&[path])?;
    let raw = Arc::new(volume::Store::new(grp, volume::Limits::default())?);
    let meta = MetadataStore::open_database(Database::raw(Arc::clone(&raw), b"metadata")?)?;
    meta.attach_s3_event_subscribers(StaticSubscribers::single(DatasetId(7), "docs", None));

    let p = pub_req(DatasetId(7), "after-reopen.txt", 3, ObjectCondition::Any);
    let up = meta.reserve_publication(&p)?;
    let r = rcpt(&up, b"ok");
    meta.commit_publication(&p, &up, &r)?;

    let events = collect_s3_events(&raw)?;
    assert_eq!(events.len(), 1);
    assert_eq!(
        events[0].0, 51,
        "sequence must continue strictly past persisted cursor"
    );
    Ok(())
}
