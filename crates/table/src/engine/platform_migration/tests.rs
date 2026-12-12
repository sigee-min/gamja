use super::{specs::MigrationKind, *};

mod function_aliases;
use contracts::{
    slab::{Codec, CompactReport, ContentId, ExtentPtr, SlabId, SlabPort},
    table::{
        AttributeType, AttributeValue, EnsurePlatformTablesRequest, GetItemReq,
        GlobalSecondaryIndex, KeyAttribute, KeyCondition, KeyScalar, KeySchema, PlatformService,
        PlatformTableEnsurePort, Projection, PutItemReq, QueryReq, ReturnValues, TableName,
        TablePort,
        platform_specs::{SQS_MOVE_TASKS_TABLE, SQS_QUEUES_TABLE, sqs_platform_table_specs},
    },
};

fn platform_table_specs() -> EnsurePlatformTablesRequest {
    EnsurePlatformTablesRequest {
        tables: sqs_platform_table_specs(),
    }
}
use model::{
    binary::{
        Magic,
        contract::{assert_rejects_legacy_json, assert_sealed_codec_contract},
    },
    cdc::Sketch,
};
use parking_lot::Mutex;
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    io::Read,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
};
use volume::{Limits, Store, device::Group};

#[derive(Default)]
struct TrackingSlab {
    next_id: AtomicU64,
    blobs: Mutex<HashMap<[u8; 32], (usize, bytes::Bytes)>>,
    applied_tokens: Mutex<HashSet<[u8; 32]>>,
    fail_next_release: AtomicBool,
}

impl TrackingSlab {
    fn live_blob_count(&self) -> usize {
        self.blobs.lock().len()
    }

    fn total_refcount(&self) -> usize {
        self.blobs.lock().values().map(|(rc, _)| *rc).sum()
    }

    fn pin_row_extent(
        engine: &TableEngine,
        table_id: TableId,
        key: &TableKey,
        slab: &TrackingSlab,
    ) -> ExtentPtr {
        let snap = engine.store.snapshot().unwrap();
        let rk = keys::row_key(table_id, key).unwrap();
        let raw = snap.get(&rk).unwrap().expect("seeded slab-spilled row");
        let ptrs = codec::decode_slab_row_ptrs(&raw).unwrap();
        assert_eq!(ptrs.len(), 1, "expected single slab extent for seeded row");
        slab.pin(&ptrs[0]).unwrap()
    }
}

impl SlabPort for TrackingSlab {
    fn put(&self, raw: &[u8]) -> Result<ExtentPtr> {
        let cid = ContentId::from_bytes(raw);
        let mut g = self.blobs.lock();
        g.entry(cid.0)
            .and_modify(|(rc, _)| *rc += 1)
            .or_insert_with(|| (1, bytes::Bytes::copy_from_slice(raw)));
        Ok(ExtentPtr {
            content_id: cid,
            slab_id: SlabId(self.next_id.fetch_add(1, Ordering::Relaxed) + 1),
            byte_offset: 0,
            stored_len: raw.len() as u32,
            raw_len: raw.len() as u32,
            codec: Codec::Raw,
            delta_base: None,
        })
    }

    fn put_batch(&self, chunks: &[(&[u8], Sketch)]) -> Result<Vec<ExtentPtr>> {
        chunks.iter().map(|(raw, _)| self.put(raw)).collect()
    }

    fn put_stream(&self, input: &mut dyn Read) -> Result<Vec<ExtentPtr>> {
        let mut buf = Vec::new();
        input.read_to_end(&mut buf)?;
        Ok(vec![self.put(&buf)?])
    }

    fn put_aligned(&self, raw: &[u8], _frame_bytes: usize) -> Result<Vec<ExtentPtr>> {
        Ok(vec![self.put(raw)?])
    }

    fn pin(&self, ptr: &ExtentPtr) -> Result<ExtentPtr> {
        let mut g = self.blobs.lock();
        if let Some((rc, _)) = g.get_mut(&ptr.content_id.0) {
            *rc += 1;
            Ok(*ptr)
        } else {
            Err(Error::NotFound)
        }
    }

    fn get(&self, ptr: &ExtentPtr) -> Result<bytes::Bytes> {
        self.blobs
            .lock()
            .get(&ptr.content_id.0)
            .map(|(_, b)| b.clone())
            .ok_or(Error::NotFound)
    }

    fn get_batch(&self, ptrs: &[ExtentPtr]) -> Result<Vec<bytes::Bytes>> {
        ptrs.iter().map(|p| self.get(p)).collect()
    }

    fn release(&self, ptr: &ExtentPtr) -> Result<()> {
        let mut g = self.blobs.lock();
        if let Some((rc, _)) = g.get_mut(&ptr.content_id.0) {
            if *rc <= 1 {
                g.remove(&ptr.content_id.0);
            } else {
                *rc -= 1;
            }
        }
        Ok(())
    }

    fn release_idempotent_batch(&self, items: &[([u8; 32], ExtentPtr)]) -> Result<()> {
        if self.fail_next_release.swap(false, Ordering::AcqRel) {
            return Err(Error::backend_message("injected slab release failure"));
        }
        let mut applied = self.applied_tokens.lock();
        for &(token, ptr) in items {
            if applied.insert(token) {
                self.release(&ptr)?;
            }
        }
        Ok(())
    }

    fn compact(&self) -> Result<CompactReport> {
        Ok(CompactReport::default())
    }
}

fn legacy_sqs_queues_schema(id: TableId) -> TableSchema {
    EnsurePlatformTableSpec {
        name: SQS_QUEUES_TABLE.to_owned(),
        service: PlatformService::Sqs,
        key_schema: KeySchema {
            partition_key: KeyAttribute {
                name: "pk".to_owned(),
                kind: AttributeType::String,
            },
            sort_key: None,
        },
        lsis: Vec::new(),
        gsis: vec![
            GlobalSecondaryIndex {
                name: "by_arn".to_owned(),
                key_schema: KeySchema {
                    partition_key: KeyAttribute {
                        name: "queue_arn".to_owned(),
                        kind: AttributeType::String,
                    },
                    sort_key: None,
                },
                projection: Projection::All,
            },
            GlobalSecondaryIndex {
                name: "by_dlq_target".to_owned(),
                key_schema: KeySchema {
                    partition_key: KeyAttribute {
                        name: "dlq_target_arn".to_owned(),
                        kind: AttributeType::String,
                    },
                    sort_key: Some(KeyAttribute {
                        name: "pk".to_owned(),
                        kind: AttributeType::String,
                    }),
                },
                projection: Projection::All,
            },
        ],
        ttl: None,
    }
    .to_table_schema(id, 1_700_000_000_000)
    .unwrap()
}

fn legacy_sqs_move_tasks_schema(id: TableId) -> TableSchema {
    EnsurePlatformTableSpec {
        name: SQS_MOVE_TASKS_TABLE.to_owned(),
        service: PlatformService::Sqs,
        key_schema: KeySchema {
            partition_key: KeyAttribute {
                name: "source_arn".to_owned(),
                kind: AttributeType::String,
            },
            sort_key: Some(KeyAttribute {
                name: "task_id".to_owned(),
                kind: AttributeType::String,
            }),
        },
        lsis: Vec::new(),
        gsis: vec![GlobalSecondaryIndex {
            name: "by_handle".to_owned(),
            key_schema: KeySchema {
                partition_key: KeyAttribute {
                    name: "task_handle".to_owned(),
                    kind: AttributeType::String,
                },
                sort_key: None,
            },
            projection: Projection::All,
        }],
        ttl: None,
    }
    .to_table_schema(id, 1_700_000_000_001)
    .unwrap()
}

fn open_disk_engine(dir: &tempfile::TempDir, slab: Arc<TrackingSlab>) -> TableEngine {
    let img = dir.path().join("mig-test.img");
    let limits = Limits {
        max_write_operations: 21,
        ..Limits::default()
    };
    let store = if img.exists() {
        Arc::new(Store::new(Group::open(&[img]).unwrap(), limits).unwrap())
    } else {
        Arc::new(Store::new(Group::create_image(img, 32 << 20).unwrap(), limits).unwrap())
    };
    TableEngine::new(
        store,
        slab,
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    )
}

fn seed_legacy_sqs_tables(engine: &TableEngine) -> (TableId, TableId) {
    let queues_id = TableId(10);
    let move_id = TableId(11);
    engine
        .create_table(&legacy_sqs_queues_schema(queues_id))
        .unwrap();
    engine
        .create_table(&legacy_sqs_move_tasks_schema(move_id))
        .unwrap();

    let big_policy = format!("{{\"Statement\":\"{}\"}}", "x".repeat(6144));
    let dlq_arn = "arn:aws:sqs:us-east-1:root:orders-dlq";
    let q1: Item = BTreeMap::from([
        ("pk".into(), AttributeValue::S("root/orders".into())),
        ("namespace".into(), AttributeValue::S("root".into())),
        ("queue_name".into(), AttributeValue::S("orders".into())),
        (
            "queue_arn".into(),
            AttributeValue::S("arn:aws:sqs:us-east-1:root:orders".into()),
        ),
        (
            "queue_url".into(),
            AttributeValue::S("http://sqs.local/000000000000/orders".into()),
        ),
        ("dlq_target_arn".into(), AttributeValue::S(dlq_arn.into())),
        ("policy".into(), AttributeValue::S(big_policy)),
    ]);
    // Legacy row with only `pk` (verifies defensive split of `namespace`/`queue_name`).
    let q2: Item = BTreeMap::from([
        ("pk".into(), AttributeValue::S("tenant-a/alerts".into())),
        (
            "queue_arn".into(),
            AttributeValue::S("arn:aws:sqs:us-east-1:tenant-a:alerts".into()),
        ),
        (
            "queue_url".into(),
            AttributeValue::S("http://sqs.local/tenant-a/alerts".into()),
        ),
    ]);
    for item in [q1, q2] {
        engine
            .put_item(&PutItemReq {
                table_id: queues_id,
                item,
                condition: None,
                return_values: ReturnValues::None,
            })
            .unwrap();
    }

    let m1: Item = BTreeMap::from([
        ("source_arn".into(), AttributeValue::S(dlq_arn.into())),
        ("task_id".into(), AttributeValue::S("task-1".into())),
        ("task_handle".into(), AttributeValue::S("handle-1".into())),
        ("status".into(), AttributeValue::S("RUNNING".into())),
    ]);
    // Pre-PR #460 move task without `task_handle` attribute.
    let m2: Item = BTreeMap::from([
        ("source_arn".into(), AttributeValue::S(dlq_arn.into())),
        ("task_id".into(), AttributeValue::S("task-legacy".into())),
        ("status".into(), AttributeValue::S("COMPLETED".into())),
    ]);
    for item in [m1, m2] {
        engine
            .put_item(&PutItemReq {
                table_id: move_id,
                item,
                condition: None,
                return_values: ReturnValues::None,
            })
            .unwrap();
    }
    (queues_id, move_id)
}

fn assert_migrated_state(
    engine: &TableEngine,
    queues_id: TableId,
    move_id: TableId,
    slab: &TrackingSlab,
) {
    let dlq_arn = "arn:gamja:sqs:us-east-1:root:orders-dlq";
    // Composite key reads on `_gamja.sqs.queues`.
    let got_q1 = engine
        .get_item(&GetItemReq {
            table_id: queues_id,
            key: TableKey {
                pk: KeyScalar::String("root".into()),
                sk: Some(KeyScalar::String("orders".into())),
            },
            consistent_read: true,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
        })
        .unwrap()
        .item
        .expect("migrated root/orders queue");
    assert_eq!(
        got_q1.get("queue_arn"),
        Some(&AttributeValue::S(
            "arn:gamja:sqs:us-east-1:root:orders".into()
        ))
    );
    let got_q2 = engine
        .get_item(&GetItemReq {
            table_id: queues_id,
            key: TableKey {
                pk: KeyScalar::String("tenant-a".into()),
                sk: Some(KeyScalar::String("alerts".into())),
            },
            consistent_read: true,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
        })
        .unwrap()
        .item
        .expect("migrated tenant-a/alerts queue");
    assert_eq!(
        got_q2.get("namespace"),
        Some(&AttributeValue::S("tenant-a".into()))
    );
    assert_eq!(
        got_q2.get("queue_name"),
        Some(&AttributeValue::S("alerts".into()))
    );

    // Synchronous GSI reads on `_gamja.sqs.queues`.
    let by_arn = engine
        .query(&QueryReq {
            table_id: queues_id,
            index_name: Some("by_canonical_arn".into()),
            key_condition: KeyCondition {
                expression: "queue_arn = :a".into(),
                expr_attr_names: BTreeMap::new(),
                expr_attr_values: BTreeMap::from([(
                    ":a".into(),
                    AttributeValue::S("arn:gamja:sqs:us-east-1:tenant-a:alerts".into()),
                )]),
            },
            filter: None,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
            consistent_read: false,
            scan_index_forward: true,
            limit: 10,
            exclusive_start_key: None,
        })
        .unwrap();
    assert_eq!(by_arn.items.len(), 1);

    let by_dlq = engine
        .query(&QueryReq {
            table_id: queues_id,
            index_name: Some("by_canonical_dlq_target".into()),
            key_condition: KeyCondition {
                expression: "dlq_target_arn = :d".into(),
                expr_attr_names: BTreeMap::new(),
                expr_attr_values: BTreeMap::from([(
                    ":d".into(),
                    AttributeValue::S(dlq_arn.into()),
                )]),
            },
            filter: None,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
            consistent_read: false,
            scan_index_forward: true,
            limit: 10,
            exclusive_start_key: None,
        })
        .unwrap();
    assert_eq!(by_dlq.items.len(), 1);

    // Composite key & GSI reads on `_gamja.sqs.move_tasks`.
    let got_m1 = engine
        .get_item(&GetItemReq {
            table_id: move_id,
            key: TableKey {
                pk: KeyScalar::String(dlq_arn.into()),
                sk: Some(KeyScalar::String("handle-1".into())),
            },
            consistent_read: true,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
        })
        .unwrap()
        .item
        .expect("migrated move task with handle");
    assert_eq!(
        got_m1.get("task_id"),
        Some(&AttributeValue::S("task-1".into()))
    );

    let got_m2 = engine
        .get_item(&GetItemReq {
            table_id: move_id,
            key: TableKey {
                pk: KeyScalar::String(dlq_arn.into()),
                sk: Some(KeyScalar::String("task-legacy".into())),
            },
            consistent_read: true,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
        })
        .unwrap()
        .item
        .expect("migrated legacy move task without handle");
    assert_eq!(
        got_m2.get("task_handle"),
        Some(&AttributeValue::S("task-legacy".into()))
    );

    let by_handle = engine
        .query(&QueryReq {
            table_id: move_id,
            index_name: Some("by_canonical_handle".into()),
            key_condition: KeyCondition {
                expression: "task_handle = :h".into(),
                expr_attr_names: BTreeMap::new(),
                expr_attr_values: BTreeMap::from([(
                    ":h".into(),
                    AttributeValue::S("handle-1".into()),
                )]),
            },
            filter: None,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
            consistent_read: false,
            scan_index_forward: true,
            limit: 10,
            exclusive_start_key: None,
        })
        .unwrap();
    assert_eq!(by_handle.items.len(), 1);

    // Exact zero residual keys under `/mig/` and `meta/platform_migration`.
    let snap = engine.store.snapshot().unwrap();
    for tid in [queues_id, move_id] {
        let mut mig_keys = 0usize;
        store_io::scan_snapshot_prefix(
            &snap,
            &keys::mig_prefix(tid).unwrap(),
            None,
            true,
            |_, _| {
                mig_keys += 1;
                Ok(true)
            },
        )
        .unwrap();
        assert_eq!(mig_keys, 0, "expected zero residual /mig/ keys for {tid:?}");
        let mut rel_keys = 0usize;
        store_io::scan_snapshot_prefix(
            &snap,
            &keys::mig_release_prefix(tid).unwrap(),
            None,
            true,
            |_, _| {
                rel_keys += 1;
                Ok(true)
            },
        )
        .unwrap();
        assert_eq!(
            rel_keys, 0,
            "expected zero residual /mig_rel/ keys for {tid:?}"
        );
        let meta_k = keys::meta_key(tid, MIGRATION_META_SUFFIX).unwrap();
        assert!(
            snap.get(&meta_k).unwrap().is_none(),
            "expected zero residual meta/platform_migration key for {tid:?}"
        );
        let seq_k = keys::meta_key(tid, MIGRATION_REL_SEQ_SUFFIX).unwrap();
        assert!(
            snap.get(&seq_k).unwrap().is_none(),
            "expected zero residual meta/platform_migration_seq key for {tid:?}"
        );
    }
    // Only the 1 live >4KiB policy queue row should remain pinned in SlabPort.
    assert_eq!(slab.live_blob_count(), 1);
    assert_eq!(slab.total_refcount(), 1);
}

#[test]
fn migration_state_codec_contract() {
    for kind in [
        MigrationKind::SqsQueuesV1ToV2,
        MigrationKind::SqsMoveTasksV1ToV2,
        MigrationKind::FunctionAliasesV1ToV2,
        MigrationKind::SqsQueuesCanonicalArn,
        MigrationKind::SqsMoveTasksCanonicalArn,
    ] {
        for phase in [
            MigrationPhase::Staging,
            MigrationPhase::Switching,
            MigrationPhase::Applying,
            MigrationPhase::Cleanup,
        ] {
            let sample = MigrationState { kind, phase };
            assert_sealed_codec_contract(
                &sample,
                Magic::TablePlatformMigration,
                |s| s.encode_bytes(),
                MigrationState::decode_bytes,
            );
        }
    }
    assert_rejects_legacy_json(MigrationState::decode_bytes);
}

#[test]
fn sqs_tables_migration_preserves_rows_gsis_and_leaves_zero_residuals() {
    let dir = tempfile::tempdir().unwrap();
    let slab = Arc::new(TrackingSlab::default());
    let engine = open_disk_engine(&dir, Arc::clone(&slab));
    let (queues_id, move_id) = seed_legacy_sqs_tables(&engine);

    let reply = engine
        .ensure_platform_tables(&platform_table_specs())
        .unwrap();
    assert_eq!(reply.tables.len(), 2);
    assert_eq!(reply.tables[0].table_id, queues_id);
    assert_eq!(reply.tables[1].table_id, move_id);
    assert!(!reply.tables[0].created);
    assert!(!reply.tables[1].created);

    assert_migrated_state(&engine, queues_id, move_id, &slab);

    // Idempotent re-run.
    let reply2 = engine
        .ensure_platform_tables(&platform_table_specs())
        .unwrap();
    assert_eq!(reply2, reply);

    // Unrelated schema conflict still fails closed with Error::Conflict.
    let bad_req = EnsurePlatformTablesRequest {
        tables: vec![EnsurePlatformTableSpec {
            name: SQS_QUEUES_TABLE.to_owned(),
            service: PlatformService::Sqs,
            key_schema: KeySchema {
                partition_key: KeyAttribute {
                    name: "bogus_pk".to_owned(),
                    kind: AttributeType::String,
                },
                sort_key: None,
            },
            lsis: Vec::new(),
            gsis: Vec::new(),
            ttl: None,
        }],
    };
    assert!(matches!(
        engine.ensure_platform_tables(&bad_req),
        Err(Error::Conflict(_))
    ));
}

#[test]
fn sqs_canonical_arn_upgrade_resumes_prior_schema_and_checkpoint() {
    use super::sqs_arns::previous_sqs_spec;

    for stop_after_phase in [
        None,
        Some(MigrationPhase::Staging),
        Some(MigrationPhase::Switching),
        Some(MigrationPhase::Applying),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let slab = Arc::new(TrackingSlab::default());
        let (queues_id, move_id) = {
            let engine = open_disk_engine(&dir, Arc::clone(&slab));
            let ids = seed_legacy_sqs_tables(&engine);
            // Simulate the pre-ARN release, including any incomplete checkpoint.
            for spec in platform_table_specs().tables {
                let (previous, kind) = previous_sqs_spec(&spec).unwrap();
                let existing = engine
                    .get_table_schema_by_name(&TableName::parse(&spec.name).unwrap())
                    .unwrap();
                engine
                    .ensure_one_platform_migration(
                        &existing,
                        &previous,
                        Some(kind),
                        MigrationControl {
                            stop_after_phase,
                            ..MigrationControl::default()
                        },
                    )
                    .unwrap();
            }
            ids
        };
        let reopened = open_disk_engine(&dir, Arc::clone(&slab));
        reopened
            .ensure_platform_tables(&platform_table_specs())
            .unwrap();
        assert_migrated_state(&reopened, queues_id, move_id, &slab);
        // The prior AWS partition key no longer exists, even after another restart.
        drop(reopened);
        let reopened = open_disk_engine(&dir, Arc::clone(&slab));
        reopened
            .ensure_platform_tables(&platform_table_specs())
            .unwrap();
        let old = reopened
            .get_item(&GetItemReq {
                table_id: move_id,
                key: TableKey {
                    pk: KeyScalar::String("arn:aws:sqs:us-east-1:root:orders-dlq".into()),
                    sk: Some(KeyScalar::String("handle-1".into())),
                },
                consistent_read: true,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
            })
            .unwrap();
        assert!(old.item.is_none());
        assert_migrated_state(&reopened, queues_id, move_id, &slab);
    }
}

#[test]
fn sqs_arn_upgrade_replays_old_checkpoint_with_already_released_extent() {
    use super::sqs_arns::previous_sqs_spec;
    let dir = tempfile::tempdir().unwrap();
    let slab = Arc::new(TrackingSlab::default());
    let (queues_id, move_id, holder) = {
        let engine = open_disk_engine(&dir, Arc::clone(&slab));
        let (queues_id, move_id) = seed_legacy_sqs_tables(&engine);
        let holder = TrackingSlab::pin_row_extent(
            &engine,
            queues_id,
            &TableKey {
                pk: KeyScalar::String("root/orders".into()),
                sk: None,
            },
            &slab,
        );
        let canonical = &platform_table_specs().tables[0];
        let (previous, kind) = previous_sqs_spec(canonical).unwrap();
        let existing = engine
            .get_table_schema_by_name(&TableName::parse(&canonical.name).unwrap())
            .unwrap();
        engine
            .ensure_one_platform_migration(
                &existing,
                &previous,
                Some(kind),
                MigrationControl {
                    stop_before_drain: Some(MigrationPhase::Switching),
                    ..MigrationControl::default()
                },
            )
            .unwrap();

        // Reproduce the exact old binary's per-extent intent shape and a crash
        // after its idempotent release was approved but before deleting the key.
        let snap = engine.store.snapshot().unwrap();
        let mut pending = Vec::new();
        store_io::scan_snapshot_prefix(
            &snap,
            &keys::mig_release_prefix(queues_id).unwrap(),
            None,
            true,
            |key, raw| {
                let ptrs = codec::decode_slab_row_ptrs(raw)?;
                assert_eq!(ptrs.len(), 1);
                pending.push((key.to_vec(), ptrs[0]));
                Ok(true)
            },
        )
        .unwrap();
        drop(snap);
        assert_eq!(pending.len(), 1);
        for (key, ptr) in &pending {
            let encoded = ptr.encode().unwrap();
            engine
                .store
                .commit_kv_ops(
                    &[volume::KvOp::Put(key, &encoded)],
                    std::time::Duration::from_secs(5),
                )
                .unwrap();
            let seq = keys::decode_mig_release_key(queues_id, key).unwrap();
            slab.release_idempotent_batch(&[(
                mig_release_token(queues_id, MigrationKind::SqsQueuesV1ToV2, seq, None),
                *ptr,
            )])
            .unwrap();
        }
        (queues_id, move_id, holder)
    };
    let engine = open_disk_engine(&dir, Arc::clone(&slab));
    engine
        .ensure_platform_tables(&platform_table_specs())
        .unwrap();
    assert_eq!(slab.total_refcount(), 2);
    slab.release(&holder).unwrap();
    assert_migrated_state(&engine, queues_id, move_id, &slab);
}

#[test]
fn sqs_arn_rekey_collision_is_rejected_before_any_source_row_is_deleted() {
    use super::sqs_arns::previous_sqs_spec;
    let dir = tempfile::tempdir().unwrap();
    let slab = Arc::new(TrackingSlab::default());
    let table_id = TableId(20);
    let spec = &platform_table_specs().tables[1];
    let (previous, _) = previous_sqs_spec(spec).unwrap();
    let sources = [
        "arn:aws:sqs:us-east-1:root:dlq",
        "arn:gamja:sqs:us-east-1:root:dlq",
    ];
    {
        let engine = open_disk_engine(&dir, Arc::clone(&slab));
        engine
            .create_table(&previous.to_table_schema(table_id, 100).unwrap())
            .unwrap();
        for (i, source) in sources.iter().enumerate() {
            engine
                .put_item(&PutItemReq {
                    table_id,
                    item: BTreeMap::from([
                        ("source_arn".into(), AttributeValue::S((*source).into())),
                        (
                            "task_handle".into(),
                            AttributeValue::S("same-handle".into()),
                        ),
                        ("task_id".into(), AttributeValue::S(format!("task-{i}"))),
                        ("status".into(), AttributeValue::S("COMPLETED".into())),
                    ]),
                    condition: None,
                    return_values: ReturnValues::None,
                })
                .unwrap();
        }
        let existing = engine
            .get_table_schema_by_name(&TableName::parse(&spec.name).unwrap())
            .unwrap();
        assert!(matches!(
            engine.ensure_platform_table_migrated(&existing, spec),
            Err(Error::Corruption(_))
        ));
    }
    let engine = open_disk_engine(&dir, Arc::clone(&slab));
    for (i, source) in sources.iter().enumerate() {
        let row = engine
            .get_item(&GetItemReq {
                table_id,
                key: TableKey {
                    pk: KeyScalar::String((*source).into()),
                    sk: Some(KeyScalar::String("same-handle".into())),
                },
                consistent_read: true,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
            })
            .unwrap()
            .item
            .unwrap();
        assert_eq!(row["task_id"], AttributeValue::S(format!("task-{i}")));
    }
    assert_eq!(slab.total_refcount(), 0);
}

#[test]
fn sqs_arn_migration_reclaims_multi_extent_rows_within_21_operations() {
    let dir = tempfile::tempdir().unwrap();
    let slab = Arc::new(TrackingSlab::default());
    let table_id = TableId(20);
    let large_policy = format!("{{\"Statement\":\"{}\"}}", "x".repeat(6 * 1024 * 1024));
    {
        let engine = open_disk_engine(&dir, Arc::clone(&slab));
        engine
            .create_table(&legacy_sqs_queues_schema(table_id))
            .unwrap();
        engine
            .put_item(&PutItemReq {
                table_id,
                item: BTreeMap::from([
                    ("pk".into(), AttributeValue::S("root/large".into())),
                    (
                        "queue_arn".into(),
                        AttributeValue::S("arn:aws:sqs:us-east-1:000000000000:large".into()),
                    ),
                    (
                        "queue_url".into(),
                        AttributeValue::S("http://sqs.local/root/large".into()),
                    ),
                    ("policy".into(), AttributeValue::S(large_policy.clone())),
                ]),
                condition: None,
                return_values: ReturnValues::None,
            })
            .unwrap();
        // Original row spans >21 extents; individual per-extent intents cannot
        // be committed atomically with deletion under this volume op limit.
        assert!(slab.total_refcount() > 21);
        let spec = &platform_table_specs().tables[0];
        let existing = engine
            .get_table_schema_by_name(&TableName::parse(&spec.name).unwrap())
            .unwrap();
        engine
            .ensure_platform_table_migrated_with_control(
                &existing,
                spec,
                MigrationControl {
                    stop_before_drain: Some(MigrationPhase::Switching),
                    ..MigrationControl::default()
                },
            )
            .unwrap();
    }
    let engine = open_disk_engine(&dir, Arc::clone(&slab));
    engine
        .ensure_platform_tables(&platform_table_specs())
        .unwrap();
    let row = engine
        .get_item(&GetItemReq {
            table_id,
            key: TableKey {
                pk: KeyScalar::String("root".into()),
                sk: Some(KeyScalar::String("large".into())),
            },
            consistent_read: true,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
        })
        .unwrap()
        .item
        .unwrap();
    assert_eq!(
        row["queue_arn"],
        AttributeValue::S("arn:gamja:sqs:us-east-1:root:large".into())
    );
    assert_eq!(row["policy"], AttributeValue::S(large_policy));
    let snap = engine.store.snapshot().unwrap();
    for prefix in [
        keys::mig_prefix(table_id).unwrap(),
        keys::mig_release_prefix(table_id).unwrap(),
    ] {
        let mut residual = 0;
        store_io::scan_snapshot_prefix(&snap, &prefix, None, true, |_, _| {
            residual += 1;
            Ok(true)
        })
        .unwrap();
        assert_eq!(residual, 0);
    }
    // Exact live row extent count, not a loose upper bound.
    let rk = keys::row_key(
        table_id,
        &TableKey {
            pk: KeyScalar::String("root".into()),
            sk: Some(KeyScalar::String("large".into())),
        },
    )
    .unwrap();
    let ptrs = codec::decode_slab_row_ptrs(&snap.get(&rk).unwrap().unwrap()).unwrap();
    assert_eq!(slab.total_refcount(), ptrs.len());
    assert_eq!(
        slab.live_blob_count(),
        ptrs.iter()
            .map(|ptr| ptr.content_id)
            .collect::<HashSet<_>>()
            .len()
    );
}

#[test]
fn sqs_tables_migration_recovers_from_crash_at_every_phase() {
    for stop_after in [
        MigrationPhase::Staging,
        MigrationPhase::Switching,
        MigrationPhase::Applying,
    ] {
        let dir = tempfile::tempdir().unwrap();
        let slab = Arc::new(TrackingSlab::default());
        let (queues_id, move_id) = {
            let engine = open_disk_engine(&dir, Arc::clone(&slab));
            let (q_id, m_id) = seed_legacy_sqs_tables(&engine);
            let req = platform_table_specs();
            for spec in &req.tables {
                let name = TableName::parse(&spec.name).unwrap();
                let existing = engine.get_table_schema_by_name(&name).unwrap();
                engine
                    .ensure_platform_table_migrated_with_control(
                        &existing,
                        spec,
                        MigrationControl {
                            stop_after_phase: Some(stop_after),
                            ..MigrationControl::default()
                        },
                    )
                    .unwrap();
            }
            (q_id, m_id)
        };

        // Simulate process restart by reopening the disk image from scratch.
        let reopened = open_disk_engine(&dir, Arc::clone(&slab));
        let reply = reopened
            .ensure_platform_tables(&platform_table_specs())
            .unwrap();
        assert_eq!(reply.tables[0].table_id, queues_id);
        assert_eq!(reply.tables[1].table_id, move_id);
        assert_migrated_state(&reopened, queues_id, move_id, &slab);

        // Second ensure after recovery is idempotent.
        let reply2 = reopened
            .ensure_platform_tables(&platform_table_specs())
            .unwrap();
        assert_eq!(reply2, reply);
    }
}

#[test]
fn sqs_tables_migration_recovers_committed_delete_before_slab_release() {
    for crash_phase in [MigrationPhase::Switching, MigrationPhase::Cleanup] {
        let dir = tempfile::tempdir().unwrap();
        let slab = Arc::new(TrackingSlab::default());
        let (queues_id, move_id) = {
            let engine = open_disk_engine(&dir, Arc::clone(&slab));
            let (q_id, m_id) = seed_legacy_sqs_tables(&engine);
            let req = platform_table_specs();
            for spec in &req.tables {
                let name = TableName::parse(&spec.name).unwrap();
                let existing = engine.get_table_schema_by_name(&name).unwrap();
                engine
                    .ensure_platform_table_migrated_with_control(
                        &existing,
                        spec,
                        MigrationControl {
                            stop_before_drain: Some(crash_phase),
                            ..MigrationControl::default()
                        },
                    )
                    .unwrap();
            }

            // Prove the crash occurred AFTER committing deletion of slab-backed rows
            // and BEFORE releasing their extents: durable `/mig_rel/` intents exist
            // and slab refcount is still > 1.
            let snap = engine.store.snapshot().unwrap();
            let mut pending_rel = 0usize;
            store_io::scan_snapshot_prefix(
                &snap,
                &keys::mig_release_prefix(q_id).unwrap(),
                None,
                true,
                |_, _| {
                    pending_rel += 1;
                    Ok(true)
                },
            )
            .unwrap();
            assert!(
                pending_rel > 0,
                "expected durable /mig_rel/ intents before drain in {crash_phase:?}"
            );
            assert!(
                slab.total_refcount() > 1,
                "expected unreleased slab refcount before drain in {crash_phase:?}"
            );
            (q_id, m_id)
        };

        // Reopen from disk without having drained `/mig_rel/` and resume migration.
        let reopened = open_disk_engine(&dir, Arc::clone(&slab));
        let reply = reopened
            .ensure_platform_tables(&platform_table_specs())
            .unwrap();
        assert_eq!(reply.tables[0].table_id, queues_id);
        assert_eq!(reply.tables[1].table_id, move_id);
        // Verifies 0 `/mig/`, 0 `/mig_rel/`, 0 `meta/platform_migration`, and exact rc == 1.
        assert_migrated_state(&reopened, queues_id, move_id, &slab);
    }
}

#[test]
fn sqs_tables_migration_streams_multiple_pages_with_slab_spilled_rows() {
    let dir = tempfile::tempdir().unwrap();
    let slab = Arc::new(TrackingSlab::default());
    let engine = open_disk_engine(&dir, Arc::clone(&slab));

    let queues_id = TableId(20);
    let move_id = TableId(21);
    engine
        .create_table(&legacy_sqs_queues_schema(queues_id))
        .unwrap();
    engine
        .create_table(&legacy_sqs_move_tasks_schema(move_id))
        .unwrap();

    // Exceed DEFAULT_MAX_PAGE_ROWS (64) with 72 queues (every other one >5 KiB slab-spilled)
    // plus 70 move tasks so both staging and apply naturally span multiple pages.
    let total_queues = 72usize;
    let mut expected_spilled = 0usize;
    let dlq_arn = "arn:aws:sqs:us-east-1:ns-0:shared-dlq";
    for i in 0..total_queues {
        let ns = format!("ns-{}", i % 3);
        let qname = format!("queue-{i:03}");
        let pk = format!("{ns}/{qname}");
        let mut item: Item = BTreeMap::from([
            ("pk".into(), AttributeValue::S(pk)),
            ("namespace".into(), AttributeValue::S(ns.clone())),
            ("queue_name".into(), AttributeValue::S(qname.clone())),
            (
                "queue_arn".into(),
                AttributeValue::S(format!("arn:aws:sqs:us-east-1:{ns}:{qname}")),
            ),
            (
                "queue_url".into(),
                AttributeValue::S(format!("http://sqs.local/{ns}/{qname}")),
            ),
        ]);
        if i % 2 == 0 {
            let policy = format!("{{\"id\":{i},\"pad\":\"{}\"}}", "p".repeat(5200));
            item.insert("policy".into(), AttributeValue::S(policy));
            expected_spilled += 1;
        }
        engine
            .put_item(&PutItemReq {
                table_id: queues_id,
                item,
                condition: None,
                return_values: ReturnValues::None,
            })
            .unwrap();
    }

    let total_moves = 70usize;
    for i in 0..total_moves {
        let mut item: Item = BTreeMap::from([
            ("source_arn".into(), AttributeValue::S(dlq_arn.into())),
            ("task_id".into(), AttributeValue::S(format!("task-{i:03}"))),
            ("status".into(), AttributeValue::S("COMPLETED".into())),
        ]);
        if i % 2 == 0 {
            item.insert(
                "task_handle".into(),
                AttributeValue::S(format!("handle-{i:03}")),
            );
        }
        engine
            .put_item(&PutItemReq {
                table_id: move_id,
                item,
                condition: None,
                return_values: ReturnValues::None,
            })
            .unwrap();
    }

    // Run migration using a tight page limit (5 rows/page) on `_gamja.sqs.queues` and
    // default multi-page streaming (64 rows/page) on `_gamja.sqs.move_tasks`.
    let req = platform_table_specs();
    let q_existing = engine
        .get_table_schema_by_name(&TableName::parse(SQS_QUEUES_TABLE).unwrap())
        .unwrap();
    engine
        .ensure_platform_table_migrated_with_control(
            &q_existing,
            &req.tables[0],
            MigrationControl {
                page_row_limit: Some(5),
                ..MigrationControl::default()
            },
        )
        .unwrap();
    let reply = engine.ensure_platform_tables(&req).unwrap();
    assert_eq!(reply.tables[0].table_id, queues_id);
    assert_eq!(reply.tables[1].table_id, move_id);

    // Verify all 72 queues are intact under `(namespace, queue_name)`.
    for i in 0..total_queues {
        let ns = format!("ns-{}", i % 3);
        let qname = format!("queue-{i:03}");
        let got = engine
            .get_item(&GetItemReq {
                table_id: queues_id,
                key: TableKey {
                    pk: KeyScalar::String(ns.clone()),
                    sk: Some(KeyScalar::String(qname.clone())),
                },
                consistent_read: true,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
            })
            .unwrap()
            .item
            .expect("migrated multi-page queue");
        if i % 2 == 0 {
            let policy = match got.get("policy") {
                Some(AttributeValue::S(s)) => s.as_str(),
                other => panic!("expected spilled policy string, got {other:?}"),
            };
            assert!(policy.starts_with(&format!("{{\"id\":{i},")));
        }
    }

    // Verify all 70 move tasks are intact under `(source_arn, task_handle)`.
    for i in 0..total_moves {
        let expected_handle = if i % 2 == 0 {
            format!("handle-{i:03}")
        } else {
            format!("task-{i:03}")
        };
        let got = engine
            .get_item(&GetItemReq {
                table_id: move_id,
                key: TableKey {
                    pk: KeyScalar::String(contracts::sqs::canonical_queue_arn(dlq_arn).unwrap()),
                    sk: Some(KeyScalar::String(expected_handle)),
                },
                consistent_read: true,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
            })
            .unwrap()
            .item
            .expect("migrated multi-page move task");
        assert_eq!(
            got.get("task_id"),
            Some(&AttributeValue::S(format!("task-{i:03}")))
        );
    }

    // Exact zero residuals & exact slab refcount balance across all 36 spilled rows.
    let snap = engine.store.snapshot().unwrap();
    for tid in [queues_id, move_id] {
        let mut leftover = 0usize;
        for pfx in [
            keys::mig_prefix(tid).unwrap(),
            keys::mig_release_prefix(tid).unwrap(),
        ] {
            store_io::scan_snapshot_prefix(&snap, &pfx, None, true, |_, _| {
                leftover += 1;
                Ok(true)
            })
            .unwrap();
        }
        assert_eq!(leftover, 0, "expected zero migration residuals for {tid:?}");
        assert!(
            snap.get(&keys::meta_key(tid, MIGRATION_META_SUFFIX).unwrap())
                .unwrap()
                .is_none()
        );
    }
    assert_eq!(slab.live_blob_count(), expected_spilled);
    assert_eq!(slab.total_refcount(), expected_spilled);
}

#[test]
fn sqs_tables_migration_intent_drain_crash_and_error_preserve_shared_extent() {
    // Case A: Crash AFTER `release_idempotent_batch` commits, BEFORE KV deletes `/mig_rel/`
    // and `meta/platform_migration`, with a shared extent pinned by an external live holder.
    {
        let dir = tempfile::tempdir().unwrap();
        let slab = Arc::new(TrackingSlab::default());
        let (queues_id, move_id, shared_holder_ptr) = {
            let engine = open_disk_engine(&dir, Arc::clone(&slab));
            let (q_id, m_id) = seed_legacy_sqs_tables(&engine);
            let shared_ptr = TrackingSlab::pin_row_extent(
                &engine,
                q_id,
                &TableKey {
                    pk: KeyScalar::String("root/orders".into()),
                    sk: None,
                },
                &slab,
            );

            let req = platform_table_specs();
            let q_existing = engine
                .get_table_schema_by_name(&TableName::parse(SQS_QUEUES_TABLE).unwrap())
                .unwrap();
            engine
                .ensure_platform_table_migrated_with_control(
                    &q_existing,
                    &req.tables[0],
                    MigrationControl {
                        stop_after_release_before_delete: true,
                        ..MigrationControl::default()
                    },
                )
                .unwrap();

            // Prove `/mig_rel/` intents are STILL persisted in KV even though slab release
            // already ran for that batch.
            let snap = engine.store.snapshot().unwrap();
            let mut pending_rel = 0usize;
            store_io::scan_snapshot_prefix(
                &snap,
                &keys::mig_release_prefix(q_id).unwrap(),
                None,
                true,
                |_, _| {
                    pending_rel += 1;
                    Ok(true)
                },
            )
            .unwrap();
            assert!(
                pending_rel > 0,
                "expected /mig_rel/ intents to remain in KV when crashing before intent delete"
            );
            assert!(
                snap.get(&keys::meta_key(q_id, MIGRATION_META_SUFFIX).unwrap())
                    .unwrap()
                    .is_some(),
                "expected migration checkpoint to remain until intents are drained"
            );
            (q_id, m_id, shared_ptr)
        };

        // Reopen from disk and resume: replay of `release_idempotent_batch` MUST be a no-op
        // for the already-applied token so the shared extent is neither leaked nor double-released.
        let reopened = open_disk_engine(&dir, Arc::clone(&slab));
        let reply = reopened
            .ensure_platform_tables(&platform_table_specs())
            .unwrap();
        assert_eq!(reply.tables[0].table_id, queues_id);
        assert_eq!(reply.tables[1].table_id, move_id);
        // The canonical ARN changes the row content ID: exactly one new row and
        // one old externally pinned extent remain.
        assert_eq!(slab.live_blob_count(), 2);
        assert_eq!(slab.total_refcount(), 2);

        // Release the external holder -> exact rc == 1, and migrated queue remains intact.
        slab.release(&shared_holder_ptr).unwrap();
        assert_migrated_state(&reopened, queues_id, move_id, &slab);
    }

    // Case B: Transient error from `release_idempotent_batch` leaves `/mig_rel/` and
    // `meta/platform_migration` intact; subsequent retry completes cleanly with exact rc == 2.
    {
        let dir = tempfile::tempdir().unwrap();
        let slab = Arc::new(TrackingSlab::default());
        let engine = open_disk_engine(&dir, Arc::clone(&slab));
        let (queues_id, move_id) = seed_legacy_sqs_tables(&engine);
        let shared_ptr = TrackingSlab::pin_row_extent(
            &engine,
            queues_id,
            &TableKey {
                pk: KeyScalar::String("root/orders".into()),
                sk: None,
            },
            &slab,
        );

        slab.fail_next_release.store(true, Ordering::Release);
        assert!(
            engine
                .ensure_platform_tables(&platform_table_specs())
                .is_err(),
            "slab release error must fail migration before deleting intents"
        );

        let snap = engine.store.snapshot().unwrap();
        let mut pending_rel = 0usize;
        store_io::scan_snapshot_prefix(
            &snap,
            &keys::mig_release_prefix(queues_id).unwrap(),
            None,
            true,
            |_, _| {
                pending_rel += 1;
                Ok(true)
            },
        )
        .unwrap();
        assert!(
            pending_rel > 0,
            "failed slab release must preserve /mig_rel/ intents for retry"
        );
        drop(snap);

        // Retry succeeds without leaking or double-releasing the shared extent.
        let reply = engine
            .ensure_platform_tables(&platform_table_specs())
            .unwrap();
        assert_eq!(reply.tables[0].table_id, queues_id);
        assert_eq!(reply.tables[1].table_id, move_id);
        assert_eq!(slab.live_blob_count(), 2);
        assert_eq!(slab.total_refcount(), 2);

        slab.release(&shared_ptr).unwrap();
        assert_migrated_state(&engine, queues_id, move_id, &slab);
    }
}

/// Minimal `SlabPort` adapter that deliberately inherits the default fail-closed
/// `release_idempotent_batch` implementation to verify zero decrements occur when unsupported.
struct UnsupportedIdempotentSlab {
    inner: Arc<TrackingSlab>,
    release_calls: AtomicU64,
}

impl SlabPort for UnsupportedIdempotentSlab {
    fn put(&self, raw: &[u8]) -> Result<ExtentPtr> {
        self.inner.put(raw)
    }

    fn put_batch(&self, chunks: &[(&[u8], Sketch)]) -> Result<Vec<ExtentPtr>> {
        self.inner.put_batch(chunks)
    }

    fn put_stream(&self, input: &mut dyn Read) -> Result<Vec<ExtentPtr>> {
        self.inner.put_stream(input)
    }

    fn put_aligned(&self, raw: &[u8], frame_bytes: usize) -> Result<Vec<ExtentPtr>> {
        self.inner.put_aligned(raw, frame_bytes)
    }

    fn pin(&self, ptr: &ExtentPtr) -> Result<ExtentPtr> {
        self.inner.pin(ptr)
    }

    fn get(&self, ptr: &ExtentPtr) -> Result<bytes::Bytes> {
        self.inner.get(ptr)
    }

    fn get_batch(&self, ptrs: &[ExtentPtr]) -> Result<Vec<bytes::Bytes>> {
        self.inner.get_batch(ptrs)
    }

    fn release(&self, ptr: &ExtentPtr) -> Result<()> {
        self.release_calls.fetch_add(1, Ordering::Relaxed);
        self.inner.release(ptr)
    }

    fn compact(&self) -> Result<CompactReport> {
        self.inner.compact()
    }
}

#[test]
fn sqs_tables_migration_fails_closed_without_decrement_on_unsupported_slab_adapter() {
    let dir = tempfile::tempdir().unwrap();
    let inner = Arc::new(TrackingSlab::default());
    let adapter = Arc::new(UnsupportedIdempotentSlab {
        inner: Arc::clone(&inner),
        release_calls: AtomicU64::new(0),
    });

    let img = dir.path().join("unsupported-slab.img");
    let store = Arc::new(
        Store::new(
            Group::create_image(img, 32 << 20).unwrap(),
            Limits::default(),
        )
        .unwrap(),
    );
    let engine = TableEngine::new(
        store,
        adapter.clone(),
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    );
    let (queues_id, _move_id) = seed_legacy_sqs_tables(&engine);
    let _shared_ptr = TrackingSlab::pin_row_extent(
        &engine,
        queues_id,
        &TableKey {
            pk: KeyScalar::String("root/orders".into()),
            sk: None,
        },
        &inner,
    );
    let rc_before_migration = inner.total_refcount();

    let err = engine
        .ensure_platform_tables(&platform_table_specs())
        .expect_err("adapter without replay-safe idempotent release must fail closed");
    assert!(
        matches!(err, Error::InvalidArgument(_)),
        "expected InvalidArgument unsupported error, got {err:?}"
    );
    // Zero `release()` calls must have executed, and refcount must never be decremented.
    assert_eq!(adapter.release_calls.load(Ordering::Acquire), 0);
    assert!(
        inner.total_refcount() >= rc_before_migration,
        "unsupported adapter must not decrement any existing slab refcount"
    );

    // Durable `/mig_rel/` intents and checkpoint remain intact in KV.
    let snap = engine.store.snapshot().unwrap();
    let mut pending_rel = 0usize;
    store_io::scan_snapshot_prefix(
        &snap,
        &keys::mig_release_prefix(queues_id).unwrap(),
        None,
        true,
        |_, _| {
            pending_rel += 1;
            Ok(true)
        },
    )
    .unwrap();
    assert!(pending_rel > 0);
    assert!(
        snap.get(&keys::meta_key(queues_id, MIGRATION_META_SUFFIX).unwrap())
            .unwrap()
            .is_some()
    );
}
