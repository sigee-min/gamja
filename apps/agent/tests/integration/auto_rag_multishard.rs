//! Wave 16B Item 16-7 multi-shard (`K = 4`) E2E tests for `AgentAutoRagRpc`:
//! - Pre-`CreateTable` -> `CreateTable` (on non-authority shard) -> indexing (`0` DLQ failures)
//! - Re-upsert after `CreateTable` (`0` duplicate policies across all 4 shards)
//! - `O(1)` in-memory bucket-prefix short-circuit on non-matching `CloudEvent`s (`0` shard scans)
//! - Restart persistence across all 4 shards.

use contracts::{
    auto_rag::{
        CreateAutoRagPolicyReq, DLQ_PAGE_SIZE,
        rpc::{AutoRagRpcReq, AutoRagRpcResp},
    },
    events::{CloudEvent, EventSeverity},
    slab::SlabPort,
    table::{AttributeValue, KeyCondition, QueryReq, TableId, TableName, TablePort, TableSpec},
};
use gamja_agent::{
    runtime::microstore_routing::MicroStoreTableRouter,
    table_runtime::{AgentAutoRagRpc, AutoRagObjectReader, TableRuntimeConfig},
};
use model::{DatasetId, Error, Result};
use parking_lot::RwLock;
use placement::MediaClass;
use pool::{DiskSpec, MicroStoreConfig, MicroStoreRouter};
use std::{collections::HashMap, path::Path, sync::Arc};
use table::auto_rag::default_rag_table_schema;
use transport::AutoRagRpcHandler;

#[derive(Default)]
struct InMemoryObjectReader {
    objects: RwLock<HashMap<(String, String), Vec<u8>>>,
}

impl InMemoryObjectReader {
    fn put(&self, bucket: &str, key: &str, bytes: &[u8]) {
        self.objects
            .write()
            .insert((bucket.to_owned(), key.to_owned()), bytes.to_vec());
    }
}

impl AutoRagObjectReader for InMemoryObjectReader {
    fn read_object(
        &self,
        bucket: &str,
        key: &str,
        _dataset_hint: Option<DatasetId>,
        max_bytes: u64,
    ) -> Result<Option<Vec<u8>>> {
        let guard = self.objects.read();
        let data = guard
            .get(&(bucket.to_owned(), key.to_owned()))
            .ok_or(Error::NotFound)?;
        if data.len() as u64 > max_bytes {
            return Ok(None);
        }
        Ok(Some(data.clone()))
    }
}

fn open_k4_router(
    root: &Path,
) -> Result<(
    Arc<MicroStoreRouter>,
    Arc<MicroStoreTableRouter>,
    Arc<AgentAutoRagRpc>,
)> {
    let fabric = Arc::new(replication::slab::SlabFabric::open_embedded_image(
        root.join("slabs.img"),
        volume::block_container::MIN_CONTAINER_CAPACITY,
        None,
    )?);
    let slab: Arc<dyn SlabPort> = Arc::clone(&fabric) as Arc<dyn SlabPort>;
    let disks: Vec<DiskSpec> = (0..4)
        .map(|i| DiskSpec {
            disk_id: format!("disk-{i}"),
            control_path: root.join(format!("disk-{i}")),
            devices: Vec::new(),
            media_class: MediaClass::Nvme,
            shards_override: Some(1),
        })
        .collect();
    let router = Arc::new(MicroStoreRouter::open_with_fabric(
        MicroStoreConfig::default(),
        disks,
        16 << 20,
        Some(fabric),
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    )?);
    assert_eq!(router.shards().len(), 4);
    let table_router = Arc::new(MicroStoreTableRouter::new(
        Arc::clone(&router),
        TableRuntimeConfig::default(),
        slab,
        None,
    ));
    let rag_rpc = Arc::new(AgentAutoRagRpc::new(Arc::clone(&table_router)));
    Ok((router, table_router, rag_rpc))
}

/// Creates `spec` through the agent's table catalog (#889) until its assigned id hashes onto a
/// non-primary shard: an id landing on the primary is re-taken by a pad table instead.
fn create_on_non_primary_shard(
    router: &MicroStoreRouter,
    table_router: &MicroStoreTableRouter,
    spec: &TableSpec,
) -> Result<TableId> {
    let primary_id = router.primary_shard().shard_id;
    for pad in 0..64 {
        let tid = table_router.create_table(spec)?.id;
        if router.shard_for_key_healthy(&tid.0.to_be_bytes())?.shard_id != primary_id {
            return Ok(tid);
        }
        table_router.delete_table(tid)?;
        let mut pad_spec = spec.clone();
        pad_spec.name = format!("kb_pad_{pad}");
        table_router.create_table(&pad_spec)?;
    }
    panic!("failed to place a table on a non-primary shard");
}

fn make_put_event(id: &str, bucket: &str, key: &str, ts_ms: u64) -> CloudEvent {
    CloudEvent::new(
        id,
        "gamja/gw-s3",
        "io.gamja.storage.object.put",
        ts_ms,
        format!("{bucket}/{key}"),
        EventSeverity::Info,
        serde_json::json!({"bucket": bucket, "key": key, "etag": format!("etag-{id}")}),
    )
}

#[test]
fn wave16b_autorag_pre_create_table_multishard_zero_dups_short_circuit_and_restart() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let reader = Arc::new(InMemoryObjectReader::default());
    reader.put(
        "kb-docs",
        "guides/consensus.md",
        b"Gamja multi-shard Raft consensus and Auto-RAG canonical authority guide.",
    );
    reader.put(
        "kb-docs",
        "guides/restart.md",
        b"Post-restart Auto-RAG indexing across K=4 MicroStoreShards without split-brain.",
    );

    let target_tid;
    {
        let (router, table_router, rag_rpc) = open_k4_router(dir.path())?;
        // Attach reader only to the primary authority engine (non-primary shards are not even spawned yet!).
        table_router
            .metadata_authority_engine()?
            .auto_rag()
            .attach_object_reader(Arc::clone(&reader) as Arc<dyn AutoRagObjectReader>);

        // 1. Upsert AutoRagPolicy BEFORE `target_table` ("kb_chunks") exists!
        let req_v1: CreateAutoRagPolicyReq = serde_json::from_str(
            r#"{"policy_id":"pol-precreate","source_bucket":"kb-docs","prefix_filter":"guides/","target_table":"kb_chunks","sparse_index_name":"bm25_idx","chunk_tokens":64,"chunk_overlap":8,"sparse_bm25":true,"max_object_bytes":1048576,"enabled":true}"#,
        )
        .unwrap();
        let policy_v1 = req_v1.into_policy(1_700_000_000_000)?;
        rag_rpc.handle(AutoRagRpcReq::UpsertPolicy(policy_v1.clone()))?;

        // 2. Now create `kb_chunks` with a TableId hashed onto a NON-authority shard (shard != 0)!
        let target_spec = default_rag_table_schema(TableId(2000), &policy_v1)?.into();
        target_tid = create_on_non_primary_shard(&router, &table_router, &target_spec)?;
        assert_eq!(
            table_router
                .get_table_schema_by_name(&TableName::parse("kb_chunks")?)?
                .id,
            target_tid
        );

        // 3. Deliver matching S3 CloudEvent and drain -> MUST index directly onto target_tid's
        //    non-authority shard with ZERO DLQ failures!
        rag_rpc.handle(AutoRagRpcReq::EnqueueEvent {
            event: make_put_event("evt-1", "kb-docs", "guides/consensus.md", 1_700_000_001_000),
            dataset_hint_id: None,
        })?;
        let drained = match rag_rpc.handle(AutoRagRpcReq::DrainNow)? {
            AutoRagRpcResp::Drained(n) => n,
            other => panic!("unexpected drain resp: {other:?}"),
        };
        assert_eq!(drained, 1);

        let dlq = match rag_rpc.handle(AutoRagRpcReq::ListPolicyDlq {
            policy_id: "pol-precreate".into(),
            limit: None,
            after: None,
        })? {
            AutoRagRpcResp::PolicyDlq(reply) => reply.page.entries,
            other => panic!("unexpected dlq resp: {other:?}"),
        };
        assert!(
            dlq.is_empty(),
            "cross-shard Auto-RAG must have 0 DLQ failures, got {dlq:?}"
        );

        let status = match rag_rpc.handle(AutoRagRpcReq::GetStatus {
            policy_id: "pol-precreate".into(),
        })? {
            AutoRagRpcResp::Status(Some(s)) => s,
            other => panic!("unexpected status resp: {other:?}"),
        };
        assert_eq!(status.stats.indexed_objects, 1);
        assert!(status.stats.indexed_chunks >= 1);

        // Verify chunks actually landed on `target_tid`'s owning shard!
        let q = table_router.query(&QueryReq {
            table_id: target_tid,
            index_name: None,
            key_condition: KeyCondition {
                expression: "pk = :pk".into(),
                expr_attr_names: Default::default(),
                expr_attr_values: [(
                    ":pk".into(),
                    AttributeValue::S(table::auto_rag::object_partition_key(
                        "kb-docs",
                        "guides/consensus.md",
                    )),
                )]
                .into_iter()
                .collect(),
            },
            filter: None,
            projection_expr: None,
            expr_attr_names: Default::default(),
            consistent_read: true,
            scan_index_forward: true,
            limit: 16,
            exclusive_start_key: None,
        })?;
        assert!(!q.items.is_empty());

        // 4. Re-upsert the SAME policy AFTER CreateTable -> ZERO duplicate policies across all 4 shards!
        let mut policy_v2 = policy_v1.clone();
        policy_v2.chunk_tokens = 128;
        rag_rpc.handle(AutoRagRpcReq::UpsertPolicy(policy_v2))?;

        let listed = match rag_rpc.handle(AutoRagRpcReq::ListPolicies)? {
            AutoRagRpcResp::Policies(p) => p,
            other => panic!("unexpected list resp: {other:?}"),
        };
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].chunk_tokens, 128);

        // Inspect EVERY shard directly: total persisted policy records across all 4 shards MUST be 1!
        let mut total_across_all_shards = 0usize;
        for rt in table_router.all_shard_engines()? {
            total_across_all_shards += rt.auto_rag().list_policies_masked()?.len();
        }
        assert_eq!(
            total_across_all_shards, 1,
            "re-upsert after CreateTable must produce 0 duplicate policies across K=4 shards"
        );

        // 5. O(1) non-matching CloudEvent short-circuit: 0 matcher refreshes, 0 enqueues!
        let refreshes_before = rag_rpc.matcher_refresh_count();
        let short_before = rag_rpc.event_short_circuit_count();
        let qstats_before = match rag_rpc.handle(AutoRagRpcReq::QueueStats)? {
            AutoRagRpcResp::QueueStats(s) => s,
            other => panic!("unexpected queue stats: {other:?}"),
        };
        for i in 0..10 {
            // Unmatched bucket
            rag_rpc.handle(AutoRagRpcReq::EnqueueEvent {
                event: make_put_event(
                    &format!("miss-b-{i}"),
                    "unrelated-bucket",
                    "guides/foo.md",
                    1_700_000_002_000 + i,
                ),
                dataset_hint_id: None,
            })?;
            // Matched bucket, unmatched prefix
            rag_rpc.handle(AutoRagRpcReq::EnqueueEvent {
                event: make_put_event(
                    &format!("miss-p-{i}"),
                    "kb-docs",
                    "raw-logs/foo.log",
                    1_700_000_003_000 + i,
                ),
                dataset_hint_id: None,
            })?;
        }
        assert_eq!(
            rag_rpc.event_short_circuit_count() - short_before,
            20,
            "all 20 non-matching events must short-circuit in O(1)"
        );
        assert_eq!(
            rag_rpc.matcher_refresh_count(),
            refreshes_before,
            "O(1) short-circuit must trigger 0 matcher refreshes / shard scans"
        );
        let qstats_after = match rag_rpc.handle(AutoRagRpcReq::QueueStats)? {
            AutoRagRpcResp::QueueStats(s) => s,
            other => panic!("unexpected queue stats: {other:?}"),
        };
        assert_eq!(qstats_after.enqueued_total, qstats_before.enqueued_total);

        table_router.shutdown();
    }

    // 6. Restart persistence across all K=4 shards: policy + chunks survive, new event indexes cleanly!
    {
        let (_router, table_router, rag_rpc) = open_k4_router(dir.path())?;
        table_router
            .metadata_authority_engine()?
            .auto_rag()
            .attach_object_reader(Arc::clone(&reader) as Arc<dyn AutoRagObjectReader>);

        let listed = match rag_rpc.handle(AutoRagRpcReq::ListPolicies)? {
            AutoRagRpcResp::Policies(p) => p,
            other => panic!("unexpected list resp: {other:?}"),
        };
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].chunk_tokens, 128);

        rag_rpc.handle(AutoRagRpcReq::EnqueueEvent {
            event: make_put_event("evt-2", "kb-docs", "guides/restart.md", 1_700_000_010_000),
            dataset_hint_id: None,
        })?;
        let drained = match rag_rpc.handle(AutoRagRpcReq::DrainNow)? {
            AutoRagRpcResp::Drained(n) => n,
            other => panic!("unexpected drain resp: {other:?}"),
        };
        assert_eq!(drained, 1);
        let status = match rag_rpc.handle(AutoRagRpcReq::GetStatus {
            policy_id: "pol-precreate".into(),
        })? {
            AutoRagRpcResp::Status(Some(s)) => s,
            other => panic!("unexpected status resp: {other:?}"),
        };
        assert_eq!(status.stats.indexed_objects, 2);
        assert!(status.dlq_entries.is_empty());

        // Delete policy -> clean 0 policies across all 4 shards.
        rag_rpc.handle(AutoRagRpcReq::DeletePolicy {
            policy_id: "pol-precreate".into(),
        })?;
        let mut remaining = 0usize;
        for rt in table_router.all_shard_engines()? {
            remaining += rt.auto_rag().list_policies_masked()?.len();
        }
        assert_eq!(remaining, 0);
        assert!(table_router.get_table_schema(target_tid).is_ok());

        table_router.shutdown();
    }
    Ok(())
}

fn assert_retryable_unavailable(err: Error, context: &str) {
    assert_eq!(
        err.kind(),
        model::ErrorKind::ResourceExhausted,
        "{context}: expected retryable ResourceExhausted when primary shard is fenced, got {err:?}"
    );
    assert!(
        volume::fault::is_transient(&err),
        "{context}: expected transient/retryable error, got {err:?}"
    );
}

fn query_indexed_chunks(
    table_router: &MicroStoreTableRouter,
    table_id: TableId,
    bucket: &str,
    key: &str,
) -> Result<usize> {
    Ok(indexed_rows(table_router, table_id, bucket, key)?.len())
}

fn indexed_rows(
    table_router: &MicroStoreTableRouter,
    table_id: TableId,
    bucket: &str,
    key: &str,
) -> Result<Vec<contracts::table::Item>> {
    let q = table_router.query(&QueryReq {
        table_id,
        index_name: None,
        key_condition: KeyCondition {
            expression: "pk = :pk".into(),
            expr_attr_names: Default::default(),
            expr_attr_values: [(
                ":pk".into(),
                AttributeValue::S(table::auto_rag::object_partition_key(bucket, key)),
            )]
            .into_iter()
            .collect(),
        },
        filter: None,
        projection_expr: None,
        expr_attr_names: Default::default(),
        consistent_read: true,
        scan_index_forward: true,
        limit: 32,
        exclusive_start_key: None,
    })?;
    Ok(q.items)
}

#[test]
fn autorag_metadata_authority_pinned_to_primary_shard_fails_closed_on_fence_and_recovers()
-> Result<()> {
    let dir = tempfile::tempdir()?;
    let reader = Arc::new(InMemoryObjectReader::default());
    let pending_objects = [
        (
            "evt-pre-fence",
            "guides/pre-fence.md",
            1_700_000_004_000,
            b"Queued before Shard 0 was fenced; step_primary_shard must leave it unconsumed."
                .as_slice(),
        ),
        (
            "evt-fenced-1",
            "guides/while-fenced-1.md",
            1_700_000_005_000,
            b"Emitted while Shard 0 was fenced; must fail closed without ack or short-circuit."
                .as_slice(),
        ),
        (
            "evt-fenced-2",
            "guides/while-fenced-2.md",
            1_700_000_006_000,
            b"Second event emitted while Shard 0 was fenced; processed exactly once after recovery."
                .as_slice(),
        ),
    ];
    for &(_, key, _, body) in &pending_objects {
        reader.put("kb-docs", key, body);
    }

    let req_v1: CreateAutoRagPolicyReq = serde_json::from_str(
        r#"{"policy_id":"pol-authority","source_bucket":"kb-docs","prefix_filter":"guides/","target_table":"kb_auth_chunks","sparse_index_name":"bm25_idx","chunk_tokens":64,"chunk_overlap":8,"sparse_bm25":true,"max_object_bytes":1048576,"enabled":true}"#,
    )
    .unwrap();
    let policy_v1 = req_v1.into_policy(1_700_000_000_000)?;
    let mut policy_v2 = policy_v1.clone();
    policy_v2.chunk_tokens = 256;
    let req_other: CreateAutoRagPolicyReq = serde_json::from_str(
        r#"{"policy_id":"pol-while-fenced","source_bucket":"kb-docs","prefix_filter":"notes/","target_table":"kb_fenced_chunks","sparse_index_name":"bm25_idx","chunk_tokens":64,"chunk_overlap":8,"sparse_bm25":true,"max_object_bytes":1048576,"enabled":true}"#,
    )
    .unwrap();
    let policy_fenced = req_other.into_policy(1_700_000_000_100)?;

    let target_tid;
    {
        let (router, table_router, rag_rpc) = open_k4_router(dir.path())?;
        let primary_shard = router.primary_shard();
        assert_eq!(primary_shard.shard_id, 0);
        let primary_before = table_router.metadata_authority_engine()?;
        primary_before
            .auto_rag()
            .attach_object_reader(Arc::clone(&reader) as Arc<dyn AutoRagObjectReader>);

        // Persist canonical policy on Shard 0 and place target table on a non-primary shard.
        rag_rpc.handle(AutoRagRpcReq::UpsertPolicy(policy_v1.clone()))?;
        let target_spec = default_rag_table_schema(TableId(2000), &policy_v1)?.into();
        target_tid = create_on_non_primary_shard(&router, &table_router, &target_spec)?;
        let target_shard_id = router
            .shard_for_key_healthy(&target_tid.0.to_be_bytes())?
            .shard_id;
        assert_ne!(target_shard_id, primary_shard.shard_id);

        // Fencing a different non-primary sibling shard must leave primary authority unchanged.
        let sibling_to_fence = router
            .shards()
            .iter()
            .find(|s| s.shard_id != primary_shard.shard_id && s.shard_id != target_shard_id)
            .expect("K=4 router has an unrelated sibling shard to fence")
            .replica_id;
        assert!(router.fence_replica(sibling_to_fence, "simulated sibling fence"));
        let primary_after_sibling_fence = table_router.metadata_authority_engine()?;
        assert!(Arc::ptr_eq(&primary_before, &primary_after_sibling_fence));
        let listed = match rag_rpc.handle(AutoRagRpcReq::ListPolicies)? {
            AutoRagRpcResp::Policies(p) => p,
            other => panic!("unexpected list resp: {other:?}"),
        };
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].policy_id, "pol-authority");

        // Enqueue one matching event onto Shard 0 before fencing (not drained yet).
        let (pre_id, pre_key, pre_ts, _) = pending_objects[0];
        rag_rpc.handle(AutoRagRpcReq::EnqueueEvent {
            event: make_put_event(pre_id, "kb-docs", pre_key, pre_ts),
            dataset_hint_id: None,
        })?;
        let pre_qs = primary_before.auto_rag().queue_stats();
        assert_eq!(
            (
                pre_qs.enqueued_total,
                pre_qs.queue_len,
                pre_qs.processed_events_total,
                pre_qs.failed_events_total,
            ),
            (1, 1, 0, 0)
        );
        let short_circuits_before = rag_rpc.event_short_circuit_count();

        // Pick a TableId that routes to a healthy non-primary shard for EnsureTableAndUpsertPolicy.
        let sibling_tid = (5000..5128)
            .map(TableId)
            .find(|tid| {
                router
                    .shard_for_key_healthy(&tid.0.to_be_bytes())
                    .is_ok_and(|s| s.shard_id != primary_shard.shard_id)
            })
            .expect("expected a TableId hashing to a healthy non-primary shard");

        // Fence Shard 0 so healthy_shards().first() shifts to a healthy sibling shard.
        assert!(router.fence_replica(primary_shard.replica_id, "simulated primary disk fault"));
        let first_healthy = router
            .healthy_shards()
            .first()
            .expect("healthy sibling shards must remain")
            .shard_id;
        assert_ne!(
            first_healthy, primary_shard.shard_id,
            "first healthy shard must have moved off Shard 0"
        );

        // step_primary_shard returns Ok(0) ("no progress, retry later") without consuming,
        // acknowledging, or failing the queued item on Shard 0.
        assert_eq!(table_router.step_auto_rag()?, 0);
        assert_eq!(table_router.step_auto_rag()?, 0);
        let fenced_qs = primary_before.auto_rag().queue_stats();
        assert_eq!(
            (
                fenced_qs.enqueued_total,
                fenced_qs.queue_len,
                fenced_qs.processed_events_total,
                fenced_qs.failed_events_total,
            ),
            (1, 1, 0, 0),
            "step_primary_shard must not consume, ack, or drop queued items while Shard 0 is fenced"
        );

        // metadata_authority_engine and every Auto-RAG metadata RPC must fail closed with a retryable error.
        let primary_err = table_router
            .metadata_authority_engine()
            .err()
            .expect("metadata_authority_engine must fail closed while Shard 0 is fenced");
        assert_retryable_unavailable(primary_err, "metadata_authority_engine");
        assert_retryable_unavailable(
            rag_rpc.handle(AutoRagRpcReq::ListPolicies).unwrap_err(),
            "ListPolicies",
        );
        assert_retryable_unavailable(
            rag_rpc
                .handle(AutoRagRpcReq::GetStatus {
                    policy_id: "pol-authority".into(),
                })
                .unwrap_err(),
            "GetStatus",
        );
        assert_retryable_unavailable(
            rag_rpc
                .handle(AutoRagRpcReq::ListAllDlq {
                    limit: None,
                    after: None,
                })
                .unwrap_err(),
            "ListAllDlq",
        );
        assert_retryable_unavailable(
            rag_rpc.handle(AutoRagRpcReq::QueueStats).unwrap_err(),
            "QueueStats",
        );
        assert_retryable_unavailable(
            rag_rpc
                .handle(AutoRagRpcReq::UpsertPolicy(policy_v2.clone()))
                .unwrap_err(),
            "UpsertPolicy(update)",
        );
        assert_retryable_unavailable(
            rag_rpc
                .handle(AutoRagRpcReq::UpsertPolicy(policy_fenced.clone()))
                .unwrap_err(),
            "UpsertPolicy(new)",
        );
        assert_retryable_unavailable(
            rag_rpc
                .handle(AutoRagRpcReq::EnsureTableAndUpsertPolicy {
                    table_id: sibling_tid,
                    policy: policy_fenced.clone(),
                })
                .unwrap_err(),
            "EnsureTableAndUpsertPolicy",
        );
        assert_retryable_unavailable(
            rag_rpc
                .handle(AutoRagRpcReq::DeletePolicy {
                    policy_id: "pol-authority".into(),
                })
                .unwrap_err(),
            "DeletePolicy",
        );

        // Emitting matching events while Shard 0 is fenced must fail closed (never acked or short-circuited).
        for &(evt_id, key, ts, _) in &pending_objects[1..] {
            assert_retryable_unavailable(
                rag_rpc
                    .handle(AutoRagRpcReq::EnqueueEvent {
                        event: make_put_event(evt_id, "kb-docs", key, ts),
                        dataset_hint_id: None,
                    })
                    .unwrap_err(),
                evt_id,
            );
        }
        assert_eq!(
            rag_rpc.event_short_circuit_count(),
            short_circuits_before,
            "matching events must never be short-circuited while Shard 0 is fenced"
        );
        assert_retryable_unavailable(
            rag_rpc.handle(AutoRagRpcReq::DrainNow).unwrap_err(),
            "DrainNow",
        );
        assert_eq!(table_router.step_auto_rag()?, 0);
        let fenced_qs_after = primary_before.auto_rag().queue_stats();
        assert_eq!(
            (
                fenced_qs_after.enqueued_total,
                fenced_qs_after.queue_len,
                fenced_qs_after.processed_events_total,
                fenced_qs_after.failed_events_total,
            ),
            (1, 1, 0, 0),
            "Shard 0 queue must remain untouched across fenced RPCs and step retries"
        );

        // Zero metadata, queue, DLQ, table, or chunk writes may have landed on any healthy sibling shard.
        for rt in table_router.all_shard_engines()? {
            assert!(
                rt.auto_rag().list_policies_masked()?.is_empty(),
                "sibling shard must contain 0 Auto-RAG policies while primary is fenced"
            );
            assert!(
                rt.auto_rag()
                    .list_dlq(None, DLQ_PAGE_SIZE, None)?
                    .entries
                    .is_empty(),
                "sibling shard must contain 0 Auto-RAG DLQ entries while primary is fenced"
            );
            let sib_qs = rt.auto_rag().queue_stats();
            assert_eq!(
                (
                    sib_qs.enqueued_total,
                    sib_qs.queue_len,
                    sib_qs.processed_events_total,
                    sib_qs.failed_events_total,
                ),
                (0, 0, 0, 0),
                "sibling shard must receive 0 Auto-RAG queue activity while primary is fenced"
            );
        }
        assert!(
            table_router.get_table_schema(sibling_tid).is_err(),
            "EnsureTableAndUpsertPolicy must not create target table on sibling when primary is fenced"
        );
        for &(_, key, _, _) in &pending_objects {
            assert_eq!(
                query_indexed_chunks(&table_router, target_tid, "kb-docs", key)?,
                0,
                "no chunks may be indexed for {key} while Shard 0 is fenced"
            );
        }

        table_router.shutdown();
    }

    // Restore Shard 0 (reopen all K=4 shards): original canonical state is intact, every event is
    // processed exactly once, and no sibling shard holds any Auto-RAG metadata.
    {
        let (router, table_router, rag_rpc) = open_k4_router(dir.path())?;
        assert_eq!(router.primary_shard().shard_id, 0);
        let authority_after = table_router.metadata_authority_engine()?;
        authority_after
            .auto_rag()
            .attach_object_reader(Arc::clone(&reader) as Arc<dyn AutoRagObjectReader>);

        let listed = match rag_rpc.handle(AutoRagRpcReq::ListPolicies)? {
            AutoRagRpcResp::Policies(p) => p,
            other => panic!("unexpected list resp after recovery: {other:?}"),
        };
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].policy_id, "pol-authority");
        assert_eq!(listed[0].chunk_tokens, 64);

        let status_before_retry = match rag_rpc.handle(AutoRagRpcReq::GetStatus {
            policy_id: "pol-authority".into(),
        })? {
            AutoRagRpcResp::Status(Some(s)) => s,
            other => panic!("unexpected status resp after recovery: {other:?}"),
        };
        assert_eq!(status_before_retry.stats.indexed_objects, 0);
        assert!(status_before_retry.dlq_entries.is_empty());

        // Deliver the un-acked matching events after Shard 0 recovers and step via step_primary_shard.
        for &(evt_id, key, ts, _) in &pending_objects {
            rag_rpc.handle(AutoRagRpcReq::EnqueueEvent {
                event: make_put_event(evt_id, "kb-docs", key, ts),
                dataset_hint_id: None,
            })?;
        }
        assert_eq!(table_router.step_auto_rag()?, pending_objects.len());
        assert_eq!(table_router.step_auto_rag()?, 0);

        let status_after = match rag_rpc.handle(AutoRagRpcReq::GetStatus {
            policy_id: "pol-authority".into(),
        })? {
            AutoRagRpcResp::Status(Some(s)) => s,
            other => panic!("unexpected status resp after stepping: {other:?}"),
        };
        assert_eq!(
            status_after.stats.indexed_objects,
            pending_objects.len() as u64,
            "every matching event must be processed exactly once after Shard 0 recovery"
        );
        assert_eq!(status_after.stats.failed_events, 0);
        assert!(status_after.dlq_entries.is_empty());

        let qstats_after = match rag_rpc.handle(AutoRagRpcReq::QueueStats)? {
            AutoRagRpcResp::QueueStats(s) => s,
            other => panic!("unexpected queue stats after stepping: {other:?}"),
        };
        assert_eq!(qstats_after.enqueued_total, pending_objects.len() as u64);
        assert_eq!(
            qstats_after.processed_events_total,
            pending_objects.len() as u64
        );
        assert_eq!(qstats_after.failed_events_total, 0);
        assert_eq!(qstats_after.queue_len, 0);

        let mut total_chunks = 0u64;
        for &(_, key, _, _) in &pending_objects {
            let count = query_indexed_chunks(&table_router, target_tid, "kb-docs", key)?;
            assert!(
                count >= 1,
                "expected indexed chunks on non-primary shard for {key}"
            );
            total_chunks += count as u64;
        }
        assert_eq!(total_chunks, status_after.stats.indexed_chunks);

        rag_rpc.handle(AutoRagRpcReq::UpsertPolicy(policy_v2))?;
        let updated = match rag_rpc.handle(AutoRagRpcReq::ListPolicies)? {
            AutoRagRpcResp::Policies(p) => p,
            other => panic!("unexpected list resp after update: {other:?}"),
        };
        assert_eq!(updated.len(), 1);
        assert_eq!(updated[0].chunk_tokens, 256);

        let mut total_policies = 0usize;
        for rt in table_router.all_shard_engines()? {
            let policies = rt.auto_rag().list_policies_masked()?;
            total_policies += policies.len();
            if !Arc::ptr_eq(&rt, &authority_after) {
                assert!(
                    policies.is_empty(),
                    "sibling shard must have 0 Auto-RAG policies after recovery"
                );
                assert!(
                    rt.auto_rag()
                        .list_dlq(None, DLQ_PAGE_SIZE, None)?
                        .entries
                        .is_empty(),
                    "sibling shard must have 0 Auto-RAG DLQ entries after recovery"
                );
                let sib_qs = rt.auto_rag().queue_stats();
                assert_eq!(
                    (
                        sib_qs.enqueued_total,
                        sib_qs.queue_len,
                        sib_qs.processed_events_total,
                        sib_qs.failed_events_total,
                    ),
                    (0, 0, 0, 0),
                    "sibling shard must have 0 Auto-RAG queue activity after recovery"
                );
            }
        }
        assert_eq!(total_policies, 1);

        table_router.shutdown();
    }
    Ok(())
}

mod durability {
    use super::*;
    #[test]
    fn replicated_publication_retires_replaced_pins_on_both_agents() -> Result<()> {
        use super::super::replicated_pair::{K4ReplicatedAgentPair, assert_zero_residual_storage};
        use contracts::auto_rag::{
            AUTO_RAG_DOC_PREFIX, AUTO_RAG_IDX_PREFIX, AUTO_RAG_PUBLICATION_PREFIX,
            AutoRagEventKind, AutoRagObjectEvent,
        };
        use table::auto_rag::AutoRagWorker;
        const CHILD: &str = "RAG_PUBLICATION_CRASH_ROOT";
        const LOST_REPLY: i32 = 73;
        let policy = CreateAutoRagPolicyReq {
            policy_id: "orchard-ledger".into(),
            source_bucket: "harvest".into(),
            prefix_filter: "fruit/pears/".into(),
            target_table: "pear_chunks".into(),
            vector_index_name: None,
            sparse_index_name: Some("pear_words".into()),
            chunk_tokens: 4096,
            chunk_overlap: 0,
            sparse_bm25: true,
            dense_embed: None,
            max_object_bytes: 1 << 20,
            enabled: true,
        }
        .into_policy(1_700_000_000_000)?;
        let worker = |router: &MicroStoreTableRouter, id| -> Result<_> {
            Ok(
                AutoRagWorker::zero_egress(router.metadata_authority_engine()?.engine().clone())
                    .with_table_target(Arc::new(router.engine_for_table(id)?.engine().clone())),
            )
        };
        let chunks = |body: &str| {
            let mut chunks = vec![body.repeat(850).into_bytes()];
            for _ in 0..10 {
                chunks.push(b"harvest".to_vec());
            }
            chunks
        };
        let mut event = AutoRagObjectEvent {
            event_id: "first".into(),
            kind: AutoRagEventKind::Put,
            bucket: policy.source_bucket.clone(),
            object_key: format!("fruit/pears/{}ledger.txt", "orchard/".repeat(38)),
            etag: Some("initial".into()),
            content_type: Some("text/plain".into()),
            timestamp_ms: 123,
            payload: None,
            source_chunks: Some(chunks("pears ")),
        };
        let rows = |router: &MicroStoreTableRouter, id| {
            indexed_rows(router, id, &event.bucket, &event.object_key)
        };
        let assert_drained = |pair: &K4ReplicatedAgentPair, id| -> Result<()> {
            for shard in pair.primary().microstore_router().shards().iter() {
                shard.runtime().read_fence()?;
            }
            for node in [pair.primary(), pair.follower()] {
                assert_zero_residual_storage(
                    node,
                    &[
                        AUTO_RAG_PUBLICATION_PREFIX,
                        AUTO_RAG_IDX_PREFIX,
                        AUTO_RAG_DOC_PREFIX,
                        &table::keys::row_prefix(id)?,
                        &table::keys::cdc_prefix(id)?,
                        &table::keys::cdc_pin_prefix(id)?,
                        &table::keys::cdc_release_prefix(id)?,
                    ],
                )?;
            }
            Ok(())
        };
        if let Some(root) = std::env::var_os(CHILD) {
            let pair = K4ReplicatedAgentPair::start_in(root.as_ref(), "rag", 86, 1, false)?;
            let router = pair.primary().table_router().unwrap();
            let spec = default_rag_table_schema(TableId(2000), &policy)?.into();
            let id =
                create_on_non_primary_shard(&pair.primary().microstore_router(), &router, &spec)?;
            let w = worker(&router, id)?;
            w.upsert_policy(&policy)?;
            // A projection exceeding the Pool page budget must cancel the
            // entire plan, including all candidate pins on both agents.
            let mut oversized = event.clone();
            oversized.source_chunks.as_mut().unwrap().extend(
                (0..contracts::table::MAX_BATCH_WRITE_ITEMS)
                    .map(|i| format!("oversized {i}").into_bytes()),
            );
            let rejected =
                w.process_event_for_generation(&policy, &oversized, Some(id), 0, false)?;
            assert!(!rejected.succeeded, "{rejected:?}");
            assert!(rows(&router, id)?.is_empty());
            assert!(rejected.error.unwrap().contains("page budget"));
            assert_drained(&pair, id)?;
            let staged = w.stage_backfill_chunk_for_generation(
                &policy,
                vec![(event.clone(), None)],
                id,
                0,
                true,
            )?;
            assert_eq!(staged.failed, 0, "{:?}", w.list_dlq(None, 1, None)?);
            assert_eq!(
                rows(&router, id)?.len(),
                event.source_chunks.as_ref().unwrap().len()
            );
            let contender = worker(&router, id)?;
            assert_eq!(contender.recover_publications(1)?, 0);
            let duplicate =
                contender.process_event_for_generation(&policy, &event, Some(id), 0, false)?;
            assert!(!duplicate.succeeded, "{duplicate:?}");
            assert!(duplicate.error.unwrap().contains("publication pending"));
            assert_eq!(w.stats(&policy.policy_id)?.indexed_objects, 0);
            // Exit between the target decision and metadata CAS without running destructors.
            std::process::exit(LOST_REPLY);
        }
        let root = tempfile::tempdir()?;
        let status = std::process::Command::new(std::env::current_exe()?)
        .args([
            "--exact",
            "auto_rag_multishard::durability::replicated_publication_retires_replaced_pins_on_both_agents",
        ])
        .env(CHILD, root.path())
        .env("TMPDIR", root.path())
        .status()?;
        assert_eq!(status.code(), Some(LOST_REPLY));
        let mut pair = K4ReplicatedAgentPair::start_in(root.path(), "rag", 86, 2, true)?;
        let id;
        {
            let router = pair.primary().table_router().unwrap();
            id = router
                .get_table_schema_by_name(&TableName::parse(&policy.target_table)?)?
                .id;
            let w = worker(&router, id)?;
            router.step_auto_rag()?;
            assert_eq!(w.recover_publications(1)?, 0);
            assert_eq!(w.stats(&policy.policy_id)?.indexed_objects, 1);
            let initial = rows(&router, id)?;
            assert_eq!(initial.len(), event.source_chunks.as_ref().unwrap().len());
            let raw = table::engine::codec::encode_item_bytes(&initial[0])?;
            let content = contracts::slab::ContentId::from_bytes(&raw);
            // An unrelated dedup owner on the former primary must survive both
            // replacement and any repeated delivery of the retirement record.
            for node in [pair.primary(), pair.follower()] {
                assert_eq!(node.slab_fabric().cas_index().refcount_of(content), Some(1));
            }
            let unrelated = pair.follower().slab_fabric().put(&raw)?;
            event.source_chunks = Some(chunks("fruit "));
            event.etag = Some("second".into());
            let result = w.process_event_for_generation(&policy, &event, Some(id), 0, false)?;
            assert!(result.succeeded, "{result:?}");
            let replaced = rows(&router, id)?;
            assert_eq!(replaced.len(), initial.len());
            assert_ne!(replaced[0], initial[0]);
            assert_eq!(&replaced[1..], &initial[1..]);
            for (node, expected) in [(pair.primary(), 0), (pair.follower(), 1)] {
                assert_eq!(
                    node.slab_fabric()
                        .cas_index()
                        .refcount_of(content)
                        .unwrap_or(0),
                    expected
                );
            }
            pair.follower().slab_fabric().release(&unrelated)?;
            event.kind = AutoRagEventKind::Delete;
            event.source_chunks = None;
            let result = w.process_event_for_generation(&policy, &event, Some(id), 0, false)?;
            assert!(result.succeeded, "{result:?}");
            assert!(rows(&router, id)?.is_empty());

            // Sparse projections retain CDC images independently of the rows.
            // Reclaim only after their full retention window, without wall-clock sleeps.
            let engine = router.engine_for_table(id)?.engine().clone();
            let count = initial.len() + 1 + replaced.len();
            assert_eq!(engine.table_metrics(id)?.cdc_events_pending, count as u64);
            assert_eq!(
                table::workers::GsiApplier::new(&engine).reclaim_expired_cdc(id, count)?,
                0
            );
            let expired = model::time::now_ms() + table::engine::cdc_gate::CDC_STREAM_RETENTION_MS;
            let engine = engine.with_clock(Arc::new(move || expired));
            let applier = table::workers::GsiApplier::new(&engine);
            assert_eq!(applier.reclaim_expired_cdc(id, count)?, count);
            assert_eq!(applier.reclaim_expired_cdc(id, count)?, 0);
        }
        assert_drained(&pair, id)?;
        pair.restart(true)?;
        assert_drained(&pair, id)?;
        pair.shutdown()
    }
}
