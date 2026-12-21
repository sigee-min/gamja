//! Wave 16B Item 16-7 multi-shard (`K = 4`) E2E tests for `AgentAutoRagRpc`:
//! - Pre-`CreateTable` -> `CreateTable` (on non-authority shard) -> indexing (`0` DLQ failures)
//! - Re-upsert after `CreateTable` (`0` duplicate policies across all 4 shards)
//! - `O(1)` in-memory bucket-prefix short-circuit on non-matching `CloudEvent`s (`0` shard scans)
//! - Restart persistence across all 4 shards.

use contracts::{
    auto_rag::{
        CreateAutoRagPolicyReq,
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
    fn verified_owner(
        &self,
        _: &str,
    ) -> Result<Option<(String, contracts::containers::BucketInstance)>> {
        Ok(Some((
            "team-a".into(),
            contracts::containers::BucketInstance {
                dataset: DatasetId(1),
                revision: 1,
                owner_generation: 7,
            },
        )))
    }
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
    fn list_objects(
        &self,
        bucket: &str,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<(
        Vec<gamja_agent::table_runtime::AutoRagListedObject>,
        Option<String>,
    )> {
        let g = self.objects.read();
        let mut keys: Vec<_> = g
            .keys()
            .filter(|(b, k)| {
                b == bucket && k.starts_with(prefix) && after.is_none_or(|a| k.as_str() > a)
            })
            .map(|(_, k)| k.clone())
            .collect();
        keys.sort();
        let more = keys.len() > limit;
        keys.truncate(limit);
        let next = more.then(|| keys.last().cloned()).flatten();
        let items = keys
            .into_iter()
            .map(|key| gamja_agent::table_runtime::AutoRagListedObject {
                etag: format!("etag-{key}"),
                size: g[&(bucket.to_owned(), key.clone())].len() as u64,
                content_type: Some("text/plain".into()),
                key,
            })
            .collect();
        Ok((items, next))
    }
}

fn open_k4_router(
    root: &Path,
) -> Result<(
    Arc<MicroStoreRouter>,
    Arc<MicroStoreTableRouter>,
    Arc<AgentAutoRagRpc>,
)> {
    open_k4_router_cfg(root, false)
}

fn open_k4_router_cfg(
    root: &Path,
    enrolled: bool,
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
    )?);
    assert_eq!(router.shards().len(), 4);
    let table_router = Arc::new(MicroStoreTableRouter::new(
        Arc::clone(&router),
        TableRuntimeConfig {
            enrolled,
            ..TableRuntimeConfig::default()
        },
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
        let target_spec = default_rag_table_schema(TableId(2000), &policy_v1, "root")?.into();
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
            total_across_all_shards += rt.auto_rag().list_policies()?.len();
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
            remaining += rt.auto_rag().list_policies()?.len();
        }
        assert_eq!(remaining, 0);
        assert!(table_router.get_table_schema(target_tid).is_ok());

        table_router.shutdown();
    }
    Ok(())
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

mod durability {
    use super::*;
    use table::auto_rag::SourceAuthority;

    const LOST_CONFIRMATION: i32 = 74;

    struct Source {
        dataset: DatasetId,
        object: Option<(u64, Vec<u8>)>,
        fail_read: bool,
        heads: usize,
        replace_after_check: Option<(u64, Vec<u8>)>,
        stop_before_ack: bool,
    }

    struct Reader(RwLock<Source>);

    impl AutoRagObjectReader for Reader {
        fn verified_owner(
            &self,
            _: &str,
        ) -> Result<Option<(String, contracts::containers::BucketInstance)>> {
            Ok(Some((
                "team-a".into(),
                contracts::containers::BucketInstance {
                    // Ownership remains pinned while the underlying object route changes.
                    dataset: DatasetId(42),
                    revision: 1,
                    owner_generation: 7,
                },
            )))
        }
        fn authority(self: Arc<Self>) -> Option<Arc<dyn SourceAuthority>> {
            Some(self)
        }
        fn read_object(
            &self,
            _: &str,
            _: &str,
            _: Option<DatasetId>,
            _: u64,
        ) -> Result<Option<Vec<u8>>> {
            panic!("unversioned read")
        }
    }

    impl SourceAuthority for Reader {
        fn dataset(&self, _: &str) -> Result<DatasetId> {
            Ok(self.0.read().dataset)
        }

        fn head(&self, dataset: DatasetId, key: &str) -> Result<Option<model::ObjectInfo>> {
            let mut s = self.0.write();
            s.heads += 1;
            if s.heads == 3 && s.stop_before_ack {
                // The third HEAD runs after the target CAS, before acknowledgement.
                std::process::exit(LOST_CONFIRMATION);
            }
            let Some((inode, body)) = &s.object else {
                return Ok(None);
            };
            let info = model::ObjectInfo::from_file(
                dataset,
                key.into(),
                model::FileReference {
                    export_id: [1; 16],
                    inode: *inode,
                    generation: 1,
                    change: 1,
                },
                body.len() as u64,
                None,
                vec![],
                None,
            )?;
            if s.heads == 2
                && let Some(new) = s.replace_after_check.take()
            {
                s.object = Some(new);
            }
            Ok(Some(info))
        }

        fn read(&self, info: &model::ObjectInfo) -> Result<(Vec<u8>, String, Option<String>)> {
            let s = self.0.read();
            if s.fail_read {
                return Err(Error::backend_message(format!(
                    "temporary range failure {}",
                    "x".repeat(5000)
                )));
            }
            let (inode, bytes) = s.object.as_ref().unwrap();
            assert!(
                matches!(&info.reference, model::ObjectReference::File(r) if r.inode == *inode)
            );
            Ok((bytes.clone(), "constant".into(), Some("text/plain".into())))
        }
    }

    #[test]
    fn source_replay_survives_promotion_and_reconciles_replacements() -> Result<()> {
        use super::super::replicated_pair::K4ReplicatedAgentPair;
        use table::auto_rag::AutoRagWorker;
        const CHILD: &str = "RAG_SOURCE_CRASH_ROOT";
        let policy = CreateAutoRagPolicyReq {
            policy_id: "source-ledger".into(),
            source_bucket: "harvest".into(),
            prefix_filter: "fruit/".into(),
            target_table: "ledger_chunks".into(),
            vector_index_name: None,
            sparse_index_name: Some("ledger_words".into()),
            chunk_tokens: 128,
            chunk_overlap: 0,
            sparse_bm25: true,
            provider_id: None,
            max_object_bytes: 1 << 20,
            enabled: true,
        }
        .into_policy(1_700_000_000_000)?;
        let pid = &policy.policy_id;
        let reader = Arc::new(Reader(RwLock::new(Source {
            dataset: DatasetId(42),
            object: Some((1, b"old".to_vec())),
            fail_read: true,
            heads: 0,
            replace_after_check: None,
            stop_before_ack: false,
        })));
        let key = "fruit/ledger.txt";
        let put = |id| make_put_event(id, "harvest", key, 1_700_000_000_000);
        let mut delete = put("delete");
        delete.event_type = "io.gamja.storage.object.delete".into();
        let rows = |router: &MicroStoreTableRouter, id| indexed_rows(router, id, "harvest", key);
        if let Some(root) = std::env::var_os(CHILD) {
            let pair = K4ReplicatedAgentPair::start_in(root.as_ref(), "rag-source", 87, 1, false)?;
            let router = pair.primary().table_router().unwrap();
            let spec = default_rag_table_schema(TableId(2000), &policy, "root")?.into();
            let id =
                create_on_non_primary_shard(&pair.primary().microstore_router(), &router, &spec)?;
            let rt = router.metadata_authority_engine()?;
            let rag = rt.auto_rag();
            rag.attach_object_reader(reader.clone());
            let rpc = AgentAutoRagRpc::new(router.clone());
            rpc.handle(AutoRagRpcReq::UpsertPolicy(policy.clone()))?;
            rpc.process_outbox_event(put("initial"))?;
            let failures = rag.list_dlq(Some(pid), 10, None)?.entries;
            assert_eq!(failures.len(), 1);
            assert!(failures[0].error.contains("temporary range failure"));
            assert!(failures[0].error.len() < 5000);
            let entry = failures[0].entry_id.clone();
            assert_eq!(rag.replay_dlq(Some(pid), 1)?.still_failing, 1);
            assert_eq!(rag.stats(pid)?.dlq_count, 1);
            assert_eq!(rag.list_dlq(Some(pid), 1, None)?.entries[0].entry_id, entry);
            reader.0.write().fail_read = false;
            reader.0.write().object = Some((2, b"new".to_vec()));
            rpc.process_outbox_event(delete.clone())?;
            assert_eq!(
                rows(&router, id)?[0]["body"],
                AttributeValue::S("new".into())
            );
            reader.0.write().object = None;
            rpc.process_outbox_event(put("delayed"))?;
            assert!(rows(&router, id)?.is_empty());
            reader.0.write().heads = 0;
            reader.0.write().stop_before_ack = true;
            rag.replay_dlq(Some(pid), 1)?;
            panic!("replay missed interruption");
        }
        let root = tempfile::tempdir()?;
        let status = std::process::Command::new(std::env::current_exe()?)
            .args(["--exact", "auto_rag_multishard::durability::source_replay_survives_promotion_and_reconciles_replacements"])
            .env(CHILD, root.path())
            .env("TMPDIR", root.path())
            .status()?;
        assert_eq!(status.code(), Some(LOST_CONFIRMATION));
        let mut pair = K4ReplicatedAgentPair::start_in(root.path(), "rag-source", 87, 2, true)?;
        let table;
        {
            let router = pair.primary().table_router().unwrap();
            let id = router
                .get_table_schema_by_name(&TableName::parse(&policy.target_table)?)?
                .id;
            table = id;
            reader.0.write().object = Some((3, b"new".to_vec()));
            reader.0.write().fail_read = false;
            let rt = router.metadata_authority_engine()?;
            let rag = rt.auto_rag();
            rag.attach_object_reader(reader.clone());
            let w = AutoRagWorker::zero_egress(rt.engine().clone())
                .with_table_target(Arc::new(router.engine_for_table(id)?.engine().clone()))
                .with_source(reader.clone());
            let entry = rag.list_dlq(Some(pid), 1, None)?.entries[0]
                .entry_id
                .clone();
            w.recover_publications(8)?;
            assert!(rows(&router, id)?.is_empty());
            assert_eq!(rag.list_dlq(Some(pid), 1, None)?.entries[0].entry_id, entry);
            let rpc = AgentAutoRagRpc::new(router.clone());
            rpc.process_outbox_event(delete.clone())?;
            reader.0.write().dataset = DatasetId(43);
            assert_eq!(rag.replay_dlq(Some(pid), 1)?.still_failing, 1);
            reader.0.write().dataset = DatasetId(42);
            reader.0.write().object = Some((4, vec![0; (1 << 20) + 1]));
            assert_eq!(rag.replay_dlq(Some(pid), 1)?.still_failing, 1);
            assert_eq!(
                rows(&router, id)?[0]["body"],
                AttributeValue::S("new".into())
            );
            reader.0.write().object = Some((5, b"new".to_vec()));
            reader.0.write().heads = 0;
            reader.0.write().replace_after_check = Some((6, b"winner".to_vec()));
            assert_eq!(rag.replay_dlq(Some(pid), 1)?.recovered, 1);
            assert_eq!(
                rows(&router, id)?[0]["body"],
                AttributeValue::S("winner".into())
            );
            assert_eq!(rag.stats(pid)?.dlq_count, 0);
            assert_eq!(rag.stats(pid)?.failed_events, 1);
            assert_eq!(rag.replay_dlq(Some(pid), 1)?.attempted, 0);
            // A delayed delete also rehydrates a put. Recreating the same
            // bytes and ETag with a new inode must force a second observation.
            reader.0.write().fail_read = true;
            let mut delayed = delete.clone();
            delayed.id = "delayed-delete".into();
            rpc.process_outbox_event(delayed)?;
            assert_eq!(rag.stats(pid)?.dlq_count, 1);
            reader.0.write().fail_read = false;
            reader.0.write().heads = 0;
            reader.0.write().replace_after_check = Some((7, b"winner".to_vec()));
            assert_eq!(rag.replay_dlq(None, 1)?.recovered, 1);
            assert_eq!(reader.0.read().heads, 6);
            assert_eq!(rag.stats(pid)?.dlq_count, 0);
            assert_eq!(rag.stats(pid)?.failed_events, 2);
            // A stale backfill payload must use the same authority as replay.
            let backfill = w.clone().with_dataset(Some(DatasetId(42)));
            let stale = contracts::auto_rag::AutoRagObjectEvent::from_cloud_event(
                &put("backfill"),
                Some(b"historical".to_vec()),
            )?;
            let current = w.get_policy(pid)?.unwrap();
            let chunk = backfill.stage_backfill_chunk_for_generation(
                &current,
                vec![(stale, None)],
                id,
                0,
                false,
            )?;
            assert_eq!(
                backfill.commit_backfill_meta_for_generation(&current, vec![chunk], 0)?,
                1
            );
            assert_eq!(
                rows(&router, id)?[0]["body"],
                AttributeValue::S("winner".into())
            );
            reader.0.write().object = Some((8, vec![]));
            rpc.process_outbox_event(put("empty"))?;
            assert!(w.get_index_record(pid, "harvest", key)?.is_some());
            reader.0.write().object = None;
            rpc.process_outbox_event(delete)?;
            assert!(w.get_index_record(pid, "harvest", key)?.is_none());
            assert!(rows(&router, id)?.is_empty());
            let expired = model::time::now_ms() + table::engine::cdc_gate::CDC_STREAM_RETENTION_MS;
            let engine = router
                .engine_for_table(id)?
                .engine()
                .clone()
                .with_clock(Arc::new(move || expired));
            let count = engine.table_metrics(id)?.cdc_events_pending as usize;
            assert!(count > 0);
            assert_eq!(
                table::workers::GsiApplier::new(&engine).reclaim_expired_cdc(id, count)?,
                count
            );
        }
        let drained = |pair: &K4ReplicatedAgentPair| -> Result<()> {
            use contracts::auto_rag::{
                AUTO_RAG_DLQ_PREFIX, AUTO_RAG_DOC_PREFIX, AUTO_RAG_IDX_PREFIX,
                AUTO_RAG_PUBLICATION_PREFIX,
            };
            for shard in pair.primary().microstore_router().shards().iter() {
                shard.runtime().read_fence()?;
            }
            // The source tombstone must survive. Only transient publication
            // keys, DLQ entries, rows and storage pins must disappear.
            let transient = |suffix: &[u8]| [AUTO_RAG_PUBLICATION_PREFIX, suffix].concat();
            for node in [pair.primary(), pair.follower()] {
                super::super::replicated_pair::assert_zero_residual_storage(
                    node,
                    &[
                        AUTO_RAG_DLQ_PREFIX,
                        AUTO_RAG_IDX_PREFIX,
                        AUTO_RAG_DOC_PREFIX,
                        &transient(b"pin/"),
                        &transient(b"reading/"),
                        &transient(b"policy/"),
                        &transient(b"pending/"),
                        &transient(b"cleanup/"),
                        &transient(b"candidate/"),
                        &table::keys::row_prefix(table)?,
                        &table::keys::cdc_prefix(table)?,
                        &table::keys::cdc_pin_prefix(table)?,
                        &table::keys::cdc_release_prefix(table)?,
                    ],
                )?;
            }
            Ok(())
        };
        drained(&pair)?;
        pair.restart(true)?;
        drained(&pair)?;
        pair.shutdown()
    }
}

#[test]
fn bounded_discovery_scales_and_recovers_after_restart() -> Result<()> {
    use contracts::auto_rag::*;
    use std::time::Instant;
    use table::auto_rag::AutoRagWorker;
    let pol = |pid: String, b: &str, tbl: &str, en: bool| -> Result<AutoRagPolicy> {
        let p: CreateAutoRagPolicyReq = serde_json::from_value(
            serde_json::json!({"policy_id":"tmp","source_bucket":b,"prefix_filter":"","target_table":tbl,"sparse_index_name":"bm25","chunk_tokens":64,"chunk_overlap":0,"sparse_bm25":true,"max_object_bytes":65536,"enabled":en}),
        ).unwrap();
        let mut p = p.into_policy(1)?;
        (p.policy_id, p.binding) = (pid, Some(PolicyBinding::new(PolicyOwner::Operator)?));
        Ok(p)
    };
    let seed = |rt: &gamja_agent::table_runtime::TableRuntime,
                b: &str,
                tid: TableId,
                tbl: &str,
                en,
                due,
                stg|
     -> Result<()> {
        let (pid, w) = (
            bucket_auto_index_policy_id(b)?,
            AutoRagWorker::zero_egress(rt.engine().clone()),
        );
        let p = pol(pid.clone(), b, tbl, en)?;
        let (bucket, target_table, active_provider_fingerprint) =
            (b.into(), tbl.into(), p.provider_fingerprint());
        let last_reconciled_ms = Some(if due { 0 } else { model::time::now_ms() });
        w.upsert_policy(&p)?;
        w.put_bucket_job(&BucketAutoIndexJobRecord {
            bucket,
            policy_id: pid.clone(),
            target_table,
            active_generation: 0,
            active_table_id: tid,
            active_provider_fingerprint,
            activated_at: 1,
            owned: false,
            backfill_done: true,
            backfill_cursor_after_key: None,
            backfill_indexed: 0,
            backfill_pending: 0,
            backfill_failed: 0,
            pending_generation: None,
            retiring_generations: vec![],
            last_reconciled_ms,
            updated_at_ms: 1,
        })?;
        if stg {
            let mut tx = rt.engine().store().begin_write()?;
            tx.put(
                &[
                    AUTO_RAG_PUBLICATION_PREFIX,
                    b"policy/",
                    pid.as_bytes(),
                    b"/stack",
                ]
                .concat(),
                b"1",
            )?;
            tx.commit()?;
        }
        Ok(())
    };
    let (dir, reader) = (
        tempfile::tempdir()?,
        Arc::new(InMemoryObjectReader::default()),
    );
    (0..5).for_each(|k| reader.put("b-z-due", &format!("d{k}.md"), b"late due doc"));
    reader.put("b-z-10x", "d0.md", b"ten x due doc");
    let wave = |tr: &Arc<MicroStoreTableRouter>,
                rpc: &AgentAutoRagRpc,
                n: usize,
                target: &str,
                start: usize|
     -> Result<()> {
        let _ = rpc.handle(AutoRagRpcReq::ListPolicies)?;
        let rt = tr.metadata_authority_engine()?;
        let (rag, w) = (
            rt.auto_rag(),
            AutoRagWorker::zero_egress(rt.engine().clone()),
        );
        rag.attach_object_reader(reader.clone());
        rag.set_reconcile_interval_ms(60_000);
        let pp = pol("pol-pad".into(), "b-pad", &format!("tbl_pad_{start}"), true)?;
        let tid = tr
            .create_table(&default_rag_table_schema(TableId(2000), &pp, "root")?.into())?
            .id;
        for i in start..start + n {
            seed(
                &rt,
                &format!("b-a-{i:04}"),
                tid,
                &pp.target_table,
                i % 3 == 0,
                false,
                i < start + n / 2,
            )?;
        }
        let dp = pol(
            bucket_auto_index_policy_id(target)?,
            target,
            &format!("tbl_{}", target.replace('-', "_")),
            true,
        )?;
        let dtid = tr
            .create_table(&default_rag_table_schema(TableId(2001), &dp, "root")?.into())?
            .id;
        seed(&rt, target, dtid, &dp.target_table, true, true, false)?;
        assert!(
            !w.list_bucket_jobs()?
                .iter()
                .any(|j| j.bucket == format!("b-a-{start:04}"))
        );
        let (t0, mut turns, mut locks, mut live, mut staged_yield) =
            (Instant::now(), 0usize, vec![], vec![], false);
        while w.get_bucket_job(target)?.unwrap().last_reconciled_ms == Some(0) {
            let lt = Instant::now();
            assert!(
                rag.step_bucket_jobs(2)? > 0,
                "stopped before {target}: {:?}",
                rag.discovery_stats()
            );
            locks.push(lt.elapsed().as_micros());
            let s = rag.discovery_stats();
            staged_yield |= s.last_turn_raw_scanned > 0 && s.last_turn_probes == 0;
            assert!(
                s.last_turn_raw_scanned + s.last_turn_probes <= 16 && s.peak_reconcile_states <= 16
            );
            if turns % 2 == 0 {
                let qt = Instant::now();
                rag.enqueue_cloud_event(
                    make_put_event(&format!("lv-{start}-{turns}"), "b-miss", "k.md", 1),
                    None,
                )?;
                rag.step_once(1)?;
                live.push(qt.elapsed().as_micros());
            }
            turns += 1;
            assert!(turns < 400);
        }
        let st = rag.discovery_stats();
        assert!(
            staged_yield
                && !indexed_rows(tr, dtid, target, "d0.md")?.is_empty()
                && rag.drain_pending()? < 400
        );
        assert!(start != 0 || st.peak_reconcile_states >= 1);
        locks.sort();
        live.sort();
        eprintln!(
            "C4f n={n} target={target} turns={turns} ms={} max_lock_us={} live_p95_us={} peak={} max_raw={} max_probes={}",
            t0.elapsed().as_millis(),
            locks[locks.len() - 1],
            live[live.len() * 95 / 100],
            st.peak_reconcile_states,
            st.max_turn_raw_scanned,
            st.max_turn_probes
        );
        Ok(())
    };
    {
        let (_, tr, rpc) = open_k4_router(dir.path())?;
        wave(&tr, &rpc, 20, "b-z-due", 0)?;
        tr.shutdown();
    }
    {
        let (_, tr, rpc) = open_k4_router(dir.path())?;
        AutoRagWorker::zero_egress(tr.metadata_authority_engine()?.engine().clone())
            .delete_bucket_job("b-a-0019")?;
        wave(&tr, &rpc, 180, "b-z-10x", 100)?;
        tr.shutdown();
    }
    let ed = tempfile::tempdir()?;
    let (_, etr, _) = open_k4_router_cfg(ed.path(), true)?;
    let ert = etr.metadata_authority_engine()?;
    let (erag, ew) = (
        ert.auto_rag(),
        AutoRagWorker::zero_egress(ert.engine().clone()),
    );
    seed(
        &ert,
        "b-c-fail",
        TableId(1),
        "tbl_c_fail",
        true,
        false,
        false,
    )?;
    ew.delete_bucket_job("b-c-fail")?;
    let fp = ew
        .get_policy("bucket.b-c-fail")?
        .unwrap()
        .provider_fingerprint();
    ew.put_bucket_creation_intent(
        "b-c-fail",
        &BucketAutoIndexCreationIntent {
            target_table: "tbl_c_fail".into(),
            incarnation: 9,
            provider_fingerprint: fp,
        },
    )?;
    seed(
        &ert,
        "b-d-idle",
        TableId(1),
        "tbl_c_fail",
        false,
        false,
        false,
    )?;
    let raw0 = erag.discovery_stats().raw_scanned_total;
    assert!(erag.step_bucket_jobs(4).is_err());
    let s1 = erag.discovery_stats();
    assert!(s1.raw_scanned_total > raw0 && s1.last_turn_raw_scanned + s1.last_turn_probes <= 16);
    assert!(erag.step_bucket_jobs(4).is_ok() && erag.step_bucket_jobs(4).is_err());
    etr.shutdown();
    Ok(())
}
