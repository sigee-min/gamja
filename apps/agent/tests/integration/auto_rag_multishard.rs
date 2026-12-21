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
use std::{
    collections::BTreeMap,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};
use table::auto_rag::default_rag_table_schema;
use transport::AutoRagRpcHandler;

type ObjMap = BTreeMap<(String, String), (String, Vec<u8>)>;

#[derive(Default)]
struct InMemoryObjectReader {
    objects: RwLock<ObjMap>,
    list_calls: AtomicUsize,
    list_buckets: RwLock<Vec<String>>,
    list_fault: AtomicBool,
    sourced: bool,
}

fn bucket_ds(b: &str) -> DatasetId {
    DatasetId(if b == "b-beta" { 2 } else { 1 })
}

impl InMemoryObjectReader {
    fn put(&self, bucket: &str, key: &str, bytes: &[u8]) {
        self.put_etag(bucket, key, &format!("etag-{key}"), bytes);
    }

    fn put_etag(&self, b: &str, k: &str, etag: &str, v: &[u8]) {
        self.objects
            .write()
            .insert((b.into(), k.into()), (etag.into(), v.to_vec()));
    }
    fn remove(&self, b: &str, k: &str) {
        self.objects.write().remove(&(b.into(), k.into()));
    }
    fn take_trace(&self) -> (usize, Vec<String>) {
        (
            self.list_calls.swap(0, Ordering::Relaxed),
            std::mem::take(&mut *self.list_buckets.write()),
        )
    }
}

impl table::auto_rag::SourceAuthority for InMemoryObjectReader {
    fn dataset(&self, b: &str) -> Result<DatasetId> {
        Ok(bucket_ds(b))
    }
    fn head(&self, ds: DatasetId, key: &str) -> Result<Option<model::ObjectInfo>> {
        let b = if ds == DatasetId(2) {
            "b-beta"
        } else {
            "b-alpha"
        };
        let Some((etag, body)) = self.objects.read().get(&(b.into(), key.into())).cloned() else {
            return Ok(None);
        };
        let h = blake3::hash(format!("{etag}:{}", body.len()).as_bytes());
        let inode = u64::from_le_bytes(h.as_bytes()[..8].try_into().unwrap());
        let mut info = model::ObjectInfo::from_file(
            ds,
            key.into(),
            model::FileReference {
                export_id: [1; 16],
                inode,
                generation: 1,
                change: 1,
            },
            body.len() as u64,
            None,
            vec![],
            None,
        )?;
        info.version = model::ObjectVersion(*blake3::hash(&body).as_bytes());
        Ok(Some(info))
    }
    fn read(&self, info: &model::ObjectInfo) -> Result<(Vec<u8>, String, Option<String>)> {
        let b = if info.dataset_id == DatasetId(2) {
            "b-beta"
        } else {
            "b-alpha"
        };
        let (etag, body) = self
            .objects
            .read()
            .get(&(b.into(), info.key.clone()))
            .cloned()
            .ok_or(Error::NotFound)?;
        Ok((body, etag, Some("text/plain".into())))
    }
}

impl AutoRagObjectReader for InMemoryObjectReader {
    fn verified_owner(
        &self,
        b: &str,
    ) -> Result<Option<(String, contracts::containers::BucketInstance)>> {
        Ok(Some((
            "team-a".into(),
            contracts::containers::BucketInstance {
                dataset: bucket_ds(b),
                revision: 1,
                owner_generation: 7,
            },
        )))
    }
    fn authority(self: Arc<Self>) -> Option<Arc<dyn table::auto_rag::SourceAuthority>> {
        self.sourced
            .then_some(self as Arc<dyn table::auto_rag::SourceAuthority>)
    }
    fn read_object(
        &self,
        bucket: &str,
        key: &str,
        _dataset_hint: Option<DatasetId>,
        max_bytes: u64,
    ) -> Result<Option<Vec<u8>>> {
        let guard = self.objects.read();
        let (_, data) = guard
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
        self.list_calls.fetch_add(1, Ordering::Relaxed);
        self.list_buckets.write().push(bucket.to_owned());
        if self.list_fault.load(Ordering::Relaxed) {
            return Err(Error::backend_message("injected listing fault"));
        }
        let mut out = Vec::new();
        for ((b, k), (etag, bytes)) in self.objects.read().iter() {
            if b != bucket || !k.starts_with(prefix) || after.is_some_and(|a| k.as_str() <= a) {
                continue;
            }
            if out.len() == limit {
                let next = out
                    .last()
                    .map(|o: &gamja_agent::table_runtime::AutoRagListedObject| o.key.clone());
                return Ok((out, next));
            }
            out.push(gamja_agent::table_runtime::AutoRagListedObject {
                key: k.clone(),
                etag: etag.clone(),
                content_type: Some("text/plain".into()),
                size: bytes.len() as u64,
            });
        }
        Ok((out, None))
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
fn interleaved_resumable_reconcile_across_buckets() -> Result<()> {
    use contracts::{
        auto_rag::PutBucketAutoIndexReq,
        embedding::{EmbeddingProviderSpec, ProviderRequest},
    };
    let dir = tempfile::tempdir()?;
    let reader = Arc::new(InMemoryObjectReader {
        sourced: true,
        ..Default::default()
    });
    let req = |b: &str, pid: Option<&str>| PutBucketAutoIndexReq {
        bucket: b.into(),
        enabled: true,
        target_table: None,
        provider_id: pid.map(Into::into),
        sparse_bm25: Some(true),
        include_prefixes: Some(["e0/", "e1/", "e2/", "docs/"].map(Into::into).into()),
        include_suffixes: Some(vec![".txt".into()]),
        max_object_bytes: Some(64),
    };
    let docs = |rt: &gamja_agent::table_runtime::TableRuntime, b: &str, g| {
        table::auto_rag::AutoRagWorker::zero_egress(rt.engine().clone()).list_indexed_docs_page(
            &format!("bucket.{b}"),
            g,
            None,
            64,
        )
    };
    for (b, t) in [("b-alpha", "a"), ("b-beta", "b")] {
        for i in 0..4 {
            reader.put_etag(b, &format!("docs/d{i}.txt"), &format!("e-{t}-{i}"), b"doc");
        }
        reader.put_etag(b, "docs/big.txt", "e-big", &[b'x'; 80]);
        reader.put_etag(b, "docs/stale.txt", &format!("e-{t}-s0"), b"old");
        reader.put_etag(b, "docs/orphan.txt", "e-orph", b"gone");
    }
    let (mut exp_a, mut exp_b) = {
        let (_r, tr, rpc) = open_k4_router(dir.path())?;
        let rt = tr.metadata_authority_engine()?;
        let rag = rt.auto_rag();
        let w = table::auto_rag::AutoRagWorker::zero_egress(rt.engine().clone());
        rag.attach_object_reader(reader.clone());
        rag.set_reconcile_interval_ms(0);
        for b in ["b-alpha", "b-beta"] {
            rpc.handle(AutoRagRpcReq::PutBucketAutoIndex(req(b, None)))?;
            rpc.handle(AutoRagRpcReq::ReconcileBucketAutoIndex { bucket: b.into() })?;
            reader.remove(b, "docs/orphan.txt");
            reader.put_etag(b, "docs/stale.txt", "e-new", b"updated");
            reader.put_etag(b, "docs/new.txt", "e-miss", b"added");
            reader.put_etag(b, "docs/big.txt", "e-big2", &[b'y'; 80]);
            rpc.handle(AutoRagRpcReq::ReconcileBucketAutoIndex { bucket: b.into() })?;
        }
        let (ea, eb) = (docs(&rt, "b-alpha", 0)?, docs(&rt, "b-beta", 0)?);
        for b in ["b-alpha", "b-beta"] {
            let mut job = w.get_bucket_job(b)?.unwrap();
            (job.backfill_done, job.last_reconciled_ms) = (true, Some(0));
            w.put_bucket_job(&job)?;
            reader.put_etag(b, "docs/stale.txt", "e-s2", b"stale-2");
            reader.put_etag(b, "docs/extra.txt", "e-x2", b"extra-2");
        }
        rag.set_reconcile_interval_ms(1_000);
        reader.take_trace();
        assert!(rag.step_once(4)? > 0);
        let (c1, s1) = reader.take_trace();
        assert!(
            (1..=2).contains(&c1) && s1.iter().all(|b| b == "b-alpha"),
            "turn1 c={c1} s={s1:?}"
        );
        assert_eq!(
            w.get_bucket_job("b-alpha")?.unwrap().last_reconciled_ms,
            Some(0)
        );
        reader.put_etag("b-alpha", "docs/live.txt", "etag-live", b"live");
        rpc.handle(AutoRagRpcReq::EnqueueEvent {
            event: make_put_event("live", "b-alpha", "docs/live.txt", 1_700_000_000_000),
            dataset_hint_id: None,
        })?;
        assert!(rag.step_once(4)? > 0);
        let (c2, s2) = reader.take_trace();
        assert!(
            (1..=2).contains(&c2) && s2.contains(&"b-beta".into()),
            "turn2 c={c2} s={s2:?}"
        );
        assert_eq!(rag.queue_stats().processed_events_total, 1);
        assert_eq!(
            w.get_bucket_job("b-alpha")?.unwrap().last_reconciled_ms,
            Some(0)
        );
        reader.list_fault.store(true, Ordering::Relaxed);
        assert!(rag.step_once(4).is_err());
        reader.list_fault.store(false, Ordering::Relaxed);
        assert_eq!(
            w.get_bucket_job("b-alpha")?.unwrap().last_reconciled_ms,
            Some(0)
        );
        tr.shutdown();
        (ea, eb)
    };
    for e in [&mut exp_a, &mut exp_b] {
        e.iter_mut().find(|(k, _)| k == "docs/stale.txt").unwrap().1 = Some("e-s2".into());
        e.push(("docs/extra.txt".into(), Some("e-x2".into())));
    }
    exp_a.push(("docs/live.txt".into(), Some("etag-live".into())));
    for e in [&mut exp_a, &mut exp_b] {
        e.sort_by(|x, y| x.0.cmp(&y.0));
    }
    let (_r, tr, rpc) = open_k4_router(dir.path())?;
    let rt = tr.metadata_authority_engine()?;
    let w = table::auto_rag::AutoRagWorker::zero_egress(rt.engine().clone());
    rt.auto_rag().attach_object_reader(reader.clone());
    rt.auto_rag().set_reconcile_interval_ms(1_000);
    assert_eq!(
        w.get_bucket_job("b-alpha")?.unwrap().last_reconciled_ms,
        Some(0)
    );
    rpc.handle(AutoRagRpcReq::Provider {
        account: "team-a".into(),
        request: ProviderRequest::CreateEmbeddingProvider(EmbeddingProviderSpec::deterministic(
            "local-8d", 8, 7,
        )),
    })?;
    reader.remove("b-beta", "docs/big.txt");
    rpc.handle(AutoRagRpcReq::PutBucketAutoIndex(req(
        "b-beta",
        Some("local-8d"),
    )))?;
    for _ in 0..64 {
        let (ja, jb) = (
            w.get_bucket_job("b-alpha")?.unwrap(),
            w.get_bucket_job("b-beta")?.unwrap(),
        );
        if ja.last_reconciled_ms > Some(0)
            && jb.active_generation == 1
            && jb.last_reconciled_ms > Some(0)
        {
            break;
        }
        let _ = rt.auto_rag().step_once(4)?;
    }
    assert!(w.get_bucket_job("b-alpha")?.unwrap().last_reconciled_ms > Some(0));
    assert_eq!(w.get_bucket_job("b-beta")?.unwrap().active_generation, 1);
    assert!(w.get_bucket_job("b-beta")?.unwrap().last_reconciled_ms > Some(0));
    assert_eq!(
        (docs(&rt, "b-alpha", 0)?, docs(&rt, "b-beta", 1)?),
        (exp_a, exp_b)
    );
    tr.shutdown();
    Ok(())
}
