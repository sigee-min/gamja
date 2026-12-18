//! Deterministic regression tests for Phase C4 Bucket Auto-Index Toggle, Backfill,
//! Generation Reindex with atomic catalog CAS swap, Reconciliation, Policy Adoption/Conflicts,
//! and Law 4 Multi-Shard (`K = 4`) + Restart + Zero-Residual verification.

use super::{
    AgentAutoRagRpc, AutoRagBranchReader, AutoRagListedObject, AutoRagObjectReader, AutoRagRuntime,
    DEFAULT_AUTO_RAG_QUEUE_CAPACITY, UpsertPrecondition, catalog_port::GenerationActivation,
};
use crate::{
    catalog::{
        AgentBranchRpc, Catalog, MicroStoreBranchRouter, StackBranchDeps, StackBranchService,
    },
    runtime::microstore_routing::MicroStoreTableRouter,
    table_runtime::{TableRuntime, TableRuntimeConfig},
};
use contracts::{
    agent::OnlineGcRequest,
    auto_rag::{
        AutoRagPolicy, BucketAutoIndexPhase, CreateAutoRagPolicyReq, GenerationRetirement,
        PutBucketAutoIndexReq, is_auto_index_id_conflict, is_auto_index_table_conflict,
        rpc::{AutoRagRpcReq, AutoRagRpcResp},
    },
    branch::{AsOfPoint, BranchId, BranchRef, BranchScope, CreateBranchReq, DeleteBranchReq},
    branch_rpc::{BranchRpcReq, BranchRpcResp},
    containers::UploadActivity,
    events::{CloudEvent, EventSeverity},
    replication::ReplicaGroupId,
    slab::SlabPort,
    table::{
        AttributeType, AttributeValue, BranchTableRpcReq, BranchTableRpcResp,
        EmbeddedTableIdCatalog, KeyAttribute, KeyCondition, KeySchema, PartitionId, QueryReq,
        TableBranchContext, TableId, TableIdAuthorityPort, TableName, TablePort, TableSchema,
        TableSpec, UnreachableTableIdAuthority, VectorQueryReq, VectorSearchPort,
    },
};
use model::{DatasetId, Error, Result};
use parking_lot::RwLock;
use placement::MediaClass;
use pool::{
    DiskSpec, MicroStoreConfig, MicroStoreRouter,
    gc::{OnlineGcConfig, OnlineGcEngine},
};
use std::{
    collections::BTreeMap,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};
use table::{
    auto_rag::{default_rag_table_schema, object_partition_key},
    keys,
};
use transport::{AutoRagRpcHandler, BranchRpcHandler};
use volume::Limits;

type ObjectMap = BTreeMap<(String, String), (String, Vec<u8>)>;

struct EmptyBranchReader;

impl AutoRagBranchReader for EmptyBranchReader {
    fn pinned_table(&self, _: &BranchId, _: &str) -> Result<TableId> {
        unreachable!("no branches returned")
    }

    fn list_branches(&self) -> Result<Vec<BranchRef>> {
        Ok(Vec::new())
    }
}

struct InMemBucketReader {
    objects: RwLock<ObjectMap>,
}

impl InMemBucketReader {
    fn new() -> Self {
        Self {
            objects: RwLock::new(BTreeMap::new()),
        }
    }

    fn put(&self, bucket: &str, key: &str, etag: &str, body: Vec<u8>) {
        self.objects
            .write()
            .insert((bucket.to_owned(), key.to_owned()), (etag.to_owned(), body));
    }
}

impl AutoRagObjectReader for InMemBucketReader {
    fn read_object(
        &self,
        bucket: &str,
        key: &str,
        _dataset_hint: Option<DatasetId>,
        max_bytes: u64,
    ) -> Result<Option<Vec<u8>>> {
        let guard = self.objects.read();
        let (_, body) = guard
            .get(&(bucket.to_owned(), key.to_owned()))
            .ok_or(Error::NotFound)?;
        if body.len() as u64 > max_bytes {
            return Ok(None);
        }
        Ok(Some(body.clone()))
    }

    fn list_objects(
        &self,
        bucket: &str,
        prefix: &str,
        start_after: Option<&str>,
        limit: usize,
    ) -> Result<(Vec<AutoRagListedObject>, Option<String>)> {
        let guard = self.objects.read();
        let start = match start_after {
            Some(after) if after >= prefix => {
                std::ops::Bound::Excluded((bucket.to_owned(), after.to_owned()))
            }
            _ => std::ops::Bound::Included((bucket.to_owned(), prefix.to_owned())),
        };
        let mut iter = guard
            .range((start, std::ops::Bound::Unbounded))
            .take_while(|((b, k), _)| b == bucket && k.starts_with(prefix));
        let mut out = Vec::with_capacity(limit.min(256));
        for ((_, k), (etag, body)) in iter.by_ref().take(limit) {
            out.push(AutoRagListedObject {
                key: k.clone(),
                etag: etag.clone(),
                size: body.len() as u64,
                content_type: Some("text/plain".into()),
            });
        }
        let next = if iter.next().is_some() {
            out.last().map(|o| o.key.clone())
        } else {
            None
        };
        Ok((out, next))
    }
}

struct SingleNodeFixture {
    owner: Arc<pool::approval::Owner>,
    gc: OnlineGcEngine,
    tr: Arc<TableRuntime>,
}

impl SingleNodeFixture {
    fn create(img: &Path, capacity: u64) -> Result<Self> {
        let limits = Limits::for_memory_budget(128 << 20)?;
        drop(pool::Pool::create_image(img, capacity, limits.clone())?);
        Self::open(img)
    }

    fn open(img: &Path) -> Result<Self> {
        let limits = Limits::for_memory_budget(128 << 20)?;
        let owner = Arc::new(pool::approval::Owner::open_for_serving(
            &[img.to_path_buf()],
            limits,
        )?);
        let gc = OnlineGcEngine::for_runtime(owner.runtime().clone(), OnlineGcConfig::default())?;
        let cfg = TableRuntimeConfig {
            partition_id: PartitionId(1),
            group_id: ReplicaGroupId([7; 16]),
            ..TableRuntimeConfig::default()
        };

        let tr = TableRuntime::open(owner.raw_store(), owner.runtime().clone(), cfg)?;
        Ok(Self { owner, gc, tr })
    }

    fn run_gc(&self) -> Result<()> {
        let batch = self.owner.runtime().checkpoint_batch_limit().max(64);
        while self.owner.runtime().checkpoint(batch)? > 0 {}
        let _ = self.gc.run_once(OnlineGcRequest {
            mark_timeout_ms: 60_000,
            dry_run: false,
        })?;
        Ok(())
    }
}

fn count_store_prefix(store: &volume::Store, prefix: &[u8]) -> Result<usize> {
    let snap = store.snapshot()?;
    let mut n = 0usize;
    let mut cursor: Option<Vec<u8>> = None;
    loop {
        let page = snap.scan_prefix(prefix, cursor.as_deref(), 128)?;
        n += page.entries.len();
        match &page.next_cursor {
            Some(next) => cursor = Some(next.clone()),
            None => break,
        }
    }
    Ok(n)
}

fn query_doc_chunks(
    port: &dyn TablePort,
    table_id: TableId,
    bucket: &str,
    key: &str,
) -> Result<usize> {
    Ok(query_doc_items(port, table_id, bucket, key)?.len())
}

fn query_doc_items(
    port: &dyn TablePort,
    table_id: TableId,
    bucket: &str,
    key: &str,
) -> Result<Vec<contracts::table::Item>> {
    let pk = object_partition_key(bucket, key);
    let resp = port.query(&QueryReq {
        table_id,
        index_name: None,
        key_condition: KeyCondition {
            expression: "#pk = :pk".into(),
            expr_attr_names: BTreeMap::from([("#pk".into(), "pk".into())]),
            expr_attr_values: BTreeMap::from([(":pk".into(), AttributeValue::S(pk))]),
        },
        filter: None,
        projection_expr: None,
        expr_attr_names: BTreeMap::new(),
        consistent_read: true,
        scan_index_forward: true,
        limit: 100,
        exclusive_start_key: None,
    })?;
    Ok(resp.items)
}

impl AutoRagRuntime {
    fn offline(self) -> Self {
        self.seed_offline().unwrap();
        self
    }
    fn seed_offline(&self) -> Result<()> {
        for (id, dims) in [
            ("local-4d", 4),
            ("prov-a", 4),
            ("prov-b", 8),
            ("p0", 4),
            ("p1", 8),
            ("historical", 3),
        ] {
            self.install_provider(
                "local",
                contracts::embedding::EmbeddingProviderSpec::deterministic(id, dims, 42),
            )?;
        }
        Ok(())
    }
}

fn put_req(bucket: &str, enabled: bool) -> PutBucketAutoIndexReq {
    PutBucketAutoIndexReq {
        bucket: bucket.into(),
        enabled,
        target_table: None,
        provider_id: None,
        sparse_bm25: Some(true),
        include_prefixes: None,
        include_suffixes: None,
        max_object_bytes: None,
    }
}

fn plain_table_schema(id: TableId, name: &str) -> TableSchema {
    let mut s = TableSpec {
        name: name.into(),
        key_schema: KeySchema {
            partition_key: KeyAttribute {
                name: "pk".into(),
                kind: AttributeType::String,
            },
            sort_key: None,
        },
        lsis: Vec::new(),
        gsis: Vec::new(),
        vector_indexes: Vec::new(),
        sparse_indexes: Vec::new(),
        payload_indexes: Vec::new(),
        multi_vector_indexes: Vec::new(),
        ttl: None,
        stream_specification: None,
        throughput: Default::default(),
        created_at_ms: 1,
        incarnation: 1,
        ownership: contracts::table::TableOwnership::user("root"),
    }
    .into_schema(id);
    s.incarnation = 1;
    s
}

const PR_OBJECTS: usize = 289;
const NIGHTLY_OBJECTS: usize = 10_000;

mod scale {
    use super::*;
    #[test]
    fn ac1_backfill_restart_zero_reembeds() -> Result<()> {
        backfill_restart(32, 4, PR_OBJECTS)
    }

    #[test]
    #[ignore = "heavy: full bucket backfill"]
    fn ac1_backfill_10k_objects_and_crash_restart_resume_zero_reembeds() -> Result<()> {
        backfill_restart(500, 8, NIGHTLY_OBJECTS)
    }
}

fn check_embeddings(objects: usize, calls: usize) -> std::result::Result<(), usize> {
    if objects == calls { Ok(()) } else { Err(calls) }
}

fn backfill_restart(page: usize, steps: usize, total: usize) -> Result<()> {
    let interrupted = page * steps;
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("ac1.img");
    let reader = Arc::new(InMemBucketReader::new());
    for i in 0..total {
        let key = format!("doc-{i:05}.txt");
        let etag = format!("etag-{i:05}");
        let body = format!("gamja document number {i} content alpha beta").into_bytes();
        reader.put("docs", &key, &etag, body);
    }

    let embed_calls = Arc::new(AtomicUsize::new(0));
    let mut req = put_req("docs", true);
    req.provider_id = Some("local-4d".into());
    req.sparse_bm25 = Some(false);

    // Phase 1: create store, enable toggle, backfill partway, then simulate crash/restart.
    let target_table_name;
    {
        // 16 GiB sparse image gives a 2 GiB B+Tree window (capacity/8 = 32 segments) while using
        // minimal actual disk blocks; test fixture has no background GC loop, so we run explicit
        // checkpoint + segment GC between bounded backfill steps.
        let fx = SingleNodeFixture::create(&img, 16 << 30)?;
        let rt =
            AutoRagRuntime::new(fx.tr.engine().clone(), DEFAULT_AUTO_RAG_QUEUE_CAPACITY).offline();
        rt.attach_object_reader(reader.clone());
        rt.calls.store(Some(Arc::clone(&embed_calls)));
        rt.set_backfill_concurrency(4);
        rt.set_reconcile_interval_ms(0);

        let st = rt.put_bucket_auto_index(&req)?;
        assert_eq!(st.state, BucketAutoIndexPhase::Backfilling);
        target_table_name = st.target_table.clone();

        // Advance several pages, running checkpoint + GC periodically.
        for step in 0..steps {
            rt.step_bucket_jobs(page)?;
            if step % 2 == 1 {
                fx.run_gc()?;
            }
        }
        let mid = rt.get_bucket_auto_index("docs")?;
        assert_eq!(
            mid.failed,
            0,
            "unexpected backfill failures: first dlq={:?}",
            rt.list_dlq(Some("bucket.docs"), 1, None)?.entries.first()
        );
        assert_eq!(mid.state, BucketAutoIndexPhase::Backfilling);
        assert_eq!(mid.indexed, interrupted as u64);
        assert_eq!(embed_calls.load(Ordering::Relaxed), interrupted);
        // Drop runtime + fixture (simulated crash/restart).
    }

    // Phase 2: reopen from disk and resume without re-embedding the checkpointed prefix.
    let fx = SingleNodeFixture::open(&img)?;
    let engine = fx.tr.engine().clone();
    let rt = AutoRagRuntime::new(engine.clone(), DEFAULT_AUTO_RAG_QUEUE_CAPACITY).offline();
    rt.attach_object_reader(reader.clone());
    rt.calls.store(Some(Arc::clone(&embed_calls)));
    rt.set_backfill_concurrency(4);
    rt.set_reconcile_interval_ms(0);

    let mut post_steps = 0usize;
    while rt.step_bucket_jobs(page)? > 0 {
        post_steps += 1;
        if post_steps.is_multiple_of(2) {
            fx.run_gc()?;
        }
    }
    let done = rt.get_bucket_auto_index("docs")?;
    assert_eq!(done.state, BucketAutoIndexPhase::Ready);
    assert_eq!(done.indexed, total as u64);
    assert_eq!(done.failed, 0);
    assert_eq!(done.pending, 0);

    // Exact zero re-embeds: one call per single-chunk object.
    let check = || check_embeddings(total, embed_calls.load(Ordering::Relaxed));
    assert_eq!(check(), Ok(()), "unexpected backfill embedding count");

    // Spot-check first, mid (around restart boundary), and last documents exist in the RAG table.
    let tid = engine
        .get_table_schema_by_name(&TableName::parse(&target_table_name)?)?
        .id;
    for index in [0, interrupted - 1, interrupted, total - 1] {
        let key = format!("doc-{index:05}.txt");
        assert_eq!(query_doc_chunks(&engine, tid, "docs", &key)?, 1);
    }
    // Seed a replay of a checkpointed document through the same counting embedder.
    // Both scales must reject this extra request even though the table is intact.
    let policy = rt.get_policy("bucket.docs")?.unwrap();
    let registry = super::registry::EmbedderRegistry {
        runtime: &rt,
        policy: &policy,
    };
    let embedder = registry.resolve("local", "local-4d")?;
    let vectors = embedder.embed(&["gamja document number 0 content alpha beta"])?;
    embed_calls.fetch_add(vectors.len(), Ordering::Relaxed);
    assert_eq!(check(), Err(total + 1));
    Ok(())
}

#[test]
fn ac2_extra_ac3_ac4_generation_swap_under_concurrent_queries_and_drain_drop() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("ac2.img");
    let fx = SingleNodeFixture::create(&img, 64 << 20)?;
    let store = fx.owner.raw_store();
    let engine = fx.tr.engine().clone();
    let reader = Arc::new(InMemBucketReader::new());
    for i in 0..40 {
        reader.put(
            "docs",
            &format!("doc-{i:03}.txt"),
            &format!("e-{i}"),
            format!("vector search document {i} content").into_bytes(),
        );
    }

    let embed_calls = Arc::new(AtomicUsize::new(0));
    let rt = AutoRagRuntime::new(engine.clone(), DEFAULT_AUTO_RAG_QUEUE_CAPACITY).offline();
    rt.attach_object_reader(reader.clone());
    rt.calls.store(Some(Arc::clone(&embed_calls)));
    rt.set_backfill_concurrency(4);
    rt.set_generation_drain_ms(u64::MAX);
    let no_branches: Arc<dyn AutoRagBranchReader> = Arc::new(EmptyBranchReader);
    rt.attach_branch_reader(Arc::downgrade(&no_branches));
    rt.set_reconcile_interval_ms(0);

    // Gen 0 with dim=4.
    let mut r0 = put_req("docs", true);
    r0.provider_id = Some("prov-a".into());
    let st0 = rt.put_bucket_auto_index(&r0)?;
    let tname = TableName::parse(&st0.target_table)?;
    rt.drain_bucket_jobs(16)?;
    let gen0_id = engine.get_table_schema_by_name(&tname)?.id;
    assert_eq!(
        engine
            .list_tables()?
            .iter()
            .filter(|s| !s.is_platform_managed())
            .count(),
        1
    );

    // Switch provider to dim=8 -> starts hidden generation 1.
    let mut r1 = put_req("docs", true);
    r1.provider_id = Some("prov-b".into());
    let st1 = rt.put_bucket_auto_index(&r1)?;
    assert_eq!(st1.state, BucketAutoIndexPhase::Reindexing);
    assert_eq!(st1.generation, 0);

    // Extra AC4: `list_tables()` MUST NEVER show the hidden generation 1 table.
    let listed_mid: Vec<_> = engine
        .list_tables()?
        .into_iter()
        .filter(|s| !s.is_platform_managed())
        .collect();
    assert_eq!(listed_mid.len(), 1);
    assert_eq!(listed_mid[0].id, gen0_id);

    // Extra AC3 + AC2: spawn concurrent query thread running throughout gen 1 backfill & atomic swap.
    let stop_reader = Arc::new(AtomicBool::new(false));
    let saw_gen0 = Arc::new(AtomicUsize::new(0));
    let saw_gen1 = Arc::new(AtomicUsize::new(0));
    let failed_or_empty = Arc::new(AtomicUsize::new(0));

    let q_engine = engine.clone();
    let q_name = tname.clone();
    let q_stop = Arc::clone(&stop_reader);
    let q_g0 = Arc::clone(&saw_gen0);
    let q_g1 = Arc::clone(&saw_gen1);
    let q_fail = Arc::clone(&failed_or_empty);
    let (observed_tx, mut observed_rx) = tokio::sync::mpsc::channel(2);
    let observer = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()?;
    let reader_handle = std::thread::spawn(move || {
        while !q_stop.load(Ordering::Acquire) {
            // Resolve `name -> TableId` once and query against that TableId's vector dimensions.
            let Ok(schema) = q_engine.get_table_schema_by_name(&q_name) else {
                q_fail.fetch_add(1, Ordering::Relaxed);
                continue;
            };
            let dims = schema.vector_indexes[0].dimension as usize;
            let mut qvec = vec![0.0f32; dims];
            qvec[0] = 1.0;
            let res = q_engine.vector_query(&VectorQueryReq {
                table_id: schema.id,
                index_name: schema.vector_indexes[0].name.clone(),
                partition_key: None,
                vector: qvec,
                top_k: 5,
                nprobe: None,
                oversample: None,
                filter: None,
                consistent_read: true,
                include_vector: false,
                include_item: true,
            });
            match res {
                Ok(resp) if !resp.hits.is_empty() => {
                    if dims == 4 {
                        if q_g0.fetch_add(1, Ordering::Relaxed) == 0 {
                            observed_tx.blocking_send(4).expect("generation observer");
                        }
                    } else if dims == 8 && q_g1.fetch_add(1, Ordering::Relaxed) == 0 {
                        observed_tx.blocking_send(8).expect("generation observer");
                    }
                }
                _ => {
                    q_fail.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    });

    // Step gen 1 backfill across multiple ticks through the atomic CAS swap.
    assert_eq!(
        observer
            .block_on(async {
                tokio::time::timeout(Duration::from_secs(30), observed_rx.recv()).await
            })
            .unwrap(),
        Some(4)
    );
    rt.drain_bucket_jobs(8)?;
    assert_eq!(
        observer
            .block_on(async {
                tokio::time::timeout(Duration::from_secs(30), observed_rx.recv()).await
            })
            .unwrap(),
        Some(8)
    );
    stop_reader.store(true, Ordering::Release);
    reader_handle.join().expect("reader thread");

    assert_eq!(
        failed_or_empty.load(Ordering::Relaxed),
        0,
        "zero failed or empty-result queries allowed across generation swap"
    );
    assert!(
        saw_gen0.load(Ordering::Relaxed) > 0,
        "must have served gen 0 before swap"
    );
    assert!(
        saw_gen1.load(Ordering::Relaxed) > 0,
        "must have served gen 1 after swap"
    );

    let post_swap = rt.get_bucket_auto_index("docs")?;
    assert_eq!(post_swap.state, BucketAutoIndexPhase::Ready);
    assert_eq!(post_swap.generation, 1);
    let gen1_id = engine.get_table_schema_by_name(&tname)?.id;
    assert_ne!(gen0_id, gen1_id);
    assert_eq!(
        engine
            .list_tables()?
            .iter()
            .filter(|s| !s.is_platform_managed())
            .count(),
        1
    );

    // Advance the drain to its deadline without waiting on wall time.
    let mut job = rt.zero_egress_worker().get_bucket_job("docs")?.unwrap();
    assert_eq!(rt.drain_retired_generations(&mut job, u64::MAX)?, 1);

    // Old gen0_id is dropped -> direct access returns retryable `Error::NotFound`, while re-resolving
    // by name immediately yields `gen1_id` and succeeds!
    assert!(matches!(
        engine.get_table_schema(gen0_id),
        Err(Error::NotFound)
    ));
    assert_eq!(
        count_store_prefix(&store, &keys::table_prefix(gen0_id)?)?,
        0
    );
    assert_eq!(
        count_store_prefix(&store, b"\x82rag_doc/bucket.docs/g0/")?,
        0
    );
    assert_eq!(
        count_store_prefix(&store, b"\x82rag_doc/bucket.docs/g1/")?,
        40
    );
    // Gen 1 serves queries cleanly.
    assert_eq!(
        query_doc_chunks(&engine, gen1_id, "docs", "doc-000.txt")?,
        1
    );
    Ok(())
}

type BeforeWrite = Box<dyn FnOnce() -> Result<()> + Send>;

struct FaultBridge {
    inner: Arc<crate::table_runtime::PoolDurabilityBridge>,
    before_write: parking_lot::Mutex<Option<BeforeWrite>>,
}

impl FaultBridge {
    fn new(runtime: &crate::table_runtime::TableRuntime) -> Arc<Self> {
        Arc::new(Self {
            inner: Arc::clone(runtime.bridge()),
            before_write: parking_lot::Mutex::new(None),
        })
    }
}

impl contracts::storage::KvDurabilityPort for FaultBridge {
    fn table_acquisitions(
        self: Arc<Self>,
    ) -> Result<Option<Box<dyn contracts::slab::acquisition::TableAcquisitions>>> {
        Arc::clone(&self.inner).table_acquisitions()
    }
    fn read_fence(&self, scope_id: u64, key_hint: Option<&[u8]>) -> Result<()> {
        self.inner.read_fence(scope_id, key_hint)
    }
    fn after_commit(&self, scope_id: u64, generation: u64) -> Result<()> {
        self.inner.after_commit(scope_id, generation)
    }
    fn before_write(&self, scope_id: u64) -> Result<()> {
        let hook = self.before_write.lock().take();
        if let Some(hook) = hook {
            hook()?;
        }
        self.inner.before_write(scope_id)
    }
    fn commit_kv_ops(&self, scope_id: u64, encoded_ops: &[u8]) -> Result<bool> {
        self.inner.commit_kv_ops(scope_id, encoded_ops)
    }
    fn commit_kv_ops_with_generation(
        &self,
        scope_id: u64,
        encoded_ops: &[u8],
    ) -> Result<Option<u64>> {
        self.inner
            .commit_kv_ops_with_generation(scope_id, encoded_ops)
    }
    fn commit_conditional_kv_ops(
        &self,
        scope_id: u64,
        encoded_ops: &[u8],
    ) -> Result<contracts::storage::KvCommitStatus> {
        self.inner.commit_conditional_kv_ops(scope_id, encoded_ops)
    }
}

#[test]
fn reindex_survives_provider_outage_and_interrupted_swap_checkpoint() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let fx = SingleNodeFixture::create(&dir.path().join("swap-retry.img"), 64 << 20)?;
    let delay = FaultBridge::new(&fx.tr);
    let engine = table::engine::TableEngine::with_bridge(
        fx.owner.raw_store(),
        delay.clone(),
        Arc::clone(fx.tr.engine().slab_port()),
    );
    let reader = Arc::new(InMemBucketReader::new());
    reader.put("docs", "one.txt", "a", b"first document".to_vec());
    let rt =
        Arc::new(AutoRagRuntime::new(engine.clone(), DEFAULT_AUTO_RAG_QUEUE_CAPACITY).offline());
    rt.attach_object_reader(reader.clone());
    rt.set_reconcile_interval_ms(0);
    rt.set_generation_drain_ms(30_000);

    let mut unknown = put_req("docs", true);
    unknown.provider_id = Some("unconfigured".into());
    assert!(matches!(
        rt.put_bucket_auto_index(&unknown),
        Err(Error::InvalidArgument(_))
    ));

    rt.generation_clock_ms.store(1_000, Ordering::Relaxed);
    let mut active = put_req("docs", true);
    active.provider_id = Some("prov-a".into());
    rt.seed_offline()?;
    let status = rt.put_bucket_auto_index(&active)?;
    rt.drain_bucket_jobs(1)?;
    let name = TableName::parse(&status.target_table)?;
    let old_id = engine.get_table_schema_by_name(&name)?.id;
    let before_switch = 1_100;
    let switch_at = 1_200;
    let after_switch = 1_500;

    let mut reindex = put_req("docs", true);
    reindex.provider_id = Some("prov-b".into());
    rt.put_bucket_auto_index(&reindex)?;
    let missing = rt.provider("local", "prov-b")?;
    rt.remove_provider("local", "prov-b")?;
    assert_eq!(rt.step_bucket_jobs(64)?, 0);
    assert_eq!(rt.get_bucket_auto_index("docs")?.failed, 1);
    assert_eq!(engine.get_table_schema_by_name(&name)?.id, old_id);
    assert_eq!(query_doc_chunks(&engine, old_id, "docs", "one.txt")?, 1);

    rt.install_provider("local", missing)?;
    let abandoned = rt
        .zero_egress_worker()
        .get_bucket_job("docs")?
        .unwrap()
        .pending_generation
        .unwrap();
    rt.put_bucket_auto_index(&active)?;
    let cancelled = rt.zero_egress_worker().get_bucket_job("docs")?.unwrap();
    assert!(cancelled.pending_generation.is_none());
    assert_eq!(
        cancelled.retiring_generations[0].table_id,
        abandoned.table_id
    );
    rt.put_bucket_auto_index(&reindex)?;
    rt.seed_offline()?;
    rt.step_bucket_jobs(1)?;
    let job = rt.zero_egress_worker().get_bucket_job("docs")?.unwrap();
    let pending = job.pending_generation.unwrap();
    assert!(pending.generation > abandoned.generation);
    assert_eq!(
        query_doc_chunks(&engine, pending.table_id, "docs", "one.txt")?,
        1
    );
    assert_eq!(job.active_table_id, old_id);

    // Insert an event after the old pre-lock clock sample and before the binding lock.
    // Keep the backfill paused so this step can process the event without initiating the swap.
    let indexed = rt.stats(&job.policy_id)?.indexed_objects;
    let delayed_runtime = Arc::clone(&rt);
    let before = engine.clone();
    let serving_name = name.clone();
    let replacement = pending.table_id;
    let policy_id = job.policy_id.clone();
    rt.generation_clock_ms
        .store(before_switch, Ordering::Relaxed);
    rt.reader.store(None);
    *delay.before_write.lock() = Some(Box::new(move || {
        assert!(delayed_runtime.enqueue_cloud_event(
            put_event("docs", "during.txt"),
            Some(b"document ingested before binding commits".to_vec()),
        )?);
        assert_eq!(delayed_runtime.step_once(16)?, 1);
        let serving = before.get_table_schema_by_name(&serving_name)?.id;
        assert_eq!(serving, old_id);
        assert_eq!(query_doc_chunks(&before, serving, "docs", "during.txt")?, 1);
        assert_eq!(
            query_doc_chunks(&before, replacement, "docs", "during.txt")?,
            0
        );
        assert_eq!(
            delayed_runtime.stats(&policy_id)?.indexed_objects,
            indexed + 1
        );
        before.record_branch_timestamp(before_switch)?;
        delayed_runtime
            .generation_clock_ms
            .store(switch_at, Ordering::Relaxed);
        Ok(())
    }));
    engine.swap_table_name_binding(&name, old_id, pending.table_id, &|| {
        rt.generation_activation_time()
    })?;
    rt.attach_object_reader(reader);
    assert_eq!(query_doc_chunks(&engine, old_id, "docs", "during.txt")?, 1);
    assert_eq!(
        query_doc_chunks(&engine, pending.table_id, "docs", "during.txt")?,
        0
    );

    assert_eq!(
        engine
            .get_table_generation(pending.table_id)?
            .and_then(|meta| meta.activated_at_ms),
        Some(switch_at)
    );
    // Even before job checkpoint recovery, history resolves both sides of the committed switch.
    assert_eq!(
        rt.branch_generation(Some(name.as_str()), None, before_switch, None)?
            .unwrap()
            .id,
        old_id
    );
    assert_eq!(
        rt.branch_generation(Some(name.as_str()), None, after_switch, None)?
            .unwrap()
            .id,
        pending.table_id
    );

    // Advance clock well past the switch before recovery: recovery must restore `switch_at`,
    // never post-hoc timestamp the switch with recovery time.
    rt.generation_clock_ms.store(2_000, Ordering::Relaxed);
    assert!(rt.enqueue_cloud_event(
        put_event("docs", "after.txt"),
        Some(b"document ingested after binding commits".to_vec()),
    )?);
    rt.step_once(16)?;
    engine.record_branch_timestamp(after_switch)?;
    assert_eq!(engine.get_table_schema_by_name(&name)?.id, pending.table_id);
    assert_eq!(query_doc_chunks(&engine, old_id, "docs", "after.txt")?, 0);
    assert_eq!(
        query_doc_chunks(&engine, pending.table_id, "docs", "after.txt")?,
        1
    );
    assert_eq!(
        query_doc_chunks(&engine, pending.table_id, "docs", "during.txt")?,
        0
    );
    let mut recovered = rt.zero_egress_worker().get_bucket_job("docs")?.unwrap();
    assert_eq!(recovered.active_table_id, pending.table_id);
    assert_eq!(recovered.active_generation, pending.generation);
    assert_eq!(recovered.activated_at, switch_at);
    assert!(
        recovered
            .retiring_generations
            .iter()
            .any(|ret| { ret.table_id == old_id && ret.swapped_at_ms == switch_at })
    );
    assert!(recovered.pending_generation.is_none());
    assert_eq!(
        recovered
            .retiring_generations
            .iter()
            .filter(|ret| ret.state == GenerationRetirement::Pending)
            .count(),
        1
    );
    rt.step_bucket_jobs(1)?;
    let repeated = rt.zero_egress_worker().get_bucket_job("docs")?.unwrap();
    assert_eq!(recovered, repeated);
    assert_eq!(rt.drain_pending()?, 0);
    assert_eq!(rt.stats(&job.policy_id)?.indexed_objects, indexed + 2);

    // Historical queries on each side of the committed switch resolve to the exact generation.
    let pre_binding = rt
        .branch_generation(Some(name.as_str()), None, before_switch, None)?
        .unwrap();
    assert_eq!(pre_binding.id, old_id);
    let pre_hits = engine.vector_query_branch(
        &vector_req(pre_binding.id, 4),
        Some(&TableBranchContext {
            branch_name: None,
            as_of_ms: Some(before_switch),
        }),
    )?;
    assert_eq!(pre_hits.hits.len(), 2);

    let post_binding = rt
        .branch_generation(Some(name.as_str()), None, after_switch, None)?
        .unwrap();
    assert_eq!(post_binding.id, pending.table_id);
    let post_hits = engine.vector_query_branch(
        &vector_req(post_binding.id, 8),
        Some(&TableBranchContext {
            branch_name: None,
            as_of_ms: Some(after_switch),
        }),
    )?;
    assert_eq!(post_hits.hits.len(), 2);

    // After retiring the old generation, timestamps before `switch_at` fail closed as retired,
    // while `after_switch` (< recovery clock `2_000`) continues serving the new generation.
    let no_branches: Arc<dyn AutoRagBranchReader> = Arc::new(EmptyBranchReader);
    rt.attach_branch_reader(Arc::downgrade(&no_branches));
    assert!(rt.drain_retired_generations(&mut recovered, u64::MAX)? >= 1);
    assert_retired(
        rt.branch_generation(Some(name.as_str()), None, before_switch, None)
            .err()
            .expect("before-switch timestamp must resolve to retired old generation"),
    );
    let post_after_retire = rt
        .branch_generation(Some(name.as_str()), None, after_switch, None)?
        .unwrap();
    assert_eq!(post_after_retire.id, pending.table_id);
    assert!(
        !engine
            .vector_query_branch(
                &vector_req(post_after_retire.id, 8),
                Some(&TableBranchContext {
                    branch_name: None,
                    as_of_ms: Some(after_switch),
                }),
            )?
            .hits
            .is_empty()
    );
    Ok(())
}

#[test]
fn extra_ac1_ac2_existing_policies_conflicts_adoption_and_delete() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("extra.img");
    let fx = SingleNodeFixture::create(&img, 64 << 20)?;
    let store = fx.owner.raw_store();
    let engine = fx.tr.engine().clone();
    let reader = Arc::new(InMemBucketReader::new());
    reader.put("docs", "hello.txt", "e1", b"hello world text".to_vec());

    let rt = AutoRagRuntime::new(engine.clone(), DEFAULT_AUTO_RAG_QUEUE_CAPACITY).offline();
    rt.attach_object_reader(reader.clone());
    rt.set_reconcile_interval_ms(0);

    // Extra AC1: create TWO pre-existing caller-ID policies on bucket `docs`.
    for (idx, (pid, tbl)) in [("custom-a", "tbl_a"), ("custom-b", "tbl_b")]
        .iter()
        .enumerate()
    {
        let p = CreateAutoRagPolicyReq {
            policy_id: (*pid).into(),
            source_bucket: "docs".into(),
            prefix_filter: String::new(),
            target_table: (*tbl).into(),
            vector_index_name: None,
            sparse_index_name: None,
            chunk_tokens: 128,
            chunk_overlap: 16,
            sparse_bm25: true,
            provider_id: None,
            max_object_bytes: 1024 * 1024,
            enabled: true,
        }
        .into_policy(1)?;
        let tid = TableId(500 + idx as u64);
        let schema = default_rag_table_schema(tid, &p, "root")?;
        engine.create_table(&schema)?;
        rt.upsert_policy(&p, UpsertPrecondition::Any)?;
    }

    // Enable bucket toggle on `docs`.
    let st = rt.put_bucket_auto_index(&put_req("docs", true))?;
    assert_eq!(st.other_policies, vec!["custom-a", "custom-b"]);
    rt.drain_bucket_jobs(32)?;

    // Live S3 event indexes into BOTH caller-ID policies AND the toggle policy!
    let evt = CloudEvent::new(
        "evt-1",
        "s3/test",
        "io.gamja.storage.object.put",
        1_700_000_000_000,
        "docs/hello.txt",
        EventSeverity::Info,
        serde_json::json!({
            "bucket": "docs",
            "key": "hello.txt",
            "etag": "e1"
        }),
    );
    rt.enqueue_cloud_event(evt, Some(b"hello world text".to_vec()))?;
    rt.step_once(16)?;

    let tid_a = engine
        .get_table_schema_by_name(&TableName::parse("tbl_a")?)?
        .id;
    let tid_b = engine
        .get_table_schema_by_name(&TableName::parse("tbl_b")?)?
        .id;
    assert_eq!(query_doc_chunks(&engine, tid_a, "docs", "hello.txt")?, 1);
    assert_eq!(query_doc_chunks(&engine, tid_b, "docs", "hello.txt")?, 1);

    // Disable toggle -> index & table remain intact.
    let disabled = rt.put_bucket_auto_index(&put_req("docs", false))?;
    assert!(!disabled.enabled);
    assert_eq!(disabled.state, BucketAutoIndexPhase::Disabled);
    let toggle_tbl = TableName::parse(&disabled.target_table)?;
    assert!(engine.get_table_schema_by_name(&toggle_tbl).is_ok());

    // Delete toggle -> drops toggle policy, job, manifests, and toggle table, while `other_policies` stay untouched!
    rt.delete_bucket_auto_index("docs")?;
    assert!(matches!(
        engine.get_table_schema_by_name(&toggle_tbl),
        Err(Error::NotFound)
    ));
    assert_eq!(count_store_prefix(&store, b"\x82rag_idx/bucket.docs/")?, 0);
    assert_eq!(count_store_prefix(&store, b"\x82rag_doc/bucket.docs/")?, 0);
    assert_eq!(count_store_prefix(&store, b"\x82rag_job/docs")?, 0);
    assert!(rt.get_policy("custom-a")?.is_some());
    assert!(rt.get_policy("custom-b")?.is_some());
    let after_del = rt.get_bucket_auto_index("docs")?;
    assert!(!after_del.enabled);
    assert_eq!(after_del.other_policies, vec!["custom-a", "custom-b"]);

    // Extra AC2: pre-existing `bucket.conflict` bound to a DIFFERENT `source_bucket` fails closed with
    // `AutoIndexIdConflict` and writes NOTHING.
    let foreign_policy = AutoRagPolicy {
        source_owner: None,
        binding: None,
        policy_id: "bucket.conflict".into(),
        source_bucket: "other-bucket".into(),
        prefix_filter: String::new(),
        include_prefixes: Vec::new(),
        include_suffixes: Vec::new(),
        target_table: "foreign_tbl".into(),
        provider_id: Some("historical".into()),
        vector_index_name: Some("vec_idx".into()),
        sparse_index_name: Some("bm25_idx".into()),
        chunk_tokens: 128,
        chunk_overlap: 16,
        sparse_bm25: true,
        provider_dims: Some(3),
        max_object_bytes: 1024 * 1024,
        enabled: true,
        created_at_ms: 1,
        updated_at_ms: 1,
    };
    let foreign_id = TableId(599);
    engine.create_table(&default_rag_table_schema(
        foreign_id,
        &foreign_policy,
        "root",
    )?)?;
    rt.upsert_policy(&foreign_policy, UpsertPrecondition::Any)?;
    let err = rt
        .put_bucket_auto_index(&put_req("conflict", true))
        .unwrap_err();
    assert!(is_auto_index_id_conflict(&err));
    // Verify NOTHING was written or mutated.
    assert_eq!(
        rt.get_policy("bucket.conflict")?.unwrap().source_bucket,
        "other-bucket"
    );
    assert_eq!(count_store_prefix(&store, b"\x82rag_job/conflict")?, 0);

    let calls = Arc::new(AtomicUsize::new(0));
    let enrolled =
        AutoRagRuntime::new(engine.clone(), DEFAULT_AUTO_RAG_QUEUE_CAPACITY).with_enrollment(true);
    for (runtime, key) in [(&rt, "direct.txt"), (&enrolled, "enrolled.txt")] {
        runtime.calls.store(Some(Arc::clone(&calls)));
        assert!(runtime.enqueue_cloud_event(
            put_event("other-bucket", key),
            Some(b"legacy policy text".to_vec())
        )?);
        runtime.step_once(16)?;
        assert_eq!(
            query_doc_chunks(&engine, foreign_id, "other-bucket", key)?,
            1
        );
    }
    assert_eq!(calls.load(Ordering::Acquire), 2);

    // A disabled policy cannot claim a table created later or shared by a caller-ID policy.
    let disabled = rt.put_bucket_auto_index(&put_req("adopt", false))?;
    let adopt_tid = TableId(600);
    engine.create_table(&plain_table_schema(adopt_tid, &disabled.target_table))?;
    let caller_policy = AutoRagPolicy {
        source_owner: None,
        binding: None,
        policy_id: "caller-adopt".into(),
        source_bucket: "adopt".into(),
        target_table: disabled.target_table.clone(),
        ..foreign_policy.clone()
    };
    rt.upsert_policy(&caller_policy, UpsertPrecondition::Any)?;
    let err = rt
        .put_bucket_auto_index(&put_req("adopt", true))
        .unwrap_err();
    assert!(is_auto_index_table_conflict(&err));
    rt.delete_bucket_auto_index("adopt")?;
    assert_eq!(
        engine
            .get_table_schema_by_name(&TableName::parse(&disabled.target_table)?)?
            .id,
        adopt_tid
    );
    assert!(rt.get_policy("caller-adopt")?.is_some());

    // Recover a table committed before the first bucket policy and job checkpoint.
    let retry_req = put_req("retry-create", true);
    let retry_status = rt.put_bucket_auto_index(&put_req("retry-create", false))?;
    let retry_policy = rt.get_policy(&retry_status.policy_id)?.unwrap();
    let intent = contracts::auto_rag::BucketAutoIndexCreationIntent {
        target_table: retry_status.target_table.clone(),
        incarnation: contracts::table::allocate_table_incarnation(),
        provider_fingerprint: retry_policy.provider_fingerprint(),
    };
    rt.zero_egress_worker()
        .put_bucket_creation_intent("retry-create", &intent)?;
    let mut retry_spec =
        TableSpec::from(default_rag_table_schema(TableId(1), &retry_policy, "root")?);
    retry_spec.incarnation = intent.incarnation;
    let created = rt.catalog_port().create_bound_table(
        &retry_spec,
        &contracts::table::TableGeneration {
            n: 0,
            provider_fingerprint: intent.provider_fingerprint,
            activated_at_ms: None,
        },
        &|| 1_000,
    )?;
    rt.generation_clock_ms.store(9_000, Ordering::Relaxed);
    rt.put_bucket_auto_index(&retry_req)?;
    let retry_job = rt
        .zero_egress_worker()
        .get_bucket_job("retry-create")?
        .unwrap();
    assert_eq!(retry_job.active_table_id, created.id);
    assert_eq!(retry_job.activated_at, 1_000);
    assert!(
        rt.zero_egress_worker()
            .get_bucket_creation_intent("retry-create")?
            .is_none()
    );

    // Unrelated pre-existing target table fails closed with `AutoIndexTableConflict`.
    let unrelated_schema = plain_table_schema(TableId(700), "taken_table");
    engine.create_table(&unrelated_schema)?;
    let mut bad_tbl = put_req("fresh-bkt", true);
    bad_tbl.target_table = Some("taken_table".into());
    let tbl_err = rt
        .put_bucket_auto_index(&bad_tbl)
        .expect_err("must fail with AutoIndexTableConflict");
    assert!(is_auto_index_table_conflict(&tbl_err));
    assert!(rt.get_policy("bucket.fresh-bkt")?.is_none());
    Ok(())
}

fn put_event(bucket: &str, key: &str) -> CloudEvent {
    CloudEvent::new(
        key,
        "s3/test",
        "io.gamja.storage.object.put",
        1_700_000_000_000,
        format!("{bucket}/{key}"),
        EventSeverity::Info,
        serde_json::json!({"bucket": bucket, "key": key, "etag": "legacy"}),
    )
}

struct K4BucketFixture {
    router: Arc<MicroStoreRouter>,
    slab: Arc<dyn SlabPort>,
    workers: crate::lifecycle::ApprovalWorkers,
}

impl K4BucketFixture {
    fn open(dir: &std::path::Path) -> Result<Self> {
        let fabric = Arc::new(replication::slab::SlabFabric::open_embedded_image(
            dir.join("slabs.img"),
            volume::block_container::MIN_CONTAINER_CAPACITY,
            None,
        )?);
        let slab: Arc<dyn SlabPort> = Arc::clone(&fabric) as Arc<dyn SlabPort>;
        let disks = (0..4)
            .map(|idx| DiskSpec {
                disk_id: format!("disk-{idx}"),
                control_path: dir.join(format!("disk-{idx}")),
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
        let guard = router.shards();
        let specs: Vec<_> = guard.iter().map(|s| (s.owner.as_ref(), 1usize)).collect();
        let workers = crate::lifecycle::ApprovalWorkers::start(&specs)?;
        drop(guard);
        Ok(Self {
            router,
            slab,
            workers,
        })
    }
}

#[test]
fn as_of_reads_fail_closed_when_new_generation_is_fenced_before_job_checkpoint() -> Result<()> {
    assert_fenced_generation_reads(true)
}

fn bucket_branch_rpc(
    router: &Arc<MicroStoreRouter>,
    catalog: Arc<Catalog>,
    slab: Arc<dyn SlabPort>,
    table_router: &Arc<MicroStoreTableRouter>,
    rpc: &Arc<AgentAutoRagRpc>,
) -> AgentBranchRpc {
    let branch_router = Arc::new(MicroStoreBranchRouter::new(
        router.clone(),
        catalog.clone(),
        table_router.clone(),
    ));
    let stack = Arc::new(StackBranchService::new(StackBranchDeps {
        branch_router: branch_router.clone(),
        catalog,
        table_router: table_router.clone(),
        table_port: table_router.clone(),
        ensure_port: table_router.clone(),
    }));
    AgentBranchRpc::new(
        branch_router,
        slab,
        table_router.clone(),
        rpc.clone(),
        None,
        stack,
    )
}

// A branch fork provisions the decision table from the same embedded ID allocator.
// Advance the allocator to a shard that can be fenced independently.
fn place_staging_generation(
    router: &MicroStoreRouter,
    table_router: &MicroStoreTableRouter,
    serving_shards: &[u32],
) -> Result<()> {
    let probe = TableSpec::from(plain_table_schema(TableId(1), "placement_probe"));
    for _ in 0..32 {
        let next = EmbeddedTableIdCatalog.user_table_id(table_router)?;
        let target = router.shard_for_key_healthy(&next.0.to_be_bytes())?;
        if !serving_shards.contains(&target.shard_id) {
            return Ok(());
        }
        let probe_id = table_router.create_table(&probe)?.id;
        table_router.delete_table(probe_id)?;
    }
    panic!("no independent staging shard");
}

fn assert_fenced_generation_reads(commit_swap: bool) -> Result<()> {
    let dir = tempfile::tempdir()?;
    let K4BucketFixture {
        router,
        slab,
        mut workers,
    } = K4BucketFixture::open(dir.path())?;
    let catalog = Catalog::open(
        Arc::clone(&router.primary_shard().owner),
        Arc::clone(&router),
        &toml::from_str("devices = []").unwrap(),
        None,
        Arc::new(NoUploads),
    )?;
    let table_router = Arc::new(
        MicroStoreTableRouter::new(
            Arc::clone(&router),
            TableRuntimeConfig {
                ..TableRuntimeConfig::default()
            },
            Arc::clone(&slab),
            None,
        )
        .with_table_id_authority(Arc::new(EmbeddedTableIdCatalog)),
    );
    let rpc = Arc::new(AgentAutoRagRpc::new(Arc::clone(&table_router)));
    let branch_rpc = bucket_branch_rpc(&router, catalog, slab, &table_router, &rpc);
    let authority = rpc.authority_engine()?;
    let rag = authority.auto_rag();
    let reader = Arc::new(InMemBucketReader::new());
    reader.put(
        "k4docs",
        "doc.txt",
        "e1",
        b"active generation document".to_vec(),
    );
    rag.attach_object_reader(reader);
    rag.seed_offline()?;
    rag.generation_clock_ms.store(1_000, Ordering::Relaxed);

    let mut req = put_req("k4docs", true);
    req.provider_id = Some("p0".into());
    let status = rag.put_bucket_auto_index(&req)?;
    rag.drain_bucket_jobs(16)?;
    let name = TableName::parse(&status.target_table)?;
    let active = table_router.get_table_schema_by_name(&name)?.id;
    let runtime = table_router.engine_for_table(active)?;
    let job = rag.zero_egress_worker().get_bucket_job("k4docs")?.unwrap();

    let mut branches = Vec::new();
    // Point both timestamps at a snapshot with the active table and its vector data.
    // Only the newer timestamp selects a generation from the Auto-RAG job.
    for (branch_name, fork_at, has_binding) in [
        ("ordinary-snapshot", job.activated_at - 1, false),
        ("existing-generation", job.activated_at + 1, true),
    ] {
        runtime.engine().record_branch_timestamp(fork_at)?;
        let branch = fork_branch(&branch_rpc, name.as_str(), branch_name, fork_at)?;
        assert_eq!(
            rag.branch_generation(Some(name.as_str()), None, fork_at, None)?
                .is_some(),
            has_binding,
        );
        let vectors = query_branch_vectors(&branch_rpc, &branch, active, 4)?;
        assert!(!vectors.hits.is_empty());
        branches.push((branch, vectors));
    }

    place_staging_generation(
        &router,
        &table_router,
        &[
            router.primary_shard().shard_id,
            router
                .shard_for_key_healthy(&active.0.to_be_bytes())?
                .shard_id,
        ],
    )?;
    req.provider_id = Some("p1".into());
    rag.put_bucket_auto_index(&req)?;
    let job = rag.zero_egress_worker().get_bucket_job("k4docs")?.unwrap();
    let pending = job.pending_generation.as_ref().unwrap().table_id;
    let catalog_port = rag.catalog_port();
    assert!(matches!(
        catalog_port.read_generation_activation(pending),
        GenerationActivation::NotActivated
    ));
    let staging_shard = router.shard_for_key_healthy(&pending.0.to_be_bytes())?;
    assert_ne!(staging_shard.shard_id, router.primary_shard().shard_id);
    assert_ne!(
        staging_shard.shard_id,
        router
            .shard_for_key_healthy(&active.0.to_be_bytes())?
            .shard_id
    );
    let describe = |ctx| match branch_rpc.handle_table_branch(BranchTableRpcReq::DescribeTable {
        ctx,
        table_name: name.to_string(),
    })? {
        BranchTableRpcResp::TableSchema(schema) => {
            Ok((schema.id, schema.vector_indexes[0].dimension))
        }
        BranchTableRpcResp::Err(error) => Err(error.into_model()),
        response => panic!("unexpected branch response {response:?}"),
    };
    let before_switch = 1_100;
    let switch_at = 1_200;
    let after_switch = 1_500;
    let main_as_of = |timestamp| TableBranchContext {
        branch_name: None,
        as_of_ms: Some(timestamp),
    };
    assert_eq!(describe(main_as_of(after_switch))?, (active, 4));

    let mut post_activation = None;
    if commit_swap {
        // Commit just the first half of the cross-shard swap. The old name is still
        // bound on its shard and the Auto-RAG job still lists the old generation.
        let new_runtime = table_router.engine_for_table(pending)?;
        new_runtime
            .engine()
            .bind_table_name_for_generation(&name, pending, &|| switch_at)?;
        assert_eq!(
            rag.zero_egress_worker().get_bucket_job("k4docs")?,
            Some(job)
        );
        assert!(matches!(
            catalog_port.read_generation_activation(pending),
            GenerationActivation::Activated(at) if at == switch_at
        ));
        assert_eq!(describe(main_as_of(before_switch))?, (active, 4));
        assert_eq!(describe(main_as_of(after_switch))?, (pending, 8));

        new_runtime.engine().record_branch_timestamp(after_switch)?;
        let branch = fork_branch(
            &branch_rpc,
            &pending.get().to_string(),
            "new-generation",
            after_switch,
        )?;
        assert_eq!(describe(branch_ctx(&branch))?, (pending, 8));

        runtime.engine().record_branch_timestamp(after_switch)?;
        let stale = fork_branch(
            &branch_rpc,
            &active.get().to_string(),
            "post-activation-old-shard",
            after_switch,
        )?;
        assert!(matches!(
            runtime.branch_store().get_branch(&stale),
            Err(Error::NotFound)
        ));
        assert!(new_runtime.branch_store().get_branch(&stale).is_ok());
        assert_eq!(describe(branch_ctx(&stale))?, (pending, 8));
        post_activation = Some((branch, stale));
    }

    assert!(staging_shard.fence("generation metadata unavailable"));
    assert!(matches!(
        catalog_port.read_generation_activation(pending),
        GenerationActivation::Unavailable(_)
    ));
    for timestamp in [before_switch, after_switch] {
        assert!(matches!(
            describe(main_as_of(timestamp)),
            Err(Error::ResourceExhausted(_))
        ));
    }
    if let Some((branch, stale)) = post_activation {
        for fork in [&branch, &stale] {
            assert!(matches!(
                describe(branch_ctx(fork)),
                Err(Error::ResourceExhausted(_))
            ));
        }
        assert!(matches!(
            query_branch_vectors(&branch_rpc, &stale, active, 4),
            Err(Error::ResourceExhausted(_))
        ));
    }
    for (branch, vectors) in branches {
        let mut ctx = branch_ctx(&branch);
        ctx.as_of_ms = Some(after_switch);
        assert_eq!(describe(ctx)?, (active, 4));
        assert_eq!(
            query_branch_vectors(&branch_rpc, &branch, active, 4)?,
            vectors
        );
    }
    let _ = workers.shutdown();
    Ok(())
}

#[test]
fn law4_multi_shard_k4_rpc_generation_swap_and_free_form_rejection() -> Result<()> {
    assert_cross_shard_generation_history(false)
}

fn assert_cross_shard_generation_history(fence_later_staging: bool) -> Result<()> {
    let dir = tempfile::tempdir()?;
    let K4BucketFixture {
        router,
        slab,
        mut workers,
    } = K4BucketFixture::open(dir.path())?;

    {
        let enrolled = Arc::new(
            MicroStoreTableRouter::new(
                Arc::clone(&router),
                TableRuntimeConfig {
                    enrolled: true,
                    ..TableRuntimeConfig::default()
                },
                Arc::clone(&slab),
                None,
            )
            .with_table_id_authority(Arc::new(UnreachableTableIdAuthority)),
        );
        let rpc = AgentAutoRagRpc::new(Arc::clone(&enrolled));
        assert!(matches!(
            rpc.handle(AutoRagRpcReq::PutBucketAutoIndex(put_req("enrolled", true))),
            Err(Error::OutcomeUnknown(_))
        ));
        let rt = enrolled.metadata_authority_engine()?;
        assert!(rt.auto_rag().list_policies()?.is_empty());
        assert!(
            rt.auto_rag()
                .zero_egress_worker()
                .list_bucket_jobs()?
                .is_empty()
        );
        assert_eq!(rt.auto_rag().step_bucket_jobs(16)?, 0);
        assert!(rt.engine().list_tables()?.is_empty());
        assert!(matches!(
            rpc.handle(AutoRagRpcReq::GetBucketAutoIndex { bucket: "enrolled".into() })?,
            AutoRagRpcResp::BucketAutoIndexStatus(status) if !status.enabled
        ));
        assert!(matches!(
            rpc.handle(AutoRagRpcReq::DeleteBucketAutoIndex {
                bucket: "enrolled".into(),
            }),
            Err(Error::NotFound)
        ));
    }

    let catalog = Catalog::open(
        Arc::clone(&router.primary_shard().owner),
        Arc::clone(&router),
        &toml::from_str("devices = []").unwrap(),
        None,
        Arc::new(NoUploads),
    )?;
    let table_router = Arc::new(
        MicroStoreTableRouter::new(
            Arc::clone(&router),
            TableRuntimeConfig {
                ..TableRuntimeConfig::default()
            },
            Arc::clone(&slab),
            None,
        )
        .with_table_id_authority(Arc::new(EmbeddedTableIdCatalog)),
    );
    let reader = Arc::new(InMemBucketReader::new());
    for i in 0..12 {
        reader.put(
            "k4docs",
            &format!("f-{i:02}.txt"),
            &format!("et-{i}"),
            format!("multi shard doc {i}").into_bytes(),
        );
    }

    let rpc = Arc::new(AgentAutoRagRpc::new(Arc::clone(&table_router)));

    // Free-form create RPC MUST reject `bucket.` policy ID prefix.
    let bad_policy = AutoRagPolicy {
        source_owner: None,
        binding: None,
        policy_id: "bucket.sneaky".into(),
        source_bucket: "k4docs".into(),
        prefix_filter: String::new(),
        include_prefixes: Vec::new(),
        include_suffixes: Vec::new(),
        target_table: "sneaky_tbl".into(),
        provider_id: None,
        vector_index_name: None,
        sparse_index_name: Some("bm25_idx".into()),
        chunk_tokens: 128,
        chunk_overlap: 16,
        sparse_bm25: true,
        provider_dims: None,
        max_object_bytes: 1024 * 1024,
        enabled: true,
        created_at_ms: 1,
        updated_at_ms: 1,
    };
    assert!(matches!(
        rpc.handle(AutoRagRpcReq::UpsertPolicy(bad_policy)),
        Err(Error::InvalidArgument(_))
    ));

    // Enable via RPC on K=4 router, backfill, switch provider across shards, swap, and drain-drop!
    let auth_rt = rpc.authority_engine()?;
    let calls = Arc::new(AtomicUsize::new(0));
    auth_rt.auto_rag().attach_object_reader(reader);
    auth_rt.auto_rag().seed_offline()?;
    auth_rt.auto_rag().calls.store(Some(calls));
    let rag = auth_rt.auto_rag();
    rag.set_generation_drain_ms(u64::MAX);
    rag.generation_clock_ms.store(1_000, Ordering::Relaxed);
    let branch_rpc = Arc::new(bucket_branch_rpc(
        &router,
        catalog,
        slab,
        &table_router,
        &rpc,
    ));
    let branch_reader: Arc<dyn AutoRagBranchReader> = branch_rpc.clone();
    rag.attach_branch_reader(Arc::downgrade(&branch_reader));
    auth_rt.auto_rag().set_reconcile_interval_ms(0);

    let mut r0 = put_req("k4docs", true);
    r0.provider_id = Some("p0".into());
    let st = match rpc.handle(AutoRagRpcReq::PutBucketAutoIndex(r0))? {
        AutoRagRpcResp::BucketAutoIndexStatus(s) => *s,
        other => panic!("unexpected {other:?}"),
    };
    let tname = TableName::parse(&st.target_table)?;
    auth_rt.auto_rag().drain_bucket_jobs(16)?;
    let g0_id = table_router.get_table_schema_by_name(&tname)?.id;
    let providers = table_router.get_table_schema_by_name(&TableName::parse(
        &contracts::table::platform_specs::rag_providers_spec().name,
    )?)?;
    assert_eq!(table_router.list_tables()?.len(), 2);

    let fork_at = 1_100;
    table_router
        .engine_for_table(g0_id)?
        .engine()
        .record_branch_timestamp(fork_at)?;
    let held = fork_branch(&branch_rpc, tname.as_str(), "held", fork_at)?;
    let original = query_branch_vectors(&branch_rpc, &held, g0_id, 4)?;
    assert!(!original.hits.is_empty());

    rag.generation_clock_ms.store(1_200, Ordering::Relaxed);
    let mut r1 = put_req("k4docs", true);
    r1.provider_id = Some("p1".into());
    rpc.handle(AutoRagRpcReq::PutBucketAutoIndex(r1))?;
    // The fork provisions the decision table. Only the active generation and
    // that platform table may be listed, on either side of the swap.
    let decision = table_router.get_table_schema_by_name(&TableName::parse(
        &contracts::table::platform_specs::tx_decisions_spec().name,
    )?)?;
    let check_visible = |active| -> Result<()> {
        let mut expected = [active, decision.id, providers.id];
        expected.sort_unstable();
        assert_eq!(
            table_router
                .list_tables()?
                .into_iter()
                .map(|schema| schema.id)
                .collect::<Vec<_>>(),
            expected
        );
        Ok(())
    };
    check_visible(g0_id)?;
    auth_rt.auto_rag().drain_bucket_jobs(16)?;
    let g1_id = table_router.get_table_schema_by_name(&tname)?.id;
    assert_ne!(g0_id, g1_id);
    check_visible(g1_id)?;

    let old_shard = router.shard_for_key_healthy(&g0_id.0.to_be_bytes())?;
    let new_shard = router.shard_for_key_healthy(&g1_id.0.to_be_bytes())?;
    assert_ne!(old_shard.shard_id, new_shard.shard_id);
    let worker = rag.zero_egress_worker();
    let mut job = worker.get_bucket_job("k4docs")?.unwrap();
    assert!(job.activated_at > fork_at);

    assert_eq!(rag.drain_retired_generations(&mut job, u64::MAX)?, 0);
    assert_eq!(
        worker
            .get_bucket_job("k4docs")?
            .unwrap()
            .retiring_generations[0]
            .state,
        GenerationRetirement::Pending
    );
    assert!(table_router.get_table_schema(g0_id).is_ok());
    assert_eq!(
        query_branch_vectors(&branch_rpc, &held, g0_id, 4)?,
        original
    );

    // A fork created while the generation is back in Pending can still use it.
    let old_scope = g0_id.get().to_string();
    let deferred = fork_branch(&branch_rpc, &old_scope, "deferred", fork_at)?;
    assert_eq!(
        query_branch_vectors(&branch_rpc, &deferred, g0_id, 4)?,
        original
    );
    for branch_id in [held, deferred] {
        branch_rpc.handle_branch(BranchRpcReq::DeleteBranch(DeleteBranchReq { branch_id }))?;
    }

    // After the cross-shard swap, the historical fork still pins the old owner.
    let current_engine = table_router.engine_for_table(g1_id)?;
    let post_swap_hist = fork_branch(&branch_rpc, tname.as_str(), "post-swap-hist", fork_at)?;
    assert!(
        table_router
            .engine_for_table(g0_id)?
            .branch_store()
            .get_branch(&post_swap_hist)
            .is_ok()
    );
    assert!(matches!(
        current_engine.branch_store().get_branch(&post_swap_hist),
        Err(Error::NotFound)
    ));
    if fence_later_staging {
        // Advance the real allocator until g2 can be fenced independently of
        // the metadata authority, the historical generation, and the fork.
        let serving_shards = [
            router.primary_shard().shard_id,
            old_shard.shard_id,
            new_shard.shard_id,
        ];
        place_staging_generation(&router, &table_router, &serving_shards)?;
        let mut r2 = put_req("k4docs", true);
        r2.provider_id = Some("p0".into());
        rpc.handle(AutoRagRpcReq::PutBucketAutoIndex(r2))?;
        let staged = worker
            .get_bucket_job("k4docs")?
            .unwrap()
            .pending_generation
            .unwrap();
        assert_eq!(staged.generation, 2);
        let staging_shard = router.shard_for_key_healthy(&staged.table_id.0.to_be_bytes())?;
        assert!(!serving_shards.contains(&staging_shard.shard_id));
        assert!(staging_shard.fence("later generation metadata unavailable"));
        assert!(matches!(
            rag.catalog_port()
                .read_generation_activation(staged.table_id),
            GenerationActivation::Unavailable(_)
        ));
    }
    let described_hist = branch_rpc.handle_table_branch(BranchTableRpcReq::DescribeTable {
        ctx: branch_ctx(&post_swap_hist),
        table_name: tname.to_string(),
    })?;
    assert!(matches!(
        described_hist,
        BranchTableRpcResp::TableSchema(schema)
            if schema.id == g0_id && schema.vector_indexes[0].dimension == 4
    ));
    assert_eq!(
        query_branch_vectors(&branch_rpc, &post_swap_hist, g0_id, 4)?,
        original
    );
    assert_eq!(
        query_branch_vectors(&branch_rpc, &post_swap_hist, g1_id, 4)?,
        original
    );
    if fence_later_staging {
        let _ = workers.shutdown();
        return Ok(());
    }
    assert_eq!(rag.drain_retired_generations(&mut job, u64::MAX)?, 0);
    assert_eq!(
        worker
            .get_bucket_job("k4docs")?
            .unwrap()
            .retiring_generations[0]
            .state,
        GenerationRetirement::Pending
    );
    assert!(table_router.get_table_schema(g0_id).is_ok());
    assert_eq!(
        query_branch_vectors(&branch_rpc, &post_swap_hist, g0_id, 4)?,
        original
    );
    branch_rpc.handle_branch(BranchRpcReq::DeleteBranch(DeleteBranchReq {
        branch_id: post_swap_hist,
    }))?;

    let unavailable: Arc<dyn AutoRagBranchReader> = Arc::new(UnavailableBranches);
    rag.attach_branch_reader(Arc::downgrade(&unavailable));
    assert_eq!(rag.drain_retired_generations(&mut job, u64::MAX)?, 0);
    assert_eq!(
        worker
            .get_bucket_job("k4docs")?
            .unwrap()
            .retiring_generations[0]
            .state,
        GenerationRetirement::Pending
    );
    assert!(table_router.get_table_schema(g0_id).is_ok());

    let mut retiring = job.clone();
    retiring.retiring_generations[0].state = GenerationRetirement::Retiring;
    worker.compare_and_put_bucket_job(&job, &retiring)?;
    job = retiring;
    assert_retired(fork_branch(&branch_rpc, &old_scope, "during-retirement", fork_at).unwrap_err());

    rag.attach_branch_reader(Arc::downgrade(&branch_reader));
    assert_eq!(rag.drain_retired_generations(&mut job, u64::MAX)?, 1);
    assert_eq!(
        worker
            .get_bucket_job("k4docs")?
            .unwrap()
            .retiring_generations[0]
            .state,
        GenerationRetirement::Dropped
    );
    assert!(matches!(
        table_router.get_table_schema(g0_id),
        Err(Error::NotFound)
    ));

    let err = fork_branch(&branch_rpc, tname.as_str(), "historical", fork_at).unwrap_err();
    assert_retired(err);
    current_engine
        .engine()
        .record_branch_timestamp(job.activated_at)?;
    let current = fork_branch(&branch_rpc, tname.as_str(), "current", job.activated_at)?;
    let described = branch_rpc.handle_table_branch(BranchTableRpcReq::DescribeTable {
        ctx: branch_ctx(&current),
        table_name: tname.to_string(),
    })?;
    assert!(matches!(described, BranchTableRpcResp::TableSchema(schema) if schema.id == g1_id));
    assert!(
        !query_branch_vectors(&branch_rpc, &current, g1_id, 8)?
            .hits
            .is_empty()
    );
    assert_eq!(
        query_doc_chunks(table_router.as_ref(), g1_id, "k4docs", "f-00.txt")?,
        1
    );
    assert_eq!(
        count_store_prefix(&old_shard.owner.raw_store(), &keys::table_prefix(g0_id)?)?,
        0
    );
    assert_eq!(
        count_store_prefix(
            &router.primary_shard().owner.raw_store(),
            b"\x82rag_doc/bucket.k4docs/g0/"
        )?,
        0
    );
    let _ = workers.shutdown();
    Ok(())
}

struct NoUploads;

impl UploadActivity for NoUploads {
    fn has_pending(&self, _: DatasetId) -> Result<bool> {
        Ok(false)
    }
}

struct UnavailableBranches;

impl AutoRagBranchReader for UnavailableBranches {
    fn pinned_table(&self, _: &BranchId, _: &str) -> Result<TableId> {
        unreachable!("no branches returned")
    }

    fn list_branches(&self) -> Result<Vec<BranchRef>> {
        Err(Error::backend_message("injected branch list failure"))
    }
}

fn fork_branch(rpc: &AgentBranchRpc, scope: &str, name: &str, as_of: u64) -> Result<BranchId> {
    let branch_id = BranchId::parse(name)?;
    let response = rpc.handle_branch(BranchRpcReq::CreateBranch(CreateBranchReq {
        branch_id: branch_id.clone(),
        parent_branch: None,
        scope: BranchScope::Table(scope.to_string()),
        as_of: Some(AsOfPoint::TimestampMs(as_of)),
        owner: None,
    }))?;
    assert!(matches!(response, BranchRpcResp::CreatedBranch(_)));
    Ok(branch_id)
}

fn branch_ctx(branch: &BranchId) -> TableBranchContext {
    TableBranchContext {
        branch_name: Some(branch.to_string()),
        as_of_ms: None,
    }
}

fn vector_req(table_id: TableId, dimensions: usize) -> VectorQueryReq {
    let mut vector = vec![0.0; dimensions];
    vector[0] = 1.0;
    VectorQueryReq {
        table_id,
        index_name: contracts::auto_rag::DEFAULT_VECTOR_IDX.into(),
        partition_key: None,
        vector,
        top_k: 5,
        nprobe: None,
        oversample: None,
        filter: None,
        consistent_read: true,
        include_vector: false,
        include_item: true,
    }
}

fn query_branch_vectors(
    rpc: &AgentBranchRpc,
    branch: &BranchId,
    table_id: TableId,
    dimensions: usize,
) -> Result<contracts::table::VectorQueryResp> {
    match rpc.handle_table_branch(BranchTableRpcReq::VectorQuery {
        req: vector_req(table_id, dimensions),
        ctx: branch_ctx(branch),
    })? {
        BranchTableRpcResp::VectorQuery(response) => Ok(response),
        BranchTableRpcResp::Err(error) => Err(error.into_model()),
        response => panic!("unexpected branch response {response:?}"),
    }
}

fn assert_retired(error: Error) {
    assert!(
        matches!(error, Error::InvalidArgument(message) if message.starts_with("AutoIndexGenerationRetired:"))
    );
}

#[test]
fn bucket_auto_index_lifecycle_preserves_incarnation_advances_revision_and_rejects_unbound_corruption()
-> Result<()> {
    use contracts::auto_rag::{
        AUTO_RAG_POLICY_PREFIX, PolicyOwner,
        codec::{AUTO_RAG_POLICY_MAGIC, encode_policy},
    };
    use model::binary::{seal_blake3_frame, verify_blake3_frame};

    let dir = tempfile::tempdir()?;
    let fx = SingleNodeFixture::create(&dir.path().join("bucket-binding-lifecycle.img"), 32 << 20)?;
    let store = fx.owner.raw_store();
    let rt = fx.tr.auto_rag();

    // Absent bucket returns revision 0 and no incarnation.
    let absent = rt.get_bucket_auto_index("docs")?;
    assert_eq!(
        (absent.revision, absent.incarnation, absent.enabled),
        (0, None, false)
    );

    // Create initializes Operator binding at revision 1.
    let created = rt.put_bucket_auto_index(&put_req("docs", true))?;
    let inc = created.incarnation.expect("created incarnation");
    assert_eq!((created.revision, created.enabled), (1, true));
    let persisted = rt.get_policy("bucket.docs")?.expect("persisted policy");
    let binding = persisted.binding.as_ref().expect("persisted binding");
    assert_eq!(binding.owner, PolicyOwner::Operator);
    assert_eq!((binding.incarnation, binding.revision), (inc, 1));

    // Update preserves incarnation and advances revision to 2.
    let mut update_req = put_req("docs", true);
    update_req.include_prefixes = Some(vec!["guides/".into()]);
    let updated = rt.put_bucket_auto_index(&update_req)?;
    assert_eq!(
        (updated.revision, updated.incarnation, updated.enabled),
        (2, Some(inc), true)
    );

    // Disable preserves incarnation and advances revision to 3.
    let disabled = rt.put_bucket_auto_index(&put_req("docs", false))?;
    assert_eq!(
        (disabled.revision, disabled.incarnation, disabled.enabled),
        (3, Some(inc), false)
    );
    let status = rt.get_bucket_auto_index("docs")?;
    assert_eq!(
        (status.revision, status.incarnation, status.enabled),
        (3, Some(inc), false)
    );

    // Re-enable advances revision to 4 with the same incarnation.
    let reenabled = rt.put_bucket_auto_index(&put_req("docs", true))?;
    assert_eq!(
        (reenabled.revision, reenabled.incarnation, reenabled.enabled),
        (4, Some(inc), true)
    );

    // Delete disables (advancing revision) then deletes cleanly.
    rt.delete_bucket_auto_index("docs")?;
    let after_delete = rt.get_bucket_auto_index("docs")?;
    assert_eq!(
        (
            after_delete.revision,
            after_delete.incarnation,
            after_delete.enabled
        ),
        (0, None, false)
    );

    // Direct helper rejects updating an unbound previous policy without fabricating a binding.
    let mut unbound_prev = persisted.clone();
    unbound_prev.binding = None;
    assert!(matches!(
        super::bucket_policy::build_toggle_policy(
            "bucket.docs",
            &persisted.target_table,
            &put_req("docs", true),
            Some(&unbound_prev),
            2,
        ),
        Err(Error::Unauthorized)
    ));

    // Existing unbound persisted policy bytes must fail status, update, disable, and delete
    // before any mutation and must never fabricate a status or revision 1.
    let encoded = encode_policy(&persisted)?;
    let body = verify_blake3_frame(&encoded, AUTO_RAG_POLICY_MAGIC, 2)?;
    let inc_str = inc.to_string();
    // Bound Operator trailer: has_binding(1) + reserved(1) + owner_opt(1) + u16 len(2) + inc(26) + rev(8).
    let trailer_len = 1 + 1 + 1 + 2 + inc_str.len() + 8;
    let mut unbound_body = body[..body.len() - trailer_len].to_vec();
    unbound_body.push(0);
    let raw_unbound = seal_blake3_frame(AUTO_RAG_POLICY_MAGIC, &unbound_body);
    let pkey = [AUTO_RAG_POLICY_PREFIX, b"bucket.docs"].concat();
    store.commit_kv_ops(
        &[volume::KvOp::Put(&pkey, &raw_unbound)],
        volume::DEFAULT_KV_COMMIT_TIMEOUT,
    )?;
    let gen_before = store.generation()?;

    for err in [
        rt.get_bucket_auto_index("docs").unwrap_err(),
        rt.put_bucket_auto_index(&put_req("docs", true))
            .unwrap_err(),
        rt.put_bucket_auto_index(&put_req("docs", false))
            .unwrap_err(),
        rt.delete_bucket_auto_index("docs").unwrap_err(),
    ] {
        assert!(matches!(err, Error::Corruption(_)), "{err:?}");
    }
    assert_eq!(store.generation()?, gen_before);
    assert_eq!(
        store.snapshot()?.get(&pkey)?.as_deref(),
        Some(raw_unbound.as_slice())
    );
    Ok(())
}
