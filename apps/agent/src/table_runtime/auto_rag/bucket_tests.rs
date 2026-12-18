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
        EmbeddedTableIdCatalog, KeyAttribute, KeyCondition, KeySchema, PartitionId, PutItemReq,
        QueryReq, TableBranchContext, TableId, TableIdAuthorityPort, TableName, TablePort,
        TableSchema, TableSpec, UnreachableTableIdAuthority, VectorQueryReq, VectorSearchPort,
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

    fn remove(&self, bucket: &str, key: &str) {
        self.objects
            .write()
            .remove(&(bucket.to_owned(), key.to_owned()));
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

#[test]
fn maximum_size_backfill_page_fits_body_budget() {
    use super::backfill::{DEFAULT_BACKFILL_PAGE_LIMIT, backfill_batch_limits};
    use contracts::auto_rag::MAX_AUTO_RAG_OBJECT_BYTES;

    for max_bytes in [16 << 20, 96 << 20, MAX_AUTO_RAG_OBJECT_BYTES] {
        let (workers, batch_size) = backfill_batch_limits(max_bytes, 4);
        let bodies_per_wave = (workers * batch_size).min(DEFAULT_BACKFILL_PAGE_LIMIT);
        assert!((bodies_per_wave as u64) * max_bytes <= MAX_AUTO_RAG_OBJECT_BYTES);
    }
    assert_eq!(backfill_batch_limits(MAX_AUTO_RAG_OBJECT_BYTES, 4), (1, 1));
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
fn provider_switch_skips_large_objects_at_listing_and_read_time() -> Result<()> {
    struct StaleListing(InMemBucketReader);

    impl AutoRagObjectReader for StaleListing {
        fn read_object(
            &self,
            bucket: &str,
            key: &str,
            dataset_hint: Option<DatasetId>,
            max_bytes: u64,
        ) -> Result<Option<Vec<u8>>> {
            assert_ne!(key, "listed-large.txt", "listing should rule out the read");
            self.0.read_object(bucket, key, dataset_hint, max_bytes)
        }

        fn list_objects(
            &self,
            bucket: &str,
            prefix: &str,
            after: Option<&str>,
            limit: usize,
        ) -> Result<(Vec<AutoRagListedObject>, Option<String>)> {
            let (mut page, next) = self.0.list_objects(bucket, prefix, after, limit)?;
            for object in &mut page {
                if object.key == "grew-after-listing.txt" {
                    object.size = 8;
                }
            }
            Ok((page, next))
        }
    }

    let dir = tempfile::tempdir()?;
    let fx = SingleNodeFixture::create(&dir.path().join("over-limit.img"), 64 << 20)?;
    let engine = fx.tr.engine().clone();
    let rt = AutoRagRuntime::new(engine.clone(), DEFAULT_AUTO_RAG_QUEUE_CAPACITY).offline();
    rt.seed_offline()?;
    rt.set_reconcile_interval_ms(0);
    let reader = Arc::new(StaleListing(InMemBucketReader::new()));
    reader
        .0
        .put("docs", "small.txt", "small", b"eligible document".to_vec());
    rt.attach_object_reader(reader.clone());

    let mut req = put_req("docs", true);
    req.provider_id = Some("prov-a".into());
    req.max_object_bytes = Some(64);
    let initial = rt.put_bucket_auto_index(&req)?;
    rt.drain_bucket_jobs(2)?;
    let name = TableName::parse(&initial.target_table)?;
    let old_id = engine.get_table_schema_by_name(&name)?.id;

    reader
        .0
        .put("docs", "listed-large.txt", "large", vec![b'x'; 65]);
    reader
        .0
        .put("docs", "grew-after-listing.txt", "grown", vec![b'x'; 65]);
    req.provider_id = Some("prov-b".into());
    rt.put_bucket_auto_index(&req)?;
    rt.drain_bucket_jobs(2)?;

    let status = rt.get_bucket_auto_index("docs")?;
    let new_id = engine.get_table_schema_by_name(&name)?.id;
    assert_ne!(old_id, new_id);
    assert_eq!(status.state, BucketAutoIndexPhase::Ready);
    assert_eq!(status.generation, 1);
    assert_eq!(status.failed, 0);
    let job = rt
        .zero_egress_worker()
        .get_bucket_job("docs")?
        .ok_or(Error::NotFound)?;
    assert_eq!(job.backfill_indexed, 1);
    assert_eq!(query_doc_chunks(&engine, new_id, "docs", "small.txt")?, 1);
    assert_eq!(
        query_doc_chunks(&engine, new_id, "docs", "listed-large.txt")?,
        0
    );
    assert_eq!(
        query_doc_chunks(&engine, new_id, "docs", "grew-after-listing.txt")?,
        0
    );
    Ok(())
}

#[test]
fn ac3_suppressed_event_deletes_and_reconcile() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("ac3.img");
    let fx = SingleNodeFixture::create(&img, 64 << 20)?;
    let engine = fx.tr.engine().clone();
    let reader = Arc::new(InMemBucketReader::new());
    for i in 0..200 {
        reader.put(
            "docs",
            &format!("k-{i:03}.txt"),
            &format!("v1-{i}"),
            format!("reconcile content {i}").into_bytes(),
        );
    }

    let rt = AutoRagRuntime::new(engine.clone(), DEFAULT_AUTO_RAG_QUEUE_CAPACITY).offline();
    rt.attach_object_reader(reader.clone());
    rt.set_reconcile_interval_ms(0);

    let st = rt.put_bucket_auto_index(&put_req("docs", true))?;
    let tname = TableName::parse(&st.target_table)?;
    rt.drain_bucket_jobs(64)?;
    let tid = engine.get_table_schema_by_name(&tname)?.id;

    // Suppress events: delete exactly 100 objects, add 5 new objects, and mutate 3 ETags directly.
    for i in 0..100 {
        reader.remove("docs", &format!("k-{i:03}.txt"));
    }
    for i in 200..205 {
        reader.put(
            "docs",
            &format!("k-{i:03}.txt"),
            &format!("v1-{i}"),
            format!("new object {i}").into_bytes(),
        );
    }
    for i in 100..103 {
        reader.put(
            "docs",
            &format!("k-{i:03}.txt"),
            &format!("v2-{i}"),
            format!("updated object {i}").into_bytes(),
        );
    }

    rt.put_bucket_auto_index(&put_req("docs", false))?;
    assert!(matches!(
        rt.reconcile_bucket_auto_index("docs"),
        Err(Error::Conflict(_))
    ));
    assert_eq!(query_doc_chunks(&engine, tid, "docs", "k-000.txt")?, 1);
    rt.put_bucket_auto_index(&put_req("docs", true))?;
    let report = rt.reconcile_bucket_auto_index("docs")?;
    assert_eq!(report.deleted_orphans, 100);
    assert_eq!(report.enqueued_missing_or_stale, 8);

    // Exactly those 100 deleted objects have 0 chunks; the remaining 100 + 5 new objects have 1 chunk each.
    for i in 0..100 {
        assert_eq!(
            query_doc_chunks(&engine, tid, "docs", &format!("k-{i:03}.txt"))?,
            0
        );
    }
    for i in 100..205 {
        assert_eq!(
            query_doc_chunks(&engine, tid, "docs", &format!("k-{i:03}.txt"))?,
            1
        );
    }
    // A manifest alone cannot authorize an orphan deletion or recreate ordered metadata.
    let doc = b"\x82rag_doc/bucket.docs/g0/k-100.txt";
    let store = fx.owner.raw_store();
    assert_eq!(count_store_prefix(&store, doc)?, 1);
    store.commit_kv_ops(&[volume::KvOp::Delete(doc)], Duration::from_secs(1))?;
    reader.remove("docs", "k-100.txt");
    let report = rt.reconcile_bucket_auto_index("docs")?;
    assert_eq!(report.deleted_orphans, 0);
    assert_eq!(count_store_prefix(&store, doc)?, 0);
    assert_eq!(query_doc_chunks(&engine, tid, "docs", "k-100.txt")?, 1);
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

#[test]
fn missing_job_never_authorizes_adoption_or_cleanup() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let fx = SingleNodeFixture::create(&dir.path().join("adoption.img"), 64 << 20)?;
    let engine = fx.tr.engine().clone();
    let rt = AutoRagRuntime::new(engine.clone(), DEFAULT_AUTO_RAG_QUEUE_CAPACITY);
    rt.attach_object_reader(Arc::new(InMemBucketReader::new()));
    rt.set_reconcile_interval_ms(0);

    for (bucket, tid, via_put) in [
        ("adopt-on-put", TableId(601), true),
        ("adopt-on-reconcile", TableId(602), false),
    ] {
        let mut policy = CreateAutoRagPolicyReq {
            policy_id: "historical".into(),
            source_bucket: bucket.into(),
            prefix_filter: String::new(),
            target_table: format!("rag.{bucket}"),
            vector_index_name: None,
            sparse_index_name: None,
            chunk_tokens: 128,
            chunk_overlap: 16,
            sparse_bm25: true,
            provider_id: None,
            max_object_bytes: 1024,
            enabled: true,
        }
        .into_policy(1)?;

        policy.policy_id = contracts::auto_rag::bucket_auto_index_policy_id(bucket)?;
        engine.create_table(&default_rag_table_schema(tid, &policy, "root")?)?;
        rt.upsert_policy(&policy, UpsertPrecondition::Any)?;

        assert!(rt.enqueue_cloud_event(
            put_event(bucket, "deleted.txt"),
            Some(b"orphaned legacy text".to_vec())
        )?);
        rt.step_once(16)?;
        assert_eq!(query_doc_chunks(&engine, tid, bucket, "deleted.txt")?, 1);
        assert!(rt.zero_egress_worker().get_bucket_job(bucket)?.is_none());
        let legacy_doc_key = [
            b"\x82rag_doc/".as_slice(),
            policy.policy_id.as_bytes(),
            b"/g0/deleted.txt",
        ]
        .concat();
        fx.owner.raw_store().commit_kv_ops(
            &[volume::KvOp::Delete(&legacy_doc_key)],
            Duration::from_secs(1),
        )?;
        assert!(
            rt.zero_egress_worker()
                .list_indexed_docs_page(&policy.policy_id, 0, None, 1)?
                .is_empty()
        );

        let prior = rt.get_policy(&policy.policy_id)?.unwrap().binding.unwrap();
        assert!(rt.get_bucket_auto_index(bucket).is_err());
        if via_put {
            assert!(rt.put_bucket_auto_index(&put_req(bucket, true)).is_err());
        }
        assert!(rt.reconcile_bucket_auto_index(bucket).is_err());
        assert!(rt.put_bucket_auto_index(&put_req(bucket, false)).is_err());
        assert!(rt.delete_bucket_auto_index(bucket).is_err());
        assert_eq!(
            rt.get_policy(&policy.policy_id)?.unwrap().binding,
            Some(prior)
        );
        assert!(rt.zero_egress_worker().get_bucket_job(bucket)?.is_none());
        assert!(
            rt.zero_egress_worker()
                .list_indexed_docs_page(&policy.policy_id, 0, None, 1)?
                .is_empty()
        );
        assert_eq!(query_doc_chunks(&engine, tid, bucket, "deleted.txt")?, 1);
        let manifest_prefix = [
            b"\x82rag_idx/".as_slice(),
            policy.policy_id.as_bytes(),
            b"/",
        ]
        .concat();
        assert_eq!(
            count_store_prefix(&fx.owner.raw_store(), &manifest_prefix)?,
            1
        );
    }
    Ok(())
}

fn legacy_dense_policy(bucket: &str, id: &str) -> Result<AutoRagPolicy> {
    let mut policy = CreateAutoRagPolicyReq {
        policy_id: "historical".into(),
        source_bucket: bucket.into(),
        prefix_filter: String::new(),
        target_table: format!("rag.{bucket}"),
        vector_index_name: None,
        sparse_index_name: None,
        chunk_tokens: 128,
        chunk_overlap: 16,
        sparse_bm25: true,
        provider_id: Some(id.into()),
        max_object_bytes: 1024,
        enabled: true,
    }
    .into_policy(1)?;
    policy.provider_dims = Some(4);
    policy.policy_id = contracts::auto_rag::bucket_auto_index_policy_id(bucket)?;
    Ok(policy)
}

#[test]
fn borrowed_legacy_table_keeps_mixed_rows_and_resumes_partial_backfill() -> Result<()> {
    use contracts::table::{GetItemReq, KeyScalar, ReturnValues, TableKey};

    let dir = tempfile::tempdir()?;
    let fx = SingleNodeFixture::create(&dir.path().join("borrowed.img"), 64 << 20)?;
    let engine = fx.tr.engine();
    let rag = AutoRagRuntime::new(engine.clone(), DEFAULT_AUTO_RAG_QUEUE_CAPACITY).offline();
    let reader = Arc::new(InMemBucketReader::new());
    rag.attach_object_reader(reader.clone());
    let calls = Arc::new(AtomicUsize::new(0));
    rag.calls.store(Some(Arc::clone(&calls)));
    rag.set_reconcile_interval_ms(0);

    let policy = legacy_dense_policy("borrowed", "prov-a")?;
    let tid = TableId(601);
    engine.create_table(&default_rag_table_schema(tid, &policy, "root")?)?;
    rag.upsert_policy(&policy, UpsertPrecondition::Any)?;
    for key in ["existing.txt", "missing.txt"] {
        reader.put("borrowed", key, "legacy", b"searchable document".to_vec());
    }
    assert!(rag.enqueue_cloud_event(
        put_event("borrowed", "existing.txt"),
        Some(b"searchable document".to_vec())
    )?);
    rag.step_once(4)?;
    assert_eq!(calls.load(Ordering::Acquire), 1);

    let unrelated = BTreeMap::from([
        ("pk".into(), AttributeValue::S("unrelated".into())),
        ("sk".into(), AttributeValue::S("user-row".into())),
        ("body".into(), AttributeValue::S("user-managed".into())),
    ]);
    engine.put_item(&PutItemReq {
        table_id: tid,
        item: unrelated.clone(),
        condition: None,
        return_values: ReturnValues::None,
    })?;

    let policy = rag.get_policy(&policy.policy_id)?.unwrap();
    let mut job = AutoRagRuntime::fresh_job(&policy, tid, 1, 1);
    job.owned = false;
    rag.zero_egress_worker().put_bucket_job(&job)?;
    let status = rag.put_bucket_auto_index(&put_req("borrowed", true))?;
    assert_eq!(status.state, BucketAutoIndexPhase::Backfilling);
    assert_eq!(status.provider_id.as_deref(), Some("prov-a"));
    assert!(
        !rag.zero_egress_worker()
            .get_bucket_job("borrowed")?
            .unwrap()
            .owned
    );
    rag.step_bucket_jobs(1)?;
    let progress = rag.get_bucket_auto_index("borrowed")?;
    assert_eq!(progress.state, BucketAutoIndexPhase::Backfilling);
    assert_eq!(progress.indexed, 1);
    rag.drain_bucket_jobs(1)?;
    assert_eq!(calls.load(Ordering::Acquire), 2);
    assert_eq!(
        rag.get_bucket_auto_index("borrowed")?.state,
        BucketAutoIndexPhase::Ready
    );
    let results = engine.vector_query(&VectorQueryReq {
        table_id: tid,
        index_name: contracts::auto_rag::DEFAULT_VECTOR_IDX.into(),
        partition_key: None,
        vector: vec![1.0; 4],
        top_k: 5,
        nprobe: None,
        oversample: None,
        filter: None,
        consistent_read: true,
        include_vector: false,
        include_item: true,
    })?;
    assert_eq!(results.hits.len(), 2);

    let mut switch = put_req("borrowed", true);
    switch.provider_id = Some("prov-b".into());
    for error in [
        rag.put_bucket_auto_index(&switch).unwrap_err(),
        rag.delete_bucket_auto_index("borrowed").unwrap_err(),
    ] {
        assert!(matches!(error, Error::Conflict(message)
            if message.starts_with("AutoIndexTableConflict:") && message.contains(&policy.target_table)));
    }
    assert_eq!(
        rag.reconcile_bucket_auto_index("borrowed")?.deleted_orphans,
        0
    );
    assert!(
        !rag.put_bucket_auto_index(&put_req("borrowed", false))?
            .enabled
    );
    assert!(
        rag.zero_egress_worker()
            .get_bucket_job("borrowed")?
            .is_none()
    );
    assert!(rag.reconcile_bucket_auto_index("borrowed").is_err());
    assert_eq!(
        query_doc_chunks(engine, tid, "borrowed", "existing.txt")?,
        1
    );
    assert_eq!(query_doc_chunks(engine, tid, "borrowed", "missing.txt")?, 1);
    assert_eq!(
        engine
            .get_item(&GetItemReq {
                table_id: tid,
                key: TableKey {
                    pk: KeyScalar::String("unrelated".into()),
                    sk: Some(KeyScalar::String("user-row".into()))
                },
                consistent_read: true,
                projection_expr: None,
                expr_attr_names: Default::default(),
            })?
            .item,
        Some(unrelated)
    );

    switch.target_table = Some("rag.borrowed.fresh".into());
    let fresh = rag.put_bucket_auto_index(&switch)?;
    assert_eq!(fresh.state, BucketAutoIndexPhase::Backfilling);
    rag.drain_bucket_jobs(1)?;
    let job = rag
        .zero_egress_worker()
        .get_bucket_job("borrowed")?
        .unwrap();
    assert!(job.owned);
    assert_ne!(job.active_table_id, tid);
    assert_eq!(
        query_doc_chunks(engine, job.active_table_id, "borrowed", "existing.txt")?,
        1
    );
    assert_eq!(
        query_doc_chunks(engine, job.active_table_id, "borrowed", "missing.txt")?,
        1
    );
    Ok(())
}

#[test]
fn ordinary_policy_accepts_live_ingest_without_adoption() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let fx = SingleNodeFixture::create(&dir.path().join("empty-legacy.img"), 64 << 20)?;
    let engine = fx.tr.engine();
    let rag = AutoRagRuntime::new(engine.clone(), DEFAULT_AUTO_RAG_QUEUE_CAPACITY).offline();
    rag.attach_object_reader(Arc::new(InMemBucketReader::new()));
    rag.seed_offline()?;
    let policy = legacy_dense_policy("empty-legacy", "prov-a")?;
    let tid = TableId(601);
    let mut schema = default_rag_table_schema(tid, &policy, "root")?;
    schema.vector_indexes[0].nlist = 4;
    engine.create_table(&schema)?;
    rag.upsert_policy(&policy, UpsertPrecondition::Any)?;
    assert!(
        rag.put_bucket_auto_index(&put_req("empty-legacy", true))
            .is_err()
    );
    assert!(
        rag.zero_egress_worker()
            .get_bucket_job("empty-legacy")?
            .is_none()
    );
    assert!(rag.enqueue_cloud_event(
        put_event("empty-legacy", "new.txt"),
        Some(b"new object".to_vec())
    )?);
    rag.step_once(4)?;
    assert_eq!(query_doc_chunks(engine, tid, "empty-legacy", "new.txt")?, 1);
    Ok(())
}

#[test]
fn disabled_policy_without_reservation_cannot_claim_existing_table() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let fx = SingleNodeFixture::create(&dir.path().join("disabled-legacy.img"), 64 << 20)?;
    let engine = fx.tr.engine();
    let rag = AutoRagRuntime::new(engine.clone(), DEFAULT_AUTO_RAG_QUEUE_CAPACITY).offline();
    let bucket = "disabled-legacy";
    let mut policy = legacy_dense_policy(bucket, "prov-a")?;
    policy.enabled = false;
    let table_id = TableId(712);
    engine.create_table(&default_rag_table_schema(table_id, &policy, "root")?)?;
    rag.upsert_policy(&policy, UpsertPrecondition::Any)?;

    assert!(rag.put_bucket_auto_index(&put_req(bucket, true)).is_err());
    assert!(rag.delete_bucket_auto_index(bucket).is_err());
    assert!(!rag.get_policy(&policy.policy_id)?.unwrap().enabled);
    assert!(rag.zero_egress_worker().get_bucket_job(bucket)?.is_none());
    assert_eq!(
        engine
            .get_table_schema_by_name(&TableName::parse(&policy.target_table)?)?
            .id,
        table_id
    );
    Ok(())
}

#[test]
fn configuration_revision_tracks_filters_disable_and_recreation() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let fx = SingleNodeFixture::create(&dir.path().join("config-revision.img"), 64 << 20)?;
    let rag = AutoRagRuntime::new(fx.tr.engine().clone(), DEFAULT_AUTO_RAG_QUEUE_CAPACITY);
    let bucket = "index-revision";
    let mut req = put_req(bucket, true);
    assert_eq!(rag.get_bucket_auto_index(bucket)?.revision, 0);
    let first = rag.put_bucket_auto_index(&req)?;
    assert_eq!(first.revision, 1);
    assert!(first.incarnation.is_some());
    req.include_prefixes = Some(vec!["docs/".into()]);
    let edit = rag.put_bucket_auto_index(&req)?;
    assert_eq!(edit.revision, 2);
    assert_eq!(edit.incarnation, first.incarnation);
    assert_eq!(edit.generation, first.generation);
    req.enabled = false;
    let disabled = rag.put_bucket_auto_index(&req)?;
    assert_eq!(disabled.revision, 3);
    assert_eq!(disabled.incarnation, first.incarnation);
    assert!(!disabled.enabled);
    assert_eq!(rag.get_bucket_auto_index(bucket)?, disabled);
    rag.delete_bucket_auto_index(bucket)?;
    let recreated = rag.put_bucket_auto_index(&req)?;
    assert_eq!(recreated.revision, 1);
    assert_ne!(recreated.incarnation, first.incarnation);
    Ok(())
}

#[test]
fn disable_before_create_rejects_unrelated_compatible_table() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let fx = SingleNodeFixture::create(&dir.path().join("disable-before-create.img"), 64 << 20)?;
    let engine = fx.tr.engine();
    let reader = Arc::new(InMemBucketReader::new());
    reader.put("bm25-bkt", "doc.txt", "e1", b"bm25 content".to_vec());
    reader.put("dense-bkt", "doc.txt", "e2", b"dense content".to_vec());
    let calls = Arc::new(AtomicUsize::new(0));
    let rag = AutoRagRuntime::new(engine.clone(), DEFAULT_AUTO_RAG_QUEUE_CAPACITY).offline();
    rag.attach_object_reader(reader);
    rag.calls.store(Some(Arc::clone(&calls)));

    // 1. Sparse/BM25 disable on an unused name, then an unrelated RAG-compatible user table.
    let disabled_bm25 = rag.put_bucket_auto_index(&put_req("bm25-bkt", false))?;
    assert!(!disabled_bm25.enabled);
    let bm25_policy = rag.get_policy(&disabled_bm25.policy_id)?.unwrap();
    assert!(!bm25_policy.enabled);
    let worker = rag.zero_egress_worker();
    assert!(worker.has_disabled_bucket_reservation(&bm25_policy.policy_id)?);
    let bm25_tid = TableId(710);
    engine.create_table(&default_rag_table_schema(bm25_tid, &bm25_policy, "root")?)?;
    let err = rag
        .put_bucket_auto_index(&put_req("bm25-bkt", true))
        .expect_err("disabled reservation must not adopt a later user table");
    assert!(is_auto_index_table_conflict(&err));
    assert!(
        rag.zero_egress_worker()
            .get_bucket_job("bm25-bkt")?
            .is_none()
    );
    assert!(!rag.get_policy(&disabled_bm25.policy_id)?.unwrap().enabled);

    // 2. Dense disable on an unused name, then an unrelated RAG-compatible dense user table.
    let mut disable_dense = put_req("dense-bkt", false);
    disable_dense.provider_id = Some("prov-a".into());
    let disabled_dense = rag.put_bucket_auto_index(&disable_dense)?;
    let dense_policy = rag.get_policy(&disabled_dense.policy_id)?.unwrap();
    let dense_tid = TableId(711);
    engine.create_table(&default_rag_table_schema(dense_tid, &dense_policy, "root")?)?;
    let mut enable_dense = put_req("dense-bkt", true);
    enable_dense.provider_id = Some("prov-a".into());
    let dense_err = rag
        .put_bucket_auto_index(&enable_dense)
        .expect_err("disabled dense reservation must not adopt a later user table");
    assert!(is_auto_index_table_conflict(&dense_err));
    assert!(
        rag.zero_egress_worker()
            .get_bucket_job("dense-bkt")?
            .is_none()
    );

    // Neither unrelated user table receives any backfill or embedding writes.
    assert_eq!(rag.drain_bucket_jobs(16)?, 0);
    assert_eq!(calls.load(Ordering::Acquire), 0);
    assert_eq!(
        query_doc_chunks(engine, bm25_tid, "bm25-bkt", "doc.txt")?,
        0
    );
    assert_eq!(
        query_doc_chunks(engine, dense_tid, "dense-bkt", "doc.txt")?,
        0
    );

    rag.delete_bucket_auto_index("bm25-bkt")?;
    assert!(!worker.has_disabled_bucket_reservation(&bm25_policy.policy_id)?);
    assert!(engine.get_table_schema(bm25_tid).is_ok());

    let reserved = rag.put_bucket_auto_index(&put_req("unused-bkt", false))?;
    assert!(worker.has_disabled_bucket_reservation(&reserved.policy_id)?);
    assert!(
        rag.put_bucket_auto_index(&put_req("unused-bkt", true))?
            .enabled
    );
    assert!(!worker.has_disabled_bucket_reservation(&reserved.policy_id)?);
    Ok(())
}

#[test]
fn failed_legacy_dense_reconcile_leaves_live_ingest_working() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let fx = SingleNodeFixture::create(&dir.path().join("legacy-reconcile.img"), 64 << 20)?;
    let engine = fx.tr.engine();
    let rag = AutoRagRuntime::new(engine.clone(), DEFAULT_AUTO_RAG_QUEUE_CAPACITY);
    rag.attach_object_reader(Arc::new(InMemBucketReader::new()));
    let calls = Arc::new(AtomicUsize::new(0));
    rag.calls.store(Some(Arc::clone(&calls)));
    rag.seed_offline()?;
    let policy = legacy_dense_policy("legacy-dense", "prov-a")?;
    let tid = TableId(601);
    engine.create_table(&default_rag_table_schema(tid, &policy, "root")?)?;
    rag.upsert_policy(&policy, UpsertPrecondition::Any)?;

    let missing = rag.provider("local", "prov-a")?;
    rag.remove_provider("local", "prov-a")?;
    assert!(rag.reconcile_bucket_auto_index("legacy-dense").is_err());
    rag.install_provider("local", missing)?;
    let persisted = rag.get_policy(&policy.policy_id)?.unwrap();
    assert_eq!(
        persisted.provider_fingerprint(),
        policy.provider_fingerprint()
    );
    assert!(persisted.enabled);
    assert!(
        rag.zero_egress_worker()
            .get_bucket_job("legacy-dense")?
            .is_none()
    );
    assert!(rag.enqueue_cloud_event(
        put_event("legacy-dense", "new.txt"),
        Some(b"live object".to_vec())
    )?);
    rag.step_once(4)?;
    assert_eq!(calls.load(Ordering::Acquire), 1);
    assert_eq!(query_doc_chunks(engine, tid, "legacy-dense", "new.txt")?, 1);
    Ok(())
}

#[test]
fn removed_auto_index_binding_does_not_block_another_bucket() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let fx = SingleNodeFixture::create(&dir.path().join("broken-binding.img"), 64 << 20)?;
    let engine = fx.tr.engine().clone();
    let rt = AutoRagRuntime::new(engine.clone(), DEFAULT_AUTO_RAG_QUEUE_CAPACITY);
    rt.set_reconcile_interval_ms(0);
    let reader = Arc::new(InMemBucketReader::new());
    reader.put(
        "z-healthy",
        "backfill.txt",
        "backfill",
        b"backfilled document".to_vec(),
    );
    rt.attach_object_reader(reader);

    let broken = rt.put_bucket_auto_index(&put_req("a-broken", true))?;
    let healthy = rt.put_bucket_auto_index(&put_req("z-healthy", true))?;
    let broken_id = engine
        .get_table_schema_by_name(&TableName::parse(&broken.target_table)?)?
        .id;
    let healthy_id = engine
        .get_table_schema_by_name(&TableName::parse(&healthy.target_table)?)?
        .id;
    engine.delete_table(broken_id)?;
    for bucket in ["a-broken", "z-healthy"] {
        assert!(rt.enqueue_cloud_event(
            put_event(bucket, "live.txt"),
            Some(b"live document".to_vec())
        )?);
    }

    rt.step_once(16)?;
    assert_eq!(rt.queue_stats().queue_len, 0);
    assert_eq!(rt.stats(&broken.policy_id)?.failed_events, 1);
    assert_eq!(
        query_doc_chunks(&engine, healthy_id, "z-healthy", "live.txt")?,
        1
    );
    assert_eq!(
        query_doc_chunks(&engine, healthy_id, "z-healthy", "backfill.txt")?,
        1
    );
    assert_eq!(
        rt.get_bucket_auto_index("z-healthy")?.state,
        BucketAutoIndexPhase::Ready
    );
    Ok(())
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

impl K4BucketFixture {
    fn generation_services(
        &self,
    ) -> Result<(
        Arc<MicroStoreTableRouter>,
        Arc<AgentAutoRagRpc>,
        Arc<AgentBranchRpc>,
    )> {
        let catalog = Catalog::open(
            Arc::clone(&self.router.primary_shard().owner),
            Arc::clone(&self.router),
            &toml::from_str("devices = []").unwrap(),
            None,
            Arc::new(NoUploads),
        )?;
        let table_router = Arc::new(
            MicroStoreTableRouter::new(
                Arc::clone(&self.router),
                TableRuntimeConfig {
                    ..TableRuntimeConfig::default()
                },
                Arc::clone(&self.slab),
                None,
            )
            .with_table_id_authority(Arc::new(EmbeddedTableIdCatalog)),
        );
        let rag = Arc::new(AgentAutoRagRpc::new(Arc::clone(&table_router)));
        let branch = Arc::new(bucket_branch_rpc(
            &self.router,
            catalog,
            Arc::clone(&self.slab),
            &table_router,
            &rag,
        ));
        let reader: Arc<dyn AutoRagBranchReader> = branch.clone();
        rag.authority_engine()?
            .auto_rag()
            .attach_branch_reader(Arc::downgrade(&reader));
        Ok((table_router, rag, branch))
    }
}

#[test]
fn k4_generation_fork_retains_owning_snapshot_across_restart_and_holds_only_its_generation()
-> Result<()> {
    let dir = tempfile::tempdir()?;
    let (name, first, second, first_branch, second_branch, same_tick, historical) = {
        let mut fixture = K4BucketFixture::open(dir.path())?;
        let (tables, rpc, branches) = fixture.generation_services()?;
        let authority = rpc.authority_engine()?;
        let rag = authority.auto_rag();
        let reader = Arc::new(InMemBucketReader::new());
        reader.put(
            "k4docs",
            "original.txt",
            "e1",
            b"fork-time document".to_vec(),
        );
        rag.attach_object_reader(reader);
        rag.seed_offline()?;
        rag.set_reconcile_interval_ms(0);
        rag.set_generation_drain_ms(u64::MAX);
        let mut req = put_req("k4docs", true);
        req.provider_id = Some("p0".into());
        rag.generation_clock_ms.store(1_000, Ordering::Relaxed);
        let name = TableName::parse(&rag.put_bucket_auto_index(&req)?.target_table)?;
        rag.drain_bucket_jobs(16)?;
        let first = tables.get_table_schema_by_name(&name)?.id;
        let first_table = tables.engine_for_table(first)?;
        first_table.engine().record_branch_timestamp(1_100)?;
        let original = first_table.engine().vector_query_branch(
            &vector_req(first, 4),
            Some(&TableBranchContext {
                branch_name: None,
                as_of_ms: Some(1_100),
            }),
        )?;
        assert_eq!(original.hits.len(), 1);

        assert!(rag.enqueue_cloud_event(
            put_event("k4docs", "later.txt"),
            Some(b"written after the fork timestamp".to_vec()),
        )?);
        rag.step_once(16)?;
        assert_eq!(
            query_doc_chunks(tables.as_ref(), first, "k4docs", "later.txt")?,
            1
        );
        assert_eq!(
            first_table
                .engine()
                .vector_query_branch(&vector_req(first, 4), None)?
                .hits
                .len(),
            2
        );

        rag.generation_clock_ms.store(1_200, Ordering::Relaxed);
        first_table.engine().record_branch_timestamp(1_200)?;
        let same_tick = fork_branch(&branches, name.as_str(), "before-swap", 1_200)?;
        req.provider_id = Some("p1".into());
        rag.put_bucket_auto_index(&req)?;
        rag.drain_bucket_jobs(16)?;
        let second = tables.get_table_schema_by_name(&name)?.id;
        let first_owner = fixture
            .router
            .shard_for_key_healthy(&first.0.to_be_bytes())?;
        let second_owner = fixture
            .router
            .shard_for_key_healthy(&second.0.to_be_bytes())?;
        assert_ne!(first_owner.shard_id, second_owner.shard_id);

        assert_eq!(
            first_table
                .branch_store()
                .get_branch(&same_tick)?
                .base_timestamp_ms,
            1_200
        );
        assert_eq!(
            rag.zero_egress_worker()
                .get_bucket_job("k4docs")?
                .unwrap()
                .activated_at,
            1_200
        );
        assert_eq!(
            query_branch_vectors(&branches, &same_tick, second, 4)?
                .hits
                .len(),
            2
        );
        let first_branch = fork_branch(&branches, name.as_str(), "first-generation", 1_100)?;
        assert!(first_table.branch_store().get_branch(&first_branch).is_ok());
        let second_table = tables.engine_for_table(second)?;
        assert!(matches!(
            second_table.branch_store().get_branch(&first_branch),
            Err(Error::NotFound)
        ));
        assert_eq!(
            query_branch_vectors(&branches, &first_branch, second, 4)?,
            original
        );

        second_table.engine().record_branch_timestamp(1_300)?;
        let second_branch = fork_branch(&branches, name.as_str(), "second-generation", 1_300)?;
        rag.generation_clock_ms.store(1_400, Ordering::Relaxed);
        req.provider_id = Some("p0".into());
        rag.put_bucket_auto_index(&req)?;
        // Leave the job checkpoint on generation 1 while generation 2's binding commits.
        rag.step_bucket_jobs(1)?;
        let pending = rag
            .zero_egress_worker()
            .get_bucket_job("k4docs")?
            .unwrap()
            .pending_generation
            .unwrap();
        tables.swap_table_name_binding(&name, second, pending.table_id, &|| 1_400)?;
        fixture.workers.shutdown()?;
        (
            name,
            first,
            second,
            first_branch,
            second_branch,
            same_tick,
            original,
        )
    };

    let mut fixture = K4BucketFixture::open(dir.path())?;
    let (tables, rpc, branches) = fixture.generation_services()?;
    let authority = rpc.authority_engine()?;
    let rag = authority.auto_rag();
    rag.generation_clock_ms.store(9_000, Ordering::Relaxed);
    assert_eq!(rag.step_bucket_jobs(1)?, 1);
    assert_eq!(
        rag.zero_egress_worker()
            .get_bucket_job("k4docs")?
            .unwrap()
            .activated_at,
        1_400
    );
    assert_eq!(
        query_branch_vectors(&branches, &first_branch, second, 4)?,
        historical
    );
    assert!(matches!(
        branches.handle_table_branch(BranchTableRpcReq::DescribeTable {
            ctx: branch_ctx(&first_branch),
            table_name: name.to_string(),
        })?,
        BranchTableRpcResp::TableSchema(schema) if schema.id == first
    ));

    let first_owner = fixture
        .router
        .shard_for_key_healthy(&first.0.to_be_bytes())?;
    let second_owner = fixture
        .router
        .shard_for_key_healthy(&second.0.to_be_bytes())?;
    let worker = rag.zero_egress_worker();
    let mut job = worker.get_bucket_job("k4docs")?.unwrap();
    assert_eq!(rag.drain_retired_generations(&mut job, u64::MAX)?, 0);
    assert!(tables.get_table_schema(second).is_ok());
    branches.handle_branch(BranchRpcReq::DeleteBranch(DeleteBranchReq {
        branch_id: second_branch,
    }))?;
    assert_eq!(rag.drain_retired_generations(&mut job, u64::MAX)?, 1);
    assert!(matches!(
        tables.get_table_schema(second),
        Err(Error::NotFound)
    ));
    assert!(tables.get_table_schema(first).is_ok());
    assert_eq!(
        query_branch_vectors(&branches, &first_branch, first, 4)?,
        historical
    );
    branches.handle_branch(BranchRpcReq::DeleteBranch(DeleteBranchReq {
        branch_id: first_branch,
    }))?;
    assert_eq!(rag.drain_retired_generations(&mut job, u64::MAX)?, 0);
    assert_eq!(
        query_branch_vectors(&branches, &same_tick, second, 4)?
            .hits
            .len(),
        2
    );
    branches.handle_branch(BranchRpcReq::DeleteBranch(DeleteBranchReq {
        branch_id: same_tick,
    }))?;
    assert_eq!(rag.drain_retired_generations(&mut job, u64::MAX)?, 1);
    assert!(matches!(
        tables.get_table_schema(first),
        Err(Error::NotFound)
    ));
    for (table_id, owner, generation) in [(first, first_owner, 0), (second, second_owner, 1)] {
        assert_eq!(
            count_store_prefix(&owner.owner.raw_store(), &keys::table_prefix(table_id)?)?,
            0
        );
        let mut manifest_prefix = b"\x82rag_doc/bucket.k4docs/".to_vec();
        manifest_prefix.extend_from_slice(format!("g{generation}/").as_bytes());
        assert_eq!(
            count_store_prefix(
                &fixture.router.primary_shard().owner.raw_store(),
                &manifest_prefix,
            )?,
            0
        );
    }
    fixture.workers.shutdown()?;
    Ok(())
}

#[test]
fn branches_serve_while_staging_shard_is_fenced_before_swap() -> Result<()> {
    assert_fenced_generation_reads(false)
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

#[test]
fn completed_cross_shard_history_serves_while_later_staging_is_fenced() -> Result<()> {
    assert_cross_shard_generation_history(true)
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

struct CursorRecordingReader {
    inner: Arc<InMemBucketReader>,
    list_cursors: parking_lot::Mutex<Vec<Option<String>>>,
}

impl CursorRecordingReader {
    fn new(inner: Arc<InMemBucketReader>) -> Self {
        Self {
            inner,
            list_cursors: parking_lot::Mutex::new(Vec::new()),
        }
    }

    fn take_cursors(&self) -> Vec<Option<String>> {
        std::mem::take(&mut *self.list_cursors.lock())
    }
}

impl AutoRagObjectReader for CursorRecordingReader {
    fn read_object(
        &self,
        bucket: &str,
        key: &str,
        dataset_hint: Option<DatasetId>,
        max_bytes: u64,
    ) -> Result<Option<Vec<u8>>> {
        self.inner.read_object(bucket, key, dataset_hint, max_bytes)
    }

    fn list_objects(
        &self,
        bucket: &str,
        prefix: &str,
        start_after: Option<&str>,
        limit: usize,
    ) -> Result<(Vec<AutoRagListedObject>, Option<String>)> {
        self.list_cursors
            .lock()
            .push(start_after.map(str::to_owned));
        self.inner.list_objects(bucket, prefix, start_after, limit)
    }
}

#[test]
fn restart_resume_first_listing_starts_from_persisted_cursor() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("cursor-resume.img");
    let inner = Arc::new(InMemBucketReader::new());
    for i in 0..20 {
        inner.put(
            "docs",
            &format!("doc-{i:03}.txt"),
            &format!("etag-{i:03}"),
            format!("cursor resume document {i} body").into_bytes(),
        );
    }
    let reader = Arc::new(CursorRecordingReader::new(inner));
    let embed_calls = Arc::new(AtomicUsize::new(0));

    let mut req = put_req("docs", true);
    req.provider_id = Some("prov-a".into());
    req.sparse_bm25 = Some(false);

    {
        let fx = SingleNodeFixture::create(&img, 64 << 20)?;
        let rt =
            AutoRagRuntime::new(fx.tr.engine().clone(), DEFAULT_AUTO_RAG_QUEUE_CAPACITY).offline();
        rt.attach_object_reader(reader.clone());
        rt.calls.store(Some(Arc::clone(&embed_calls)));
        rt.set_backfill_concurrency(4);
        rt.set_reconcile_interval_ms(0);

        let st = rt.put_bucket_auto_index(&req)?;
        assert_eq!(st.state, BucketAutoIndexPhase::Backfilling);

        rt.step_bucket_jobs(5)?;
        rt.step_bucket_jobs(5)?;
        let mid = rt.get_bucket_auto_index("docs")?;
        assert_eq!(mid.state, BucketAutoIndexPhase::Backfilling);
        assert_eq!(mid.indexed, 10);
        assert_eq!(mid.failed, 0);
        assert_eq!(embed_calls.load(Ordering::Relaxed), 10);
        assert_eq!(
            reader.take_cursors(),
            vec![None, Some("doc-004.txt".to_owned())]
        );
    }

    let fx = SingleNodeFixture::open(&img)?;
    let rt = AutoRagRuntime::new(fx.tr.engine().clone(), DEFAULT_AUTO_RAG_QUEUE_CAPACITY).offline();
    rt.attach_object_reader(reader.clone());
    rt.calls.store(Some(Arc::clone(&embed_calls)));
    rt.set_backfill_concurrency(4);
    rt.set_reconcile_interval_ms(0);

    rt.drain_bucket_jobs(5)?;
    let post_restart_cursors = reader.take_cursors();
    assert_eq!(
        post_restart_cursors.first().cloned().flatten().as_deref(),
        Some("doc-009.txt"),
        "first listing after restart must resume from persisted cursor, got {post_restart_cursors:?}"
    );
    let done = rt.get_bucket_auto_index("docs")?;
    assert_eq!(done.state, BucketAutoIndexPhase::Ready);
    assert_eq!(done.indexed, 20);
    assert_eq!(done.failed, 0);
    assert_eq!(embed_calls.load(Ordering::Relaxed), 20);
    Ok(())
}

#[test]
fn query_held_across_swap_returns_pre_swap_generation_and_dims() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("held-query-swap.img");
    let fx = SingleNodeFixture::create(&img, 64 << 20)?;
    let engine = fx.tr.engine().clone();
    let reader = Arc::new(InMemBucketReader::new());
    for i in 0..20 {
        reader.put(
            "docs",
            &format!("doc-{i:03}.txt"),
            &format!("e-{i:03}"),
            format!("held query swap document {i} content").into_bytes(),
        );
    }

    let embed_calls = Arc::new(AtomicUsize::new(0));
    let rt = AutoRagRuntime::new(engine.clone(), DEFAULT_AUTO_RAG_QUEUE_CAPACITY).offline();
    rt.attach_object_reader(reader);
    rt.calls.store(Some(Arc::clone(&embed_calls)));
    rt.set_backfill_concurrency(4);
    rt.set_generation_drain_ms(u64::MAX);
    let no_branches: Arc<dyn AutoRagBranchReader> = Arc::new(EmptyBranchReader);
    rt.attach_branch_reader(Arc::downgrade(&no_branches));
    rt.set_reconcile_interval_ms(0);

    let mut r0 = put_req("docs", true);
    r0.provider_id = Some("prov-a".into());
    let st0 = rt.put_bucket_auto_index(&r0)?;
    let tname = TableName::parse(&st0.target_table)?;
    rt.drain_bucket_jobs(8)?;
    let gen0_schema = engine.get_table_schema_by_name(&tname)?;
    let gen0_id = gen0_schema.id;
    assert_eq!(gen0_schema.vector_indexes[0].dimension, 4);

    let mut r1 = put_req("docs", true);
    r1.provider_id = Some("prov-b".into());
    let st1 = rt.put_bucket_auto_index(&r1)?;
    assert_eq!(st1.state, BucketAutoIndexPhase::Reindexing);
    assert_eq!(st1.generation, 0);

    use std::sync::mpsc::{RecvTimeoutError, channel};
    const TIMEOUT: Duration = Duration::from_secs(30);
    let (resolved_tx, resolved_rx) = channel();
    let (swapped_tx, swapped_rx) = channel();
    let q_engine = engine.clone();
    let q_name = tname.clone();
    let held_handle = std::thread::spawn(move || -> Result<contracts::table::VectorQueryResp> {
        let schema_n = q_engine.get_table_schema_by_name(&q_name)?;
        assert_eq!(schema_n.id, gen0_id, "pre-swap table ID");
        assert_eq!(
            schema_n.vector_indexes[0].dimension, 4,
            "pre-swap dimension"
        );

        resolved_tx
            .send(())
            .map_err(|_| Error::backend_message("swap cancelled"))?;
        swapped_rx
            .recv_timeout(TIMEOUT)
            .map_err(|err| Error::backend_message(format!("waiting for generation swap: {err}")))?;

        q_engine.vector_query(&VectorQueryReq {
            table_id: schema_n.id,
            index_name: schema_n.vector_indexes[0].name.clone(),
            partition_key: None,
            vector: vec![1.0, 0.0, 0.0, 0.0],
            top_k: 5,
            nprobe: None,
            oversample: None,
            filter: None,
            consistent_read: true,
            include_vector: true,
            include_item: true,
        })
    });

    let gen1_schema = match resolved_rx.recv_timeout(TIMEOUT) {
        Ok(()) => {
            let result = (|| -> Result<_> {
                rt.drain_bucket_jobs(8)?;
                let status = rt.get_bucket_auto_index("docs")?;
                assert_eq!(status.state, BucketAutoIndexPhase::Ready);
                assert_eq!(status.generation, 1);
                let schema = engine.get_table_schema_by_name(&tname)?;
                assert_ne!(schema.id, gen0_schema.id);
                assert_eq!(schema.vector_indexes[0].dimension, 8);
                Ok(schema)
            })();
            if result.is_ok() {
                // If the receiver timed out, the join below returns its error.
                let _ = swapped_tx.send(());
            }
            Some(result)
        }
        Err(RecvTimeoutError::Disconnected) => None,
        Err(RecvTimeoutError::Timeout) => panic!("timed out waiting for pre-swap lookup"),
    };
    drop(swapped_tx);
    let held_result = held_handle
        .join()
        .unwrap_or_else(|panic| std::panic::resume_unwind(panic));
    let gen1_schema = gen1_schema.transpose()?;
    let held_resp = held_result?;
    let gen1_schema = gen1_schema.expect("held query must signal pre-swap resolution");
    assert!(!held_resp.hits.is_empty());
    let gen0_vec_attr = &gen0_schema.vector_indexes[0].vector_attr;
    for hit in &held_resp.hits {
        let item = hit.item.as_ref().expect("held hit item");
        let Some(AttributeValue::V(vec)) = item.get(gen0_vec_attr) else {
            panic!("missing vector attribute {gen0_vec_attr} in held hit");
        };
        assert_eq!(
            vec.len(),
            4,
            "held pre-swap query must return generation n dimensions"
        );
    }

    let post_resp = engine.vector_query(&VectorQueryReq {
        table_id: gen1_schema.id,
        index_name: gen1_schema.vector_indexes[0].name.clone(),
        partition_key: None,
        vector: vec![1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0],
        top_k: 5,
        nprobe: None,
        oversample: None,
        filter: None,
        consistent_read: true,
        include_vector: true,
        include_item: true,
    })?;
    assert!(!post_resp.hits.is_empty());
    let gen1_vec_attr = &gen1_schema.vector_indexes[0].vector_attr;
    for hit in &post_resp.hits {
        let item = hit.item.as_ref().expect("post-swap hit item");
        let Some(AttributeValue::V(vec)) = item.get(gen1_vec_attr) else {
            panic!("missing vector attribute {gen1_vec_attr} in post-swap hit");
        };
        assert_eq!(
            vec.len(),
            8,
            "post-swap query must return generation n+1 dimensions"
        );
    }
    Ok(())
}

#[test]
fn reindex_repairs_acknowledged_changes_across_restart_before_binding() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let reader = Arc::new(InMemBucketReader::new());
    let bucket = "docs";
    for key in ["a.txt", "b.txt", "z.txt"] {
        reader.put(bucket, key, "before", b"obsolete document".to_vec());
    }
    let attach = |rag: &AutoRagRuntime| {
        rag.attach_object_reader(reader.clone());
        rag.seed_offline().unwrap();
        rag.set_reconcile_interval_ms(0);
        rag.set_generation_drain_ms(u64::MAX);
    };
    let (name, serving, pending, policy, after_events) = {
        let mut fixture = K4BucketFixture::open(dir.path())?;
        let (tables, rpc, _branches) = fixture.generation_services()?;
        let authority = rpc.authority_engine()?;
        let rag = authority.auto_rag();
        attach(rag);
        let mut req = put_req(bucket, true);
        req.provider_id = Some("p0".into());
        let name = TableName::parse(&rag.put_bucket_auto_index(&req)?.target_table)?;
        rag.drain_bucket_jobs(2)?;
        req.provider_id = Some("p1".into());
        rag.put_bucket_auto_index(&req)?;
        rag.step_bucket_jobs(2)?;
        let job = rag.zero_egress_worker().get_bucket_job(bucket)?.unwrap();
        let pending = job.pending_generation.unwrap();
        assert_eq!(pending.cursor_after_key.as_deref(), Some("b.txt"));
        for key in ["a.txt", "b.txt"] {
            assert_eq!(
                query_doc_chunks(tables.as_ref(), pending.table_id, bucket, key)?,
                1
            );
        }
        // Pause listing so the event step cannot also complete the swap.
        rag.reader.store(None);
        reader.remove(bucket, "a.txt");
        let body = b"replacement document".to_vec();
        reader.put(bucket, "b.txt", "legacy", body.clone());
        let mut delete = put_event(bucket, "a.txt");
        delete.event_type = "io.gamja.storage.object.delete".into();
        let before = rag.stats(&job.policy_id)?;
        assert!(rag.enqueue_cloud_event(delete, None)?);
        assert!(rag.enqueue_cloud_event(put_event(bucket, "b.txt"), Some(body))?);
        rag.step_once(2)?;
        assert_eq!(rag.queue_stats().processed_events_total, 2);
        let after = rag.stats(&job.policy_id)?;
        assert_eq!(after.indexed_objects, before.indexed_objects + 1);
        assert_eq!(after.deleted_objects, before.deleted_objects + 1);
        assert_eq!(
            tables.get_table_schema_by_name(&name)?.id,
            job.active_table_id
        );
        assert_eq!(
            query_doc_chunks(tables.as_ref(), job.active_table_id, bucket, "a.txt")?,
            0
        );
        assert_eq!(
            query_doc_chunks(tables.as_ref(), pending.table_id, bucket, "a.txt")?,
            1
        );
        fixture.workers.shutdown()?;
        (name, job.active_table_id, pending, job.policy_id, after)
    };
    let mut fixture = K4BucketFixture::open(dir.path())?;
    let (tables, rpc, _branches) = fixture.generation_services()?;
    let authority = rpc.authority_engine()?;
    let rag = authority.auto_rag();
    attach(rag);
    let worker = rag.zero_egress_worker();
    assert_eq!(
        worker.dirty_generation_keys(&policy, pending.generation, 3)?,
        ["a.txt", "b.txt"]
    );
    rag.step_bucket_jobs(1)?; // copy z.txt
    rag.step_bucket_jobs(1)?; // repair only a.txt
    assert_eq!(tables.get_table_schema_by_name(&name)?.id, serving);
    assert_eq!(
        worker.dirty_generation_keys(&policy, pending.generation, 3)?,
        ["b.txt"]
    );
    rag.step_bucket_jobs(2)?; // repair b.txt and bind
    let bound = tables.get_table_schema_by_name(&name)?.id;
    assert_eq!(bound, pending.table_id);
    assert_eq!(
        query_doc_chunks(tables.as_ref(), bound, bucket, "a.txt")?,
        0
    );
    let items = query_doc_items(tables.as_ref(), bound, bucket, "b.txt")?;
    assert_eq!(items.len(), 1);
    assert_eq!(
        items[0]["body"],
        AttributeValue::S("replacement document".into())
    );
    assert!(
        worker
            .dirty_generation_keys(&policy, pending.generation, 1)?
            .is_empty()
    );
    let after = rag.stats(&policy)?;
    assert_eq!(after.indexed_objects, after_events.indexed_objects + 1); // z.txt only
    assert_eq!(after.deleted_objects, after_events.deleted_objects);
    fixture.workers.shutdown()?;
    Ok(())
}
mod enrolled;

#[test]
fn interrupted_page_recovers_before_ready() -> Result<()> {
    // Two recovery passes before the parent reaches Ready leave 49 - 2 * 16 = 17
    // published targets without manifests or stats. Also exercise the scan boundary,
    // a cold start and interruption on the last object of the short final page.
    for (checkpoint, staged) in [(64, 49), (64, 16), (0, 0), (128, 12)] {
        interrupted_page(checkpoint, staged)?;
    }
    Ok(())
}

fn interrupted_page(checkpoint: usize, staged: usize) -> Result<()> {
    use contracts::auto_rag::{AUTO_RAG_PUBLICATION_PREFIX, AutoRagEventKind, AutoRagObjectEvent};
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("interrupted.img");
    let reader = Arc::new(InMemBucketReader::new());
    let key = |i| format!("doc-{i:03}.txt");
    let body = |i| format!("document number {i}").into_bytes();
    for i in 0..140 {
        reader.put("docs", &key(i), &key(i), body(i));
    }
    let event = |i| AutoRagObjectEvent {
        event_id: key(i),
        kind: AutoRagEventKind::Put,
        bucket: "docs".into(),
        object_key: key(i),
        etag: Some(key(i)),
        content_type: Some("text/plain".into()),
        timestamp_ms: model::time::now_ms(),
        payload: Some(body(i)),
        source_chunks: None,
    };
    let table;
    {
        let fx = SingleNodeFixture::create(&img, 16 << 30)?;
        let rt =
            AutoRagRuntime::new(fx.tr.engine().clone(), DEFAULT_AUTO_RAG_QUEUE_CAPACITY).offline();
        rt.attach_object_reader(reader.clone());
        let mut req = put_req("docs", true);
        req.provider_id = Some("local-4d".into());
        req.sparse_bm25 = Some(false);
        rt.put_bucket_auto_index(&req)?;
        for _ in 0..checkpoint / 64 {
            rt.step_bucket_jobs(64)?;
        }
        let policy = rt.get_policy("bucket.docs")?.unwrap();
        let worker = rt.worker_for_policy(&policy, *rt.policy_gate.read())?;
        table = worker.get_bucket_job("docs")?.unwrap().active_table_id;
        let events = (checkpoint..checkpoint + staged)
            .map(|i| (event(i), None))
            .collect();
        // Lose all process-local handles between target publication and metadata commit.
        let batch = worker.stage_backfill_chunk_for_generation(&policy, events, table, 0, true)?;
        assert_eq!(batch.failed, 0);
    }
    let fx = SingleNodeFixture::open(&img)?;
    let engine = fx.tr.engine().clone();
    let rt = AutoRagRuntime::new(engine.clone(), DEFAULT_AUTO_RAG_QUEUE_CAPACITY).offline();
    rt.attach_object_reader(reader);
    let worker = rt.zero_egress_worker();
    let check = |committed: usize, pending: usize| -> Result<()> {
        let stats = worker.stats("bucket.docs")?;
        let job = worker.get_bucket_job("docs")?.unwrap();
        assert_eq!(stats.indexed_chunks, committed as u64);
        assert_eq!(stats.indexed_objects, committed as u64);
        assert_eq!(stats.skipped_unchanged_chunks, 0);
        assert_eq!(job.backfill_indexed, committed as u64);
        assert_eq!(
            job.backfill_cursor_after_key,
            committed.checked_sub(1).map(key)
        );
        assert_eq!(
            (job.backfill_failed, stats.failed_events, stats.dlq_count),
            (0, 0, 0)
        );
        assert!(
            rt.list_dlq(Some("bucket.docs"), 1, None)?
                .entries
                .is_empty()
        );
        let prefix = [AUTO_RAG_PUBLICATION_PREFIX, b"pending/"].concat();
        assert_eq!(count_store_prefix(&fx.owner.raw_store(), &prefix)?, pending);
        for i in 0..140 {
            assert_eq!(
                query_doc_chunks(&engine, table, "docs", &key(i))?,
                usize::from(i < committed + pending),
                "doc {i}"
            );
        }
        Ok(())
    };
    check(checkpoint, staged)?;
    assert_eq!(
        rt.get_bucket_auto_index("docs")?.state,
        BucketAutoIndexPhase::Backfilling
    );
    // Inspect the first Ready observation, before another idle pass can mask it.
    let pages = (140 - checkpoint).div_ceil(64);
    let recovery_only = staged.saturating_sub(1) / 16;
    for _ in 0..recovery_only + pages {
        assert!(rt.step_once(16)? > 0);
        if rt.get_bucket_auto_index("docs")?.state == BucketAutoIndexPhase::Ready {
            break;
        }
    }
    let done = rt.get_bucket_auto_index("docs")?;
    assert_eq!(done.state, BucketAutoIndexPhase::Ready);
    check(140, 0)?;
    assert_eq!((done.indexed, done.failed, done.pending), (140, 0, 0));
    assert_eq!(worker.recover_publications(16)?, 0);
    check(140, 0)?;

    // A duplicate delivery is skipped work, never another indexed chunk.
    let policy = rt.get_policy("bucket.docs")?.unwrap();
    let replay = rt
        .worker_for_policy(&policy, *rt.policy_gate.read())?
        .process_event_for_generation(&policy, &event(139), Some(table), 0, true)?;
    assert!(replay.succeeded);
    assert_eq!(
        (replay.indexed_chunks, replay.skipped_unchanged_chunks),
        (0, 1)
    );
    let stats = worker.stats("bucket.docs")?;
    assert_eq!(
        (stats.indexed_chunks, stats.skipped_unchanged_chunks),
        (140, 1)
    );
    assert_eq!(query_doc_chunks(&engine, table, "docs", &key(139))?, 1);
    Ok(())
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
