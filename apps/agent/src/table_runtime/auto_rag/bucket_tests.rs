//! Durability scale tests for Phase C4 Bucket Auto-Index backfill and crash/restart resume.

use super::{
    AutoRagListedObject, AutoRagObjectReader, AutoRagRuntime, DEFAULT_AUTO_RAG_QUEUE_CAPACITY,
};
use crate::table_runtime::{TableRuntime, TableRuntimeConfig};
use contracts::{
    agent::OnlineGcRequest,
    auto_rag::{BucketAutoIndexPhase, PutBucketAutoIndexReq},
    replication::ReplicaGroupId,
    table::{AttributeValue, KeyCondition, PartitionId, QueryReq, TableId, TableName, TablePort},
};
use model::{DatasetId, Error, Result};
use parking_lot::RwLock;
use pool::gc::{OnlineGcConfig, OnlineGcEngine};
use std::{
    collections::BTreeMap,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};
use table::auto_rag::object_partition_key;
use volume::Limits;

type ObjectMap = BTreeMap<(String, String), (String, Vec<u8>)>;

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

fn query_doc_chunks(
    port: &dyn TablePort,
    table_id: TableId,
    bucket: &str,
    key: &str,
) -> Result<usize> {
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
    Ok(resp.items.len())
}

impl AutoRagRuntime {
    fn offline(self) -> Self {
        self.install_provider(
            "local",
            contracts::embedding::EmbeddingProviderSpec::deterministic("local-4d", 4, 42),
        )
        .unwrap();
        self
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

    let check = || check_embeddings(total, embed_calls.load(Ordering::Relaxed));
    assert_eq!(check(), Ok(()), "unexpected backfill embedding count");

    let tid = engine
        .get_table_schema_by_name(&TableName::parse(&target_table_name)?)?
        .id;
    for index in [0, interrupted - 1, interrupted, total - 1] {
        let key = format!("doc-{index:05}.txt");
        assert_eq!(query_doc_chunks(&engine, tid, "docs", &key)?, 1);
    }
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
