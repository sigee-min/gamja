use super::{AgentAutoRagRpc, AutoRagObjectReader, AutoRagRuntime, UpsertPrecondition};
use crate::{
    runtime::microstore_routing::{CatalogAuthority, TestFixture},
    table_runtime::{TableRuntime, TableRuntimeConfig},
};
use contracts::{
    auto_rag::{
        AutoRagPolicy, CreateAutoRagPolicyReq, DLQ_PAGE_SIZE,
        rpc::{AutoRagRpcReq, AutoRagRpcResp},
    },
    events::{CloudEvent, EventSeverity},
    replication::ReplicaGroupId,
    storage::{KvCommitStatus, KvDurabilityPort},
    table::{
        AttributeValue, KeyCondition, PartitionId, QueryReq, TableId, TablePort,
        UnreachableTableIdAuthority,
    },
};
use model::{DatasetId, Error, Result};
use parking_lot::Mutex;
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread::JoinHandle,
    time::Duration,
};
use table::{
    auto_rag::{default_rag_table_schema, object_partition_key},
    engine::TableEngine,
};
use transport::AutoRagRpcHandler;
use volume::Limits;

#[derive(Clone, Debug)]
struct RecordedEmbedReq {
    auth_header: Option<String>,
    model: String,
    dimensions: usize,
    inputs: Vec<String>,
}

struct MockEmbedServer {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    fail_http_503: Arc<AtomicBool>,
    requests: Arc<Mutex<Vec<RecordedEmbedReq>>>,
    thread: Option<JoinHandle<()>>,
}

impl MockEmbedServer {
    fn start(fixed_vector: Vec<f32>, fail_http_503: bool) -> Self {
        Self::start_with_hook(fixed_vector, fail_http_503, None)
    }

    fn start_with_hook(
        fixed_vector: Vec<f32>,
        fail_http_503: bool,
        on_request: Option<Arc<dyn Fn() + Send + Sync>>,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback embed mock");
        let addr = listener.local_addr().expect("local addr");
        let stop = Arc::new(AtomicBool::new(false));
        let fail_flag = Arc::new(AtomicBool::new(fail_http_503));
        let requests = Arc::new(Mutex::new(Vec::new()));

        let stop_bg = Arc::clone(&stop);
        let fail_bg = Arc::clone(&fail_flag);
        let reqs_bg = Arc::clone(&requests);
        let thread = std::thread::spawn(move || {
            for incoming in listener.incoming() {
                if stop_bg.load(Ordering::Acquire) {
                    break;
                }
                let Ok(mut stream) = incoming else {
                    break;
                };
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                handle_embed_conn(
                    &mut stream,
                    &fixed_vector,
                    &fail_bg,
                    &reqs_bg,
                    on_request.as_deref(),
                );
            }
        });
        Self {
            addr,
            stop,
            fail_http_503: fail_flag,
            requests,
            thread: Some(thread),
        }
    }

    fn url(&self) -> String {
        format!("http://{}/v1/embeddings", self.addr)
    }

    fn recorded(&self) -> Vec<RecordedEmbedReq> {
        self.requests.lock().clone()
    }

    fn set_fail_503(&self, fail: bool) {
        self.fail_http_503.store(fail, Ordering::Release);
    }
}

impl Drop for MockEmbedServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect(self.addr);
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

fn handle_embed_conn(
    stream: &mut TcpStream,
    fixed_vector: &[f32],
    fail_http_503: &AtomicBool,
    requests: &Mutex<Vec<RecordedEmbedReq>>,
    on_request: Option<&(dyn Fn() + Send + Sync)>,
) {
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    let mut header_end = None;
    let mut content_len = 0usize;
    while let Ok(n) = stream.read(&mut buf) {
        if n == 0 {
            break;
        }
        raw.extend_from_slice(&buf[..n]);
        if header_end.is_none()
            && let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n")
        {
            header_end = Some(pos + 4);
            content_len = String::from_utf8_lossy(&raw[..pos])
                .split("\r\n")
                .find_map(|line| {
                    let (k, v) = line.split_once(':')?;
                    k.eq_ignore_ascii_case("content-length")
                        .then(|| v.trim().parse().ok())
                        .flatten()
                })
                .unwrap_or(0);
        }
        if header_end.is_some_and(|e| raw.len() >= e + content_len) {
            break;
        }
    }
    let Some(end) = header_end else {
        return;
    };
    let head = String::from_utf8_lossy(&raw[..end - 4]);
    let auth_header = head.split("\r\n").find_map(|line| {
        let (k, v) = line.split_once(':')?;
        k.eq_ignore_ascii_case("authorization")
            .then(|| v.trim().to_owned())
    });
    let body_bytes = &raw[end..raw.len().min(end + content_len)];
    let parsed: Value = serde_json::from_slice(body_bytes).unwrap_or_else(|_| json!({}));
    let model = parsed
        .get("model")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let dimensions = parsed
        .get("dimensions")
        .and_then(Value::as_u64)
        .unwrap_or(0) as usize;
    let inputs: Vec<String> = parsed
        .get("input")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();

    requests.lock().push(RecordedEmbedReq {
        auth_header,
        model,
        dimensions,
        inputs: inputs.clone(),
    });
    if let Some(hook) = on_request {
        hook();
    }

    if fail_http_503.load(Ordering::Acquire) {
        let body = r#"{"error":"embedder unavailable"}"#;
        let _ = write!(
            stream,
            "HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = stream.flush();
        return;
    }

    let data: Vec<Value> = inputs
        .iter()
        .enumerate()
        .map(|(idx, _)| json!({"index": idx, "embedding": fixed_vector}))
        .collect();
    let body = serde_json::to_string(&json!({"data": data})).expect("serialize embed response");
    let _ = write!(
        stream,
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.flush();
}

struct CountingObjectReader {
    payload: Vec<u8>,
    reads: AtomicUsize,
}

impl CountingObjectReader {
    fn new(payload: &[u8]) -> Self {
        Self {
            payload: payload.to_vec(),
            reads: AtomicUsize::new(0),
        }
    }

    fn read_count(&self) -> usize {
        self.reads.load(Ordering::Acquire)
    }
}

impl AutoRagObjectReader for CountingObjectReader {
    fn verified_owner(
        &self,
        _: &str,
    ) -> Result<Option<(String, contracts::containers::BucketInstance)>> {
        Ok(Some((
            "team-a".into(),
            contracts::containers::BucketInstance {
                dataset: DatasetId(3),
                revision: 1,
                owner_generation: 7,
            },
        )))
    }
    fn read_object(
        &self,
        _bucket: &str,
        _object_key: &str,
        _dataset_hint: Option<DatasetId>,
        max_bytes: u64,
    ) -> Result<Option<Vec<u8>>> {
        self.reads.fetch_add(1, Ordering::AcqRel);
        if (self.payload.len() as u64) > max_bytes {
            return Ok(None);
        }
        Ok(Some(self.payload.clone()))
    }
}

fn open_test_runtime_at(
    img: &std::path::Path,
) -> Result<(Arc<pool::approval::Owner>, Arc<TableRuntime>)> {
    let owner = Arc::new(pool::approval::Owner::open_for_serving(
        &[img.to_path_buf()],
        Limits::default(),
    )?);
    let cfg = TableRuntimeConfig {
        partition_id: PartitionId(1),
        group_id: ReplicaGroupId([9; 16]),
        ..TableRuntimeConfig::default()
    };
    let tr = TableRuntime::open(
        owner.raw_store(),
        owner.runtime().clone(),
        cfg,
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    )?;
    Ok((owner, tr))
}

fn open_test_runtime() -> Result<(
    tempfile::TempDir,
    Arc<pool::approval::Owner>,
    Arc<TableRuntime>,
)> {
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("auto-rag-runtime-test.img");
    drop(pool::Pool::create_image(&img, 32 << 20, Limits::default())?);
    let (owner, tr) = open_test_runtime_at(&img)?;
    Ok((dir, owner, tr))
}

fn mk_policy(
    id: &str,
    prefix: &str,
    target_table: &str,
    dense: Option<(
        &AutoRagRuntime,
        usize,
        contracts::embedding::EmbeddingProviderKind,
    )>,
) -> AutoRagPolicy {
    let spec = dense.map(|(rt, dims, kind)| {
        let spec = contracts::embedding::EmbeddingProviderSpec {
            kind,
            provider_id: id.into(),
            dims,
            max_input_tokens: 8192,
            created_at_ms: 0,
            row_etag: String::new(),
        };
        rt.install_provider(
            if spec.credentials().is_some() {
                "team-a"
            } else {
                "local"
            },
            spec,
        )
        .unwrap()
    });
    let mut policy = CreateAutoRagPolicyReq {
        policy_id: id.into(),
        source_bucket: "kb".into(),
        prefix_filter: prefix.into(),
        target_table: target_table.into(),
        vector_index_name: spec.as_ref().map(|_| "rag_vec".into()),
        sparse_index_name: Some("rag_bm25".into()),
        chunk_tokens: 64,
        chunk_overlap: 8,
        sparse_bm25: true,
        provider_id: spec.as_ref().map(|s| s.provider_id.clone()),
        max_object_bytes: 1 << 20,
        enabled: true,
    }
    .into_policy(1_700_000_000_000)
    .expect("valid policy");
    policy.provider_dims = spec.map(|s| s.dims);
    policy
}

#[test]
fn disabled_policy_upsert_conflicts_after_concurrent_delete() -> Result<()> {
    let fixture = TestFixture::open(4)?;
    let local = fixture.table_router();
    let mut policy = mk_policy("pol-delete-race", "docs/", "rag_delete_race", None);
    policy.enabled = false;
    let target = local.create_table(&default_rag_table_schema(TableId(1), &policy)?.into())?;
    let catalog = Arc::new(CatalogAuthority(Mutex::new(Some(target.clone()))));
    let enrolled = local
        .as_ref()
        .clone()
        .with_table_id_authority(Arc::new(UnreachableTableIdAuthority))
        .with_schema_authority(catalog.clone());
    let authority = enrolled.metadata_authority_engine()?;
    authority
        .auto_rag()
        .attach_object_reader(Arc::new(CountingObjectReader::new(b"")));
    let rpc = AgentAutoRagRpc::new(Arc::new(enrolled));
    let upsert = || rpc.handle(AutoRagRpcReq::UpsertPolicy(policy.clone()));

    assert!(matches!(upsert()?, AutoRagRpcResp::Unit));
    catalog.0.lock().take();
    let policy_id = policy.policy_id.clone();
    rpc.set_after_policy_read_hook(Box::new(move |rpc| {
        assert!(matches!(
            rpc.handle(AutoRagRpcReq::DeletePolicy { policy_id })?,
            AutoRagRpcResp::Unit
        ));
        Ok(())
    }));

    let rag = authority.auto_rag();
    let err = upsert().unwrap_err();
    assert!(
        matches!(&err, Error::Conflict(message) if message == "policy was deleted concurrently; retry"),
        "{err:?}"
    );
    assert!(rag.get_policy(&policy.policy_id)?.is_none());

    assert!(matches!(upsert(), Err(Error::NotFound)));
    assert!(rag.get_policy(&policy.policy_id)?.is_none());

    *catalog.0.lock() = Some(target);
    assert!(matches!(upsert()?, AutoRagRpcResp::Unit));
    let recreated = rag.get_policy(&policy.policy_id)?.ok_or(Error::NotFound)?;
    assert!(!recreated.enabled);
    assert_eq!(recreated.target_table, policy.target_table);
    Ok(())
}

fn mk_event(id: &str, event_type: &str, ts: u64, key: &str) -> CloudEvent {
    CloudEvent::new(
        id,
        "gamja/gw-s3",
        event_type,
        ts,
        format!("kb/{key}"),
        EventSeverity::Info,
        json!({
            "bucket": "kb",
            "key": key,
            "etag": "etag-multi-1",
            "content_type": "text/markdown"
        }),
    )
}

fn query_chunks(
    tr: &TableRuntime,
    table_id: TableId,
    bucket: &str,
    key: &str,
) -> Result<Vec<contracts::table::Item>> {
    let pk = object_partition_key(bucket, key);
    let resp = tr.query(&QueryReq {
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
        limit: 64,
        exclusive_start_key: None,
    })?;
    Ok(resp.items)
}

#[test]
fn batch_retries_accepted_events_after_policy_read_backpressure() -> Result<()> {
    let (_dir, owner, tr) = open_test_runtime()?;
    let rag = Arc::new(AutoRagRuntime::new(tr.engine().clone(), 3));
    let policy = mk_policy("pol-retry", "docs/", "rag_retry", None);
    let table_id = TableId(9113);
    rag.ensure_table(table_id, &policy)?;
    rag.upsert_policy(&policy, UpsertPrecondition::Any)?;

    let keys = ["docs/one.md", "docs/two.md", "docs/three.md"];
    let payload = b"# Retry\nEvery accepted event is indexed.";
    let enqueue = |key: &str| {
        rag.enqueue_cloud_event(
            mk_event(
                key.trim_start_matches("docs/"),
                "io.gamja.storage.object.put",
                1_700_000_010_000,
                key,
            ),
            (key != keys[0]).then(|| payload.to_vec()),
        )
    };
    let store = owner.raw_store();
    let pins = (0..store.limits().max_read_views)
        .map(|_| store.snapshot())
        .collect::<Result<Vec<_>>>()?;
    assert!(matches!(
        rag.step_once(keys.len()),
        Err(model::Error::ResourceExhausted(_))
    ));
    assert_eq!(rag.queue_stats().failed_events_total, 0);

    for key in keys {
        assert!(enqueue(key)?);
    }
    assert!(!enqueue("docs/full.md")?);

    assert!(matches!(
        rag.step_once(keys.len()),
        Err(model::Error::ResourceExhausted(_))
    ));
    let failed = rag.queue_stats();
    assert_eq!(failed.queue_len, keys.len());
    assert_eq!(failed.processed_events_total, 0);
    assert_eq!(failed.failed_events_total, 1);
    assert!(!enqueue("docs/still-full.md")?);
    drop(pins);

    let weak_rag = Arc::downgrade(&rag);
    rag.attach_object_reader(Arc::new(HookedObjectReader {
        payload: payload.to_vec(),
        on_read: Box::new(move || {
            let rag = weak_rag.upgrade().expect("live runtime");
            assert_eq!(rag.queue_stats().queue_len, keys.len());
            let overflow = mk_event(
                "while-processing",
                "io.gamja.storage.object.put",
                1_700_000_010_000,
                "docs/in-flight.md",
            );
            assert!(
                !rag.enqueue_cloud_event(overflow, None)
                    .expect("valid event")
            );
        }),
    }));

    assert_eq!(rag.step_once(keys.len())?, keys.len());
    assert_eq!(rag.step_once(keys.len())?, 0);
    for key in keys {
        assert!(!query_chunks(&tr, table_id, "kb", key)?.is_empty());
    }
    assert!(rag.list_dlq(None, DLQ_PAGE_SIZE, None)?.entries.is_empty());
    let finished = rag.queue_stats();
    assert_eq!(finished.queue_len, 0);
    assert_eq!(finished.enqueued_total, 3);
    assert_eq!(finished.dropped_full_total, 3);
    assert_eq!(finished.processed_events_total, 3);
    assert_eq!(finished.failed_events_total, 1);
    Ok(())
}

#[test]
fn batch_persists_bounded_dlq_for_oversized_metadata_and_recovers_after_reopen() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("auto-rag-reopen-test.img");
    drop(pool::Pool::create_image(&img, 32 << 20, Limits::default())?);
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("tokio runtime");
    let (owner, tr) = open_test_runtime_at(&img)?;
    let rag = tr.auto_rag();
    rag.attach_tokio_handle(rt.handle().clone());

    let mock = MockEmbedServer::start(vec![0.25, 0.5, 0.75, 1.0], true);
    let dense_policy = mk_policy(
        "pol-dlq-dense",
        "docs/bad",
        "rag_dlq_dense",
        Some((
            rag,
            4,
            contracts::embedding::EmbeddingProviderKind::OpenAiCompatible {
                endpoint_url: mock.url(),
                model: "test-embed".into(),
                credentials: None,
            },
        )),
    );
    let dense_table_id = TableId(9114);
    rag.ensure_table(dense_table_id, &dense_policy)?;
    rag.upsert_policy(&dense_policy, UpsertPrecondition::Any)?;

    let bm25_policy = mk_policy("pol-dlq-bm25", "docs/good", "rag_dlq_bm25", None);
    let bm25_table_id = TableId(9116);
    rag.ensure_table(bm25_table_id, &bm25_policy)?;
    rag.upsert_policy(&bm25_policy, UpsertPrecondition::Any)?;

    // S3 accepts 1,024-byte Content-Type values, exceeding the 512-byte DLQ codec cap.
    let mime = "text/markdown; note=";
    let content_type = format!("{mime}{}", "a".repeat(1024 - mime.len()));
    let oversized_etag = "e".repeat(1200);
    for (id, key, etag, payload) in [
        (
            "bad",
            "docs/bad.md",
            Some(oversized_etag.as_str()),
            Some(b"# Recoverable after reopen with oversized metadata".to_vec()),
        ),
        (
            "good",
            "docs/good.md",
            None,
            Some(b"# Valid with a long MIME parameter".to_vec()),
        ),
    ] {
        let mut event = mk_event(id, "io.gamja.storage.object.put", 1_700_000_010_000, key);
        event.data["content_type"] = json!(content_type);
        if let Some(etag) = etag {
            event.data["etag"] = json!(etag);
        }
        assert!(rag.enqueue_cloud_event(event, payload)?);
    }

    assert_eq!(rag.step_once(2)?, 2);
    assert_eq!(rag.queue_stats().queue_len, 0);
    assert_eq!(rag.queue_stats().failed_events_total, 1);

    let dlq = rag.list_dlq(None, DLQ_PAGE_SIZE, None)?.entries;
    assert_eq!(dlq.len(), 1);
    assert_eq!(dlq[0].policy_id, dense_policy.policy_id);
    assert_eq!(dlq[0].bucket, "kb");
    assert_eq!(dlq[0].object_key, "docs/bad.md");
    assert!(!dlq[0].error.is_empty());
    assert!(query_chunks(&tr, dense_table_id, "kb", "docs/bad.md")?.is_empty());
    assert!(!query_chunks(&tr, bm25_table_id, "kb", "docs/good.md")?.is_empty());

    // Reopen the store and runtime from disk: the bounded DLQ record must survive and replay.
    drop(tr);
    drop(owner);
    let (_owner_reopened, tr_reopened) = open_test_runtime_at(&img)?;
    let rag_reopened = tr_reopened.auto_rag();
    rag_reopened.attach_tokio_handle(rt.handle().clone());

    let dlq_after_reopen = rag_reopened.list_dlq(None, DLQ_PAGE_SIZE, None)?.entries;
    assert_eq!(dlq_after_reopen.len(), 1);
    assert_eq!(dlq_after_reopen[0].entry_id, dlq[0].entry_id);
    assert_eq!(dlq_after_reopen[0].bucket, "kb");
    assert_eq!(dlq_after_reopen[0].object_key, "docs/bad.md");
    assert_eq!(rag_reopened.stats(&dense_policy.policy_id)?.dlq_count, 1);
    assert!(query_chunks(&tr_reopened, dense_table_id, "kb", "docs/bad.md")?.is_empty());
    assert!(!query_chunks(&tr_reopened, bm25_table_id, "kb", "docs/good.md")?.is_empty());

    mock.set_fail_503(false);
    let report = rag_reopened.replay_dlq(Some(&dense_policy.policy_id), 10)?;
    assert_eq!(report.attempted, 1);
    assert_eq!(report.recovered, 1);
    assert_eq!(report.still_failing, 0);
    assert!(
        rag_reopened
            .list_dlq(None, DLQ_PAGE_SIZE, None)?
            .entries
            .is_empty()
    );
    assert_eq!(rag_reopened.stats(&dense_policy.policy_id)?.dlq_count, 0);
    assert_eq!(
        rag_reopened.stats(&dense_policy.policy_id)?.indexed_objects,
        1
    );
    assert!(!query_chunks(&tr_reopened, dense_table_id, "kb", "docs/bad.md")?.is_empty());
    Ok(())
}

type BeforeWrite = Box<dyn FnOnce() -> Result<()> + Send>;

// Keep guarded publication on the fixture's real Pool bridge. A configured
// port that declines conditional commits must fail closed.
pub(super) struct FaultBridge {
    inner: Arc<crate::table_runtime::PoolDurabilityBridge>,
    interrupt: Mutex<Option<(TableId, bool)>>,
    fail_next_commit: AtomicBool,
    pub(super) before_write: Mutex<Option<BeforeWrite>>,
}

impl FaultBridge {
    fn interrupt_target(&self, scope: u64, committed: bool) {
        let mut fault = self.interrupt.lock();
        if *fault == Some((TableId(scope), committed)) {
            *fault = None;
            panic!("interrupted target publication");
        }
    }

    pub(super) fn new(runtime: &TableRuntime) -> Arc<Self> {
        Arc::new(Self {
            inner: Arc::clone(runtime.bridge()),
            interrupt: Mutex::new(None),
            fail_next_commit: AtomicBool::new(false),
            before_write: Mutex::new(None),
        })
    }
}

impl KvDurabilityPort for FaultBridge {
    fn table_acquisitions(
        self: Arc<Self>,
    ) -> Result<Option<Box<dyn contracts::slab::acquisition::TableAcquisitions>>> {
        Arc::clone(&self.inner).table_acquisitions()
    }

    fn read_fence(&self, scope_id: u64, key_hint: Option<&[u8]>) -> Result<()> {
        self.inner.read_fence(scope_id, key_hint)
    }

    fn after_commit(&self, scope_id: u64, generation: u64) -> Result<()> {
        self.inner.after_commit(scope_id, generation)?;
        self.interrupt_target(scope_id, true);
        Ok(())
    }

    fn before_write(&self, scope_id: u64) -> Result<()> {
        self.interrupt_target(scope_id, false);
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
    ) -> Result<KvCommitStatus> {
        if self.fail_next_commit.swap(false, Ordering::AcqRel) {
            return Err(std::io::Error::other("injected DLQ storage failure").into());
        }
        self.inner.commit_conditional_kv_ops(scope_id, encoded_ops)
    }
}

#[test]
fn batch_retains_head_until_dlq_commit_succeeds() -> Result<()> {
    let (_dir, _owner, tr) = open_test_runtime()?;
    let (rag, bridge) = publication_runtime(&tr);
    let policy = mk_policy("pol-dlq-retry", "docs/", "rag_dlq_retry", None);
    let table_id = TableId(9115);
    rag.ensure_table(table_id, &policy)?;
    rag.upsert_policy(&policy, UpsertPrecondition::Any)?;

    for (id, key, payload) in [
        ("missing", "docs/missing.md", None),
        (
            "tail",
            "docs/tail.md",
            Some(b"# Only after the DLQ commit".to_vec()),
        ),
    ] {
        let event = mk_event(id, "io.gamja.storage.object.put", 1_700_000_010_000, key);
        assert!(rag.enqueue_cloud_event(event, payload)?);
    }

    bridge.fail_next_commit.store(true, Ordering::Release);
    assert!(matches!(rag.step_once(2), Err(model::Error::Io(_))));
    assert_eq!(rag.queue_stats().queue_len, 2);
    assert_eq!(rag.queue_stats().processed_events_total, 0);
    assert!(rag.list_dlq(None, DLQ_PAGE_SIZE, None)?.entries.is_empty());

    assert_eq!(rag.step_once(1)?, 1);
    let entries = rag.list_dlq(None, DLQ_PAGE_SIZE, None)?.entries;
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].object_key, "docs/missing.md");
    assert_eq!(rag.queue_stats().queue_len, 1);
    assert_eq!(rag.stats(&policy.policy_id)?.indexed_objects, 0);
    assert_eq!(rag.step_once(2)?, 1);
    assert_eq!(rag.queue_stats().queue_len, 0);
    assert_eq!(rag.stats(&policy.policy_id)?.indexed_objects, 1);
    Ok(())
}

#[test]
fn multi_policy_event_honors_per_policy_embedder_and_zero_egress_isolation() -> Result<()> {
    let (_dir, _owner, tr) = open_test_runtime()?;
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("tokio runtime");
    let rag: &Arc<AutoRagRuntime> = tr.auto_rag();
    rag.attach_tokio_handle(rt.handle().clone());

    let vec_a = vec![0.5, 0.5, 0.5, 0.5];
    let vec_b = vec![0.0, 1.0, 0.0];
    let srv_a = MockEmbedServer::start(vec_a.clone(), false);
    let srv_b = MockEmbedServer::start(vec_b.clone(), false);

    let reader = Arc::new(CountingObjectReader::new(
        b"# Multi-Policy Auto-RAG\nEach policy must use only its own configured embedding endpoint.",
    ));
    rag.attach_object_reader(reader.clone());

    let pol_a = mk_policy(
        "pol-dense-a",
        "docs/",
        "rag_multi_a",
        Some((
            rag,
            4,
            contracts::embedding::EmbeddingProviderKind::OpenAiCompatible {
                endpoint_url: srv_a.url(),
                model: "embed-model-a".into(),
                credentials: Some(contracts::auto_rag::SecretRef {
                    secret_arn: "arn:gamja:secretsmanager:us-east-1:team-a:secret:embed-a".into(),
                    role_arn: "arn:gamja:iam::team-a:role/embed".into(),
                }),
            },
        )),
    );
    let pol_b = mk_policy(
        "pol-dense-b",
        "docs/",
        "rag_multi_b",
        Some((
            rag,
            3,
            contracts::embedding::EmbeddingProviderKind::OpenAiCompatible {
                endpoint_url: srv_b.url(),
                model: "embed-model-b".into(),
                credentials: Some(contracts::auto_rag::SecretRef {
                    secret_arn: "arn:gamja:secretsmanager:us-east-1:team-a:secret:embed-b".into(),
                    role_arn: "arn:gamja:iam::team-a:role/embed".into(),
                }),
            },
        )),
    );
    let pol_zero = mk_policy("pol-zero-egress", "docs/", "rag_multi_zero", None);
    let pol_other = mk_policy(
        "pol-unmatched",
        "other/",
        "rag_multi_other",
        Some((
            rag,
            4,
            contracts::embedding::EmbeddingProviderKind::OpenAiCompatible {
                endpoint_url: srv_a.url(),
                model: "embed-model-unmatched".into(),
                credentials: Some(contracts::auto_rag::SecretRef {
                    secret_arn: "arn:gamja:secretsmanager:us-east-1:team-a:secret:embed-other"
                        .into(),
                    role_arn: "arn:gamja:iam::team-a:role/embed".into(),
                }),
            },
        )),
    );

    rag.secrets
        .store(Some(crate::table_runtime::EmbeddingSecrets::fixture(
            |req| {
                let suffix = req.secret_arn.rsplit('-').next().unwrap();
                Ok(transport::id_vault_rpc::ResolvedServiceSecret {
                    value: zeroize::Zeroizing::new(
                        format!(r#"{{"api_key":"key-{suffix}"}}"#).into_bytes(),
                    ),
                })
            },
        )));
    let (mut pol_a, mut pol_b, mut pol_other) = (pol_a, pol_b, pol_other);
    for policy in [&mut pol_a, &mut pol_b, &mut pol_other] {
        policy.source_owner = Some(rag.live_owner(&policy.source_bucket)?);
    }
    let tid_a = TableId(9101);
    let tid_b = TableId(9102);
    let tid_zero = TableId(9103);
    let tid_other = TableId(9104);
    rag.ensure_table(tid_a, &pol_a)?;
    rag.ensure_table(tid_b, &pol_b)?;
    rag.ensure_table(tid_zero, &pol_zero)?;
    rag.ensure_table(tid_other, &pol_other)?;
    for policy in [&pol_a, &pol_b, &pol_other] {
        assert!(matches!(
            rag.upsert_policy(policy, UpsertPrecondition::Any),
            Err(Error::Unauthorized)
        ));
        let etag = rag
            .provider("team-a", policy.provider_id.as_deref().unwrap())?
            .row_etag;
        rag.publish_policy(
            policy,
            UpsertPrecondition::Any,
            Some(("alice".into(), None, Some(etag))),
        )?;
    }
    rag.upsert_policy(&pol_zero, UpsertPrecondition::Any)?;

    assert!(rag.enqueue_cloud_event(
        mk_event(
            "evt-put-1",
            "io.gamja.storage.object.put",
            1_700_000_001_000,
            "docs/guide.md"
        ),
        None,
    )?);
    assert_eq!(rag.drain_pending()?, 1);

    // Payload fetched once and shared across all 3 matching policies.
    assert_eq!(reader.read_count(), 1);

    // Server A was called strictly for pol-dense-a.
    let reqs_a = srv_a.recorded();
    assert_eq!(reqs_a.len(), 1);
    assert_eq!(reqs_a[0].model, "embed-model-a");
    assert_eq!(reqs_a[0].dimensions, 4);
    assert_eq!(reqs_a[0].auth_header.as_deref(), Some("Bearer key-a"));
    assert!(!reqs_a[0].inputs.is_empty());

    // Server B was called strictly for pol-dense-b.
    let reqs_b = srv_b.recorded();
    assert_eq!(reqs_b.len(), 1);
    assert_eq!(reqs_b[0].model, "embed-model-b");
    assert_eq!(reqs_b[0].dimensions, 3);
    assert_eq!(reqs_b[0].auth_header.as_deref(), Some("Bearer key-b"));
    assert!(!reqs_b[0].inputs.is_empty());

    // Verify each target table received only its own policy's chunks & vectors.
    let items_a = query_chunks(&tr, tid_a, "kb", "docs/guide.md")?;
    assert!(!items_a.is_empty());
    for item in &items_a {
        assert_eq!(
            item.get("policy_id"),
            Some(&AttributeValue::S("pol-dense-a".into()))
        );
        assert_eq!(item.get("emb"), Some(&AttributeValue::V(vec_a.clone())));
    }

    let items_b = query_chunks(&tr, tid_b, "kb", "docs/guide.md")?;
    assert!(!items_b.is_empty());
    for item in &items_b {
        assert_eq!(
            item.get("policy_id"),
            Some(&AttributeValue::S("pol-dense-b".into()))
        );
        assert_eq!(item.get("emb"), Some(&AttributeValue::V(vec_b.clone())));
    }

    let items_zero = query_chunks(&tr, tid_zero, "kb", "docs/guide.md")?;
    assert!(!items_zero.is_empty());
    for item in &items_zero {
        assert_eq!(
            item.get("policy_id"),
            Some(&AttributeValue::S("pol-zero-egress".into()))
        );
        assert!(
            !item.contains_key("emb"),
            "zero-egress policy must not store dense vectors"
        );
    }

    assert!(query_chunks(&tr, tid_other, "kb", "docs/guide.md")?.is_empty());
    assert_eq!(rag.stats("pol-dense-a")?.indexed_objects, 1);
    assert_eq!(rag.stats("pol-dense-b")?.indexed_objects, 1);
    assert_eq!(rag.stats("pol-zero-egress")?.indexed_objects, 1);
    assert_eq!(rag.stats("pol-unmatched")?.indexed_objects, 0);
    assert_eq!(rag.queue_stats().processed_events_total, 1);
    assert_eq!(rag.queue_stats().failed_events_total, 0);

    // Delete cleans up all 3 matching tables without invoking either embedding server.
    assert!(rag.enqueue_cloud_event(
        mk_event(
            "evt-del-1",
            "io.gamja.storage.object.delete",
            1_700_000_002_000,
            "docs/guide.md",
        ),
        None,
    )?);
    assert_eq!(rag.drain_pending()?, 1);
    assert_eq!(srv_a.recorded().len(), 1);
    assert_eq!(srv_b.recorded().len(), 1);
    assert!(query_chunks(&tr, tid_a, "kb", "docs/guide.md")?.is_empty());
    assert!(query_chunks(&tr, tid_b, "kb", "docs/guide.md")?.is_empty());
    assert!(query_chunks(&tr, tid_zero, "kb", "docs/guide.md")?.is_empty());
    assert_eq!(rag.stats("pol-dense-a")?.deleted_objects, 1);
    assert_eq!(rag.stats("pol-dense-b")?.deleted_objects, 1);
    assert_eq!(rag.stats("pol-zero-egress")?.deleted_objects, 1);
    Ok(())
}

#[test]
fn multi_policy_partial_embedder_failure_isolates_dlq_and_preserves_other_policies() -> Result<()> {
    let (_dir, _owner, tr) = open_test_runtime()?;
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("tokio runtime");
    let rag: &Arc<AutoRagRuntime> = tr.auto_rag();

    let vec_ok = vec![1.0, 0.0];
    let srv_flaky = MockEmbedServer::start(vec_ok.clone(), true);

    let pol_dense = mk_policy(
        "pol-flaky-dense",
        "docs/",
        "rag_partial_dense",
        Some((
            rag,
            2,
            contracts::embedding::EmbeddingProviderKind::OpenAiCompatible {
                endpoint_url: srv_flaky.url(),
                model: "embed-flaky".into(),
                credentials: None,
            },
        )),
    );
    let pol_zero = mk_policy("pol-safe-zero", "docs/", "rag_partial_zero", None);

    let tid_dense = TableId(9111);
    let tid_zero = TableId(9112);
    rag.ensure_table(tid_dense, &pol_dense)?;
    rag.ensure_table(tid_zero, &pol_zero)?;
    rag.upsert_policy(&pol_dense, UpsertPrecondition::Any)?;
    rag.upsert_policy(&pol_zero, UpsertPrecondition::Any)?;

    // 1. Even with Tokio handle detached (worker_for_policy fails for dense policy),
    //    the matching zero-egress policy still succeeds while dense policy lands in DLQ.
    let payload =
        b"# Resilience\nZero-egress policy stays healthy when dense setup fails.".to_vec();
    assert!(rag.enqueue_cloud_event(
        mk_event(
            "evt-no-rt",
            "io.gamja.storage.object.put",
            1_700_000_010_000,
            "docs/resilience.md",
        ),
        Some(payload.clone()),
    )?);
    assert_eq!(rag.drain_pending()?, 1);

    assert_eq!(rag.stats("pol-safe-zero")?.indexed_objects, 1);
    assert_eq!(rag.stats("pol-safe-zero")?.dlq_count, 0);
    assert_eq!(rag.stats("pol-flaky-dense")?.indexed_objects, 0);
    assert_eq!(rag.stats("pol-flaky-dense")?.failed_events, 1);
    assert_eq!(rag.stats("pol-flaky-dense")?.dlq_count, 1);
    assert_eq!(rag.queue_stats().failed_events_total, 1);
    assert!(srv_flaky.recorded().is_empty());

    // 2. Attach Tokio handle while embedder still returns HTTP 503 -> DLQ replay stays failing.
    rag.attach_tokio_handle(rt.handle().clone());
    let rep_fail = rag.replay_dlq(Some("pol-flaky-dense"), 10)?;
    assert_eq!(rep_fail.attempted, 1);
    assert_eq!(rep_fail.recovered, 0);
    assert_eq!(rep_fail.still_failing, 1);
    assert_eq!(srv_flaky.recorded().len(), 1);

    // 3. Heal embedder -> DLQ replay recovers pol-flaky-dense and writes its vectors.
    srv_flaky.set_fail_503(false);
    let rep_ok = rag.replay_dlq(None, 1)?;
    assert_eq!(rep_ok.attempted, 1);
    assert_eq!(rep_ok.recovered, 1);
    assert_eq!(rep_ok.still_failing, 0);
    assert_eq!(rag.stats("pol-flaky-dense")?.indexed_objects, 1);
    assert_eq!(rag.stats("pol-flaky-dense")?.dlq_count, 0);
    let items = query_chunks(&tr, tid_dense, "kb", "docs/resilience.md")?;
    assert!(!items.is_empty());
    assert_eq!(items[0].get("emb"), Some(&AttributeValue::V(vec_ok)));
    Ok(())
}

struct HookedObjectReader {
    payload: Vec<u8>,
    on_read: Box<dyn Fn() + Send + Sync>,
}

impl AutoRagObjectReader for HookedObjectReader {
    fn read_object(
        &self,
        _bucket: &str,
        _object_key: &str,
        _dataset_hint: Option<DatasetId>,
        _max_bytes: u64,
    ) -> Result<Option<Vec<u8>>> {
        (self.on_read)();
        Ok(Some(self.payload.clone()))
    }
}

#[test]
fn policy_updated_to_zero_egress_or_deleted_during_shared_fetch_blocks_stale_egress() -> Result<()>
{
    let (_dir, _owner, tr) = open_test_runtime()?;
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("tokio runtime");
    let rag: &Arc<AutoRagRuntime> = tr.auto_rag();
    rag.attach_tokio_handle(rt.handle().clone());

    let vec_stay = vec![0.6, 0.8];
    let srv_stay = MockEmbedServer::start(vec_stay.clone(), false);
    let srv_zero = MockEmbedServer::start(vec![1.0, 0.0], false);
    let srv_del = MockEmbedServer::start(vec![0.0, 1.0], false);

    let pol_stay = mk_policy(
        "pol-1-stay",
        "docs/",
        "rag_fetch_stay",
        Some((
            rag,
            2,
            contracts::embedding::EmbeddingProviderKind::OpenAiCompatible {
                endpoint_url: srv_stay.url(),
                model: "embed-stay".into(),
                credentials: None,
            },
        )),
    );
    let pol_to_zero = mk_policy(
        "pol-2-to-zero",
        "docs/",
        "rag_fetch_zero",
        Some((
            rag,
            2,
            contracts::embedding::EmbeddingProviderKind::OpenAiCompatible {
                endpoint_url: srv_zero.url(),
                model: "embed-stale-zero".into(),
                credentials: None,
            },
        )),
    );
    let pol_to_del = mk_policy(
        "pol-3-to-del",
        "docs/",
        "rag_fetch_del",
        Some((
            rag,
            2,
            contracts::embedding::EmbeddingProviderKind::OpenAiCompatible {
                endpoint_url: srv_del.url(),
                model: "embed-stale-del".into(),
                credentials: None,
            },
        )),
    );

    let tid_stay = TableId(9121);
    let tid_zero = TableId(9122);
    let tid_del = TableId(9123);
    rag.ensure_table(tid_stay, &pol_stay)?;
    rag.ensure_table(tid_zero, &pol_to_zero)?;
    rag.ensure_table(tid_del, &pol_to_del)?;
    rag.upsert_policy(&pol_stay, UpsertPrecondition::Any)?;
    rag.upsert_policy(&pol_to_zero, UpsertPrecondition::Any)?;
    rag.upsert_policy(&pol_to_del, UpsertPrecondition::Any)?;

    let rag_hook = Arc::clone(rag);
    let updated_zero = mk_policy("pol-2-to-zero", "docs/", "rag_fetch_zero", None);
    rag.attach_object_reader(Arc::new(HookedObjectReader {
        payload: b"# Fetch Race\nPolicy switched to zero-egress or deleted during fetch.".to_vec(),
        on_read: Box::new(move || {
            rag_hook
                .upsert_policy(&updated_zero, UpsertPrecondition::Any)
                .expect("update pol-2-to-zero to zero-egress during fetch");
            rag_hook
                .delete_policy("pol-3-to-del")
                .expect("delete pol-3-to-del during fetch");
        }),
    }));

    assert!(rag.enqueue_cloud_event(
        mk_event(
            "evt-fetch-race",
            "io.gamja.storage.object.put",
            1_700_000_020_000,
            "docs/fetch-race.md",
        ),
        None,
    )?);
    assert_eq!(rag.drain_pending()?, 1);

    // Only pol-1-stay calls its dense endpoint; superseded dense endpoints receive 0 calls.
    assert_eq!(srv_stay.recorded().len(), 1);
    assert!(
        srv_zero.recorded().is_empty(),
        "policy updated to zero-egress during fetch must not call stale dense endpoint"
    );
    assert!(
        srv_del.recorded().is_empty(),
        "policy deleted during fetch must not call stale dense endpoint"
    );

    let items_stay = query_chunks(&tr, tid_stay, "kb", "docs/fetch-race.md")?;
    assert!(!items_stay.is_empty());
    assert_eq!(items_stay[0].get("emb"), Some(&AttributeValue::V(vec_stay)));

    let items_zero = query_chunks(&tr, tid_zero, "kb", "docs/fetch-race.md")?;
    assert!(!items_zero.is_empty());
    assert!(
        !items_zero[0].contains_key("emb"),
        "updated zero-egress policy must not write dense vectors"
    );

    assert!(query_chunks(&tr, tid_del, "kb", "docs/fetch-race.md")?.is_empty());
    assert!(rag.get_policy("pol-3-to-del")?.is_none());
    assert!(
        rag.list_dlq(Some("pol-3-to-del"), DLQ_PAGE_SIZE, None)?
            .entries
            .is_empty()
    );
    Ok(())
}

fn wait_until_writer_parked_on_policy_gate(rag: &AutoRagRuntime) {
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while rag.policy_gate().try_read().is_some() {
        assert!(
            std::time::Instant::now() < deadline,
            "timed out waiting for policy mutation to park on policy_gate.write()"
        );
        std::thread::yield_now();
    }
}

#[test]
fn policy_updated_to_zero_egress_at_dispatch_boundary_blocks_stale_egress() -> Result<()> {
    let (_dir, _owner, tr) = open_test_runtime()?;
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("tokio runtime");
    let rag: &Arc<AutoRagRuntime> = tr.auto_rag();
    rag.attach_tokio_handle(rt.handle().clone());

    let vec_first = vec![0.8, 0.6];
    let (req_arrived_tx, req_arrived_rx) = std::sync::mpsc::channel::<()>();
    let (release_srv_tx, release_srv_rx) = std::sync::mpsc::channel::<()>();
    let release_srv_rx = Mutex::new(release_srv_rx);
    let srv_a = MockEmbedServer::start_with_hook(
        vec_first.clone(),
        false,
        Some(Arc::new(move || {
            let _ = req_arrived_tx.send(());
            let _ = release_srv_rx.lock().recv();
        })),
    );
    let srv_b = MockEmbedServer::start(vec![1.0, 0.0], false);

    let pol_a = mk_policy(
        "pol-a-first",
        "docs/",
        "rag_mid_a",
        Some((
            rag,
            2,
            contracts::embedding::EmbeddingProviderKind::OpenAiCompatible {
                endpoint_url: srv_a.url(),
                model: "embed-first".into(),
                credentials: None,
            },
        )),
    );
    let pol_b = mk_policy(
        "pol-b-to-zero",
        "docs/",
        "rag_mid_b",
        Some((
            rag,
            2,
            contracts::embedding::EmbeddingProviderKind::OpenAiCompatible {
                endpoint_url: srv_b.url(),
                model: "embed-stale-b".into(),
                credentials: None,
            },
        )),
    );

    let tid_a = TableId(9131);
    let tid_b = TableId(9132);
    rag.ensure_table(tid_a, &pol_a)?;
    rag.ensure_table(tid_b, &pol_b)?;
    rag.upsert_policy(&pol_a, UpsertPrecondition::Any)?;
    rag.upsert_policy(&pol_b, UpsertPrecondition::Any)?;

    assert!(
        rag.enqueue_cloud_event(
            mk_event(
                "evt-mid-loop-update",
                "io.gamja.storage.object.put",
                1_700_000_030_000,
                "docs/mid-loop.md",
            ),
            Some(
                b"# Mid-Loop Update\nEarlier policy embed serializes with concurrent policy update."
                    .to_vec()
            ),
        )?
    );

    let rag_drain = Arc::clone(rag);
    let drain_thread = std::thread::spawn(move || rag_drain.drain_pending());

    // Wait until pol-a is actively inside PolicyFencedEmbedder::embed_batch holding policy_gate.read().
    req_arrived_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("pol-a embed request should arrive at srv_a");
    assert!(
        rag.policy_gate().try_write().is_none(),
        "policy_gate read guard must be held across outbound embed dispatch"
    );

    let (mut_done_tx, mut_done_rx) = std::sync::mpsc::channel::<()>();
    let rag_mut = Arc::clone(rag);
    let updated_b_zero = mk_policy("pol-b-to-zero", "docs/", "rag_mid_b", None);
    let mut_thread = std::thread::spawn(move || {
        rag_mut
            .upsert_policy(&updated_b_zero, UpsertPrecondition::Any)
            .expect("update pol-b-to-zero to zero-egress");
        let _ = mut_done_tx.send(());
    });

    // Deterministically prove upsert_policy is parked on policy_gate.write() before releasing srv_a.
    wait_until_writer_parked_on_policy_gate(rag);
    assert!(
        mut_done_rx.try_recv().is_err(),
        "policy update must stay blocked until in-flight authorized embed completes"
    );

    // Release srv_a: writer-preferring policy_gate hands write lock to upsert_policy before pol-b reads.
    release_srv_tx.send(()).expect("release srv_a");
    mut_done_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("policy update completes once pol-a finishes");
    mut_thread.join().expect("join mutation thread");
    assert_eq!(drain_thread.join().expect("join drain thread")?, 1);

    assert_eq!(srv_a.recorded().len(), 1);
    assert!(
        srv_b.recorded().is_empty(),
        "pol-b updated to zero-egress at dispatch boundary must not call stale dense endpoint"
    );

    let items_a = query_chunks(&tr, tid_a, "kb", "docs/mid-loop.md")?;
    assert!(!items_a.is_empty());
    assert_eq!(items_a[0].get("emb"), Some(&AttributeValue::V(vec_first)));

    let items_b = query_chunks(&tr, tid_b, "kb", "docs/mid-loop.md")?;
    assert!(!items_b.is_empty());
    assert!(
        !items_b[0].contains_key("emb"),
        "pol-b updated to zero-egress must not persist dense vectors"
    );
    Ok(())
}

#[test]
fn policy_deleted_at_dispatch_boundary_blocks_stale_egress() -> Result<()> {
    let (_dir, _owner, tr) = open_test_runtime()?;
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("tokio runtime");
    let rag: &Arc<AutoRagRuntime> = tr.auto_rag();
    rag.attach_tokio_handle(rt.handle().clone());

    let vec_first = vec![0.8, 0.6];
    let (req_arrived_tx, req_arrived_rx) = std::sync::mpsc::channel::<()>();
    let (release_srv_tx, release_srv_rx) = std::sync::mpsc::channel::<()>();
    let release_srv_rx = Mutex::new(release_srv_rx);
    let srv_a = MockEmbedServer::start_with_hook(
        vec_first.clone(),
        false,
        Some(Arc::new(move || {
            let _ = req_arrived_tx.send(());
            let _ = release_srv_rx.lock().recv();
        })),
    );
    let srv_c = MockEmbedServer::start(vec![0.0, 1.0], false);

    let pol_a = mk_policy(
        "pol-a-first",
        "docs/",
        "rag_del_a",
        Some((
            rag,
            2,
            contracts::embedding::EmbeddingProviderKind::OpenAiCompatible {
                endpoint_url: srv_a.url(),
                model: "embed-first".into(),
                credentials: None,
            },
        )),
    );
    let pol_c = mk_policy(
        "pol-c-to-del",
        "docs/",
        "rag_del_c",
        Some((
            rag,
            2,
            contracts::embedding::EmbeddingProviderKind::OpenAiCompatible {
                endpoint_url: srv_c.url(),
                model: "embed-stale-c".into(),
                credentials: None,
            },
        )),
    );

    let tid_a = TableId(9135);
    let tid_c = TableId(9136);
    rag.ensure_table(tid_a, &pol_a)?;
    rag.ensure_table(tid_c, &pol_c)?;
    rag.upsert_policy(&pol_a, UpsertPrecondition::Any)?;
    rag.upsert_policy(&pol_c, UpsertPrecondition::Any)?;

    assert!(
        rag.enqueue_cloud_event(
            mk_event(
                "evt-mid-loop-delete",
                "io.gamja.storage.object.put",
                1_700_000_035_000,
                "docs/mid-loop-del.md",
            ),
            Some(
                b"# Mid-Loop Delete\nEarlier policy embed serializes with concurrent policy delete."
                    .to_vec()
            ),
        )?
    );

    let rag_drain = Arc::clone(rag);
    let drain_thread = std::thread::spawn(move || rag_drain.drain_pending());

    req_arrived_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("pol-a embed request should arrive at srv_a");
    assert!(
        rag.policy_gate().try_write().is_none(),
        "policy_gate read guard must be held across outbound embed dispatch"
    );

    let (mut_done_tx, mut_done_rx) = std::sync::mpsc::channel::<()>();
    let rag_mut = Arc::clone(rag);
    let mut_thread = std::thread::spawn(move || {
        rag_mut
            .delete_policy("pol-c-to-del")
            .expect("delete pol-c-to-del");
        let _ = mut_done_tx.send(());
    });

    // Deterministically prove delete_policy is parked on policy_gate.write() before releasing srv_a.
    wait_until_writer_parked_on_policy_gate(rag);
    assert!(
        mut_done_rx.try_recv().is_err(),
        "policy delete must stay blocked until in-flight authorized embed completes"
    );

    // Release srv_a: writer-preferring policy_gate hands write lock to delete_policy before pol-c reads.
    release_srv_tx.send(()).expect("release srv_a");
    mut_done_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("policy delete completes once pol-a finishes");
    mut_thread.join().expect("join mutation thread");
    assert_eq!(drain_thread.join().expect("join drain thread")?, 1);

    assert_eq!(srv_a.recorded().len(), 1);
    assert!(
        srv_c.recorded().is_empty(),
        "pol-c deleted at dispatch boundary must not call stale dense endpoint"
    );

    let items_a = query_chunks(&tr, tid_a, "kb", "docs/mid-loop-del.md")?;
    assert!(!items_a.is_empty());
    assert_eq!(items_a[0].get("emb"), Some(&AttributeValue::V(vec_first)));
    assert!(query_chunks(&tr, tid_c, "kb", "docs/mid-loop-del.md")?.is_empty());
    assert!(rag.get_policy("pol-c-to-del")?.is_none());
    assert!(
        rag.list_dlq(Some("pol-c-to-del"), DLQ_PAGE_SIZE, None)?
            .entries
            .is_empty()
    );
    Ok(())
}

#[test]
fn revision_fence_blocks_superseded_embedder_before_egress() -> Result<()> {
    let (_dir, _owner, tr) = open_test_runtime()?;
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("tokio runtime");
    let rag: &Arc<AutoRagRuntime> = tr.auto_rag();
    rag.attach_tokio_handle(rt.handle().clone());

    let srv = MockEmbedServer::start(vec![1.0, 0.0], false);
    let pol = mk_policy(
        "pol-fenced",
        "docs/",
        "rag_fenced",
        Some((
            rag,
            2,
            contracts::embedding::EmbeddingProviderKind::OpenAiCompatible {
                endpoint_url: srv.url(),
                model: "embed-fenced".into(),
                credentials: None,
            },
        )),
    );
    let tid = TableId(9141);
    rag.ensure_table(tid, &pol)?;
    rag.upsert_policy(&pol, UpsertPrecondition::Any)?;
    let pol = rag.get_policy(&pol.policy_id)?.ok_or(Error::NotFound)?;

    // Build a worker pinned to the pre-mutation epoch, then mutate the policy to zero-egress.
    let stale_epoch = rag.policy_epoch();
    let stale_worker = rag.worker_for_policy(&pol, stale_epoch)?;
    rag.upsert_policy(
        &mk_policy("pol-fenced", "docs/", "rag_fenced", None),
        UpsertPrecondition::Any,
    )?;

    let evt = contracts::auto_rag::AutoRagObjectEvent::from_cloud_event(
        &mk_event(
            "evt-fenced",
            "io.gamja.storage.object.put",
            1_700_000_040_000,
            "docs/fenced.md",
        ),
        Some(b"# Fenced\nMust not send to stale dense endpoint.".to_vec()),
    )?;
    let res = stale_worker.process_event_for_policy(&pol, &evt);
    assert!(
        matches!(res, Err(ref err) if table::auto_rag::PolicyRevisionSuperseded::is_err(err)),
        "expected PolicyRevisionSuperseded, got {res:?}"
    );
    assert!(
        srv.recorded().is_empty(),
        "fenced embedder must abort before any outbound HTTP call"
    );
    assert!(
        rag.list_dlq(Some("pol-fenced"), DLQ_PAGE_SIZE, None)?
            .entries
            .is_empty()
    );
    Ok(())
}

fn publication_runtime(tr: &TableRuntime) -> (AutoRagRuntime, Arc<FaultBridge>) {
    let bridge = FaultBridge::new(tr);
    let engine = TableEngine::with_bridge(
        tr.engine().store().clone(),
        bridge.clone(),
        Arc::clone(tr.engine().slab_port()),
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    );
    (AutoRagRuntime::new(engine, 2), bridge)
}

fn publication_put(count: usize) -> contracts::auto_rag::AutoRagObjectEvent {
    contracts::auto_rag::AutoRagObjectEvent {
        event_id: "pending".into(),
        kind: contracts::auto_rag::AutoRagEventKind::Put,
        bucket: "kb".into(),
        object_key: "docs/pending.md".into(),
        etag: Some("pending".into()),
        content_type: Some("text/plain".into()),
        timestamp_ms: 123,
        payload: None,
        source_chunks: Some(
            (0..count)
                .map(|i| format!("chunk {i}").into_bytes())
                .collect(),
        ),
    }
}

#[test]
fn publication_recovery_cancels_dropped_initial_target_and_unblocks_queue() -> Result<()> {
    use contracts::auto_rag::AUTO_RAG_PUBLICATION_PREFIX;
    let fixture = TestFixture::open(4)?;
    let id = TableId(9117);
    let tr = fixture.table_router().engine_for_table(id)?;
    let (rag, bridge) = publication_runtime(&tr);
    let policy = mk_policy("pol-dropped", "docs/", "rag_dropped", None);
    rag.ensure_table(id, &policy)?;
    rag.upsert_policy(&policy, UpsertPrecondition::Any)?;
    let policy = rag.get_policy(&policy.policy_id)?.ok_or(Error::NotFound)?;
    let other = mk_policy("pol-other", "other/", "rag_other", None);
    let other_id = TableId(9118);
    rag.ensure_table(other_id, &other)?;
    rag.upsert_policy(&other, UpsertPrecondition::Any)?;
    let worker = rag.zero_egress_worker();
    let fabric = tr
        .pool_runtime()
        .pool()
        .blob()
        .fabric()
        .expect("fixture fabric")
        .clone();
    let cas = fabric.cas_index();
    assert_eq!(cas.live_bytes(), 0);
    *bridge.interrupt.lock() = Some((id, false));
    let interrupted = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        worker.process_event_for_policy(&policy, &publication_put(256))
    }));
    assert!(interrupted.is_err());
    assert!(bridge.interrupt.lock().is_none());
    let pending = || {
        tr.engine()
            .store()
            .snapshot()?
            .scan_prefix(AUTO_RAG_PUBLICATION_PREFIX, None, 16)
    };
    assert!(pending()?.entries.len() >= 3);
    assert!(cas.live_bytes() > 0);
    // A missing dependency on a live table cannot certify cancellation.
    *bridge.before_write.lock() = Some(Box::new(|| Err(Error::NotFound)));
    assert!(matches!(
        worker.recover_publications(1),
        Err(Error::NotFound)
    ));
    assert!(cas.live_bytes() > 0);
    tr.engine().delete_table(id)?;
    let event = mk_event(
        "other",
        "io.gamja.storage.object.put",
        1_700_000_010_000,
        "other/good.md",
    );
    assert!(rag.enqueue_cloud_event(event, Some(b"still running".to_vec()))?);
    assert_eq!(worker.recover_publications(1)?, 1);
    assert_eq!(worker.recover_publications(1)?, 0);
    assert!(pending()?.entries.is_empty());
    assert_eq!(cas.live_bytes(), 0);
    assert_eq!(rag.stats(&policy.policy_id)?.indexed_objects, 0);
    assert_eq!(rag.step_once(1)?, 1);
    assert_eq!(rag.stats(&other.policy_id)?.indexed_objects, 1);
    assert!(!query_chunks(&tr, other_id, "kb", "other/good.md")?.is_empty());
    Ok(())
}

#[test]
fn publication_recovery_acknowledges_committed_dlq_replay_once() -> Result<()> {
    let fixture = TestFixture::open(4)?;
    let id = TableId(9119);
    let tr = fixture.table_router().engine_for_table(id)?;
    let policy = mk_policy("pol-replay", "docs/", "rag_replay", None);
    let pid = &policy.policy_id;
    {
        let (rag, bridge) = publication_runtime(&tr);
        rag.ensure_table(id, &policy)?;
        rag.upsert_policy(&policy, UpsertPrecondition::Any)?;
        let policy = rag.get_policy(pid)?.ok_or(Error::NotFound)?;
        let worker = rag.zero_egress_worker();
        worker.record_policy_failure(&policy, &publication_put(1), &Error::NotFound)?;
        assert_eq!(rag.stats(pid)?.dlq_count, 1);
        *bridge.interrupt.lock() = Some((id, true));
        let interrupted = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            rag.replay_dlq(Some(pid), 1)
        }));
        assert!(interrupted.is_err());
        assert!(bridge.interrupt.lock().is_none());
        assert_eq!(query_chunks(&tr, id, "kb", "docs/pending.md")?.len(), 1);
        assert_eq!(rag.list_dlq(Some(pid), 1, None)?.entries.len(), 1);
        assert_eq!(rag.stats(pid)?.indexed_objects, 0);
    }
    let recovered = tr.auto_rag();
    let worker = recovered.zero_egress_worker();
    let policy = recovered.get_policy(pid)?.ok_or(Error::NotFound)?;
    // Keep a second failure pending so a saturating decrement cannot hide
    // a duplicate acknowledgement, and verify the exact surviving key.
    let mut other = publication_put(1);
    other.event_id = "other".into();
    other.object_key = "docs/other.md".into();
    let remaining = worker
        .record_policy_failure(&policy, &other, &Error::NotFound)?
        .dlq_entry_id
        .expect("second DLQ entry");
    assert_eq!(recovered.stats(pid)?.dlq_count, 2);
    for count in [1, 0] {
        assert_eq!(worker.recover_publications(1)?, count);
        let entries = recovered.list_dlq(Some(pid), 2, None)?.entries;
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].entry_id, remaining);
        let stats = recovered.stats(pid)?;
        assert_eq!(
            (stats.dlq_count, stats.indexed_objects, stats.failed_events),
            (1, 1, 2)
        );
        assert!(stats.last_error.is_some());
    }
    assert_eq!(recovered.replay_dlq(Some(pid), 1)?.recovered, 1);
    assert!(recovered.list_dlq(Some(pid), 1, None)?.entries.is_empty());
    assert_eq!(recovered.stats(pid)?.dlq_count, 0);
    assert!(recovered.stats(pid)?.last_error.is_none());
    Ok(())
}

#[test]
fn policy_binding_rejects_stale_console_operations_on_the_authority() -> Result<()> {
    use contracts::auto_rag::{PolicyOwner, rpc::PolicyMutation};
    let fixture = TestFixture::open(4)?;
    let rpc = AgentAutoRagRpc::new(fixture.table_router());
    let policy = mk_policy("guarded", "docs/", "rag_guarded", None);
    let call = |change| {
        rpc.handle(AutoRagRpcReq::Mutate {
            policy_id: policy.policy_id.clone(),
            change,
        })
    };
    let put = |principal: &str, expected| PolicyMutation::Upsert {
        provider_etag: None,
        policy: Box::new(policy.clone()),
        principal: principal.into(),
        expected,
    };
    let create = |name: &str| -> Result<_> {
        let AutoRagRpcResp::Status(Some(reply)) = call(put(name, None))? else {
            panic!("expected status")
        };
        Ok(reply.policy.binding.unwrap())
    };
    let first = create("alice")?;
    let AutoRagRpcResp::Status(Some(updated)) = call(put("alice", Some(first.clone())))? else {
        panic!("expected status")
    };
    let next = updated.policy.binding.unwrap();
    assert_eq!(next, first.next_revision()?);
    assert!(
        call(PolicyMutation::Delete {
            expected: first.clone()
        })
        .is_err()
    );
    call(PolicyMutation::Delete { expected: next })?;
    let current = create("bob")?;
    assert_ne!(first.incarnation, current.incarnation);
    assert_eq!(first.revision, current.revision);
    assert_eq!(current.owner, PolicyOwner::User("bob".into()));
    for change in [
        put("alice", None),
        put("alice", Some(first.clone())),
        PolicyMutation::Delete {
            expected: first.clone(),
        },
        PolicyMutation::Replay {
            expected: first,
            entry_id: None,
            limit: 1,
        },
    ] {
        assert!(matches!(call(change), Err(Error::Conflict(_))));
        assert_eq!(
            rpc.authority_engine()?
                .auto_rag()
                .status(&policy.policy_id)?
                .policy
                .binding
                .as_ref(),
            Some(&current)
        );
    }
    Ok(())
}

#[test]
fn keyless_recovery_requires_exact_review_and_current_instance() -> Result<()> {
    use contracts::auto_rag::{
        PolicyBinding, PolicyOwner, SourceOwner,
        rpc::{PolicyMutation, RecoveryWrite},
    };
    let fx = TestFixture::open(4)?;
    let router = fx.table_router();
    let rpc = AgentAutoRagRpc::new(router.clone());
    let engine = rpc.authority_engine()?;
    let rt = engine.auto_rag();
    let reader = Arc::new(CountingObjectReader::new(b""));
    let policy = mk_policy("keyless", "docs/", "old_chunks", None);
    rt.zero_egress_worker().replace_policy(&policy, None)?;
    let call = |change| {
        rpc.handle(AutoRagRpcReq::Mutate {
            policy_id: policy.policy_id.clone(),
            change,
        })
    };
    let scan = || match call(PolicyMutation::Preflight)? {
        AutoRagRpcResp::Preflight(records) => Ok(records),
        _ => Err(Error::Unauthorized),
    };
    let original = scan()?.pop().unwrap();
    let mut write = RecoveryWrite {
        review: original,
        credentials: None,
        target_table: "fresh_chunks".into(),
        source: SourceOwner {
            account_id: "team-a".into(),
            dataset: 3,
            revision: 1,
            owner_generation: 7,
        },
        binding: Some(PolicyBinding::new(PolicyOwner::Staged("alice".into()))?),
    };
    let replace = |w: &RecoveryWrite| call(PolicyMutation::Rebind(Box::new(w.clone())));
    assert!(replace(&write).is_err());
    rt.attach_object_reader(reader.clone());
    write.review = scan()?.pop().unwrap();
    write.source.owner_generation += 1;
    assert!(replace(&write).is_err());
    write.source.owner_generation -= 1;
    assert!(replace(&write).is_err());
    assert_eq!(rt.get_policy("keyless")?, Some(policy.clone()));
    write.review = scan()?.pop().unwrap();
    assert!(matches!(replace(&write)?, AutoRagRpcResp::Unit));
    assert!(scan()?.is_empty());
    assert!(replace(&write).is_err());
    let next = rt.get_policy("keyless")?.unwrap();
    assert_eq!(next.source_owner, Some(write.source));
    assert!(next.needs_adoption());
    assert_eq!(next.target_table, "fresh_chunks");
    assert_eq!(reader.read_count(), 0);
    Ok(())
}

#[test]
fn reserved_recovery_fences_borrowed_job_and_rebuilds_without_inheriting_progress() -> Result<()> {
    use contracts::auto_rag::{
        bucket_auto_index_policy_id,
        rpc::{PolicyMutation, RecoveryWrite},
    };
    let fx = TestFixture::open(4)?;
    let router = fx.table_router();
    let rpc = AgentAutoRagRpc::new(router.clone());
    let engine = rpc.authority_engine()?;
    let rt = engine.auto_rag();
    rt.attach_object_reader(Arc::new(CountingObjectReader::new(b"")));
    let id = bucket_auto_index_policy_id("kb")?;
    let mut old = mk_policy("legacy", "", "borrowed_chunks", None);
    old.policy_id = id.clone();
    let borrowed = router.create_table(&default_rag_table_schema(TableId(1), &old)?.into())?;
    let mut job = AutoRagRuntime::fresh_job(&old, borrowed.id, 10, 10);
    job.owned = false;
    job.backfill_done = true;
    job.backfill_indexed = 42;
    let worker = rt.zero_egress_worker();
    worker.put_bucket_policy_and_job(&old, &job, None)?;
    assert!(rpc.enabled_policy_filters()?.is_empty());
    let call = |change| {
        rpc.handle(AutoRagRpcReq::Mutate {
            policy_id: id.clone(),
            change,
        })
    };
    let scan = || {
        let AutoRagRpcResp::Preflight(mut rows) = call(PolicyMutation::Preflight)? else {
            return Err(Error::Unauthorized);
        };
        Ok(RecoveryWrite {
            review: rows.pop().unwrap(),
            source: rt.live_owner("kb")?,
            credentials: None,
            binding: None,
            target_table: "fresh_index".into(),
        })
    };
    let stale = scan()?;
    job.updated_at_ms += 1;
    worker.put_bucket_policy_and_job(&old, &job, Some(&old))?;
    assert!(call(PolicyMutation::Rebind(Box::new(stale))).is_err());
    assert_eq!(worker.get_bucket_job("kb")?, Some(job.clone()));
    assert!(
        call(PolicyMutation::Adopt {
            principal: "alice".into()
        })
        .is_err()
    );
    let mut collision = scan()?;
    collision.target_table = old.target_table.clone();
    assert!(call(PolicyMutation::Rebind(Box::new(collision))).is_err());
    call(PolicyMutation::Rebind(Box::new(scan()?)))?;
    let fresh = worker.get_bucket_job("kb")?.unwrap();
    assert!(fresh.owned && !fresh.backfill_done && fresh.backfill_cursor_after_key.is_none());
    assert_eq!(fresh.backfill_indexed, 0);
    assert_ne!(fresh.active_table_id, borrowed.id);
    assert_eq!(router.get_table_schema(borrowed.id)?.name, old.target_table);
    assert!(worker.credential_preflight()?.is_empty());
    Ok(())
}

fn legacy_inline_frame(old: &AutoRagPolicy) -> Result<Vec<u8>> {
    use contracts::auto_rag::codec::{AUTO_RAG_POLICY_MAGIC, inline_fixture};
    use model::binary::seal_blake3_frame;
    let mut body = inline_fixture(old, 2)?;
    let pos = body.windows(6).position(|w| w == b"bge-m3").unwrap() + 6;
    body.splice(pos..=pos, [1, 0, 3, b'o', b'l', b'd']);
    Ok(seal_blake3_frame(AUTO_RAG_POLICY_MAGIC, &body))
}

#[test]
fn recovered_reserved_secret_can_only_be_retained_on_disable() -> Result<()> {
    use contracts::auto_rag::{
        AUTO_RAG_POLICY_PREFIX, bucket_auto_index_policy_id,
        rpc::{PolicyMutation, RecoveryWrite},
    };
    let fx = TestFixture::open(4)?;
    let id = bucket_auto_index_policy_id("kb")?;
    let mut old = mk_policy("legacy", "", "old_index", None);
    old.policy_id = id.clone();
    let raw = legacy_inline_frame(&old)?;
    let key = [AUTO_RAG_POLICY_PREFIX, id.as_bytes()].concat();
    let credentials = Some(contracts::auto_rag::SecretRef {
        secret_arn: "arn:gamja:secretsmanager:us-east-1:team-a:secret:fresh".into(),
        role_arn: "arn:gamja:iam::team-a:role/embed".into(),
    });
    let rpc = AgentAutoRagRpc::new(fx.table_router_with_config(
        crate::table_runtime::TableRuntimeConfig {
            ..Default::default()
        },
    ));
    let engine = rpc.authority_engine()?;
    let rt = engine.auto_rag();
    rt.attach_object_reader(Arc::new(CountingObjectReader::new(b"")));
    engine
        .engine()
        .store()
        .transaction(|tx| tx.put(&key, &raw))?;
    let call = |change| {
        rpc.handle(AutoRagRpcReq::Mutate {
            policy_id: id.clone(),
            change,
        })
    };
    let AutoRagRpcResp::Preflight(mut rows) = call(PolicyMutation::Preflight)? else {
        panic!("expected preflight")
    };
    call(PolicyMutation::Rebind(Box::new(RecoveryWrite {
        review: rows.pop().unwrap(),
        source: rt.live_owner("kb")?,
        credentials: credentials.clone(),
        binding: None,
        target_table: "fresh_index".into(),
    })))?;
    let worker = rt.zero_egress_worker();
    let bound = worker.get_policy(&id)?.unwrap();
    assert!(bound.enabled);
    assert_eq!(
        rt.provider("team-a", bound.provider_id.as_deref().unwrap())?
            .credentials(),
        credentials.as_ref()
    );
    let mut toggle: contracts::auto_rag::PutBucketAutoIndexReq =
        serde_json::from_str(r#"{"bucket":"kb","enabled":false}"#).unwrap();
    assert!(!rt.put_bucket_auto_index(&toggle)?.enabled);
    let disabled = worker.get_policy(&id)?.unwrap();
    assert_eq!(disabled.provider_id, bound.provider_id);
    toggle.enabled = true;
    assert!(matches!(
        rt.put_bucket_auto_index(&toggle),
        Err(Error::Unauthorized)
    ));
    toggle.enabled = false;
    toggle.provider_id = Some("other".into());
    assert!(matches!(
        rt.put_bucket_auto_index(&toggle),
        Err(Error::Unauthorized)
    ));
    assert_eq!(worker.get_policy(&id)?, Some(disabled));
    Ok(())
}

#[test]
fn legacy_replacement_uses_only_resolved_credential_after_activation() -> Result<()> {
    use contracts::auto_rag::{
        AUTO_RAG_POLICY_PREFIX, PolicyBinding, PolicyOwner, SecretRef,
        rpc::{PolicyMutation, RecoveryWrite},
    };
    let fixture = TestFixture::open(4)?;
    let rpc = AgentAutoRagRpc::new(fixture.table_router());
    let engine = rpc.authority_engine()?;
    let rt = engine.auto_rag();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    rt.attach_tokio_handle(runtime.handle().clone());
    let srv = MockEmbedServer::start(vec![0.5; 4], false);
    let old = mk_policy("legacy", "docs/", "old_index", None);
    let raw = legacy_inline_frame(&old)?;
    let mut body = model::binary::verify_blake3_frame(
        &raw,
        contracts::auto_rag::codec::AUTO_RAG_POLICY_MAGIC,
        2,
    )?
    .to_vec();
    let url = srv.url();
    let old_url = b"https://example.com/embed";
    let pos = body
        .windows(old_url.len())
        .position(|w| w == old_url)
        .unwrap();
    body.splice(
        pos - 2..pos + old_url.len(),
        (url.len() as u16)
            .to_be_bytes()
            .into_iter()
            .chain(url.bytes()),
    );
    let raw =
        model::binary::seal_blake3_frame(contracts::auto_rag::codec::AUTO_RAG_POLICY_MAGIC, &body);
    let key = [AUTO_RAG_POLICY_PREFIX, b"legacy"].concat();
    engine
        .engine()
        .store()
        .transaction(|tx| tx.put(&key, &raw))?;
    let calls = Arc::new(AtomicUsize::new(0));
    let fetched = calls.clone();
    rt.secrets
        .store(Some(crate::table_runtime::EmbeddingSecrets::fixture(
            move |req| {
                assert_eq!(req.account_id, "team-a");
                assert_eq!(req.role_arn, "arn:gamja:iam::team-a:role/embed");
                fetched.fetch_add(1, Ordering::Relaxed);
                Ok(transport::id_vault_rpc::ResolvedServiceSecret {
                    value: zeroize::Zeroizing::new(br#"{"api_key":"replacement"}"#.to_vec()),
                })
            },
        )));
    assert!(rpc.enabled_policy_filters()?.is_empty());
    assert!(rpc.handle(AutoRagRpcReq::ListPolicies).is_err());
    let call = |change| {
        rpc.handle(AutoRagRpcReq::Mutate {
            policy_id: "legacy".into(),
            change,
        })
    };
    let scan = || match call(PolicyMutation::Preflight)? {
        AutoRagRpcResp::Preflight(rows) => Ok(rows),
        _ => Err(Error::Unauthorized),
    };
    let staged = PolicyBinding::new(PolicyOwner::Staged("alice".into()))?;
    let replace = || {
        call(PolicyMutation::Rebind(Box::new(RecoveryWrite {
            review: scan()?.pop().unwrap(),
            source: contracts::auto_rag::SourceOwner {
                account_id: "team-a".into(),
                dataset: 3,
                revision: 1,
                owner_generation: 7,
            },
            credentials: Some(SecretRef {
                secret_arn: "arn:gamja:secretsmanager:us-east-1:team-a:secret:fresh".into(),
                role_arn: "arn:gamja:iam::team-a:role/embed".into(),
            }),
            target_table: "recovered_index".into(),
            binding: Some(staged.clone()),
        })))
    };
    assert!(replace().is_err());
    assert_eq!(
        &engine.engine().store().snapshot()?.get(&key)?.unwrap()[..],
        raw
    );
    rt.attach_object_reader(Arc::new(CountingObjectReader::new(
        b"verified replacement document",
    )));
    replace()?;
    assert!(scan()?.is_empty());
    assert!(rpc.enabled_policy_filters()?.is_empty());
    assert_eq!(calls.load(Ordering::Relaxed), 0);
    assert!(srv.recorded().is_empty());
    call(PolicyMutation::Activate {
        expected: staged.clone(),
    })?;
    assert_eq!(
        rt.get_policy("legacy")?.unwrap().binding,
        Some(staged.activate()?)
    );
    assert!(rpc.enabled_policy_filters()?.contains_key("kb"));
    rt.process_outbox_event(mk_event(
        "after-recovery",
        "io.gamja.storage.object.put",
        1_700_000_001_000,
        "docs/current.md",
    ))?;
    assert_eq!(calls.load(Ordering::Relaxed), 1);
    assert_eq!(
        srv.recorded()[0].auth_header.as_deref(),
        Some("Bearer replacement")
    );
    assert_eq!(rt.stats("legacy")?.indexed_objects, 1);
    Ok(())
}

#[test]
fn registry_is_account_scoped_and_blocks_delete_until_detached() -> Result<()> {
    use contracts::embedding::{EmbeddingProviderSpec as Spec, ProviderRequest::*};
    let fx = TestFixture::open(4)?;
    let rpc = AgentAutoRagRpc::new(fx.table_router());
    let call = |account: &str, request| -> Result<_> {
        let AutoRagRpcResp::Providers(rows) = rpc.handle(AutoRagRpcReq::Provider {
            account: account.into(),
            request,
        })?
        else {
            panic!("unexpected provider reply")
        };
        Ok(rows)
    };
    let get = || GetEmbeddingProvider {
        provider_id: "local".into(),
    };
    let delete = || DeleteEmbeddingProvider {
        provider_id: "local".into(),
    };
    assert!(
        call(
            "team-a",
            CreateEmbeddingProvider(Spec::deterministic("local", 0, 0))
        )
        .is_err()
    );
    let rows = call(
        "team-a",
        CreateEmbeddingProvider(Spec::deterministic("local", 384, 17)),
    )?;
    assert!(!rows[0].row_etag.is_empty());
    assert_eq!(call("team-a", get())?, rows);
    assert!(matches!(call("team-b", get()), Err(Error::NotFound)));
    let other = call(
        "team-b",
        CreateEmbeddingProvider(Spec::deterministic("local", 1024, 8)),
    )?;
    assert_eq!(call("team-b", ListEmbeddingProviders)?, other);
    assert!(call("team-a", CreateEmbeddingProvider(other[0].clone())).is_err());
    let authority = rpc.authority_engine()?;
    let rt = authority.auto_rag();
    rt.attach_object_reader(Arc::new(CountingObjectReader::new(b"")));
    let mut policy = mk_policy("attached", "docs/", "provider_docs", None);
    policy.provider_id = Some("local".into());
    policy.enabled = false;
    policy.source_owner = Some(rt.live_owner("kb")?);
    let publish = |etag| {
        rpc.handle(AutoRagRpcReq::Mutate {
            policy_id: policy.policy_id.clone(),
            change: contracts::auto_rag::rpc::PolicyMutation::Upsert {
                policy: Box::new(policy.clone()),
                provider_etag: Some(etag),
                expected: None,
                principal: "alice".into(),
            },
        })
    };
    assert!(publish(other[0].row_etag.clone()).is_err());
    publish(rows[0].row_etag.clone())?;
    assert!(matches!(call("team-a", delete()), Err(Error::Conflict(_))));
    call("team-b", delete())?;
    rt.delete_policy("attached")?;
    let worker = rt.zero_egress_worker();
    policy.policy_id = contracts::auto_rag::bucket_auto_index_policy_id("kb")?;
    policy.binding = Some(contracts::auto_rag::PolicyBinding::new(
        contracts::auto_rag::PolicyOwner::Operator,
    )?);
    policy.provider_dims = Some(384);
    worker.stage_index(
        "kb",
        &[7; 32],
        &contracts::auto_rag::bucket::IndexImage {
            owner: [8; 32],
            observed: None,
            next: Some(policy),
            prior_job: None,
            job: None,
            ddl: None,
        },
    )?;
    assert!(matches!(call("team-a", delete()), Err(Error::Conflict(_))));
    worker.release_index("kb", &[7; 32], None)?;
    call("team-a", delete())?;
    for account in ["team-a", "team-b"] {
        assert!(call(account, ListEmbeddingProviders)?.is_empty());
    }
    Ok(())
}

#[test]
fn bound_inline_migration_is_idempotent_and_preserves_secret_scope() -> Result<()> {
    use contracts::auto_rag::{
        AUTO_RAG_POLICY_PREFIX,
        codec::{AUTO_RAG_POLICY_MAGIC, decode_policy, inline_fixture},
    };
    let fx = TestFixture::open(4)?;
    let router = fx.table_router();
    let authority = router.metadata_authority_engine()?;
    let rt = authority.auto_rag();
    rt.attach_object_reader(Arc::new(CountingObjectReader::new(b"")));
    let mut old = mk_policy("existing", "docs/", "existing_docs", None);
    old.source_owner = Some(rt.live_owner("kb")?);
    let mut body = inline_fixture(&old, 4)?;
    let pos = body.windows(6).position(|w| w == b"bge-m3").unwrap() + 6;
    let secret = "arn:gamja:secretsmanager:us-east-1:team-a:secret:embed";
    let role = "arn:gamja:iam::team-a:role/embed";
    let mut field = vec![1];
    for s in [secret, role] {
        field.extend_from_slice(&(s.len() as u16).to_be_bytes());
        field.extend_from_slice(s.as_bytes());
    }
    body.splice(pos..=pos, field);
    let raw = model::binary::seal_blake3_frame(AUTO_RAG_POLICY_MAGIC, &body);
    assert!(decode_policy(&raw).is_err());
    let key = [AUTO_RAG_POLICY_PREFIX, b"existing"].concat();
    let store = authority.engine().store();
    store.transaction(|tx| tx.put(&key, &raw))?;
    let rpc = AgentAutoRagRpc::new(router);
    rpc.authority_engine()?;
    let migrated = store.snapshot()?.get(&key)?.unwrap();
    let policy = decode_policy(&migrated)?;
    assert_eq!(policy.provider_id.as_deref(), Some("policy-existing"));
    assert_eq!(policy.provider_dims, Some(4));
    assert!(
        !migrated
            .windows(secret.len())
            .any(|w| w == secret.as_bytes())
    );
    let spec = rt.provider("team-a", "policy-existing")?;
    assert_eq!(spec.credentials().unwrap().role_arn, role);
    assert!(rt.providers_for("team-b")?.is_empty());
    let convert = || {
        rt.zero_egress_worker()
            .migrate_providers(|account, spec| rt.install_provider(account, spec).map(drop))
    };
    convert()?;
    assert_eq!(&store.snapshot()?.get(&key)?.unwrap()[..], &migrated[..]);
    // Simulate interruption after conditional provider creation, before policy CAS.
    store.transaction(|tx| tx.put(&key, &raw))?;
    convert()?;
    assert_eq!(&store.snapshot()?.get(&key)?.unwrap()[..], &migrated[..]);
    assert_eq!(rt.providers_for("team-a")?, [spec]);
    Ok(())
}
