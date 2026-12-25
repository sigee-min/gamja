#![cfg(feature = "table")]
#![allow(clippy::unwrap_used, clippy::expect_used)]
//! Signed HTTP integration tests for table read option decoding and write ConditionExpression validation.

use auth::{Authority, Config, sigv4::sign_request, static_key::CreateStaticKeyRequest};
use bytes::Bytes;
use contracts::{
    branch::{BranchId, BranchRef, BranchScope, BranchStatus},
    branch_rpc::{BranchRpcReq, BranchRpcResp, StackBranchRpcReq, StackBranchRpcResp},
    table::{
        AbortTransactReq, AttributeType, AttributeValue, BatchGetReq, BatchGetResp,
        BatchGetTableKeys, BatchWriteReq, BatchWriteResp, BranchTableRpcReq, BranchTableRpcResp,
        CommitTransactReq, CompactVectorsReq, CompactVectorsResp, ConditionCheck, DeleteItemReq,
        DeleteItemResp, DistanceMetric, GetItemReq, GetItemResp, HybridQueryReq, HybridQueryResp,
        HybridScoredItem, Item, KeyAttribute, KeySchema, MultiVectorIndexSpec, MultiVectorQueryReq,
        MultiVectorQueryResp, PartitionDirectoryPort, PartitionDirectorySnapshot, PartitionRange,
        PlatformTableClient, PrepareTransactReq, PrepareTransactResp, PutItemReq, PutItemResp,
        QuantizationKind, QueryReq, QueryResp, ScanReq, ScanResp, ScoredTableItem, SparseIndexSpec,
        SparseMetric, SparseTokenizerMode, TableConflict, TableId, TableKey, TableMetricsSnapshot,
        TableName, TableOwnership, TablePort, TableScanPort, TableSchema, TableSpec,
        TransactWriteAction, TransactWriteReq, TransactWriteResp, UpdateItemReq, UpdateItemResp,
        VectorCompression, VectorIndexSpec, VectorQueryReq, VectorQueryResp, VectorSearchHit,
        VectorSearchPort,
        expr::scan_segment,
        platform_specs::{
            auth_policies_spec, auth_resource_policies_spec, auth_sessions_spec,
            shield_quarantine_spec,
        },
    },
};
use contracts_test_support::MemTable;
use gamja_edge::{config::UpstreamTarget, router::EdgeRole, test_support::EdgeUnderTest};
use gamja_gateway::table::{TableGatewayConfig, TableGatewayNode};
use gateway_kit::http::test_support::ClusterTestPki;
use http::StatusCode;
use model::time::now_secs;
use parking_lot::Mutex;
use pki::PeerRole;
use serde_json::{Value, json};
use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use transport::{
    BranchRpcExtension, BranchRpcHandler, MultiplexServices, ServerConfig, TableServices,
    http_client::{HttpClient, HttpClientConfig, HttpRequest},
    public_client::credentials::Credentials,
    start_multiplex_tls,
};

const REGION: &str = "us-east-1";
const TABLE: &str = "items";
const BRANCH: &str = "dev";
const DDB: &str = "dynamodb";
const VEC: &str = "gamjavector";

#[derive(Default)]
struct RecordedReads {
    embeds: usize,
    scans: Vec<ScanReq>,
    branch_scans: Vec<ScanReq>,
    get_items: Vec<GetItemReq>,
    queries: Vec<QueryReq>,
    batch_gets: Vec<BatchGetTableKeys>,
    vector_queries: Vec<VectorQueryReq>,
    hybrid_queries: Vec<HybridQueryReq>,
    multivec_queries: Vec<MultiVectorQueryReq>,
}

impl RecordedReads {
    fn total(&self) -> usize {
        self.scans.len()
            + self.branch_scans.len()
            + self.get_items.len()
            + self.queries.len()
            + self.batch_gets.len()
            + self.vector_queries.len()
            + self.hybrid_queries.len()
            + self.multivec_queries.len()
    }
}

#[derive(Default)]
struct MultiPartStub {
    dir: Option<PartitionDirectorySnapshot>,
    scan_resps: Vec<ScanResp>,
    vector_resps: Vec<VectorQueryResp>,
    hybrid_resps: Vec<HybridQueryResp>,
    dense_leg_resps: Vec<HybridQueryResp>,
    sparse_leg_resps: Vec<HybridQueryResp>,
}

struct RecordingBackend {
    mem: Arc<MemTable>,
    schema: TableSchema,
    seeded_item: Item,
    recorded: Mutex<RecordedReads>,
    multi_part: Mutex<Option<MultiPartStub>>,
    branch_state: Mutex<(bool, u64, u32)>,
}

use contracts::auto_rag::rpc::{AutoRagRpcReq, AutoRagRpcResp, QueryEmbedding, QueryInput};
impl transport::AutoRagRpcHandler for RecordingBackend {
    fn handle(&self, req: AutoRagRpcReq) -> model::Result<AutoRagRpcResp> {
        let AutoRagRpcReq::EmbedQuery(q) = req else {
            return Err(model::Error::Unauthorized);
        };
        use contracts::auto_rag::rpc::EmbedError::ProviderTimeout;
        let reply = |r| Ok(AutoRagRpcResp::Embedded(Box::new(r)));
        let QueryInput::Text(text) = q.input else {
            return reply(Ok((q.expected, QueryEmbedding::Current)));
        };
        self.recorded.lock().embeds += 1;
        let vector = match text.as_str() {
            "short" => vec![1.; 3],
            "nan" => vec![f32::NAN; 4],
            "bad" => return Ok(AutoRagRpcResp::Unit),
            "timeout" => return reply(Err(ProviderTimeout)),
            _ => vec![1.; 4],
        };
        reply(Ok((q.expected, QueryEmbedding::Vector(vector))))
    }
}
impl RecordingBackend {
    fn total_dispatches(&self) -> usize {
        self.recorded.lock().total()
    }

    fn clear(&self) {
        *self.recorded.lock() = RecordedReads::default();
    }

    fn hit_key(&self) -> model::Result<TableKey> {
        TableKey::from_item(&self.seeded_item, &self.schema.key_schema)
    }
}

fn map_cond(err: model::Error, check: ConditionCheck) -> model::Error {
    match err {
        model::Error::Conflict(ref msg) if msg == "conditional check failed" => {
            TableConflict::Condition(check).into()
        }
        other => other,
    }
}

impl TablePort for RecordingBackend {
    fn put_item(&self, req: &PutItemReq) -> model::Result<PutItemResp> {
        self.mem
            .put_item(req)
            .map_err(|e| map_cond(e, ConditionCheck::Put))
    }
    fn get_item(&self, req: &GetItemReq) -> model::Result<GetItemResp> {
        if req.table_id == self.schema.id {
            self.recorded.lock().get_items.push(req.clone());
        }
        self.mem.get_item(req)
    }
    fn update_item(&self, req: &UpdateItemReq) -> model::Result<UpdateItemResp> {
        self.mem
            .update_item(req)
            .map_err(|e| map_cond(e, ConditionCheck::Update))
    }
    fn delete_item(&self, req: &DeleteItemReq) -> model::Result<DeleteItemResp> {
        self.mem
            .delete_item(req)
            .map_err(|e| map_cond(e, ConditionCheck::Delete))
    }
    fn query(&self, req: &QueryReq) -> model::Result<QueryResp> {
        if req.table_id == self.schema.id {
            self.recorded.lock().queries.push(req.clone());
        }
        self.mem.query(req)
    }
    fn batch_get_snapshot(&self, entry: &BatchGetTableKeys) -> model::Result<BatchGetResp> {
        if entry.table_id == self.schema.id {
            self.recorded.lock().batch_gets.push(entry.clone());
        }
        self.mem.batch_get_snapshot(entry)
    }
    fn batch_get(&self, req: &BatchGetReq) -> model::Result<BatchGetResp> {
        for table in &req.tables {
            if table.table_id == self.schema.id {
                self.recorded.lock().batch_gets.push(table.clone());
            }
        }
        self.mem.batch_get(req)
    }
    fn batch_write(&self, req: &BatchWriteReq) -> model::Result<BatchWriteResp> {
        self.mem.batch_write(req)
    }
    fn transact_write(&self, req: &TransactWriteReq) -> model::Result<TransactWriteResp> {
        self.mem.transact_write(req)
    }
    fn prepare_transact_item(
        &self,
        req: &PrepareTransactReq,
    ) -> model::Result<PrepareTransactResp> {
        let check = match req.action.as_ref() {
            TransactWriteAction::ConditionCheck { .. } => ConditionCheck::TxConditionCheck,
            TransactWriteAction::Put { .. } => ConditionCheck::TxPut,
            TransactWriteAction::Update { .. } => ConditionCheck::TxUpdate,
            TransactWriteAction::Delete { .. } => ConditionCheck::TxDelete,
        };
        self.mem
            .prepare_transact_item(req)
            .map_err(|e| map_cond(e, check))
    }
    fn commit_transact(&self, req: &CommitTransactReq) -> model::Result<()> {
        self.mem.commit_transact(req)
    }
    fn abort_transact(&self, req: &AbortTransactReq) -> model::Result<()> {
        self.mem.abort_transact(req)
    }
    fn table_metrics(&self, table_id: TableId) -> model::Result<TableMetricsSnapshot> {
        self.mem.table_metrics(table_id)
    }
}

impl TableScanPort for RecordingBackend {
    fn scan(&self, req: &ScanReq) -> model::Result<ScanResp> {
        if req.table_id == self.schema.id {
            self.recorded.lock().scans.push(req.clone());
        }
        if let Some(stub) = self.multi_part.lock().as_mut()
            && let Some(page) = stub.scan_resps.pop()
        {
            return Ok(page);
        }
        self.mem.scan(req)
    }
}

impl PartitionDirectoryPort for RecordingBackend {
    fn get_directory(&self, id: TableId) -> model::Result<PartitionDirectorySnapshot> {
        if let Some(dir) = self
            .multi_part
            .lock()
            .as_ref()
            .and_then(|s| s.dir.as_ref())
            .filter(|d| d.table_id == id)
        {
            return Ok(dir.clone());
        }
        self.mem.get_directory(id)
    }
    fn get_table_schema(&self, id: TableId) -> model::Result<TableSchema> {
        self.mem.get_table_schema(id)
    }
    fn get_table_schema_by_name(&self, name: &TableName) -> model::Result<TableSchema> {
        self.mem.get_table_schema_by_name(name)
    }
    fn route_key(&self, id: TableId, pk: &[u8]) -> model::Result<PartitionRange> {
        self.mem.route_key(id, pk)
    }
}

impl VectorSearchPort for RecordingBackend {
    fn vector_query(&self, req: &VectorQueryReq) -> model::Result<VectorQueryResp> {
        self.recorded.lock().vector_queries.push(req.clone());
        if let Some(resp) = self
            .multi_part
            .lock()
            .as_mut()
            .and_then(|s| s.vector_resps.pop())
        {
            return Ok(resp);
        }
        Ok(VectorQueryResp {
            hits: vec![VectorSearchHit {
                key: self.hit_key()?,
                score: 0.25,
                item: req.include_item.then(|| self.seeded_item.clone()),
            }],
            probed_lists: 1,
        })
    }
    fn compact_vectors(&self, _: &CompactVectorsReq) -> model::Result<CompactVectorsResp> {
        Ok(CompactVectorsResp {
            compacted_vectors: 0,
            segment_bytes: 0,
        })
    }
    fn hybrid_query(&self, req: &HybridQueryReq) -> model::Result<HybridQueryResp> {
        self.recorded.lock().hybrid_queries.push(req.clone());
        let is_dense = req.dense_vector.is_some();
        let is_sparse = req.sparse_vector.is_some() || req.text_query.is_some();
        if let Some(stub) = self.multi_part.lock().as_mut() {
            let queue = match (is_dense, is_sparse) {
                (true, false) if !stub.dense_leg_resps.is_empty() => &mut stub.dense_leg_resps,
                (false, true) if !stub.sparse_leg_resps.is_empty() => &mut stub.sparse_leg_resps,
                _ => &mut stub.hybrid_resps,
            };
            if let Some(resp) = queue.pop() {
                return Ok(resp);
            }
        }
        Ok(HybridQueryResp {
            items: vec![HybridScoredItem {
                key: self.hit_key()?,
                score: 0.75,
                item: req.include_item.then(|| self.seeded_item.clone()),
                dense_rank: Some(1),
                sparse_rank: Some(1),
            }],
            plan: None,
        })
    }
    fn multi_vector_query(&self, req: &MultiVectorQueryReq) -> model::Result<MultiVectorQueryResp> {
        self.recorded.lock().multivec_queries.push(req.clone());
        Ok(MultiVectorQueryResp {
            items: vec![ScoredTableItem {
                key: self.hit_key()?,
                score: 0.9,
                item: req.include_item.then(|| self.seeded_item.clone()),
            }],
            plan: None,
        })
    }
}

impl BranchRpcHandler for RecordingBackend {
    fn handle_branch(&self, req: BranchRpcReq) -> model::Result<BranchRpcResp> {
        let base_generation = self.branch_state.lock().1;
        match req {
            BranchRpcReq::GetBranch(id) if id.as_str() == BRANCH => {
                Ok(BranchRpcResp::Branch(Some(BranchRef {
                    branch_id: BranchId::parse(BRANCH)?,
                    parent_branch: Some(BranchId::main()),
                    scope: BranchScope::Table(TABLE.into()),
                    base_generation,
                    base_timestamp_ms: 1_700_000_000_000,
                    created_at_ms: 1_700_000_000_000,
                    overlay_key_count: 0,
                    status: BranchStatus::Active,
                    owner: None,
                })))
            }
            BranchRpcReq::GetBranch(_) => Ok(BranchRpcResp::Branch(None)),
            _ => Err(model::Error::InvalidArgument(
                "unsupported branch rpc in test".into(),
            )),
        }
    }
    fn handle_table_branch(&self, req: BranchTableRpcReq) -> model::Result<BranchTableRpcResp> {
        if self.branch_state.lock().0 {
            return Ok(BranchTableRpcResp::Fork);
        }
        match req {
            BranchTableRpcReq::DescribeTable { table_name, .. } if table_name == TABLE => {
                self.branch_state.lock().2 += 1;
                Ok(BranchTableRpcResp::TableSchema(Box::new(
                    self.schema.clone(),
                )))
            }
            BranchTableRpcReq::Query { req, .. } => {
                Ok(BranchTableRpcResp::Query(self.query(&req)?))
            }
            BranchTableRpcReq::Scan { req, .. } => {
                self.recorded.lock().branch_scans.push(req.clone());
                Ok(BranchTableRpcResp::Scan(self.mem.scan(&req)?))
            }
            _ => Err(model::Error::InvalidArgument(
                "unsupported branch table rpc in test".into(),
            )),
        }
    }
    fn handle_stack_branch(&self, _: StackBranchRpcReq) -> model::Result<StackBranchRpcResp> {
        Err(model::Error::InvalidArgument(
            "unsupported stack branch rpc in test".into(),
        ))
    }
}

fn user_table_spec() -> TableSpec {
    TableSpec {
        name: TABLE.into(),
        ownership: TableOwnership::user("root"),
        key_schema: KeySchema {
            partition_key: KeyAttribute {
                name: "pk".into(),
                kind: AttributeType::String,
            },
            sort_key: Some(KeyAttribute {
                name: "sk".into(),
                kind: AttributeType::String,
            }),
        },
        lsis: vec![],
        gsis: vec![],
        vector_indexes: vec![VectorIndexSpec {
            embedding: Some(contracts::table::EmbeddingBinding {
                provider_id: "embed".into(),
                provider_etag: contracts::Ulid::try_new().unwrap().to_string(),
                generation: 0,
                source: None,
            }),
            name: "emb_idx".into(),
            vector_attr: "emb".into(),
            dimension: 4,
            metric: DistanceMetric::Cosine,
            quantization: QuantizationKind::Int8Scalar,
            nlist: 4,
        }],
        sparse_indexes: vec![SparseIndexSpec {
            name: "bm25_idx".into(),
            attribute: "body".into(),
            metric: SparseMetric::Bm25 {
                k1_millis: 1200,
                b_millis: 750,
            },
            tokenizer: SparseTokenizerMode::UnicodeWordCjk2Gram,
        }],
        payload_indexes: vec![],
        multi_vector_indexes: vec![MultiVectorIndexSpec {
            embedding: None,
            name: "mv_idx".into(),
            attribute: "toks".into(),
            dimensions: 4,
            metric: DistanceMetric::Dot,
            compression: VectorCompression::RaBitQ4,
        }],
        ttl: None,
        throughput: Default::default(),
        created_at_ms: 1_700_000_000_000,
        incarnation: 0,
        stream_specification: None,
    }
}

struct SignedTableClient {
    addr: SocketAddr,
    creds: Credentials,
    http: HttpClient,
}

impl SignedTableClient {
    async fn call(&self, service: &str, target: &str, body: Value) -> (StatusCode, Value) {
        let payload = serde_json::to_vec(&body).unwrap();
        let host = self.addr.to_string();
        let mut req = http::Request::builder()
            .method(http::Method::POST)
            .uri("/")
            .header("host", &host)
            .header("content-type", "application/x-amz-json-1.0")
            .header("x-amz-target", target)
            .body(Bytes::from(payload.clone()))
            .unwrap();
        sign_request(&mut req, &self.creds, REGION, service, now_secs()).unwrap();
        let (parts, _) = req.into_parts();
        let mut out = HttpRequest::post(format!("http://{host}/")).body(payload);
        for (name, val) in &parts.headers {
            if name != http::header::HOST {
                out = out.header(name.as_str(), val.to_str().unwrap()).unwrap();
            }
        }
        let resp = self.http.send(out).await.unwrap();
        let parsed = serde_json::from_slice(&resp.body).unwrap_or_else(|e| {
            panic!(
                "non-JSON ({}) {:?} ({e})",
                resp.status,
                String::from_utf8_lossy(&resp.body)
            )
        });
        (resp.status, parsed)
    }

    async fn call_ok(&self, service: &str, target: &str, body: Value, label: &str) -> Value {
        let (status, resp) = self.call(service, target, body).await;
        assert_eq!(status, StatusCode::OK, "{label}: {resp}");
        resp
    }

    async fn assert_err_code(
        &self,
        service: &str,
        target: &str,
        body: Value,
        code: &str,
        label: &str,
    ) {
        let (status, resp) = self.call(service, target, body).await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "{label}: got {status} body={resp}"
        );
        assert!(
            resp["__type"].as_str().unwrap_or("").contains(code),
            "{label}: expected {code}, got {resp}"
        );
        assert!(
            !resp["message"].as_str().unwrap_or("").is_empty(),
            "{label}: empty message"
        );
    }

    async fn assert_validation_err(
        &self,
        backend: &RecordingBackend,
        service: &str,
        target: &str,
        body: Value,
        label: &str,
    ) {
        let before = backend.total_dispatches();
        self.assert_err_code(service, target, body, "ValidationException", label)
            .await;
        assert_eq!(
            backend.total_dispatches(),
            before,
            "{label}: dispatched a read"
        );
    }
}

fn with_fields(mut base: Value, extra: Value) -> Value {
    for (k, v) in extra.as_object().unwrap() {
        base[k] = v.clone();
    }
    base
}

fn item_json(pk: &str, body: &str) -> Value {
    json!({"pk": {"S": pk}, "sk": {"S": "s1"}, "body": {"S": body}})
}

fn key_json(pk: &str) -> Value {
    json!({"pk": {"S": pk}, "sk": {"S": "s1"}})
}

#[tokio::test]
async fn signed_gateway_rejects_malformed_read_options_and_preserves_valid_reads() {
    let mem = Arc::new(MemTable::new());
    let platform = PlatformTableClient::from_unified(mem.clone());
    platform
        .ensure_tables(&[
            auth_sessions_spec(),
            auth_policies_spec(),
            auth_resource_policies_spec(),
            shield_quarantine_spec(),
        ])
        .unwrap();

    let mut auth_cfg = Config::new("http://127.0.0.1:44444").unwrap();
    auth_cfg.network.allow_insecure_loopback = true;
    let authority = Authority::new(platform, auth_cfg).await.unwrap();
    let issue = async |name: String, statements: Vec<Value>| {
        let key = authority
            .create_static_key_as_root(CreateStaticKeyRequest {
                name,
                description: "table read options test key".into(),
                namespace: None,
                role_arn: None,
                policy_json: Some(
                    json!({"Version":"2012-10-17","Statement":statements}).to_string(),
                ),
                expires_at: None,
            })
            .await
            .unwrap();
        Credentials {
            access_key_id: key.access_key,
            secret_access_key: key.secret_access_key,
            session_token: None,
            expires_at: None,
        }
    };
    let allow = |actions: Vec<&str>| json!({"Effect":"Allow","Action":actions,"Resource":"*"});
    let creds = issue(
        "read-options-root".into(),
        vec![allow(vec!["dynamodb:*", "gamjavector:*"])],
    )
    .await;
    let mut schema = user_table_spec().into_schema(TableId(1001));
    schema.incarnation = 1;
    mem.create_table(&schema).unwrap();
    let seeded_item = Item::from([
        ("pk".into(), AttributeValue::S("p1".into())),
        ("sk".into(), AttributeValue::S("s1".into())),
        ("body".into(), AttributeValue::S("hello world".into())),
    ]);
    mem.put_item(&PutItemReq {
        table_id: schema.id,
        item: seeded_item.clone(),
        condition: None,
        return_values: Default::default(),
    })
    .unwrap();

    let backend = Arc::new(RecordingBackend {
        mem: mem.clone(),
        schema,
        seeded_item,
        recorded: Mutex::new(RecordedReads::default()),
        multi_part: Mutex::new(None),
        branch_state: Mutex::new((false, 1, 0)),
    });
    let pki = ClusterTestPki::new();
    let (agent_cert, agent_key) = pki.leaf_bytes(PeerRole::Agent, "table-read-opt-agent");
    let tls_dir = tempfile::tempdir().unwrap();
    let (gw_cert, gw_key) = pki.leaf_bytes(PeerRole::GatewayTable, "table-read-opt-gw");
    model::fs::atomic_write(
        &tls_dir.path().join("ca.crt"),
        pki.ca_pem().as_bytes(),
        None,
    )
    .unwrap();
    model::fs::atomic_write(&tls_dir.path().join("tls.crt"), &gw_cert, None).unwrap();
    model::fs::atomic_write(&tls_dir.path().join("tls.key"), &gw_key, Some(0o600)).unwrap();

    let server = start_multiplex_tls(
        ServerConfig::mtls(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
        MultiplexServices::default()
            .with_table(
                TableServices::new(backend.clone())
                    .with_scan(backend.clone())
                    .with_vector(backend.clone())
                    .with_directory(backend.clone()),
            )
            .with_extension(&transport::AutoRagRpcExtension::new(backend.clone()))
            .unwrap()
            .with_extension(&BranchRpcExtension::new(backend.clone()))
            .unwrap(),
        &agent_cert,
        &agent_key,
        pki.ca_pem().as_bytes(),
    )
    .unwrap();

    let invoke = "rag:InvokeEmbeddingProvider";
    let read = allow(vec!["gamjavector:*"]);
    let wrong = contracts::authz::Arn::rag_provider(REGION, "root", "other").to_gamja_arn();
    let other = json!({"Effect":"Allow","Action":invoke,"Resource":wrong});
    let deny = json!({"Effect":"Deny","Action":invoke,"Resource":"*"});
    let mut keys = vec![creds.clone()];
    for (name, statements) in [
        ("invoke", vec![allow(vec![invoke])]),
        ("deny", vec![allow(vec!["*"]), deny]),
        ("wrong", vec![read.clone(), other]),
        ("both", vec![read, allow(vec![invoke])]),
    ] {
        keys.push(issue(format!("embed-{name}"), statements).await);
    }
    authority.quiesce(Duration::from_secs(2)).await.unwrap();

    let mut gw_cfg = TableGatewayConfig::default();
    gw_cfg.base.bind = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    gw_cfg.base.metrics_bind = None;
    gw_cfg.base.bootstrap = Some(transport::BootstrapSettings {
        agent_addr: Some(server.address().to_string()),
        tls_dir: Some(tls_dir.path().to_path_buf()),
        ..Default::default()
    });
    gw_cfg.auth.public_origin = "http://127.0.0.1:44444".into();
    gw_cfg.auth.allow_insecure_loopback = true;

    let gw = TableGatewayNode::start(gw_cfg).await.unwrap();
    let edge = EdgeUnderTest::start(
        EdgeRole::Data,
        pki.slot(PeerRole::Edge, "table-read-opt-edge"),
        |up| up.gw_table = UpstreamTarget::new(gw.http_addr().to_string(), "localhost"),
    )
    .await;
    let client = SignedTableClient {
        addr: edge.addr,
        creds,
        http: HttpClient::new(HttpClientConfig::default()).unwrap(),
    };

    let target = "GamjaVector_20260101.QueryVectors";
    let signed = |creds| SignedTableClient {
        addr: edge.addr,
        creds,
        http: client.http.clone(),
    };
    let allowed = signed(keys.pop().unwrap());
    let query = |text: &str| json!({"TableName":TABLE,"IndexName":"emb_idx","TextQuery":text});
    for cached in [false, true] {
        for denied in keys.iter().cloned().map(signed) {
            let (status, resp) = denied.call(VEC, target, query("sample")).await;
            assert!(
                !status.is_success() && resp.get("Embedding").is_none(),
                "{resp}"
            );
        }
        assert_eq!(backend.recorded.lock().embeds, usize::from(cached));
        let result = allowed
            .call_ok(VEC, target, query("sample"), "authorized")
            .await;
        assert_eq!(
            result["Embedding"],
            json!({"ProviderId":"embed","Generation":0,"Cached":cached})
        );
    }
    let hybrid = json!({"TableName":TABLE,"text_query":"sample","DenseIndex":"emb_idx","SparseIndex":"bm25_idx"});
    let result = allowed
        .call_ok(VEC, "GamjaVector_20260101.HybridSearch", hybrid, "fusion")
        .await;
    assert_eq!(result["Embedding"]["Cached"], true);
    let lexical = backend.recorded.lock().hybrid_queries[0].text_query.clone();
    assert_eq!(lexical.as_deref(), Some("sample"));
    for text in ["short", "nan", "bad", "timeout", "timeout"] {
        let (status, resp) = allowed.call(VEC, target, query(text)).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{resp}");
        if text == "timeout" {
            assert_eq!(resp["message"], "ProviderTimeout");
        }
    }
    assert_eq!(backend.recorded.lock().embeds, 6);
    backend.clear();
    // 1. Scan (main + branch)
    let hit_seg = scan_segment(
        &backend.hit_key().unwrap().encode_partition_key().unwrap(),
        2,
    );
    let legacy_filter =
        json!({"body":{"ComparisonOperator":"EQ","AttributeValueList":[{"S":"keep"}]}});
    let scan_bad = [
        json!({"Segment": 0}),
        json!({"TotalSegments": 2}),
        json!({"Segment": 1 - hit_seg, "TotalSegments": 2, "ExclusiveStartKey": key_json("p1")}),
        json!({"Segment": 4294967296_u64, "TotalSegments": 2}),
        json!({"TotalSegments": 4294967297_u64}),
        json!({"Segment": 2, "TotalSegments": 2}),
        json!({"Segment": 0, "TotalSegments": 0}),
        json!({"Segment": -1, "TotalSegments": 2}),
        json!({"Segment": "0", "TotalSegments": 2}),
        json!({"Limit": "10"}),
        json!({"Limit": 0}),
        json!({"ConsistentRead": "true"}),
        json!({"ConsistentRead": null}),
        json!({"FilterExpression": 123}),
        json!({"ScanFilter": legacy_filter}),
        json!({"ScanFilter": legacy_filter, "Select": "COUNT"}),
        json!({"ScanFilter": legacy_filter, "FilterExpression": "attribute_exists(body)"}),
        json!({"ConditionalOperator": "OR"}),
        json!({"ConditionalOperator": "AND", "FilterExpression": "attribute_exists(body)"}),
        json!({"Select": null}),
        json!({"Select": "SPECIFIC_ATTRIBUTES"}),
        json!({"Select": "ALL_PROJECTED_ATTRIBUTES"}),
        json!({"Select": "COUNT", "ProjectionExpression": "pk"}),
        json!({"Select": "COUNT", "AttributesToGet": ["pk"]}),
    ];
    for branch in [None, Some(BRANCH)] {
        let base = match branch {
            Some(b) => json!({"TableName": TABLE, "BranchName": b}),
            None => json!({"TableName": TABLE}),
        };
        let scope = branch.unwrap_or("main");
        let scan = "DynamoDB_20120810.Scan";
        for extra in &scan_bad {
            let body = with_fields(base.clone(), extra.clone());
            let label = format!("Scan[{scope}] {extra}");
            client
                .assert_validation_err(&backend, DDB, scan, body, &label)
                .await;
        }
        let specific = json!({"Select":"SPECIFIC_ATTRIBUTES","ProjectionExpression":"pk"});
        let legacy = json!({"Select":"SPECIFIC_ATTRIBUTES","AttributesToGet":["pk"]});
        for (label, extra, expected) in [
            ("count", json!({"Select":"COUNT"}), (0, 1, 100)),
            ("specific", specific, (0, 1, 100)),
            ("legacy", legacy, (0, 1, 100)),
            (
                "single",
                json!({"Segment": 0, "TotalSegments": 1}),
                (0, 1, 100),
            ),
            ("defaults", json!({}), (0, 1, 100)),
            (
                "segmented",
                json!({"Segment": hit_seg, "TotalSegments": 2, "Limit": 5, "ConsistentRead": false, "Select": "ALL_ATTRIBUTES"}),
                (hit_seg, 2, 5),
            ),
        ] {
            backend.clear();
            let body = with_fields(base.clone(), extra);
            let resp = client
                .call_ok(DDB, scan, body, &format!("Scan[{scope}] {label}"))
                .await;
            assert_eq!(resp["Count"], 1);
            assert_eq!(resp.get("Items").is_none(), label == "count");
            if matches!(label, "specific" | "legacy") {
                assert_eq!(resp["Items"], json!([{"pk":{"S":"p1"}}]));
            }
            let rec = backend.recorded.lock();
            let s = if branch.is_some() {
                &rec.branch_scans[0]
            } else {
                &rec.scans[0]
            };
            assert_eq!((s.segment, s.total_segments, s.limit), expected);
            assert!(!s.consistent_read && s.filter.is_none());
        }
        let body = with_fields(base, json!({"Segment": 1 - hit_seg, "TotalSegments": 2}));
        let other = client.call_ok(DDB, scan, body, "other-segment").await;
        assert_eq!(other["Count"], 0);
    }
    let scan_b = json!({"TableName": TABLE, "BranchName": BRANCH});
    let desc = backend.branch_state.lock().2;
    backend.branch_state.lock().0 = true;
    assert!(
        client
            .call(DDB, "DynamoDB_20120810.Scan", scan_b.clone())
            .await
            .0
            .is_server_error()
    );
    *backend.branch_state.lock() = (false, 2, desc);
    assert_eq!(
        client
            .call_ok(DDB, "DynamoDB_20120810.Scan", scan_b, "fork-reuse")
            .await["Count"],
        1
    );
    assert_eq!(backend.branch_state.lock().2, desc + 1);
    let (st, p) = client
        .call(
            DDB,
            "DynamoDB_20120810.Scan",
            json!({"TableName": auth_sessions_spec().name, "BranchName": BRANCH}),
        )
        .await;
    assert!(st.is_client_error() && p["__type"].as_str().unwrap_or("").contains("AccessDenied"));

    // 2. GetItem, Query, BatchGetItem
    let key = key_json("p1");
    let query_base = json!({
        "TableName": TABLE,
        "KeyConditionExpression": "pk = :p",
        "ExpressionAttributeValues": {":p": {"S": "p1"}},
    });
    for (target, base, bad) in [
        (
            "DynamoDB_20120810.GetItem",
            json!({"TableName": TABLE, "Key": key}),
            vec![
                json!({"ConsistentRead": "true"}),
                json!({"ProjectionExpression": 42}),
            ],
        ),
        (
            "DynamoDB_20120810.Query",
            query_base.clone(),
            vec![
                json!({"Limit": "5"}),
                json!({"ConsistentRead": "true"}),
                json!({"ScanIndexForward": "false"}),
                json!({"Select": "count"}),
                json!({"Select": "COUNT", "ProjectionExpression": "pk"}),
                json!({"Select": "ALL_ATTRIBUTES", "ProjectionExpression": "pk"}),
                json!({"FilterExpression": true}),
                json!({"QueryFilter": legacy_filter}),
                json!({"QueryFilter": legacy_filter, "Select": "COUNT"}),
                json!({"QueryFilter": legacy_filter, "FilterExpression": "attribute_exists(body)"}),
                json!({"ConditionalOperator": "OR"}),
                json!({"ConditionalOperator": "AND", "FilterExpression": "attribute_exists(body)"}),
            ],
        ),
        (
            "DynamoDB_20120810.BatchGetItem",
            json!({}),
            vec![
                json!({"RequestItems": {TABLE: {"Keys": [key], "ConsistentRead": "true"}}}),
                json!({"RequestItems": {TABLE: {"Keys": [key], "ProjectionExpression": 9}}}),
            ],
        ),
    ] {
        for extra in bad {
            let label = format!("{target} {extra}");
            let body = with_fields(base.clone(), extra);
            client
                .assert_validation_err(&backend, DDB, target, body, &label)
                .await;
        }
    }
    backend.clear();
    let resp = client
        .call_ok(
            DDB,
            "DynamoDB_20120810.GetItem",
            json!({"TableName": TABLE, "Key": key, "ConsistentRead": false}),
            "GetItem",
        )
        .await;
    assert_eq!(resp["Item"]["pk"]["S"], "p1");
    assert!(!backend.recorded.lock().get_items[0].consistent_read);

    backend.clear();
    let resp = client
        .call_ok(
            DDB,
            "DynamoDB_20120810.Query",
            with_fields(
                query_base,
                json!({"Limit": 7, "ConsistentRead": false, "ScanIndexForward": false}),
            ),
            "Query",
        )
        .await;
    assert_eq!(resp["Count"], 1);
    {
        let q = &backend.recorded.lock().queries[0];
        assert_eq!(
            (q.limit, q.consistent_read, q.scan_index_forward),
            (7, false, false)
        );
    }

    backend.clear();
    let resp = client
        .call_ok(
            DDB,
            "DynamoDB_20120810.BatchGetItem",
            json!({"RequestItems": {TABLE: {"Keys": [key], "ConsistentRead": false}}}),
            "BatchGetItem",
        )
        .await;
    assert_eq!(resp["Responses"][TABLE][0]["pk"]["S"], "p1");
    assert!(!backend.recorded.lock().batch_gets[0].consistent_read);

    // 3. Vector, Hybrid, MultiVector (PascalCase, snake_case, malformed primary + valid alias, defaults)
    let vec_base =
        json!({"TableName": TABLE, "IndexName": "emb_idx", "Vector": [1.0, 0.0, 0.0, 0.0]});
    let hyb_base = json!({"TableName": TABLE, "SparseIndex": "bm25_idx", "TextQuery": "hello"});
    let mv_base =
        json!({"TableName": TABLE, "IndexName": "mv_idx", "QueryVectors": [[1.0, 0.0, 0.0, 0.0]]});
    for (target, base, bad) in [
        (
            "GamjaVector_20260101.QueryVectors",
            vec_base.clone(),
            vec![
                json!({"TextQuery":"mixed"}),
                json!({"TopK": "10"}),
                json!({"IncludeItem": "false"}),
                json!({"FilterExpression": 123}),
                json!({"TopK": "bad", "top_k": 5}),
                json!({"IncludeItem": "bad", "include_item": false}),
                json!({"FilterExpression": 99, "filter": "body = :v"}),
            ],
        ),
        (
            "GamjaVector_20260101.HybridSearch",
            hyb_base.clone(),
            vec![
                json!({"TextQuery":""}),
                json!({"TextQuery":"   "}),
                json!({"TextQuery":"x".repeat(contracts::table::MAX_TEXT_QUERY_BYTES+1)}),
                json!({"TopK": "5"}),
                json!({"TopK": "bad", "top_k": 5}),
                json!({"Explain": "true"}),
                json!({"EfSearch": "8"}),
            ],
        ),
        (
            "GamjaVector_20260101.MultiVectorSearch",
            mv_base.clone(),
            vec![
                json!({"text_query":"mixed"}),
                json!({"TopK": "5"}),
                json!({"IncludeItem": "bad", "include_item": false}),
                json!({"Explain": "false"}),
            ],
        ),
    ] {
        for extra in bad {
            client
                .assert_validation_err(
                    &backend,
                    VEC,
                    target,
                    with_fields(base.clone(), extra.clone()),
                    &format!("{target} {extra}"),
                )
                .await;
        }
    }

    backend.clear();
    for (label, body) in [
        (
            "QueryVectors PascalCase",
            with_fields(
                vec_base.clone(),
                json!({"TopK": 4, "Nprobe": 2, "Oversample": 3, "ConsistentRead": false, "IncludeVector": false, "IncludeItem": false}),
            ),
        ),
        (
            "QueryVectors snake_case",
            json!({"TableName": TABLE, "index_name": "emb_idx", "vector": [1.0, 0.0, 0.0, 0.0], "top_k": 3, "nprobe": 1, "oversample": 2, "consistent_read": false, "include_vector": false, "include_item": false}),
        ),
        ("QueryVectors defaults", vec_base),
    ] {
        client
            .call_ok(VEC, "GamjaVector_20260101.QueryVectors", body, label)
            .await;
    }
    assert_eq!(
        backend
            .recorded
            .lock()
            .vector_queries
            .iter()
            .map(|q| (
                q.top_k,
                q.nprobe,
                q.oversample,
                q.consistent_read,
                q.include_vector,
                q.include_item
            ))
            .collect::<Vec<_>>(),
        [
            (4, Some(2), Some(3), false, false, false),
            (3, Some(1), Some(2), false, false, false),
            (10, None, None, false, false, true)
        ]
    );

    backend.clear();
    for (label, body) in [
        (
            "HybridSearch PascalCase",
            with_fields(
                hyb_base,
                json!({"TopK": 6, "EfSearch": 16, "ConsistentRead": false, "IncludeItem": false, "Explain": false}),
            ),
        ),
        (
            "HybridSearch snake_case",
            json!({"TableName": TABLE, "sparse_index": "bm25_idx", "text_query": "hello", "top_k": 4, "ef_search": 8, "consistent_read": false, "include_item": false, "explain": false}),
        ),
    ] {
        client
            .call_ok(VEC, "GamjaVector_20260101.HybridSearch", body, label)
            .await;
    }
    assert_eq!(
        backend
            .recorded
            .lock()
            .hybrid_queries
            .iter()
            .map(|q| (
                q.top_k,
                q.ef_search,
                q.consistent_read,
                q.include_item,
                q.explain
            ))
            .collect::<Vec<_>>(),
        [
            (6, Some(16), false, false, false),
            (4, Some(8), false, false, false)
        ]
    );

    backend.clear();
    for (label, body) in [
        (
            "MultiVectorSearch PascalCase",
            with_fields(
                mv_base,
                json!({"TopK": 5, "ConsistentRead": false, "IncludeItem": false, "Explain": false}),
            ),
        ),
        (
            "MultiVectorSearch snake_case",
            json!({"TableName": TABLE, "index_name": "mv_idx", "query_vectors": [[1.0, 0.0, 0.0, 0.0]], "top_k": 2, "consistent_read": false, "include_item": false, "explain": false}),
        ),
    ] {
        client
            .call_ok(VEC, "GamjaVector_20260101.MultiVectorSearch", body, label)
            .await;
    }
    assert_eq!(
        backend
            .recorded
            .lock()
            .multivec_queries
            .iter()
            .map(|q| (q.top_k, q.consistent_read, q.include_item, q.explain))
            .collect::<Vec<_>>(),
        [(5, false, false, false), (2, false, false, false)]
    );

    for (target, body) in [
        (
            "GamjaVector_20250101.HybridSearch",
            json!({"TableName": TABLE, "SparseIndex": "bm25_idx", "TextQuery": "hello"}),
        ),
        (
            "GamjaVector_20250101.MultiVectorSearch",
            json!({"TableName": TABLE, "IndexName": "mv_idx", "QueryVectors": [[1.0, 0.0, 0.0, 0.0]]}),
        ),
    ] {
        client.call_ok(VEC, target, body, target).await;
    }
    for bad in [
        "",
        "DynamoDB_20120810.Unknown",
        "dynamodb_20120810.getitem",
        "DynamoDB_20120810.PutItem ",
        "GamjaVector_20250101.QueryVectors",
    ] {
        client
            .assert_validation_err(&backend, DDB, bad, json!({"TableName": TABLE}), bad)
            .await;
    }

    verify_write_condition_expressions(&client).await;

    gw.shutdown().await.unwrap();
    server.shutdown().unwrap();
}

async fn verify_write_condition_expressions(client: &SignedTableClient) {
    let read_body = |pk: &'static str| async move {
        let resp = client
            .call_ok(
                DDB,
                "DynamoDB_20120810.GetItem",
                json!({"TableName": TABLE, "Key": key_json(pk), "ConsistentRead": true}),
                pk,
            )
            .await;
        resp.get("Item")
            .and_then(|it| it.get("body"))
            .and_then(|v| v.get("S"))
            .and_then(Value::as_str)
            .map(str::to_owned)
    };
    let upd = |val: &str, cond: Option<Value>| {
        let mut names = json!({"#b": "body"});
        let mut vals = json!({":v": {"S": val}});
        let mut body = json!({"TableName": TABLE, "Key": key_json("cond-p1"), "UpdateExpression": "SET #b = :v"});
        if let Some(c) = cond {
            if c.is_string() {
                vals[":w"] = json!({"S": c});
                body["ConditionExpression"] = json!("#b = :w");
            } else {
                body["ConditionExpression"] = c;
            }
        }
        body["ExpressionAttributeNames"] = names.take();
        body["ExpressionAttributeValues"] = vals.take();
        body
    };
    let put = |pk: &str, val: &str, cond: Option<Value>| {
        let mut body = json!({"TableName": TABLE, "Item": item_json(pk, val)});
        if let Some(c) = cond {
            if c.is_string() {
                body["ConditionExpression"] = json!("#b = :w");
                body["ExpressionAttributeNames"] = json!({"#b": "body"});
                body["ExpressionAttributeValues"] = json!({":w": {"S": c}});
            } else {
                body["ConditionExpression"] = c;
            }
        }
        body
    };
    let del = |pk: &str, cond: Option<Value>| {
        let mut body = json!({"TableName": TABLE, "Key": key_json(pk)});
        if let Some(c) = cond {
            if c.is_string() {
                body["ConditionExpression"] = json!("#b = :w");
                body["ExpressionAttributeNames"] = json!({"#b": "body"});
                body["ExpressionAttributeValues"] = json!({":w": {"S": c}});
            } else {
                body["ConditionExpression"] = c;
            }
        }
        body
    };

    client
        .call_ok(
            DDB,
            "DynamoDB_20120810.PutItem",
            put("cond-p1", "v0", None),
            "seed",
        )
        .await;
    assert_eq!(read_body("cond-p1").await.as_deref(), Some("v0"));

    let malformed = [
        json!(null),
        json!(true),
        json!(42),
        json!(["attribute_exists(pk)"]),
        json!({"expr": "attribute_exists(pk)"}),
    ];
    for bad in &malformed {
        for (target, body) in [
            (
                "DynamoDB_20120810.PutItem",
                put("cond-p1", "mutated", Some(bad.clone())),
            ),
            (
                "DynamoDB_20120810.UpdateItem",
                upd("mutated", Some(bad.clone())),
            ),
            (
                "DynamoDB_20120810.DeleteItem",
                del("cond-p1", Some(bad.clone())),
            ),
        ] {
            client
                .assert_err_code(
                    DDB,
                    target,
                    body,
                    "ValidationException",
                    &format!("{target} {bad}"),
                )
                .await;
            assert_eq!(read_body("cond-p1").await.as_deref(), Some("v0"));
        }
    }

    for (target, body) in [
        (
            "DynamoDB_20120810.PutItem",
            put("cond-p1", "bad", Some(json!("wrong"))),
        ),
        (
            "DynamoDB_20120810.UpdateItem",
            upd("bad", Some(json!("wrong"))),
        ),
        (
            "DynamoDB_20120810.DeleteItem",
            del("cond-p1", Some(json!("wrong"))),
        ),
    ] {
        client
            .assert_err_code(DDB, target, body, "ConditionalCheckFailedException", target)
            .await;
        assert_eq!(read_body("cond-p1").await.as_deref(), Some("v0"));
    }

    for (label, target, body, expected) in [
        (
            "PutItem true",
            "DynamoDB_20120810.PutItem",
            put("cond-p1", "v1", Some(json!("v0"))),
            Some("v1"),
        ),
        (
            "UpdateItem true",
            "DynamoDB_20120810.UpdateItem",
            upd("v2", Some(json!("v1"))),
            Some("v2"),
        ),
        (
            "UpdateItem omitted",
            "DynamoDB_20120810.UpdateItem",
            upd("v3", None),
            Some("v3"),
        ),
        (
            "DeleteItem true",
            "DynamoDB_20120810.DeleteItem",
            del("cond-p1", Some(json!("v3"))),
            None,
        ),
        (
            "PutItem reseed",
            "DynamoDB_20120810.PutItem",
            put("cond-p1", "v0", None),
            Some("v0"),
        ),
    ] {
        client.call_ok(DDB, target, body, label).await;
        assert_eq!(read_body("cond-p1").await.as_deref(), expected);
    }

    // TransactWriteItems: malformed sibling rejects atomically.
    let sib = || json!({"Put": put("cond-sib", "sib", None)});
    let mut tx_bad = vec![json!({"ConditionCheck": del("cond-p1", None)})];
    for bad in &malformed {
        tx_bad.push(json!({"Put": put("cond-p1", "bad", Some(bad.clone()))}));
        tx_bad.push(json!({"Update": upd("bad", Some(bad.clone()))}));
        tx_bad.push(json!({"Delete": del("cond-p1", Some(bad.clone()))}));
        tx_bad.push(json!({"ConditionCheck": del("cond-p1", Some(bad.clone()))}));
    }
    for second in tx_bad {
        client
            .assert_err_code(
                DDB,
                "DynamoDB_20120810.TransactWriteItems",
                json!({"TransactItems": [sib(), second]}),
                "ValidationException",
                "tx malformed",
            )
            .await;
        assert_eq!(read_body("cond-sib").await, None);
        assert_eq!(read_body("cond-p1").await.as_deref(), Some("v0"));
    }

    client
        .assert_err_code(
            DDB,
            "DynamoDB_20120810.TransactWriteItems",
            json!({"TransactItems": [sib(), {"ConditionCheck": del("cond-p1", Some(json!("wrong")))}]}),
            "TransactionCanceledException",
            "tx false check",
        )
        .await;
    assert_eq!(read_body("cond-sib").await, None);
    assert_eq!(read_body("cond-p1").await.as_deref(), Some("v0"));

    client
        .call_ok(
            DDB,
            "DynamoDB_20120810.TransactWriteItems",
            json!({"TransactItems": [sib(), {"ConditionCheck": del("cond-p1", Some(json!("v0")))}]}),
            "tx true check + put",
        )
        .await;
    assert_eq!(read_body("cond-sib").await.as_deref(), Some("sib"));

    client
        .call_ok(
            DDB,
            "DynamoDB_20120810.TransactWriteItems",
            json!({"TransactItems": [
                {"Update": upd("v1", Some(json!("v0")))},
                {"Delete": del("cond-sib", Some(json!("sib")))},
            ]}),
            "tx update + delete",
        )
        .await;
    assert_eq!(read_body("cond-p1").await.as_deref(), Some("v1"));
    assert_eq!(read_body("cond-sib").await, None);
}

#[tokio::test]
async fn signed_gateway_preserves_read_pages_and_dense_order_across_partitions() {
    use contracts::{
        replication::ReplicaGroupId,
        table::{ExecutionPath, KeyScalar, PartitionId, QueryPlanInfo},
    };

    let mem = Arc::new(MemTable::new());
    let platform = PlatformTableClient::from_unified(mem.clone());
    platform
        .ensure_tables(&[
            auth_sessions_spec(),
            auth_policies_spec(),
            auth_resource_policies_spec(),
            shield_quarantine_spec(),
        ])
        .unwrap();

    let mut auth_cfg = Config::new("http://127.0.0.1:44445").unwrap();
    auth_cfg.network.allow_insecure_loopback = true;
    let authority = Authority::new(platform, auth_cfg).await.unwrap();
    let root_key = authority
        .create_static_key_as_root(CreateStaticKeyRequest {
            name: "dense-merge-root".into(),
            description: "multi-partition dense merge test key".into(),
            namespace: None,
            role_arn: None,
            policy_json: Some(
                r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["dynamodb:*","gamjavector:*","rag:InvokeEmbeddingProvider"],"Resource":"*"}]}"#.into(),
            ),
            expires_at: None,
        })
        .await
        .unwrap();
    authority.quiesce(Duration::from_secs(2)).await.unwrap();

    let mut schema = user_table_spec().into_schema(TableId(2002));
    schema.incarnation = 1;
    schema.gsis.push(contracts::table::GlobalSecondaryIndex {
        name: "by_sk".into(),
        key_schema: KeySchema {
            partition_key: schema.key_schema.sort_key.clone().unwrap(),
            sort_key: None,
        },
        projection: contracts::table::Projection::Include(vec!["body".into()]),
    });
    mem.create_table(&schema).unwrap();
    let seeded_item = Item::from([
        ("pk".into(), AttributeValue::S("a_near".into())),
        ("sk".into(), AttributeValue::S("s1".into())),
        ("body".into(), AttributeValue::S("hello world".into())),
    ]);
    for pk in [
        "a_near", "z_far", "a_tie", "z_tie", "a_top", "b_mid", "z_low", "a_low", "n_top", "p_mid",
    ] {
        mem.put_item(&PutItemReq {
            table_id: schema.id,
            item: Item::from([
                ("pk".into(), AttributeValue::S(pk.into())),
                ("sk".into(), AttributeValue::S("s1".into())),
                ("body".into(), AttributeValue::S(pk.into())),
            ]),
            condition: None,
            return_values: Default::default(),
        })
        .unwrap();
    }

    let mid = KeyScalar::String("m".into()).encode_order_key().unwrap();
    let two_part_dir = PartitionDirectorySnapshot {
        table_id: schema.id,
        epoch: 1,
        partitions: vec![
            PartitionRange {
                id: PartitionId(1),
                table_id: schema.id,
                start_key: vec![],
                end_key: Some(mid.clone()),
                group_id: ReplicaGroupId([1; 16]),
                epoch: 1,
            },
            PartitionRange {
                id: PartitionId(2),
                table_id: schema.id,
                start_key: mid,
                end_key: None,
                group_id: ReplicaGroupId([1; 16]),
                epoch: 1,
            },
        ],
    };

    let backend = Arc::new(RecordingBackend {
        mem: mem.clone(),
        schema,
        seeded_item,
        recorded: Mutex::new(RecordedReads::default()),
        multi_part: Mutex::new(None),
        branch_state: Mutex::new((false, 1, 0)),
    });
    let pki = ClusterTestPki::new();
    let (agent_cert, agent_key) = pki.leaf_bytes(PeerRole::Agent, "gw-dense-merge-agent");
    let tls_dir = tempfile::tempdir().unwrap();
    let (gw_cert, gw_key) = pki.leaf_bytes(PeerRole::GatewayTable, "gw-dense-merge-gw");
    model::fs::atomic_write(
        &tls_dir.path().join("ca.crt"),
        pki.ca_pem().as_bytes(),
        None,
    )
    .unwrap();
    model::fs::atomic_write(&tls_dir.path().join("tls.crt"), &gw_cert, None).unwrap();
    model::fs::atomic_write(&tls_dir.path().join("tls.key"), &gw_key, Some(0o600)).unwrap();

    let server = start_multiplex_tls(
        ServerConfig::mtls(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
        MultiplexServices::default()
            .with_table(
                TableServices::new(backend.clone())
                    .with_scan(backend.clone())
                    .with_vector(backend.clone())
                    .with_directory(backend.clone()),
            )
            .with_extension(&transport::AutoRagRpcExtension::new(backend.clone()))
            .unwrap()
            .with_extension(&BranchRpcExtension::new(backend.clone()))
            .unwrap(),
        &agent_cert,
        &agent_key,
        pki.ca_pem().as_bytes(),
    )
    .unwrap();

    let mut gw_cfg = TableGatewayConfig::default();
    gw_cfg.base.bind = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    gw_cfg.base.metrics_bind = None;
    gw_cfg.base.bootstrap = Some(transport::BootstrapSettings {
        agent_addr: Some(server.address().to_string()),
        tls_dir: Some(tls_dir.path().to_path_buf()),
        ..Default::default()
    });
    gw_cfg.auth.public_origin = "http://127.0.0.1:44445".into();
    gw_cfg.auth.allow_insecure_loopback = true;

    let gw = TableGatewayNode::start(gw_cfg).await.unwrap();
    let edge = EdgeUnderTest::start(
        EdgeRole::Data,
        pki.slot(PeerRole::Edge, "gw-dense-merge-edge"),
        |up| up.gw_table = UpstreamTarget::new(gw.http_addr().to_string(), "localhost"),
    )
    .await;
    let client = SignedTableClient {
        addr: edge.addr,
        creds: Credentials {
            access_key_id: root_key.access_key,
            secret_access_key: root_key.secret_access_key,
            session_token: None,
            expires_at: None,
        },
        http: HttpClient::new(HttpClientConfig::default()).unwrap(),
    };

    // Five rows precede the partition boundary. The sixth is n_top, then p_mid matches.
    let end =
        contracts::table::json_codec::decode_key(&key_json("n_top"), &backend.schema.key_schema)
            .unwrap();
    let pages = [(1, Some(end)), (5, None)].map(|(scanned_count, last_evaluated_key)| ScanResp {
        items: vec![],
        scanned_count,
        last_evaluated_key,
    });
    *backend.multi_part.lock() = Some(MultiPartStub {
        dir: Some(two_part_dir.clone()),
        scan_resps: [pages.clone(), pages].concat(),
        ..Default::default()
    });
    let query = "DynamoDB_20120810.Query";
    let index = json!({"IndexName":"by_sk","KeyConditionExpression":"sk = :s",
        "ExpressionAttributeValues":{":s":{"S":"s1"},":p":{"S":"p_mid"}}});
    let branch = json!({"BranchName":BRANCH,"Select":"ALL_PROJECTED_ATTRIBUTES"});
    for (target, extra) in [
        (query, index.clone()),
        (query, with_fields(index, branch)),
        ("DynamoDB_20120810.Scan", json!({})),
    ] {
        let mut body = with_fields(
            json!({"TableName":TABLE,"Limit":6,"FilterExpression":"body = :p","ExpressionAttributeValues":{":p":{"S":"p_mid"}}}),
            extra,
        );
        for (matches, scanned) in [(0, 6), (1, 4)] {
            let mut page = client.call_ok(DDB, target, body.clone(), target).await;
            assert_eq!(page.get("LastEvaluatedKey").is_some(), matches == 0);
            let items = vec![item_json("p_mid", "p_mid"); matches];
            assert_eq!(page["Items"], json!(items));
            let count = with_fields(body.clone(), json!({"Select":"COUNT"}));
            let count = client.call_ok(DDB, target, count, target).await;
            page.as_object_mut().unwrap().remove("Items");
            assert_eq!(count, page);
            assert_eq!(count["Count"], matches);
            assert_eq!(count["ScannedCount"], scanned);
            if matches == 0 {
                body["ExclusiveStartKey"] = count["LastEvaluatedKey"].clone();
            }
        }
        if target == query {
            assert!(body["ExclusiveStartKey"]["GamjaGsiPosition"]["B"].is_string());
            body["Select"] = json!("ALL_ATTRIBUTES");
            client
                .assert_validation_err(&backend, DDB, target, body, "partial GSI")
                .await;
        }
    }

    let hitem = |pk: &str, score: f32, dr: Option<u32>, sr: Option<u32>| HybridScoredItem {
        key: TableKey {
            pk: KeyScalar::String(pk.into()),
            sk: Some(KeyScalar::String("s1".into())),
        },
        item: None,
        score,
        dense_rank: dr,
        sparse_rank: sr,
    };
    let hresp = |items: Vec<HybridScoredItem>, path: ExecutionPath| HybridQueryResp {
        plan: Some(QueryPlanInfo {
            execution_path: path,
            estimated_candidates: items.len() as u64,
            selectivity_bps: 10_000,
        }),
        items,
    };

    // Table-driven dense-only HybridSearch cases across two partitions: normal, swapped, tie, empty.
    type Case = (
        &'static str,
        Vec<HybridScoredItem>,
        Vec<HybridScoredItem>,
        &'static [(&'static str, f32)],
    );
    let cases: &[Case] = &[
        (
            "normal",
            vec![hitem("a_near", 0.0, Some(1), None)],
            vec![hitem("z_far", 2.0, Some(1), None)],
            &[("a_near", 0.0), ("z_far", 2.0)],
        ),
        (
            "swapped",
            vec![hitem("z_far", 2.0, Some(1), None)],
            vec![hitem("a_near", 0.0, Some(1), None)],
            &[("a_near", 0.0), ("z_far", 2.0)],
        ),
        (
            "tie",
            vec![hitem("z_tie", 2.0, Some(1), None)],
            vec![hitem("a_tie", 2.0, Some(1), None)],
            &[("a_tie", 2.0), ("z_tie", 2.0)],
        ),
        (
            "empty_p2",
            vec![
                hitem("a_near", 0.0, Some(1), None),
                hitem("z_far", 2.0, Some(2), None),
            ],
            vec![],
            &[("a_near", 0.0), ("z_far", 2.0)],
        ),
    ];

    for (label, p1, p2, expected) in cases {
        for top_k in [1usize, 2usize] {
            for (fname, fusion) in [
                (
                    "linear",
                    json!({"Type": "WeightedLinear", "DenseWeight": 1.0, "SparseWeight": 0.0}),
                ),
                ("text", json!("RRF")),
                ("rrf", json!({"Type": "Rrf", "K": 60})),
            ] {
                *backend.multi_part.lock() = Some(MultiPartStub {
                    dir: Some(two_part_dir.clone()),
                    hybrid_resps: vec![
                        hresp(p2.clone(), ExecutionPath::DenseOnly),
                        hresp(p1.clone(), ExecutionPath::DenseOnly),
                    ],
                    ..Default::default()
                });
                let (key, value) = if fname == "text" {
                    ("TextQuery", json!("partitioned"))
                } else {
                    ("DenseVector", json!([1., 0., 0., 0.]))
                };
                let resp = client
                    .call_ok(
                        VEC,
                        "GamjaVector_20260101.HybridSearch",
                        json!({
                            "TableName": TABLE,
                            "DenseIndex": "emb_idx",
                            (key):value,
                            "Fusion": fusion,
                            "TopK": top_k,
                            "IncludeItem": true,
                            "Explain": true,
                        }),
                        &format!("{label} {fname} top_k={top_k}"),
                    )
                    .await;
                let items = resp["Items"].as_array().unwrap();
                assert_eq!(items.len(), top_k, "{label} {fname} top_k={top_k}");
                for (i, &(want_pk, want_dist)) in expected[..top_k].iter().enumerate() {
                    let got_pk = items[i]["Key"]["pk"]["S"].as_str().unwrap();
                    let got_score = items[i]["Score"].as_f64().unwrap() as f32;
                    let got_dr = items[i]["DenseRank"].as_u64();
                    assert_eq!(
                        (got_pk, got_score, got_dr, items[i].get("SparseRank")),
                        (want_pk, want_dist, Some((i + 1) as u64), None),
                        "{label} {fname} top_k={top_k} idx={i}: {resp}"
                    );
                    assert_eq!(items[i]["Item"]["body"]["S"].as_str(), Some(want_pk));
                }
            }
        }
    }

    assert_eq!(backend.recorded.lock().embeds, 1);
    // Control: QueryVectors stays nearest-first with raw distances across two partitions.
    let vhit = |pk: &str, score: f32| VectorSearchHit {
        key: TableKey {
            pk: KeyScalar::String(pk.into()),
            sk: Some(KeyScalar::String("s1".into())),
        },
        item: None,
        score,
    };
    *backend.multi_part.lock() = Some(MultiPartStub {
        dir: Some(two_part_dir.clone()),
        vector_resps: vec![
            VectorQueryResp {
                hits: vec![vhit("z_far", 2.0)],
                probed_lists: 1,
            },
            VectorQueryResp {
                hits: vec![vhit("a_near", 0.0)],
                probed_lists: 1,
            },
        ],
        ..Default::default()
    });
    let qv = client
        .call_ok(
            VEC,
            "GamjaVector_20260101.QueryVectors",
            json!({
                "TableName": TABLE,
                "IndexName": "emb_idx",
                "Vector": [1.0, 0.0, 0.0, 0.0],
                "TopK": 2,
                "IncludeItem": true,
            }),
            "QueryVectors control",
        )
        .await;
    let hits = qv["Hits"].as_array().unwrap();
    assert_eq!(hits[0]["Key"]["pk"]["S"], "a_near");
    assert_eq!(hits[0]["Score"].as_f64().unwrap() as f32, 0.0);
    assert_eq!(hits[1]["Key"]["pk"]["S"], "z_far");
    assert_eq!(hits[1]["Score"].as_f64().unwrap() as f32, 2.0);

    // Sparse-only single-leg HybridSearch matrix: single-partition control, normal, and swapped.
    let single_table = "single-sparse-ctrl";
    let mut single_spec = user_table_spec();
    single_spec.name = single_table.into();
    let single_schema = single_spec.into_schema(TableId(2003));
    mem.create_table(&single_schema).unwrap();
    for pk in ["a_top", "b_mid", "z_low"] {
        mem.put_item(&PutItemReq {
            table_id: single_schema.id,
            item: Item::from([
                ("pk".into(), AttributeValue::S(pk.into())),
                ("sk".into(), AttributeValue::S("s1".into())),
                ("body".into(), AttributeValue::S(pk.into())),
            ]),
            condition: None,
            return_values: Default::default(),
        })
        .unwrap();
    }
    let single_part_dir = PartitionDirectorySnapshot {
        table_id: single_schema.id,
        epoch: 1,
        partitions: vec![PartitionRange {
            id: PartitionId(1),
            table_id: single_schema.id,
            start_key: vec![],
            end_key: None,
            group_id: ReplicaGroupId([1; 16]),
            epoch: 1,
        }],
    };
    let hitem_hydrated = |pk: &str, score: f32, sr: u32| HybridScoredItem {
        key: TableKey {
            pk: KeyScalar::String(pk.into()),
            sk: Some(KeyScalar::String("s1".into())),
        },
        item: Some(Item::from([
            ("pk".into(), AttributeValue::S(pk.into())),
            ("sk".into(), AttributeValue::S("s1".into())),
            ("body".into(), AttributeValue::S(pk.into())),
        ])),
        score,
        dense_rank: None,
        sparse_rank: Some(sr),
    };
    type SparseCase = (
        &'static str,
        bool,
        Vec<HybridScoredItem>,
        Vec<HybridScoredItem>,
        &'static [(&'static str, f32)],
    );
    let sparse_cases: &[SparseCase] = &[
        (
            "single_partition_control",
            false,
            vec![
                hitem_hydrated("a_top", 10.0, 1),
                hitem_hydrated("b_mid", 8.0, 2),
                hitem_hydrated("z_low", 1.0, 3),
            ],
            vec![],
            &[("a_top", 10.0), ("b_mid", 8.0), ("z_low", 1.0)],
        ),
        (
            "normal",
            true,
            vec![
                hitem("a_top", 10.0, None, Some(1)),
                hitem("b_mid", 8.0, None, Some(2)),
            ],
            vec![hitem("z_low", 1.0, None, Some(1))],
            &[("a_top", 10.0), ("b_mid", 8.0), ("z_low", 1.0)],
        ),
        (
            "swapped",
            true,
            vec![hitem("a_low", 1.0, None, Some(1))],
            vec![
                hitem("n_top", 10.0, None, Some(1)),
                hitem("p_mid", 8.0, None, Some(2)),
            ],
            &[("n_top", 10.0), ("p_mid", 8.0), ("a_low", 1.0)],
        ),
    ];
    let sparse_modes = [
        ("omitted", None, None),
        ("rrf60", Some(json!({"Type": "Rrf", "K": 60})), None),
        (
            "rrf60_inactive_dense",
            Some(json!({"Type": "Rrf", "K": 60})),
            Some("emb_idx"),
        ),
        (
            "sparse_linear",
            Some(json!({"Type": "WeightedLinear", "DenseWeight": 0.0, "SparseWeight": 1.0})),
            None,
        ),
    ];
    for (label, two_parts, p1, p2, expected) in sparse_cases {
        for top_k in [1usize, 2usize, 3usize] {
            for &(fname, ref fusion, dense_idx) in &sparse_modes {
                let resps = if *two_parts {
                    vec![
                        hresp(p2.clone(), ExecutionPath::SparseWand),
                        hresp(p1.clone(), ExecutionPath::SparseWand),
                    ]
                } else {
                    vec![hresp(p1[..top_k].to_vec(), ExecutionPath::SparseWand)]
                };
                *backend.multi_part.lock() = Some(MultiPartStub {
                    dir: Some(if *two_parts {
                        two_part_dir.clone()
                    } else {
                        single_part_dir.clone()
                    }),
                    hybrid_resps: resps,
                    ..Default::default()
                });
                let mut body = json!({
                    "TableName": if *two_parts { TABLE } else { single_table },
                    "SparseIndex": "sp_idx",
                    "SparseVector": [[1, 1.0]],
                    "TopK": top_k,
                    "IncludeItem": true,
                    "Explain": true,
                });
                if let Some(f) = fusion {
                    body["Fusion"] = f.clone();
                }
                if let Some(di) = dense_idx {
                    body["DenseIndex"] = json!(di);
                }
                let sp = client
                    .call_ok(
                        VEC,
                        "GamjaVector_20260101.HybridSearch",
                        body,
                        &format!("sparse {label} {fname} top_k={top_k}"),
                    )
                    .await;
                let sp_items = sp["Items"].as_array().unwrap();
                assert_eq!(
                    sp_items.len(),
                    top_k,
                    "sparse {label} {fname} top_k={top_k}"
                );
                for (i, &(want_pk, want_score)) in expected[..top_k].iter().enumerate() {
                    let got_pk = sp_items[i]["Key"]["pk"]["S"].as_str().unwrap();
                    let got_score = sp_items[i]["Score"].as_f64().unwrap() as f32;
                    let got_sr = sp_items[i]["SparseRank"].as_u64();
                    assert_eq!(
                        (got_pk, got_score, sp_items[i].get("DenseRank"), got_sr),
                        (want_pk, want_score, None, Some((i + 1) as u64)),
                        "sparse {label} {fname} top_k={top_k} idx={i}: {sp}"
                    );
                    assert_eq!(sp_items[i]["Item"]["body"]["S"].as_str(), Some(want_pk));
                }
                assert_eq!(
                    sp["Plan"]["ExecutionPath"], "SparseWand",
                    "sparse {label} {fname} top_k={top_k} plan"
                );
                assert_eq!(
                    sp["Plan"]["PushdownPartitions"],
                    if *two_parts { 2 } else { 1 },
                    "sparse {label} {fname} top_k={top_k} partitions"
                );
            }
        }
    }

    // Control: genuine two-leg WeightedLinear fusion uses global normalization across legs.
    *backend.multi_part.lock() = Some(MultiPartStub {
        dir: Some(two_part_dir),
        dense_leg_resps: vec![
            hresp(
                vec![hitem("z_far", 2.0, Some(1), None)],
                ExecutionPath::DenseOnly,
            ),
            hresp(
                vec![hitem("a_near", 0.0, Some(1), None)],
                ExecutionPath::DenseOnly,
            ),
        ],
        sparse_leg_resps: vec![
            hresp(
                vec![hitem("z_far", 1.0, None, Some(1))],
                ExecutionPath::SparseWand,
            ),
            hresp(
                vec![hitem("a_near", 4.0, None, Some(1))],
                ExecutionPath::SparseWand,
            ),
        ],
        ..Default::default()
    });
    let dual = client
        .call_ok(
            VEC,
            "GamjaVector_20260101.HybridSearch",
            json!({
                "TableName": TABLE,
                "DenseIndex": "emb_idx",
                "DenseVector": [1.0, 0.0, 0.0, 0.0],
                "SparseIndex": "bm25_idx",
                "TextQuery": "needle",
                "Fusion": {"Type": "WeightedLinear", "DenseWeight": 0.5, "SparseWeight": 0.5},
                "TopK": 2,
                "IncludeItem": false,
                "Explain": true,
            }),
            "two-leg linear control",
        )
        .await;
    let dual_items = dual["Items"].as_array().unwrap();
    assert_eq!(dual_items[0]["Key"]["pk"]["S"], "a_near");
    assert_eq!(dual_items[0]["Score"].as_f64().unwrap() as f32, 1.0);
    assert_eq!(dual_items[0]["DenseRank"], 1);
    assert_eq!(dual_items[0]["SparseRank"], 1);
    assert_eq!(dual_items[1]["Key"]["pk"]["S"], "z_far");
    assert_eq!(dual_items[1]["Score"].as_f64().unwrap() as f32, 0.0);
    assert_eq!(dual_items[1]["DenseRank"], 2);
    assert_eq!(dual_items[1]["SparseRank"], 2);
    assert_eq!(dual["Plan"]["ExecutionPath"], "HybridLinear");
}
