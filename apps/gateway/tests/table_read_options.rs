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
        platform_specs::{
            auth_policies_spec, auth_resource_policies_spec, auth_sessions_spec,
            shield_quarantine_spec,
        },
    },
    test_support::MemTable,
};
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

struct RecordingBackend {
    mem: Arc<MemTable>,
    schema: TableSchema,
    seeded_item: Item,
    recorded: Mutex<RecordedReads>,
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
        self.mem.scan(req)
    }
}

impl PartitionDirectoryPort for RecordingBackend {
    fn get_directory(&self, id: TableId) -> model::Result<PartitionDirectorySnapshot> {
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
        match req {
            BranchRpcReq::GetBranch(id) if id.as_str() == BRANCH => {
                Ok(BranchRpcResp::Branch(Some(BranchRef {
                    branch_id: BranchId::parse(BRANCH)?,
                    parent_branch: Some(BranchId::main()),
                    scope: BranchScope::Table(TABLE.into()),
                    base_generation: 1,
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
        match req {
            BranchTableRpcReq::DescribeTable { table_name, .. } if table_name == TABLE => Ok(
                BranchTableRpcResp::TableSchema(Box::new(self.schema.clone())),
            ),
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
    let root_key = authority
        .create_static_key_as_root(CreateStaticKeyRequest {
            name: "read-options-root".into(),
            description: "table read options test key".into(),
            namespace: None,
            role_arn: None,
            policy_json: Some(
                r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["dynamodb:*","gamjavector:*"],"Resource":"*"}]}"#.into(),
            ),
            expires_at: None,
        })
        .await
        .unwrap();
    authority.quiesce(Duration::from_secs(2)).await.unwrap();

    let schema = user_table_spec().into_schema(TableId(1001));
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
        creds: Credentials {
            access_key_id: root_key.access_key,
            secret_access_key: root_key.secret_access_key,
            session_token: None,
            expires_at: None,
        },
        http: HttpClient::new(HttpClientConfig::default()).unwrap(),
    };

    // 1. Scan (main + branch)
    let scan_bad = [
        json!({"Segment": 4294967296_u64, "TotalSegments": 2}),
        json!({"TotalSegments": 4294967297_u64}),
        json!({"Segment": 2, "TotalSegments": 2}),
        json!({"TotalSegments": 0}),
        json!({"Segment": -1, "TotalSegments": 2}),
        json!({"Segment": "0", "TotalSegments": 2}),
        json!({"Limit": "10"}),
        json!({"Limit": 0}),
        json!({"ConsistentRead": "true"}),
        json!({"ConsistentRead": null}),
        json!({"FilterExpression": 123}),
    ];
    for branch in [None, Some(BRANCH)] {
        let base = match branch {
            Some(b) => json!({"TableName": TABLE, "BranchName": b}),
            None => json!({"TableName": TABLE}),
        };
        let scope = branch.unwrap_or("main");
        for extra in &scan_bad {
            client
                .assert_validation_err(
                    &backend,
                    DDB,
                    "DynamoDB_20120810.Scan",
                    with_fields(base.clone(), extra.clone()),
                    &format!("Scan[{scope}] {extra}"),
                )
                .await;
        }
        for (label, extra, expected) in [
            ("defaults", json!({}), (0, 1, 100, false, true)),
            (
                "segmented",
                json!({"Segment": 1, "TotalSegments": 2, "Limit": 5, "ConsistentRead": false}),
                (1, 2, 5, false, true),
            ),
        ] {
            backend.clear();
            let resp = client
                .call_ok(
                    DDB,
                    "DynamoDB_20120810.Scan",
                    with_fields(base.clone(), extra),
                    &format!("Scan[{scope}] {label}"),
                )
                .await;
            assert_eq!(resp["Count"], 1);
            let rec = backend.recorded.lock();
            let s = if branch.is_some() {
                &rec.branch_scans[0]
            } else {
                &rec.scans[0]
            };
            assert_eq!(
                (
                    s.segment,
                    s.total_segments,
                    s.limit,
                    s.consistent_read,
                    s.filter.is_none()
                ),
                expected
            );
        }
    }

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
                json!({"FilterExpression": true}),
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
            client
                .assert_validation_err(
                    &backend,
                    DDB,
                    target,
                    with_fields(base.clone(), extra.clone()),
                    &format!("{target} {extra}"),
                )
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
