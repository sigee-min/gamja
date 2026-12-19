#![cfg(feature = "table")]
#![allow(clippy::unwrap_used, clippy::expect_used)]
//! Signed HTTP integration tests for table read option decoding (#2910).
//!
//! Verifies that malformed read options (segments, limits, booleans, filters, and
//! vector/hybrid/multi-vector options including malformed primary + valid alias)
//! fail with HTTP 400 `ValidationException` and zero dispatched reads across main
//! and branch paths, while valid omitted defaults, explicit `false`, valid limits,
//! segmented scans, and both vector spellings preserve unchanged read behavior.

use auth::{Authority, Config, sigv4::sign_request, static_key::CreateStaticKeyRequest};
use bytes::Bytes;
use contracts::{
    branch::{BranchId, BranchRef, BranchScope, BranchStatus},
    branch_rpc::{BranchRpcReq, BranchRpcResp, StackBranchRpcReq, StackBranchRpcResp},
    table::{
        AbortTransactReq, AttributeType, AttributeValue, BatchGetReq, BatchGetResp,
        BatchGetTableKeys, BatchWriteReq, BatchWriteResp, BranchTableRpcReq, BranchTableRpcResp,
        CommitTransactReq, CompactVectorsReq, CompactVectorsResp, DeleteItemReq, DeleteItemResp,
        DistanceMetric, GetItemReq, GetItemResp, HybridQueryReq, HybridQueryResp, HybridScoredItem,
        Item, KeyAttribute, KeySchema, MultiVectorIndexSpec, MultiVectorQueryReq,
        MultiVectorQueryResp, PartitionDirectoryPort, PartitionDirectorySnapshot, PartitionRange,
        PlatformTableClient, PrepareTransactReq, PrepareTransactResp, PutItemReq, PutItemResp,
        QuantizationKind, QueryReq, QueryResp, ScanReq, ScanResp, ScoredTableItem, SparseIndexSpec,
        SparseMetric, SparseTokenizerMode, TableId, TableKey, TableMetricsSnapshot, TableName,
        TableOwnership, TablePort, TableScanPort, TableSchema, TableSpec, TransactWriteReq,
        TransactWriteResp, UpdateItemReq, UpdateItemResp, VectorCompression, VectorIndexSpec,
        VectorQueryReq, VectorQueryResp, VectorSearchHit, VectorSearchPort,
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
const TABLE_NAME: &str = "items";
const BRANCH_NAME: &str = "dev";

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
    table_id: TableId,
    schema: TableSchema,
    seeded_item: Item,
    recorded: Mutex<RecordedReads>,
}

impl RecordingBackend {
    fn new(mem: Arc<MemTable>, schema: TableSchema, seeded_item: Item) -> Self {
        Self {
            mem,
            table_id: schema.id,
            schema,
            seeded_item,
            recorded: Mutex::new(RecordedReads::default()),
        }
    }

    fn total_dispatches(&self) -> usize {
        self.recorded.lock().total()
    }

    fn clear(&self) {
        *self.recorded.lock() = RecordedReads::default();
    }
}

fn map_mem_cond_err(err: model::Error, check: contracts::table::ConditionCheck) -> model::Error {
    match err {
        model::Error::Conflict(ref msg) if msg == "conditional check failed" => {
            contracts::table::TableConflict::Condition(check).into()
        }
        other => other,
    }
}

impl TablePort for RecordingBackend {
    fn put_item(&self, req: &PutItemReq) -> model::Result<PutItemResp> {
        self.mem
            .put_item(req)
            .map_err(|e| map_mem_cond_err(e, contracts::table::ConditionCheck::Put))
    }

    fn get_item(&self, req: &GetItemReq) -> model::Result<GetItemResp> {
        if req.table_id == self.table_id {
            self.recorded.lock().get_items.push(req.clone());
        }
        self.mem.get_item(req)
    }

    fn update_item(&self, req: &UpdateItemReq) -> model::Result<UpdateItemResp> {
        self.mem
            .update_item(req)
            .map_err(|e| map_mem_cond_err(e, contracts::table::ConditionCheck::Update))
    }

    fn delete_item(&self, req: &DeleteItemReq) -> model::Result<DeleteItemResp> {
        self.mem
            .delete_item(req)
            .map_err(|e| map_mem_cond_err(e, contracts::table::ConditionCheck::Delete))
    }

    fn query(&self, req: &QueryReq) -> model::Result<QueryResp> {
        if req.table_id == self.table_id {
            self.recorded.lock().queries.push(req.clone());
        }
        self.mem.query(req)
    }

    fn batch_get_snapshot(&self, entry: &BatchGetTableKeys) -> model::Result<BatchGetResp> {
        if entry.table_id == self.table_id {
            self.recorded.lock().batch_gets.push(entry.clone());
        }
        self.mem.batch_get_snapshot(entry)
    }

    fn batch_get(&self, req: &BatchGetReq) -> model::Result<BatchGetResp> {
        for table in &req.tables {
            if table.table_id == self.table_id {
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
            contracts::table::TransactWriteAction::ConditionCheck { .. } => {
                contracts::table::ConditionCheck::TxConditionCheck
            }
            contracts::table::TransactWriteAction::Put { .. } => {
                contracts::table::ConditionCheck::TxPut
            }
            contracts::table::TransactWriteAction::Update { .. } => {
                contracts::table::ConditionCheck::TxUpdate
            }
            contracts::table::TransactWriteAction::Delete { .. } => {
                contracts::table::ConditionCheck::TxDelete
            }
        };
        self.mem
            .prepare_transact_item(req)
            .map_err(|e| map_mem_cond_err(e, check))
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
        if req.table_id == self.table_id {
            self.recorded.lock().scans.push(req.clone());
        }
        self.mem.scan(req)
    }
}

impl PartitionDirectoryPort for RecordingBackend {
    fn get_directory(&self, table_id: TableId) -> model::Result<PartitionDirectorySnapshot> {
        self.mem.get_directory(table_id)
    }

    fn get_table_schema(&self, table_id: TableId) -> model::Result<TableSchema> {
        self.mem.get_table_schema(table_id)
    }

    fn get_table_schema_by_name(&self, name: &TableName) -> model::Result<TableSchema> {
        self.mem.get_table_schema_by_name(name)
    }

    fn route_key(&self, table_id: TableId, pk_bytes: &[u8]) -> model::Result<PartitionRange> {
        self.mem.route_key(table_id, pk_bytes)
    }
}

impl VectorSearchPort for RecordingBackend {
    fn vector_query(&self, req: &VectorQueryReq) -> model::Result<VectorQueryResp> {
        self.recorded.lock().vector_queries.push(req.clone());
        let key = TableKey::from_item(&self.seeded_item, &self.schema.key_schema)?;
        Ok(VectorQueryResp {
            hits: vec![VectorSearchHit {
                key,
                score: 0.25,
                item: req.include_item.then(|| self.seeded_item.clone()),
            }],
            probed_lists: 1,
        })
    }

    fn compact_vectors(&self, _req: &CompactVectorsReq) -> model::Result<CompactVectorsResp> {
        Ok(CompactVectorsResp {
            compacted_vectors: 0,
            segment_bytes: 0,
        })
    }

    fn hybrid_query(&self, req: &HybridQueryReq) -> model::Result<HybridQueryResp> {
        self.recorded.lock().hybrid_queries.push(req.clone());
        let key = TableKey::from_item(&self.seeded_item, &self.schema.key_schema)?;
        Ok(HybridQueryResp {
            items: vec![HybridScoredItem {
                key,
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
        let key = TableKey::from_item(&self.seeded_item, &self.schema.key_schema)?;
        Ok(MultiVectorQueryResp {
            items: vec![ScoredTableItem {
                key,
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
            BranchRpcReq::GetBranch(id) if id.as_str() == BRANCH_NAME => {
                Ok(BranchRpcResp::Branch(Some(BranchRef {
                    branch_id: BranchId::parse(BRANCH_NAME)?,
                    parent_branch: Some(BranchId::main()),
                    scope: BranchScope::Table(TABLE_NAME.into()),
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
            BranchTableRpcReq::DescribeTable { table_name, .. } if table_name == TABLE_NAME => Ok(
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

    fn handle_stack_branch(&self, _req: StackBranchRpcReq) -> model::Result<StackBranchRpcResp> {
        Err(model::Error::InvalidArgument(
            "unsupported stack branch rpc in test".into(),
        ))
    }
}

fn user_table_spec() -> TableSpec {
    TableSpec {
        name: TABLE_NAME.into(),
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
        let parsed: Value = serde_json::from_slice(&resp.body).unwrap_or_else(|e| {
            panic!(
                "non-JSON gateway response (status={}): {:?} ({e})",
                resp.status,
                String::from_utf8_lossy(&resp.body)
            )
        });
        (resp.status, parsed)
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
        let (status, resp) = self.call(service, target, body).await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "{label}: expected 400 Bad Request, got {status} body={resp}"
        );
        let err_type = resp["__type"].as_str().unwrap_or("");
        assert!(
            err_type.contains("ValidationException"),
            "{label}: expected ValidationException __type, got {resp}"
        );
        let msg = resp["message"].as_str().unwrap_or("");
        assert!(!msg.is_empty(), "{label}: expected non-empty error message");
        assert_eq!(
            backend.total_dispatches(),
            before,
            "{label}: malformed request must not dispatch any read"
        );
    }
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
                r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["dynamodb:*","gamjavector:*"],"Resource":"*"}]}"#
                    .into(),
            ),
            expires_at: None,
        })
        .await
        .unwrap();
    authority.quiesce(Duration::from_secs(2)).await.unwrap();

    let schema = user_table_spec().into_schema(TableId(1001));
    mem.create_table(&schema).unwrap();
    let mut seeded_item = Item::new();
    seeded_item.insert("pk".into(), AttributeValue::S("p1".into()));
    seeded_item.insert("sk".into(), AttributeValue::S("s1".into()));
    seeded_item.insert("body".into(), AttributeValue::S("hello world".into()));
    mem.put_item(&PutItemReq {
        table_id: schema.id,
        item: seeded_item.clone(),
        condition: None,
        return_values: Default::default(),
    })
    .unwrap();

    let backend = Arc::new(RecordingBackend::new(mem.clone(), schema, seeded_item));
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
        |up| {
            up.gw_table = UpstreamTarget::new(gw.http_addr().to_string(), "localhost");
        },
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

    // --- 1. Scan (main + branch): segment overflow, wrong types, defaults, valid segmented ---
    for branch in [None, Some(BRANCH_NAME)] {
        let with_branch = |mut body: Value| -> Value {
            if let Some(b) = branch {
                body["BranchName"] = json!(b);
            }
            body
        };
        let scope = branch.unwrap_or("main");

        let malformed_scans = [
            (
                "segment u32 overflow (4294967296)",
                json!({"TableName": TABLE_NAME, "Segment": 4294967296_u64, "TotalSegments": 2}),
            ),
            (
                "total_segments u32 overflow (4294967297)",
                json!({"TableName": TABLE_NAME, "TotalSegments": 4294967297_u64}),
            ),
            (
                "segment >= total_segments",
                json!({"TableName": TABLE_NAME, "Segment": 2, "TotalSegments": 2}),
            ),
            (
                "total_segments == 0",
                json!({"TableName": TABLE_NAME, "TotalSegments": 0}),
            ),
            (
                "negative segment",
                json!({"TableName": TABLE_NAME, "Segment": -1, "TotalSegments": 2}),
            ),
            (
                "string segment",
                json!({"TableName": TABLE_NAME, "Segment": "0", "TotalSegments": 2}),
            ),
            (
                "string limit",
                json!({"TableName": TABLE_NAME, "Limit": "10"}),
            ),
            ("zero limit", json!({"TableName": TABLE_NAME, "Limit": 0})),
            (
                "malformed consistent_read",
                json!({"TableName": TABLE_NAME, "ConsistentRead": "true"}),
            ),
            (
                "null consistent_read",
                json!({"TableName": TABLE_NAME, "ConsistentRead": null}),
            ),
            (
                "non-string filter",
                json!({"TableName": TABLE_NAME, "FilterExpression": 123}),
            ),
        ];
        for (case, body) in malformed_scans {
            client
                .assert_validation_err(
                    &backend,
                    "dynamodb",
                    "DynamoDB_20120810.Scan",
                    with_branch(body),
                    &format!("Scan[{scope}] {case}"),
                )
                .await;
        }

        // Valid omitted defaults
        backend.clear();
        let (status, resp) = client
            .call(
                "dynamodb",
                "DynamoDB_20120810.Scan",
                with_branch(json!({"TableName": TABLE_NAME})),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "Scan[{scope}] defaults: {resp}");
        assert_eq!(resp["Count"], 1);
        {
            let rec = backend.recorded.lock();
            let dispatched = if branch.is_some() {
                &rec.branch_scans
            } else {
                &rec.scans
            };
            assert_eq!(dispatched.len(), 1);
            assert_eq!(dispatched[0].segment, 0);
            assert_eq!(dispatched[0].total_segments, 1);
            assert_eq!(dispatched[0].limit, 100);
            assert!(!dispatched[0].consistent_read);
            assert!(dispatched[0].filter.is_none());
        }

        // Valid segmented scan + explicit false + valid limit
        backend.clear();
        let (status, resp) = client
            .call(
                "dynamodb",
                "DynamoDB_20120810.Scan",
                with_branch(json!({
                    "TableName": TABLE_NAME,
                    "Segment": 1,
                    "TotalSegments": 2,
                    "Limit": 5,
                    "ConsistentRead": false
                })),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "Scan[{scope}] segmented: {resp}");
        {
            let rec = backend.recorded.lock();
            let dispatched = if branch.is_some() {
                &rec.branch_scans
            } else {
                &rec.scans
            };
            assert_eq!(dispatched.len(), 1);
            assert_eq!(dispatched[0].segment, 1);
            assert_eq!(dispatched[0].total_segments, 2);
            assert_eq!(dispatched[0].limit, 5);
            assert!(!dispatched[0].consistent_read);
        }
    }

    // --- 2. GetItem, Query, BatchGetItem ---
    let key = json!({"pk": {"S": "p1"}, "sk": {"S": "s1"}});
    for (case, body) in [
        (
            "GetItem string ConsistentRead",
            json!({"TableName": TABLE_NAME, "Key": key, "ConsistentRead": "true"}),
        ),
        (
            "GetItem int ProjectionExpression",
            json!({"TableName": TABLE_NAME, "Key": key, "ProjectionExpression": 42}),
        ),
    ] {
        client
            .assert_validation_err(
                &backend,
                "dynamodb",
                "DynamoDB_20120810.GetItem",
                body,
                case,
            )
            .await;
    }
    backend.clear();
    let (status, resp) = client
        .call(
            "dynamodb",
            "DynamoDB_20120810.GetItem",
            json!({"TableName": TABLE_NAME, "Key": key, "ConsistentRead": false}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "GetItem valid: {resp}");
    assert_eq!(resp["Item"]["pk"]["S"], "p1");
    assert!(!backend.recorded.lock().get_items[0].consistent_read);

    for (case, body) in [
        (
            "Query string Limit",
            json!({
                "TableName": TABLE_NAME,
                "KeyConditionExpression": "pk = :p",
                "ExpressionAttributeValues": {":p": {"S": "p1"}},
                "Limit": "5"
            }),
        ),
        (
            "Query string ConsistentRead",
            json!({
                "TableName": TABLE_NAME,
                "KeyConditionExpression": "pk = :p",
                "ExpressionAttributeValues": {":p": {"S": "p1"}},
                "ConsistentRead": "true"
            }),
        ),
        (
            "Query string ScanIndexForward",
            json!({
                "TableName": TABLE_NAME,
                "KeyConditionExpression": "pk = :p",
                "ExpressionAttributeValues": {":p": {"S": "p1"}},
                "ScanIndexForward": "false"
            }),
        ),
        (
            "Query non-string FilterExpression",
            json!({
                "TableName": TABLE_NAME,
                "KeyConditionExpression": "pk = :p",
                "ExpressionAttributeValues": {":p": {"S": "p1"}},
                "FilterExpression": true
            }),
        ),
    ] {
        client
            .assert_validation_err(&backend, "dynamodb", "DynamoDB_20120810.Query", body, case)
            .await;
    }
    backend.clear();
    let (status, resp) = client
        .call(
            "dynamodb",
            "DynamoDB_20120810.Query",
            json!({
                "TableName": TABLE_NAME,
                "KeyConditionExpression": "pk = :p",
                "ExpressionAttributeValues": {":p": {"S": "p1"}},
                "Limit": 7,
                "ConsistentRead": false,
                "ScanIndexForward": false
            }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "Query valid: {resp}");
    assert_eq!(resp["Count"], 1);
    {
        let rec = backend.recorded.lock();
        assert_eq!(rec.queries[0].limit, 7);
        assert!(!rec.queries[0].consistent_read);
        assert!(!rec.queries[0].scan_index_forward);
    }

    for (case, body) in [
        (
            "BatchGetItem string ConsistentRead",
            json!({"RequestItems": {TABLE_NAME: {"Keys": [key], "ConsistentRead": "true"}}}),
        ),
        (
            "BatchGetItem non-string ProjectionExpression",
            json!({"RequestItems": {TABLE_NAME: {"Keys": [key], "ProjectionExpression": 9}}}),
        ),
    ] {
        client
            .assert_validation_err(
                &backend,
                "dynamodb",
                "DynamoDB_20120810.BatchGetItem",
                body,
                case,
            )
            .await;
    }
    backend.clear();
    let (status, resp) = client
        .call(
            "dynamodb",
            "DynamoDB_20120810.BatchGetItem",
            json!({"RequestItems": {TABLE_NAME: {"Keys": [key], "ConsistentRead": false}}}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "BatchGetItem valid: {resp}");
    assert_eq!(resp["Responses"][TABLE_NAME][0]["pk"]["S"], "p1");
    assert!(!backend.recorded.lock().batch_gets[0].consistent_read);

    // --- 3. Vector, Hybrid, and MultiVector options (both spellings + malformed primary + alias) ---
    for (case, body) in [
        (
            "QueryVectors string TopK",
            json!({"TableName": TABLE_NAME, "IndexName": "emb_idx", "Vector": [1.0, 0.0, 0.0, 0.0], "TopK": "10"}),
        ),
        (
            "QueryVectors string IncludeItem",
            json!({"TableName": TABLE_NAME, "IndexName": "emb_idx", "Vector": [1.0, 0.0, 0.0, 0.0], "IncludeItem": "false"}),
        ),
        (
            "QueryVectors non-string FilterExpression",
            json!({"TableName": TABLE_NAME, "IndexName": "emb_idx", "Vector": [1.0, 0.0, 0.0, 0.0], "FilterExpression": 123}),
        ),
        (
            "QueryVectors malformed primary TopK + valid alias top_k",
            json!({"TableName": TABLE_NAME, "IndexName": "emb_idx", "Vector": [1.0, 0.0, 0.0, 0.0], "TopK": "bad", "top_k": 5}),
        ),
        (
            "QueryVectors malformed primary IncludeItem + valid alias include_item",
            json!({"TableName": TABLE_NAME, "IndexName": "emb_idx", "Vector": [1.0, 0.0, 0.0, 0.0], "IncludeItem": "bad", "include_item": false}),
        ),
        (
            "QueryVectors malformed primary FilterExpression + valid alias filter",
            json!({"TableName": TABLE_NAME, "IndexName": "emb_idx", "Vector": [1.0, 0.0, 0.0, 0.0], "FilterExpression": 99, "filter": "body = :v"}),
        ),
    ] {
        client
            .assert_validation_err(
                &backend,
                "gamjavector",
                "GamjaVector_20260101.QueryVectors",
                body,
                case,
            )
            .await;
    }

    // Both supported spellings + explicit false + omitted defaults for QueryVectors
    backend.clear();
    let (status, resp) = client
        .call(
            "gamjavector",
            "GamjaVector_20260101.QueryVectors",
            json!({
                "TableName": TABLE_NAME,
                "IndexName": "emb_idx",
                "Vector": [1.0, 0.0, 0.0, 0.0],
                "TopK": 4,
                "Nprobe": 2,
                "Oversample": 3,
                "ConsistentRead": false,
                "IncludeVector": false,
                "IncludeItem": false
            }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "QueryVectors PascalCase: {resp}");
    let (status, resp) = client
        .call(
            "gamjavector",
            "GamjaVector_20260101.QueryVectors",
            json!({
                "TableName": TABLE_NAME,
                "index_name": "emb_idx",
                "vector": [1.0, 0.0, 0.0, 0.0],
                "top_k": 3,
                "nprobe": 1,
                "oversample": 2,
                "consistent_read": false,
                "include_vector": false,
                "include_item": false
            }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "QueryVectors snake_case: {resp}");
    let (status, resp) = client
        .call(
            "gamjavector",
            "GamjaVector_20260101.QueryVectors",
            json!({"TableName": TABLE_NAME, "IndexName": "emb_idx", "Vector": [1.0, 0.0, 0.0, 0.0]}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "QueryVectors defaults: {resp}");
    {
        let rec = backend.recorded.lock();
        assert_eq!(rec.vector_queries.len(), 3);
        assert_eq!(
            (
                rec.vector_queries[0].top_k,
                rec.vector_queries[0].nprobe,
                rec.vector_queries[0].oversample,
                rec.vector_queries[0].consistent_read,
                rec.vector_queries[0].include_vector,
                rec.vector_queries[0].include_item,
            ),
            (4, Some(2), Some(3), false, false, false)
        );
        assert_eq!(
            (
                rec.vector_queries[1].top_k,
                rec.vector_queries[1].nprobe,
                rec.vector_queries[1].oversample,
                rec.vector_queries[1].consistent_read,
                rec.vector_queries[1].include_vector,
                rec.vector_queries[1].include_item,
            ),
            (3, Some(1), Some(2), false, false, false)
        );
        assert_eq!(
            (
                rec.vector_queries[2].top_k,
                rec.vector_queries[2].consistent_read,
                rec.vector_queries[2].include_vector,
                rec.vector_queries[2].include_item,
            ),
            (10, false, false, true)
        );
    }

    // HybridSearch malformed + valid both spellings
    for (case, body) in [
        (
            "HybridSearch string TopK",
            json!({"TableName": TABLE_NAME, "SparseIndex": "bm25_idx", "TextQuery": "hello", "TopK": "5"}),
        ),
        (
            "HybridSearch malformed primary TopK + valid alias top_k",
            json!({"TableName": TABLE_NAME, "SparseIndex": "bm25_idx", "TextQuery": "hello", "TopK": "bad", "top_k": 5}),
        ),
        (
            "HybridSearch string Explain",
            json!({"TableName": TABLE_NAME, "SparseIndex": "bm25_idx", "TextQuery": "hello", "Explain": "true"}),
        ),
        (
            "HybridSearch string EfSearch",
            json!({"TableName": TABLE_NAME, "SparseIndex": "bm25_idx", "TextQuery": "hello", "EfSearch": "8"}),
        ),
    ] {
        client
            .assert_validation_err(
                &backend,
                "gamjavector",
                "GamjaVector_20260101.HybridSearch",
                body,
                case,
            )
            .await;
    }
    backend.clear();
    let (status, resp) = client
        .call(
            "gamjavector",
            "GamjaVector_20260101.HybridSearch",
            json!({
                "TableName": TABLE_NAME,
                "SparseIndex": "bm25_idx",
                "TextQuery": "hello",
                "TopK": 6,
                "EfSearch": 16,
                "ConsistentRead": false,
                "IncludeItem": false,
                "Explain": false
            }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "HybridSearch PascalCase: {resp}");
    let (status, resp) = client
        .call(
            "gamjavector",
            "GamjaVector_20260101.HybridSearch",
            json!({
                "TableName": TABLE_NAME,
                "sparse_index": "bm25_idx",
                "text_query": "hello",
                "top_k": 4,
                "ef_search": 8,
                "consistent_read": false,
                "include_item": false,
                "explain": false
            }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "HybridSearch snake_case: {resp}");
    {
        let rec = backend.recorded.lock();
        assert_eq!(rec.hybrid_queries.len(), 2);
        assert_eq!(
            (
                rec.hybrid_queries[0].top_k,
                rec.hybrid_queries[0].ef_search,
                rec.hybrid_queries[0].consistent_read,
                rec.hybrid_queries[0].include_item,
                rec.hybrid_queries[0].explain,
            ),
            (6, Some(16), false, false, false)
        );
        assert_eq!(
            (
                rec.hybrid_queries[1].top_k,
                rec.hybrid_queries[1].ef_search,
                rec.hybrid_queries[1].consistent_read,
                rec.hybrid_queries[1].include_item,
                rec.hybrid_queries[1].explain,
            ),
            (4, Some(8), false, false, false)
        );
    }

    // MultiVectorSearch malformed + valid both spellings
    for (case, body) in [
        (
            "MultiVectorSearch string TopK",
            json!({"TableName": TABLE_NAME, "IndexName": "mv_idx", "QueryVectors": [[1.0, 0.0, 0.0, 0.0]], "TopK": "5"}),
        ),
        (
            "MultiVectorSearch malformed primary IncludeItem + valid alias include_item",
            json!({"TableName": TABLE_NAME, "IndexName": "mv_idx", "QueryVectors": [[1.0, 0.0, 0.0, 0.0]], "IncludeItem": "bad", "include_item": false}),
        ),
        (
            "MultiVectorSearch string Explain",
            json!({"TableName": TABLE_NAME, "IndexName": "mv_idx", "QueryVectors": [[1.0, 0.0, 0.0, 0.0]], "Explain": "false"}),
        ),
    ] {
        client
            .assert_validation_err(
                &backend,
                "gamjavector",
                "GamjaVector_20260101.MultiVectorSearch",
                body,
                case,
            )
            .await;
    }
    backend.clear();
    let (status, resp) = client
        .call(
            "gamjavector",
            "GamjaVector_20260101.MultiVectorSearch",
            json!({
                "TableName": TABLE_NAME,
                "IndexName": "mv_idx",
                "QueryVectors": [[1.0, 0.0, 0.0, 0.0]],
                "TopK": 5,
                "ConsistentRead": false,
                "IncludeItem": false,
                "Explain": false
            }),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "MultiVectorSearch PascalCase: {resp}"
    );
    let (status, resp) = client
        .call(
            "gamjavector",
            "GamjaVector_20260101.MultiVectorSearch",
            json!({
                "TableName": TABLE_NAME,
                "index_name": "mv_idx",
                "query_vectors": [[1.0, 0.0, 0.0, 0.0]],
                "top_k": 2,
                "consistent_read": false,
                "include_item": false,
                "explain": false
            }),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "MultiVectorSearch snake_case: {resp}"
    );
    {
        let rec = backend.recorded.lock();
        assert_eq!(rec.multivec_queries.len(), 2);
        assert_eq!(
            (
                rec.multivec_queries[0].top_k,
                rec.multivec_queries[0].consistent_read,
                rec.multivec_queries[0].include_item,
                rec.multivec_queries[0].explain,
            ),
            (5, false, false, false)
        );
        assert_eq!(
            (
                rec.multivec_queries[1].top_k,
                rec.multivec_queries[1].consistent_read,
                rec.multivec_queries[1].include_item,
                rec.multivec_queries[1].explain,
            ),
            (2, false, false, false)
        );
    }

    verify_write_condition_expressions(&client).await;

    gw.shutdown().await.unwrap();
    server.shutdown().unwrap();
}

async fn verify_write_condition_expressions(client: &SignedTableClient) {
    let key = |pk: &str| json!({"pk": {"S": pk}, "sk": {"S": "s1"}});
    let item =
        |pk: &str, body: &str| json!({"pk": {"S": pk}, "sk": {"S": "s1"}, "body": {"S": body}});
    let read_body = |pk: &'static str| async move {
        let (status, resp) = client
            .call(
                "dynamodb",
                "DynamoDB_20120810.GetItem",
                json!({"TableName": TABLE_NAME, "Key": key(pk), "ConsistentRead": true}),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "GetItem({pk}): {resp}");
        resp.get("Item")
            .and_then(|it| it.get("body"))
            .and_then(|v| v.get("S"))
            .and_then(Value::as_str)
            .map(str::to_owned)
    };
    let assert_err = |status: StatusCode, resp: &Value, expected_code: &str, label: &str| {
        assert_eq!(status, StatusCode::BAD_REQUEST, "{label}: {resp}");
        assert!(
            resp["__type"]
                .as_str()
                .unwrap_or("")
                .contains(expected_code),
            "{label}: expected {expected_code}, got {resp}"
        );
    };

    // Seed item via PutItem with omitted ConditionExpression.
    let (status, resp) = client
        .call(
            "dynamodb",
            "DynamoDB_20120810.PutItem",
            json!({"TableName": TABLE_NAME, "Item": item("cond-p1", "v0")}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "seed PutItem: {resp}");
    assert_eq!(read_body("cond-p1").await.as_deref(), Some("v0"));

    let malformed_values = [
        ("null", json!(null)),
        ("bool", json!(true)),
        ("num", json!(42)),
        ("array", json!(["attribute_exists(pk)"])),
        ("object", json!({"expr": "attribute_exists(pk)"})),
    ];

    // Single-item malformed ConditionExpression on PutItem, UpdateItem, DeleteItem.
    for (kind, bad) in &malformed_values {
        let cases = [
            (
                "PutItem",
                "DynamoDB_20120810.PutItem",
                json!({
                    "TableName": TABLE_NAME,
                    "Item": item("cond-p1", "mutated"),
                    "ConditionExpression": bad,
                }),
            ),
            (
                "UpdateItem",
                "DynamoDB_20120810.UpdateItem",
                json!({
                    "TableName": TABLE_NAME,
                    "Key": key("cond-p1"),
                    "UpdateExpression": "SET #b = :v",
                    "ExpressionAttributeNames": {"#b": "body"},
                    "ExpressionAttributeValues": {":v": {"S": "mutated"}},
                    "ConditionExpression": bad,
                }),
            ),
            (
                "DeleteItem",
                "DynamoDB_20120810.DeleteItem",
                json!({
                    "TableName": TABLE_NAME,
                    "Key": key("cond-p1"),
                    "ConditionExpression": bad,
                }),
            ),
        ];
        for (op, target, payload) in cases {
            let (status, resp) = client.call("dynamodb", target, payload).await;
            assert_err(
                status,
                &resp,
                "ValidationException",
                &format!("{op} malformed ({kind})"),
            );
            assert_eq!(
                read_body("cond-p1").await.as_deref(),
                Some("v0"),
                "{op} ({kind}) must not mutate state"
            );
        }
    }

    // Valid single-item condition controls: false -> ConditionalCheckFailedException, true/omitted -> OK.
    for (op, target, body, expected_body) in [
        (
            "PutItem false",
            "DynamoDB_20120810.PutItem",
            json!({
                "TableName": TABLE_NAME,
                "Item": item("cond-p1", "bad"),
                "ConditionExpression": "#b = :w",
                "ExpressionAttributeNames": {"#b": "body"},
                "ExpressionAttributeValues": {":w": {"S": "wrong"}},
            }),
            Some("v0"),
        ),
        (
            "UpdateItem false",
            "DynamoDB_20120810.UpdateItem",
            json!({
                "TableName": TABLE_NAME,
                "Key": key("cond-p1"),
                "UpdateExpression": "SET #b = :v",
                "ConditionExpression": "#b = :w",
                "ExpressionAttributeNames": {"#b": "body"},
                "ExpressionAttributeValues": {":v": {"S": "bad"}, ":w": {"S": "wrong"}},
            }),
            Some("v0"),
        ),
        (
            "DeleteItem false",
            "DynamoDB_20120810.DeleteItem",
            json!({
                "TableName": TABLE_NAME,
                "Key": key("cond-p1"),
                "ConditionExpression": "#b = :w",
                "ExpressionAttributeNames": {"#b": "body"},
                "ExpressionAttributeValues": {":w": {"S": "wrong"}},
            }),
            Some("v0"),
        ),
    ] {
        let (status, resp) = client.call("dynamodb", target, body).await;
        assert_err(status, &resp, "ConditionalCheckFailedException", op);
        assert_eq!(read_body("cond-p1").await.as_deref(), expected_body);
    }

    for (op, target, body, expected_body) in [
        (
            "PutItem true",
            "DynamoDB_20120810.PutItem",
            json!({
                "TableName": TABLE_NAME,
                "Item": item("cond-p1", "v1"),
                "ConditionExpression": "#b = :w",
                "ExpressionAttributeNames": {"#b": "body"},
                "ExpressionAttributeValues": {":w": {"S": "v0"}},
            }),
            Some("v1"),
        ),
        (
            "UpdateItem true",
            "DynamoDB_20120810.UpdateItem",
            json!({
                "TableName": TABLE_NAME,
                "Key": key("cond-p1"),
                "UpdateExpression": "SET #b = :v",
                "ConditionExpression": "#b = :w",
                "ExpressionAttributeNames": {"#b": "body"},
                "ExpressionAttributeValues": {":v": {"S": "v2"}, ":w": {"S": "v1"}},
            }),
            Some("v2"),
        ),
        (
            "UpdateItem omitted",
            "DynamoDB_20120810.UpdateItem",
            json!({
                "TableName": TABLE_NAME,
                "Key": key("cond-p1"),
                "UpdateExpression": "SET #b = :v",
                "ExpressionAttributeNames": {"#b": "body"},
                "ExpressionAttributeValues": {":v": {"S": "v3"}},
            }),
            Some("v3"),
        ),
        (
            "DeleteItem true",
            "DynamoDB_20120810.DeleteItem",
            json!({
                "TableName": TABLE_NAME,
                "Key": key("cond-p1"),
                "ConditionExpression": "#b = :w",
                "ExpressionAttributeNames": {"#b": "body"},
                "ExpressionAttributeValues": {":w": {"S": "v3"}},
            }),
            None,
        ),
        (
            "PutItem reseed",
            "DynamoDB_20120810.PutItem",
            json!({"TableName": TABLE_NAME, "Item": item("cond-p1", "v0")}),
            Some("v0"),
        ),
    ] {
        let (status, resp) = client.call("dynamodb", target, body).await;
        assert_eq!(status, StatusCode::OK, "{op}: {resp}");
        assert_eq!(read_body("cond-p1").await.as_deref(), expected_body);
    }

    // TransactWriteItems: malformed op after a valid sibling must reject atomically.
    let valid_sibling =
        || json!({"Put": {"TableName": TABLE_NAME, "Item": item("cond-sib", "sib")}});
    let (status, resp) = client
        .call(
            "dynamodb",
            "DynamoDB_20120810.TransactWriteItems",
            json!({
                "TransactItems": [
                    valid_sibling(),
                    {"ConditionCheck": {"TableName": TABLE_NAME, "Key": key("cond-p1")}},
                ]
            }),
        )
        .await;
    assert_err(
        status,
        &resp,
        "ValidationException",
        "TransactWrite ConditionCheck missing ConditionExpression",
    );
    assert_eq!(read_body("cond-sib").await, None);
    assert_eq!(read_body("cond-p1").await.as_deref(), Some("v0"));

    for (kind, bad) in &malformed_values {
        let tx_ops = [
            (
                "Put",
                json!({"Put": {"TableName": TABLE_NAME, "Item": item("cond-p1", "bad"), "ConditionExpression": bad}}),
            ),
            (
                "Update",
                json!({"Update": {
                    "TableName": TABLE_NAME,
                    "Key": key("cond-p1"),
                    "UpdateExpression": "SET #b = :v",
                    "ExpressionAttributeNames": {"#b": "body"},
                    "ExpressionAttributeValues": {":v": {"S": "bad"}},
                    "ConditionExpression": bad,
                }}),
            ),
            (
                "Delete",
                json!({"Delete": {"TableName": TABLE_NAME, "Key": key("cond-p1"), "ConditionExpression": bad}}),
            ),
            (
                "ConditionCheck",
                json!({"ConditionCheck": {"TableName": TABLE_NAME, "Key": key("cond-p1"), "ConditionExpression": bad}}),
            ),
        ];
        for (op, second) in tx_ops {
            let (status, resp) = client
                .call(
                    "dynamodb",
                    "DynamoDB_20120810.TransactWriteItems",
                    json!({"TransactItems": [valid_sibling(), second]}),
                )
                .await;
            assert_err(
                status,
                &resp,
                "ValidationException",
                &format!("TransactWrite {op} malformed ({kind})"),
            );
            assert_eq!(read_body("cond-sib").await, None);
            assert_eq!(read_body("cond-p1").await.as_deref(), Some("v0"));
        }
    }

    // Valid TransactWriteItems controls: false -> TransactionCanceledException, omitted/true -> OK.
    let (status, resp) = client
        .call(
            "dynamodb",
            "DynamoDB_20120810.TransactWriteItems",
            json!({
                "TransactItems": [
                    valid_sibling(),
                    {"ConditionCheck": {
                        "TableName": TABLE_NAME,
                        "Key": key("cond-p1"),
                        "ConditionExpression": "#b = :w",
                        "ExpressionAttributeNames": {"#b": "body"},
                        "ExpressionAttributeValues": {":w": {"S": "wrong"}},
                    }},
                ]
            }),
        )
        .await;
    assert_err(
        status,
        &resp,
        "TransactionCanceledException",
        "TransactWrite false ConditionCheck",
    );
    assert_eq!(read_body("cond-sib").await, None);
    assert_eq!(read_body("cond-p1").await.as_deref(), Some("v0"));

    let (status, resp) = client
        .call(
            "dynamodb",
            "DynamoDB_20120810.TransactWriteItems",
            json!({
                "TransactItems": [
                    valid_sibling(),
                    {"ConditionCheck": {
                        "TableName": TABLE_NAME,
                        "Key": key("cond-p1"),
                        "ConditionExpression": "#b = :w",
                        "ExpressionAttributeNames": {"#b": "body"},
                        "ExpressionAttributeValues": {":w": {"S": "v0"}},
                    }},
                ]
            }),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "TransactWrite true check + omitted put: {resp}"
    );
    assert_eq!(read_body("cond-sib").await.as_deref(), Some("sib"));

    let (status, resp) = client
        .call(
            "dynamodb",
            "DynamoDB_20120810.TransactWriteItems",
            json!({
                "TransactItems": [
                    {"Update": {
                        "TableName": TABLE_NAME,
                        "Key": key("cond-p1"),
                        "UpdateExpression": "SET #b = :v",
                        "ConditionExpression": "#b = :w",
                        "ExpressionAttributeNames": {"#b": "body"},
                        "ExpressionAttributeValues": {":v": {"S": "v1"}, ":w": {"S": "v0"}},
                    }},
                    {"Delete": {
                        "TableName": TABLE_NAME,
                        "Key": key("cond-sib"),
                        "ConditionExpression": "#b = :s",
                        "ExpressionAttributeNames": {"#b": "body"},
                        "ExpressionAttributeValues": {":s": {"S": "sib"}},
                    }},
                ]
            }),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "TransactWrite true update + delete: {resp}"
    );
    assert_eq!(read_body("cond-p1").await.as_deref(), Some("v1"));
    assert_eq!(read_body("cond-sib").await, None);
}
