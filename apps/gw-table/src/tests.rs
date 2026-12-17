//! Unit tests for DynamoDB JSON 1.0 codec, error mapper, SigV4 + IAM Deny-wins, RCU/WCU admission, and HTTP gateway.
#![allow(clippy::disallowed_types)]

use crate::{
    admission::{read_cost_rcu, transact_cost_wcu, write_cost_wcu},
    auth_sigv4::{SigV4Credentials, SigV4Request, sign_v4},
    config::TableGatewayConfig,
    dynamo::{
        decode_attr_value, decode_create_table, decode_item, decode_key, encode_item, encode_key,
        encode_table_description,
    },
    error::{DYNAMO_JSON_CONTENT_TYPE, DynamoError, DynamoErrorCode, DynamoErrorMapper},
    test_support::{
        MapCluster, TestTablePort, format_amz_date, http_post_json, impl_table_port, item_key,
        make_auth_verifier, make_schema, register_test_creds, split_dir, start_gateway, test_adm,
    },
};
use contracts::table::{
    AttributeValue, CompactVectorsReq, CompactVectorsResp, DistanceMetric, GetItemReq, GetItemResp,
    Item, PartitionId, ProvisionedThroughput, PutItemReq, PutItemResp, QuantizationKind, TableId,
    VectorIndexSpec, VectorQueryReq, VectorQueryResp, VectorSearchHit, VectorSearchPort,
};
use model::{Error, Result};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

type MockRows = BTreeMap<(TableId, Vec<u8>), Item>;

#[derive(Clone, Default)]
struct MockPart(Arc<Mutex<MockRows>>);

impl TestTablePort for MockPart {
    fn put_item(&self, r: &PutItemReq) -> Result<PutItemResp> {
        let k = item_key(&r.item)?.encode_composite_key()?;
        Ok(PutItemResp {
            attributes: self
                .0
                .lock()
                .unwrap()
                .insert((r.table_id, k), r.item.clone()),
        })
    }
    fn get_item(&self, r: &GetItemReq) -> Result<GetItemResp> {
        let k = r.key.encode_composite_key()?;
        Ok(GetItemResp {
            item: self.0.lock().unwrap().get(&(r.table_id, k)).cloned(),
        })
    }
    fn with_schema_fences(
        &self,
        _fences: &[(TableId, u64)],
    ) -> Option<Arc<dyn contracts::table::TablePort>> {
        Some(Arc::new(self.clone()))
    }
    fn with_scan_schema_fences(
        &self,
        _fences: &[(TableId, u64)],
    ) -> Option<Arc<dyn contracts::table::TableScanPort>> {
        Some(Arc::new(self.clone()))
    }
}
impl_table_port!(MockPart, scan);

impl VectorSearchPort for MockPart {
    fn vector_query(&self, r: &VectorQueryReq) -> Result<VectorQueryResp> {
        let hits = self
            .0
            .lock()
            .unwrap()
            .iter()
            .filter(|((t, _), _)| *t == r.table_id)
            .take(r.top_k)
            .map(|(_, it)| {
                Ok(VectorSearchHit {
                    key: item_key(it)?,
                    item: Some(it.clone()),
                    score: 0.05,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(VectorQueryResp {
            hits,
            probed_lists: r.nprobe.unwrap_or(1),
        })
    }
    fn compact_vectors(&self, _: &CompactVectorsReq) -> Result<CompactVectorsResp> {
        Ok(CompactVectorsResp {
            compacted_vectors: 42,
            segment_bytes: 2048,
        })
    }
}

#[test]
fn dynamo_json_codec_errors_and_admission_bounds() {
    let raw = json!({
        "pk": {"S": "u1"}, "sk": {"N": "42.5"}, "raw": {"B": "AQID"}, "flag": {"BOOL": true},
        "empty": {"NULL": true}, "tags": {"SS": ["a", "b"]}, "nums": {"NS": ["1", "2"]},
        "bins": {"BS": ["AQ=="]}, "nested": {"M": {"arr": {"L": [{"S": "x"}, {"N": "9"}]}}},
        "emb": {"V": [0.25, -0.5, 0.75]}
    });
    let item = decode_item(&raw).unwrap();
    assert_eq!(
        item.get("emb"),
        Some(&AttributeValue::V(vec![0.25, -0.5, 0.75]))
    );
    assert_eq!(
        decode_item(&Value::Object(encode_item(&item).unwrap())).unwrap(),
        item
    );
    for bad in [json!({"S": "a", "N": "1"}), json!({"NULL": false})] {
        assert!(decode_attr_value(&bad).is_err());
    }

    let create = json!({
        "TableName": "docs",
        "AttributeDefinitions": [{"AttributeName":"pk","AttributeType":"S"},{"AttributeName":"sk","AttributeType":"N"},{"AttributeName":"score","AttributeType":"N"}],
        "KeySchema": [{"AttributeName":"pk","KeyType":"HASH"},{"AttributeName":"sk","KeyType":"RANGE"}],
        "LocalSecondaryIndexes": [{"IndexName":"by_score","KeySchema":[{"AttributeName":"pk","KeyType":"HASH"},{"AttributeName":"score","KeyType":"RANGE"}],"Projection":{"ProjectionType":"ALL"}}],
        "VectorIndexes": [{"IndexName":"vec_idx","VectorAttribute":"emb","Dimension":3,"DistanceMetric":"COSINE","Quantization":"INT8","Nlist":8}],
        "TimeToLiveSpecification": {"AttributeName":"ttl","Enabled":true},
        "ProvisionedThroughput": {"ReadCapacityUnits":50,"WriteCapacityUnits":25}
    });
    let (spec, parts) = decode_create_table(&create, 1_700_000_000_000).unwrap();
    let schema = spec.into_schema(contracts::table::TableId(1));
    assert_eq!((parts, schema.vector_indexes.len()), (1, 1));
    let key = decode_key(&json!({"pk":{"S":"u1"},"sk":{"N":"7"}}), &schema.key_schema).unwrap();
    assert_eq!(encode_key(&key, &schema.key_schema)["pk"]["S"], "u1");
    let desc = encode_table_description(&schema, 1, "ACTIVE", "us-east-1");
    assert_eq!(
        (&desc["TableName"], &desc["TableStatus"]),
        (&json!("docs"), &json!("ACTIVE"))
    );

    for (err, code) in [
        (
            Error::from(contracts::table::TableConflict::Condition(
                contracts::table::ConditionCheck::Put,
            )),
            "ConditionalCheckFailedException",
        ),
        (Error::NotFound, "ResourceNotFoundException"),
        (Error::InvalidArgument("bad".into()), "ValidationException"),
        (
            Error::ResourceExhausted("rate".into()),
            "ProvisionedThroughputExceededException",
        ),
    ] {
        let m = DynamoErrorMapper::from_model_error(err);
        let resp = DynamoErrorMapper::to_http_response(&m, "r1");
        assert!(resp.status() == 400 && resp.headers()["content-type"] == DYNAMO_JSON_CONTENT_TYPE);
        let b: Value =
            serde_json::from_slice(&DynamoErrorMapper::to_json_bytes_with_request_id(&m, "r1"))
                .unwrap();
        assert!(b["__type"].as_str().unwrap().ends_with(code));
        assert_eq!(b["RequestId"], "r1");
    }
    let tx = DynamoError::transaction_canceled(
        "c",
        vec![crate::error::CancellationReason {
            code: "ConditionalCheckFailed".into(),
            message: None,
        }],
    );
    let tb: Value =
        serde_json::from_slice(&DynamoErrorMapper::to_json_bytes_with_request_id(&tx, "r2"))
            .unwrap();
    assert!(
        tb["__type"]
            .as_str()
            .unwrap()
            .ends_with("TransactionCanceledException")
            && tb["CancellationReasons"][0]["Code"] == "ConditionalCheckFailed"
    );

    let (adm, tid, t0) = (test_adm(), TableId(7), Instant::now());
    let tp = ProvisionedThroughput {
        read_capacity_units: 2,
        write_capacity_units: 2,
    };
    for _ in 0..4 {
        adm.admit_read_at(tid, tp, read_cost_rcu(false, 100), t0)
            .unwrap();
    }
    assert_eq!(
        adm.admit_read_at(tid, tp, read_cost_rcu(false, 100), t0)
            .unwrap_err()
            .code,
        DynamoErrorCode::ProvisionedThroughputExceededException
    );
    adm.admit_read_at(
        tid,
        tp,
        read_cost_rcu(true, 100),
        t0 + Duration::from_secs(1),
    )
    .unwrap();
    adm.admit_write_at(tid, tp, transact_cost_wcu(1, 512), t0)
        .unwrap();
    assert_eq!(
        adm.admit_write_at(tid, tp, write_cost_wcu(512), t0)
            .unwrap_err()
            .code,
        DynamoErrorCode::ProvisionedThroughputExceededException
    );
}

#[tokio::test]
async fn sigv4_deny_wins_and_http_gateway_roundtrip() {
    let pol = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"dynamodb:*","Resource":"*"},{"Effect":"Deny","Action":"dynamodb:DeleteItem","Resource":"arn:aws:dynamodb:*:*:table/protected*"}]}"#;
    let (ver, ak, sk) = make_auth_verifier(Some(pol)).await;
    let (body, now) = (
        br#"{"TableName":"protected_1"}"#.as_slice(),
        model::time::now_secs(),
    );
    let dt = format_amz_date(now);
    let az = sign_v4(
        SigV4Credentials {
            access_key: &ak,
            secret_key: &sk,
            region: "us-east-1",
            service: "dynamodb",
        },
        "POST",
        "/",
        "127.0.0.1:8000",
        &dt,
        Some("DynamoDB_20120810.PutItem"),
        body,
    );
    let mut hdrs = http::HeaderMap::new();
    for (k, v) in [
        ("host", "127.0.0.1:8000"),
        (contracts::headers::amz::DATE, dt.as_str()),
        (
            contracts::headers::amz::CONTENT_SHA256,
            &crate::auth_sigv4::sha256_hex(body),
        ),
        (contracts::headers::amz::TARGET, "DynamoDB_20120810.PutItem"),
        ("authorization", az.as_str()),
    ] {
        hdrs.insert(
            http::header::HeaderName::from_bytes(k.as_bytes()).unwrap(),
            v.parse().unwrap(),
        );
    }
    let mk_r = |b| SigV4Request {
        method: "POST",
        path: "/",
        query: "",
        headers: &hdrs,
        body: b,
    };
    let default_ctx = crate::auth_sigv4::TableAuthContext::default();
    assert_eq!(
        ver.verify_and_authorize_ctx_at(
            mk_r(body),
            "dynamodb:PutItem",
            Some("protected_1"),
            true,
            &default_ctx,
            now
        )
        .await
        .unwrap()
        .access_key,
        ak
    );
    for (act, b, code) in [
        (
            "dynamodb:DeleteItem",
            body,
            DynamoErrorCode::AccessDeniedException,
        ),
        (
            "dynamodb:PutItem",
            br#"{"TableName":"tampered"}"#.as_slice(),
            DynamoErrorCode::InvalidSignatureException,
        ),
    ] {
        assert_eq!(
            ver.verify_and_authorize_ctx_at(
                mk_r(b),
                act,
                Some("protected_1"),
                true,
                &default_ctx,
                now
            )
            .await
            .unwrap_err()
            .code,
            code
        );
    }

    let mut schema = make_schema(20, "items", true, 0, 0);
    schema.vector_indexes.push(VectorIndexSpec {
        name: "emb_idx".into(),
        vector_attr: "emb".into(),
        dimension: 2,
        metric: DistanceMetric::Cosine,
        quantization: QuantizationKind::Float32,
        nlist: 4,
    });
    let dir = split_dir(schema.id, 1, &["m"]);
    let ports = BTreeMap::from([
        (PartitionId(1), Arc::new(MockPart::default())),
        (PartitionId(2), Arc::new(MockPart::default())),
    ]);
    let (addr, tx, srv) = start_gateway(
        MapCluster::with_ports(Some(schema), Some(dir), ports),
        true,
        None,
    )
    .await;

    assert_eq!(http_post_json(addr, "/", Some("DynamoDB_20120810.PutItem"), Some("dynamodb"), &json!({"TableName":"items","Item":{"pk":{"S":"alpha"},"sk":{"N":"1"},"emb":{"V":[1.0,0.0]}}})).await.0, 200);
    let (st, g) = http_post_json(
        addr,
        "/",
        Some("DynamoDB_20120810.GetItem"),
        Some("dynamodb"),
        &json!({"TableName":"items","Key":{"pk":{"S":"alpha"},"sk":{"N":"1"}}}),
    )
    .await;
    assert_eq!((st, g["Item"]["pk"]["S"].as_str()), (200, Some("alpha")));
    let (st, v) = http_post_json(
        addr,
        "/",
        Some("GamjaVector_20260101.QueryVectors"),
        Some("gamjavector"),
        &json!({"TableName":"items","IndexName":"emb_idx","Vector":[1.0,0.0],"TopK":5}),
    )
    .await;
    assert_eq!((st, v["Hits"].as_array().unwrap().len()), (200, 1));
    // Purged custom REST vector path must be rejected (HTTP 400 ResourceNotFoundException).
    let (st_old, err_old) = http_post_json(
        addr,
        "/v1/tables/items/vectors/query",
        None,
        Some("gamjavector"),
        &json!({"index_name":"emb_idx","vector":[1.0,0.0],"top_k":5}),
    )
    .await;
    assert_eq!(st_old, 400);
    assert!(
        err_old["__type"]
            .as_str()
            .unwrap_or_default()
            .contains("ResourceNotFoundException")
    );

    let mut cfg = TableGatewayConfig::default();
    assert!(cfg.validate().is_ok());
    cfg.region = String::new();
    assert!(cfg.validate().is_err());

    let _ = tx.send(true);
    srv.await.unwrap();
}

#[tokio::test]
async fn gateway_rejects_table_name_alias_and_empty_table_sets_before_authz() {
    let pol = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["dynamodb:*","gamjavector:*"],"Resource":"*"}]}"#;
    let (addr, tx, srv) = start_gateway(MapCluster::<MockPart>::empty(), true, Some(pol)).await;

    // Unsigned requests (svc = None) on table-scoped ops with missing/snake_case/empty tables
    // MUST fail closed with ValidationException BEFORE authorization is evaluated (never
    // falling through to AccessDeniedException or empty-table "*" authorization).
    let invalid_requests: Vec<(&str, Option<&str>, Value)> = vec![
        (
            "/",
            Some("DynamoDB_20120810.GetItem"),
            json!({ "table_name": "orders", "Key": { "pk": { "S": "k1" } } }),
        ),
        (
            "/",
            Some("DynamoDB_20120810.PutItem"),
            json!({ "table_name": "orders", "Item": { "pk": { "S": "k1" } } }),
        ),
        (
            "/",
            Some("DynamoDB_20120810.BatchGetItem"),
            json!({ "RequestItems": {} }),
        ),
        (
            "/",
            Some("DynamoDB_20120810.BatchWriteItem"),
            json!({ "RequestItems": {} }),
        ),
        (
            "/",
            Some("DynamoDB_20120810.TransactGetItems"),
            json!({ "TransactItems": [] }),
        ),
        (
            "/",
            Some("DynamoDB_20120810.TransactWriteItems"),
            json!({ "TransactItems": [] }),
        ),
        (
            "/",
            Some("GamjaVector_20260101.QueryVectors"),
            json!({ "table_name": "orders", "IndexName": "emb", "Vector": [1.0, 0.0] }),
        ),
        (
            "/",
            Some("GamjaVector_20260101.HybridSearch"),
            json!({ "table_name": "orders", "DenseIndex": "emb", "DenseVector": [1.0, 0.0] }),
        ),
        (
            "/",
            Some("GamjaVector_20260101.MultiVectorSearch"),
            json!({ "table_name": "orders", "IndexName": "mv", "QueryVectors": [[1.0, 0.0]] }),
        ),
    ];

    for (path, target, body) in invalid_requests {
        let (st, err) = http_post_json(addr, path, target, None, &body).await;
        assert_eq!(st, 400, "expected 400 for path={path} target={target:?}");
        assert!(
            err["__type"]
                .as_str()
                .unwrap_or_default()
                .ends_with("ValidationException"),
            "expected pre-authz ValidationException for path={path} target={target:?}, got {err}"
        );
    }

    // By contrast, unscoped ListTables reaches authorization and fails with AccessDeniedException
    // when unsigned, while succeeding when properly signed.
    let (st, err) = http_post_json(
        addr,
        "/",
        Some("DynamoDB_20120810.ListTables"),
        None,
        &json!({}),
    )
    .await;
    assert_eq!(st, 400);
    assert!(
        err["__type"]
            .as_str()
            .unwrap_or_default()
            .ends_with("AccessDeniedException"),
        "expected AccessDeniedException for unsigned ListTables, got {err}"
    );
    let (st, ok) = http_post_json(
        addr,
        "/",
        Some("DynamoDB_20120810.ListTables"),
        Some("dynamodb"),
        &json!({}),
    )
    .await;
    assert_eq!(st, 200);
    assert!(ok["TableNames"].is_array());

    let _ = tx.send(true);
    srv.await.unwrap();
}

#[tokio::test]
async fn a48_post_dispatch_write_timeout_and_worker_failure_return_500_never_throttled() {
    use crate::{
        coordinator_2pc::PartitionExecutor,
        gateway::{GatewayApp, serve_http},
        mapper::TableControlPlane,
        vector::VectorGatewayBackend,
    };
    use contracts::table::{
        BatchWriteReq, BatchWriteResp, DeleteItemReq, DeleteItemResp, PartitionDirectorySnapshot,
        PartitionRange, TableMetricsSnapshot, TablePort, TableSchema, TransactWriteReq,
        TransactWriteResp, UpdateItemReq, UpdateItemResp,
    };
    use tokio::net::TcpListener;
    use transport::{
        CreateTableReply, CreateTableRequest, DeleteTableReply, DescribeTableReply,
        ListTablesReply, ListTablesRequest,
    };

    #[derive(Default)]
    struct BlockGate {
        state: parking_lot::Mutex<(usize, usize, bool)>,
        cvar: parking_lot::Condvar,
    }
    impl BlockGate {
        fn wait(&self) {
            let mut s = self.state.lock();
            s.0 += 1;
            let ticket = s.0;
            while !s.2 && s.1 < ticket {
                self.cvar.wait(&mut s);
            }
        }
        fn entered(&self) -> usize {
            self.state.lock().0
        }
        fn release_current(&self) {
            let mut s = self.state.lock();
            s.1 = s.0;
            self.cvar.notify_all();
        }
        fn close(&self) {
            self.state.lock().2 = true;
            self.cvar.notify_all();
        }
    }
    struct CloseOnDrop(Arc<BlockGate>);
    impl Drop for CloseOnDrop {
        fn drop(&mut self) {
            self.0.close();
        }
    }

    struct SlowWriteCluster {
        inner: Arc<MapCluster<SlowPort>>,
        gate: Arc<BlockGate>,
    }

    #[derive(Clone)]
    struct SlowPort {
        gate: Arc<BlockGate>,
    }

    impl TestTablePort for SlowPort {
        fn put_item(&self, _: &PutItemReq) -> Result<PutItemResp> {
            self.gate.wait();
            Ok(PutItemResp { attributes: None })
        }
        fn update_item(&self, _: &UpdateItemReq) -> Result<UpdateItemResp> {
            self.gate.wait();
            Ok(UpdateItemResp { attributes: None })
        }
        fn delete_item(&self, _: &DeleteItemReq) -> Result<DeleteItemResp> {
            self.gate.wait();
            Ok(DeleteItemResp { attributes: None })
        }
        fn get_item(&self, _: &GetItemReq) -> Result<GetItemResp> {
            self.gate.wait();
            Ok(GetItemResp { item: None })
        }
        fn batch_write(&self, _: &BatchWriteReq) -> Result<BatchWriteResp> {
            self.gate.wait();
            Ok(BatchWriteResp {
                unprocessed: vec![],
            })
        }
        fn transact_write(&self, _: &TransactWriteReq) -> Result<TransactWriteResp> {
            self.gate.wait();
            Ok(TransactWriteResp { committed_at_ms: 1 })
        }
        fn table_metrics(&self, table_id: TableId) -> Result<TableMetricsSnapshot> {
            Ok(TableMetricsSnapshot {
                table_id,
                ..Default::default()
            })
        }
        fn with_schema_fences(
            &self,
            _fences: &[(TableId, u64)],
        ) -> Option<Arc<dyn contracts::table::TablePort>> {
            Some(Arc::new(self.clone()))
        }
        fn with_scan_schema_fences(
            &self,
            _fences: &[(TableId, u64)],
        ) -> Option<Arc<dyn contracts::table::TableScanPort>> {
            Some(Arc::new(self.clone()))
        }
    }
    impl_table_port!(SlowPort, scan);

    impl VectorSearchPort for SlowPort {
        fn vector_query(&self, _: &VectorQueryReq) -> Result<VectorQueryResp> {
            Err(Error::NotFound)
        }
        fn compact_vectors(&self, _: &CompactVectorsReq) -> Result<CompactVectorsResp> {
            self.gate.wait();
            Ok(CompactVectorsResp {
                compacted_vectors: 0,
                segment_bytes: 0,
            })
        }
    }

    impl TableControlPlane for SlowWriteCluster {
        fn region(&self) -> &str {
            "us-east-1"
        }
        fn update_table_schema(
            &self,
            _: &str,
            _: &contracts::table::TableSchemaUpdate,
        ) -> std::result::Result<DescribeTableReply, DynamoError> {
            Err(DynamoError::validation("unexpected test schema update"))
        }

        fn create_table(
            &self,
            _: &CreateTableRequest,
        ) -> std::result::Result<CreateTableReply, DynamoError> {
            self.gate.wait();
            Err(DynamoError::not_found("unreachable"))
        }
        fn describe_table(
            &self,
            name: &str,
        ) -> std::result::Result<DescribeTableReply, DynamoError> {
            self.inner.describe_table(name)
        }
        fn list_tables(
            &self,
            req: &ListTablesRequest,
        ) -> std::result::Result<ListTablesReply, DynamoError> {
            self.inner.list_tables(req)
        }
        fn delete_table(&self, _: &str) -> std::result::Result<DeleteTableReply, DynamoError> {
            self.gate.wait();
            Err(DynamoError::not_found("unreachable"))
        }
    }

    impl PartitionExecutor for SlowWriteCluster {
        fn resolve_schema(
            &self,
            table_name: &str,
        ) -> std::result::Result<Arc<TableSchema>, DynamoError> {
            self.inner.resolve_schema(table_name)
        }
        fn resolve_schema_by_id(
            &self,
            table_id: TableId,
        ) -> std::result::Result<Arc<TableSchema>, DynamoError> {
            self.inner.resolve_schema_by_id(table_id)
        }
        fn directory(
            &self,
            table_id: TableId,
        ) -> std::result::Result<Arc<PartitionDirectorySnapshot>, DynamoError> {
            self.inner.directory(table_id)
        }
        fn refresh_directory(
            &self,
            table_id: TableId,
        ) -> std::result::Result<Arc<PartitionDirectorySnapshot>, DynamoError> {
            self.inner.refresh_directory(table_id)
        }
        fn route_key(
            &self,
            table_id: TableId,
            pk_bytes: &[u8],
        ) -> std::result::Result<PartitionRange, DynamoError> {
            self.inner.route_key(table_id, pk_bytes)
        }
        fn port_for_partition(
            &self,
            table_id: TableId,
            partition_id: PartitionId,
        ) -> std::result::Result<Arc<dyn TablePort>, DynamoError> {
            self.inner.port_for_partition(table_id, partition_id)
        }
        fn primary_port(&self) -> std::result::Result<Arc<dyn TablePort>, DynamoError> {
            self.inner.primary_port()
        }
    }

    impl VectorGatewayBackend for SlowWriteCluster {
        fn vector_port_for_partition(
            &self,
            table_id: TableId,
            partition_id: PartitionId,
        ) -> std::result::Result<Arc<dyn VectorSearchPort>, DynamoError> {
            self.inner.vector_port_for_partition(table_id, partition_id)
        }
        fn primary_vector_port(
            &self,
        ) -> std::result::Result<Arc<dyn VectorSearchPort>, DynamoError> {
            self.inner.primary_vector_port()
        }
        fn compact_vectors_cluster(
            &self,
            req: &CompactVectorsReq,
        ) -> std::result::Result<CompactVectorsResp, DynamoError> {
            self.inner.compact_vectors_cluster(req)
        }
    }

    let schema = make_schema(30, "orders", false, 0, 0);
    let dir = split_dir(schema.id, 1, &[]);
    let gate = Arc::new(BlockGate::default());
    let _release_guard = CloseOnDrop(Arc::clone(&gate));
    let slow_port = Arc::new(SlowPort {
        gate: Arc::clone(&gate),
    });
    let inner = MapCluster::with_ports(
        Some(schema),
        Some(dir),
        BTreeMap::from([(PartitionId(1), slow_port)]),
    );
    let backend = Arc::new(SlowWriteCluster {
        inner,
        gate: Arc::clone(&gate),
    });
    let (verifier, ak, sk) = make_auth_verifier(None).await;
    let plane = gateway_kit::PlaneIsolation::new(
        gateway_kit::PlaneIsolationLimits::default_for_max_active(16),
    )
    .unwrap();
    let app = GatewayApp::new(
        backend.clone(),
        backend.clone(),
        backend,
        Arc::new(test_adm()),
        plane,
        verifier,
        crate::gateway::GatewayLimits::new(4 << 20, Duration::from_millis(25)),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    register_test_creds(addr, ak, sk);
    let (tx, rx) = tokio::sync::watch::channel(false);
    let srv = tokio::spawn(async move {
        serve_http(listener, None, app, 16, Duration::from_secs(5), rx)
            .await
            .unwrap();
    });

    let write_cases = [
        (
            "DynamoDB_20120810.PutItem",
            json!({"TableName":"orders","Item":{"pk":{"S":"k1"}}}),
        ),
        (
            "DynamoDB_20120810.UpdateItem",
            json!({"TableName":"orders","Key":{"pk":{"S":"k1"}},"UpdateExpression":"SET v = :v","ExpressionAttributeValues":{":v":{"S":"x"}}}),
        ),
        (
            "DynamoDB_20120810.DeleteItem",
            json!({"TableName":"orders","Key":{"pk":{"S":"k1"}}}),
        ),
        (
            "DynamoDB_20120810.BatchWriteItem",
            json!({"RequestItems":{"orders":[{"PutRequest":{"Item":{"pk":{"S":"k1"}}}}]}}),
        ),
        (
            "DynamoDB_20120810.TransactWriteItems",
            json!({"TransactItems":[{"Put":{"TableName":"orders","Item":{"pk":{"S":"k1"}}}}]}),
        ),
        (
            "DynamoDB_20120810.CreateTable",
            json!({
                "TableName":"new_tbl",
                "AttributeDefinitions":[{"AttributeName":"pk","AttributeType":"S"}],
                "KeySchema":[{"AttributeName":"pk","KeyType":"HASH"}],
                "ProvisionedThroughput":{"ReadCapacityUnits":5,"WriteCapacityUnits":5}
            }),
        ),
        (
            "DynamoDB_20120810.DeleteTable",
            json!({"TableName":"orders"}),
        ),
    ];

    for (idx, (target, body)) in write_cases.into_iter().enumerate() {
        let (status, err) = http_post_json(addr, "/", Some(target), Some("dynamodb"), &body).await;
        assert_eq!(gate.entered(), idx + 1, "write {target} must reach backend");
        gate.release_current();
        assert_eq!(status, 500, "write timeout for {target} must return 500");
        assert!(
            err["__type"]
                .as_str()
                .unwrap_or_default()
                .ends_with("InternalServerError"),
            "write timeout for {target} must map to InternalServerError, got {err}"
        );
        assert!(
            !err["__type"]
                .as_str()
                .unwrap_or_default()
                .contains("ProvisionedThroughputExceeded"),
            "write timeout for {target} must never map to ProvisionedThroughputExceeded"
        );
    }

    // Read timeout remains retryable ProvisionedThroughputExceededException (400).
    let (read_status, read_err) = http_post_json(
        addr,
        "/",
        Some("DynamoDB_20120810.GetItem"),
        Some("dynamodb"),
        &json!({"TableName":"orders","Key":{"pk":{"S":"k1"}}}),
    )
    .await;
    assert_eq!(gate.entered(), 8, "read must reach backend");
    gate.release_current();
    assert_eq!(read_status, 400);
    assert!(
        read_err["__type"]
            .as_str()
            .unwrap_or_default()
            .ends_with("ProvisionedThroughputExceededException"),
        "read timeout must map to ProvisionedThroughputExceededException, got {read_err}"
    );

    let _ = tx.send(true);
    srv.await.unwrap();
}

#[tokio::test]
async fn layer1_gateway_blocks_platform_tables_even_under_wildcard_iam_and_filters_list_tables() {
    let pol = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["dynamodb:*","gamjavector:*"],"Resource":"*"}]}"#;
    let user_schema = make_schema(10, "orders", true, 0, 0);
    let mut plat_schema = make_schema(11, "_gamja.idp.users", true, 0, 0);
    plat_schema.ownership = contracts::table::TableOwnership::PlatformManaged {
        service: contracts::table::PlatformService::Idp,
    };

    let cluster = MapCluster::with_ports(
        Some(user_schema.clone()),
        Some(split_dir(user_schema.id, 1, &[])),
        BTreeMap::from([(PartitionId(1), Arc::new(MockPart::default()))]),
    );
    cluster
        .dirs
        .lock()
        .unwrap()
        .insert(plat_schema.id, Arc::new(split_dir(plat_schema.id, 1, &[])));
    cluster
        .schemas
        .lock()
        .unwrap()
        .insert(plat_schema.name.clone(), plat_schema);
    let (addr, tx, srv) = start_gateway(cluster, true, Some(pol)).await;

    // Wildcard `dynamodb:*` on `*` grants 0 access to `_gamja.*`.
    for (target, body) in [
        (
            "DynamoDB_20120810.CreateTable",
            json!({
                "TableName":"_gamja.idp.extra",
                "AttributeDefinitions":[{"AttributeName":"pk","AttributeType":"S"}],
                "KeySchema":[{"AttributeName":"pk","KeyType":"HASH"}]
            }),
        ),
        (
            "DynamoDB_20120810.PutItem",
            json!({"TableName":"_gamja.idp.users","Item":{"pk":{"S":"u1"},"sk":{"N":"1"}}}),
        ),
        (
            "DynamoDB_20120810.GetItem",
            json!({"TableName":"_gamja.idp.users","Key":{"pk":{"S":"u1"},"sk":{"N":"1"}}}),
        ),
        (
            "DynamoDB_20120810.DescribeTable",
            json!({"TableName":"_gamja.idp.users"}),
        ),
        (
            "DynamoDB_20120810.DeleteTable",
            json!({"TableName":"_gamja.idp.users"}),
        ),
    ] {
        let (status, err) = http_post_json(addr, "/", Some(target), Some("dynamodb"), &body).await;
        assert_eq!(
            status, 400,
            "expected 400 rejection for {target}, got {err}"
        );
        assert!(
            err["__type"]
                .as_str()
                .unwrap_or_default()
                .ends_with("AccessDeniedException"),
            "expected AccessDeniedException for {target}, got {err}"
        );
    }

    // ListTables filters strictly to TableOwnership::User.
    let (list_status, list_body) = http_post_json(
        addr,
        "/",
        Some("DynamoDB_20120810.ListTables"),
        Some("dynamodb"),
        &json!({}),
    )
    .await;
    assert_eq!(list_status, 200);
    assert_eq!(list_body["TableNames"], json!(["orders"]));

    let _ = tx.send(true);
    srv.await.unwrap();
}

#[test]
fn stream_specification_create_update_describe_and_reenable() {
    use crate::mapper::{
        handle_create_table, handle_describe_table, handle_update_table, inspect_target_auth,
    };
    let cluster = MapCluster::<MockPart>::empty();
    let create = json!({
        "TableName": "streams",
        "AttributeDefinitions": [{"AttributeName":"pk","AttributeType":"S"}],
        "KeySchema": [{"AttributeName":"pk","KeyType":"HASH"}],
        "StreamSpecification": {"StreamEnabled": true,"StreamViewType":"NEW_AND_OLD_IMAGES"}
    });
    let created = handle_create_table(&create, cluster.as_ref()).unwrap();
    let first = created["TableDescription"]["LatestStreamLabel"].clone();
    assert!(first.is_string());
    assert_eq!(
        created["TableDescription"]["StreamSpecification"],
        create["StreamSpecification"]
    );
    let arn = created["TableDescription"]["LatestStreamArn"]
        .as_str()
        .unwrap();
    assert!(arn.starts_with("arn:aws:dynamodb:us-east-1:000000000000:table/streams/stream/"));
    let disabled = json!({"TableName":"streams", "StreamSpecification":{"StreamEnabled":false}});
    let auth = inspect_target_auth("DynamoDB_20120810.UpdateTable", &disabled).unwrap();
    assert_eq!(
        auth.iam_action,
        contracts::iam_actions::dynamodb::UPDATE_TABLE
    );
    assert_eq!(auth.table_names, vec!["streams"]);
    assert!(auth.access_mode.is_write());
    let off = handle_update_table(&disabled, cluster.as_ref()).unwrap();
    assert!(off["TableDescription"].get("LatestStreamArn").is_none());
    assert_eq!(
        off["TableDescription"]["StreamSpecification"]["StreamEnabled"],
        false
    );
    let malformed = json!({"TableName":"streams","ProvisionedThroughput":{}, "StreamSpecification":{"StreamEnabled":false}});
    assert_eq!(
        handle_update_table(&malformed, cluster.as_ref())
            .unwrap_err()
            .code,
        DynamoErrorCode::ValidationException
    );
    let update = json!({"TableName":"streams", "StreamSpecification":{"StreamEnabled":true,"StreamViewType":"KEYS_ONLY"}});
    let on = handle_update_table(&update, cluster.as_ref()).unwrap();
    assert_ne!(on["TableDescription"]["LatestStreamLabel"], first);
    assert_eq!(
        on["TableDescription"]["StreamSpecification"],
        update["StreamSpecification"]
    );
    let desc = handle_describe_table(&json!({"TableName":"streams"}), cluster.as_ref()).unwrap();
    assert_eq!(desc["Table"], on["TableDescription"]);
}
