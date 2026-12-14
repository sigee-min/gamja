use crate::{
    auth_sigv4::{
        SigV4Credentials, SigV4Request, SigV4Verifier, TableAuthContext, sha256_hex, sign_v4,
    },
    coordinator_2pc::PartitionExecutor,
    error::{DynamoError, DynamoErrorCode},
    leading_keys::extract_for_table,
    mapper::TargetOp,
    test_support::{make_auth_verifier, make_schema},
};
use contracts::table::{
    AttributeType, GlobalSecondaryIndex, KeyAttribute, KeySchema, PartitionDirectorySnapshot,
    PartitionId, PartitionRange, Projection, TableId, TablePort, TableSchema,
};
use http::HeaderMap;
use serde_json::{Value, json};
use std::{collections::BTreeMap, sync::Arc};

struct StaticSchemaExecutor {
    schemas: BTreeMap<String, Arc<TableSchema>>,
}

impl StaticSchemaExecutor {
    fn with_schema(schema: TableSchema) -> Arc<dyn PartitionExecutor> {
        let mut schemas = BTreeMap::new();
        schemas.insert(schema.name.clone(), Arc::new(schema));
        Arc::new(Self { schemas })
    }
}

fn unused<T>() -> std::result::Result<T, DynamoError> {
    Err(DynamoError::new(
        DynamoErrorCode::InternalServerError,
        "unused in leading_keys test",
    ))
}

impl PartitionExecutor for StaticSchemaExecutor {
    fn resolve_schema(
        &self,
        table_name: &str,
    ) -> std::result::Result<Arc<TableSchema>, DynamoError> {
        self.schemas.get(table_name).cloned().ok_or_else(|| {
            DynamoError::new(
                DynamoErrorCode::ResourceNotFoundException,
                format!("table '{table_name}' not found"),
            )
        })
    }

    fn resolve_schema_by_id(&self, _: TableId) -> Result<Arc<TableSchema>, DynamoError> {
        unused()
    }
    fn directory(&self, _: TableId) -> Result<Arc<PartitionDirectorySnapshot>, DynamoError> {
        unused()
    }
    fn refresh_directory(
        &self,
        _: TableId,
    ) -> Result<Arc<PartitionDirectorySnapshot>, DynamoError> {
        unused()
    }
    fn route_key(&self, _: TableId, _: &[u8]) -> Result<PartitionRange, DynamoError> {
        unused()
    }
    fn port_for_partition(
        &self,
        _: TableId,
        _: PartitionId,
    ) -> Result<Arc<dyn TablePort>, DynamoError> {
        unused()
    }
    fn primary_port(&self) -> Result<Arc<dyn TablePort>, DynamoError> {
        unused()
    }
}

fn typed_tenant_schema(pk_kind: AttributeType) -> TableSchema {
    let mut schema = make_schema(42, "tenants", true, 0, 0);
    schema.key_schema = KeySchema {
        partition_key: KeyAttribute {
            name: "tenant".into(),
            kind: pk_kind,
        },
        sort_key: Some(KeyAttribute {
            name: "id".into(),
            kind: AttributeType::String,
        }),
    };
    schema.gsis = vec![GlobalSecondaryIndex {
        name: "by_org".into(),
        key_schema: KeySchema {
            partition_key: KeyAttribute {
                name: "org".into(),
                kind: AttributeType::String,
            },
            sort_key: Some(KeyAttribute {
                name: "created_at".into(),
                kind: AttributeType::String,
            }),
        },
        projection: Projection::All,
    }];
    schema
}

fn tenant_table_schema() -> TableSchema {
    typed_tenant_schema(AttributeType::String)
}

fn signed_query(
    access_key: &str,
    secret_key: &str,
    amz_date: &str,
    body: &Value,
) -> (Vec<u8>, HeaderMap) {
    let target = "DynamoDB_20120810.Query";
    let raw_body = serde_json::to_vec(body).unwrap();
    let authz = sign_v4(
        SigV4Credentials {
            access_key,
            secret_key,
            region: "us-east-1",
            service: "dynamodb",
        },
        "POST",
        "/",
        "localhost",
        amz_date,
        Some(target),
        &raw_body,
    );
    let payload_hash = sha256_hex(&raw_body);
    let mut headers = HeaderMap::new();
    headers.insert("host", "localhost".parse().unwrap());
    headers.insert(
        contracts::headers::amz::CONTENT_SHA256,
        payload_hash.parse().unwrap(),
    );
    headers.insert(contracts::headers::amz::DATE, amz_date.parse().unwrap());
    headers.insert(contracts::headers::amz::TARGET, target.parse().unwrap());
    headers.insert(http::header::AUTHORIZATION, authz.parse().unwrap());
    (raw_body, headers)
}

#[test]
fn query_aliased_sort_key_named_like_pk_does_not_leak_into_leading_keys() {
    let executor = StaticSchemaExecutor::with_schema(tenant_table_schema());
    for expr in [
        "#pk = :blocked AND #tenant = :allowed",
        ":allowed = #tenant AND :blocked = #pk",
        "((#pk = :blocked) AND (#tenant = :allowed))",
    ] {
        let body = json!({
            "TableName": "tenants",
            "KeyConditionExpression": expr,
            "ExpressionAttributeNames": { "#pk": "tenant", "#tenant": "id" },
            "ExpressionAttributeValues": { ":blocked": { "S": "tenant-evil" }, ":allowed": { "S": "tenant-good" } }
        });
        let keys = extract_for_table(TargetOp::Query, "tenants", &body, executor.as_ref()).unwrap();
        assert_eq!(keys, vec!["tenant-evil"], "expression: {expr}");
    }
}

#[test]
fn query_gsi_aliased_sort_key_named_like_gsi_pk_does_not_leak() {
    let executor = StaticSchemaExecutor::with_schema(tenant_table_schema());
    let gsi_body = json!({
        "TableName": "tenants",
        "IndexName": "by_org",
        "KeyConditionExpression": "#gpk = :blocked AND #org = :allowed",
        "ExpressionAttributeNames": { "#gpk": "org", "#org": "created_at" },
        "ExpressionAttributeValues": { ":blocked": { "S": "org-evil" }, ":allowed": { "S": "org-good" } }
    });
    assert_eq!(
        extract_for_table(TargetOp::Query, "tenants", &gsi_body, executor.as_ref()).unwrap(),
        vec!["org-evil"]
    );
    let unknown_gsi_body = json!({
        "TableName": "tenants",
        "IndexName": "nonexistent_gsi",
        "KeyConditionExpression": "tenant = :pk",
        "ExpressionAttributeValues": { ":pk": { "S": "tenant-good" } }
    });
    assert!(
        extract_for_table(
            TargetOp::Query,
            "tenants",
            &unknown_gsi_body,
            executor.as_ref()
        )
        .is_err(),
        "unknown IndexName must fail closed"
    );
}

#[test]
fn query_valid_sort_key_predicates_and_exclusive_start_key() {
    let executor = StaticSchemaExecutor::with_schema(tenant_table_schema());
    let extract =
        |body: Value| extract_for_table(TargetOp::Query, "tenants", &body, executor.as_ref());

    assert_eq!(
        extract(json!({
            "TableName": "tenants",
            "KeyConditionExpression": "#tenant BETWEEN :low AND :high AND #pk = :pk",
            "ExpressionAttributeNames": { "#pk": "tenant", "#tenant": "id" },
            "ExpressionAttributeValues": { ":pk": { "S": "tenant-1" }, ":low": { "S": "a" }, ":high": { "S": "z" } }
        }))
        .unwrap(),
        vec!["tenant-1"]
    );
    assert_eq!(
        extract(json!({
            "TableName": "tenants",
            "KeyConditionExpression": "#pk = :pk AND begins_with(#tenant, :prefix)",
            "ExpressionAttributeNames": { "#pk": "tenant", "#tenant": "id" },
            "ExpressionAttributeValues": { ":pk": { "S": "tenant-2" }, ":prefix": { "S": "ord-" } }
        }))
        .unwrap(),
        vec!["tenant-2"]
    );
    // Matching ExclusiveStartKey is accepted and yields only the effective partition key.
    assert_eq!(
        extract(json!({
            "TableName": "tenants",
            "KeyConditionExpression": "#pk = :pk AND #tenant = :sk",
            "ExpressionAttributeNames": { "#pk": "tenant", "#tenant": "id" },
            "ExpressionAttributeValues": { ":pk": { "S": "tenant-1" }, ":sk": { "S": "item-1" } },
            "ExclusiveStartKey": { "tenant": { "S": "tenant-1" }, "id": { "S": "id-1" } }
        }))
        .unwrap(),
        vec!["tenant-1"]
    );
    // Mismatched cursor, cursor-only without predicate, and type-tag mismatch must fail closed.
    for (label, body) in [
        (
            "mismatched cursor partition",
            json!({
                "TableName": "tenants",
                "KeyConditionExpression": "#pk = :blocked AND #tenant = :allowed",
                "ExpressionAttributeNames": { "#pk": "tenant", "#tenant": "id" },
                "ExpressionAttributeValues": { ":blocked": { "S": "tenant-evil" }, ":allowed": { "S": "tenant-good" } },
                "ExclusiveStartKey": { "tenant": { "S": "tenant-good" }, "id": { "S": "id-1" } }
            }),
        ),
        (
            "ExclusiveStartKey without KeyConditionExpression",
            json!({
                "TableName": "tenants",
                "IndexName": "by_org",
                "ExclusiveStartKey": { "tenant": { "S": "tenant-ignored" }, "org": { "S": "org-page" } }
            }),
        ),
        (
            "ExclusiveStartKey attribute type mismatch",
            json!({
                "TableName": "tenants",
                "KeyConditionExpression": "tenant = :pk",
                "ExpressionAttributeValues": { ":pk": { "S": "123" } },
                "ExclusiveStartKey": { "tenant": { "N": "123" } }
            }),
        ),
    ] {
        assert!(extract(body).is_err(), "{label} must be rejected");
    }
}

fn pk_cursor_query(pred: Value, cursor: Value) -> Value {
    json!({
        "TableName": "tenants",
        "KeyConditionExpression": "tenant = :pk",
        "ExpressionAttributeValues": { ":pk": pred },
        "ExclusiveStartKey": { "tenant": cursor, "id": { "S": "sk-1" } }
    })
}

#[test]
fn query_cursor_uses_canonical_typed_key_equality() {
    let num_exec = StaticSchemaExecutor::with_schema(typed_tenant_schema(AttributeType::Number));
    let extract_num =
        |body: Value| extract_for_table(TargetOp::Query, "tenants", &body, num_exec.as_ref());

    for (pred, cursor) in [
        ("1.0", "1"),
        ("1e2", "100"),
        ("-0.0", "0"),
        ("001.50", "1.5"),
    ] {
        let keys = extract_num(pk_cursor_query(
            json!({ "N": pred }),
            json!({ "N": cursor }),
        ))
        .unwrap_or_else(|e| panic!("equivalent numeric {pred} vs {cursor} must pass: {e:?}"));
        assert_eq!(
            keys,
            vec![pred],
            "LeadingKeys must come solely from predicate"
        );
    }

    for (label, pred, cursor) in [
        (
            "different numeric values",
            json!({ "N": "1.0" }),
            json!({ "N": "2" }),
        ),
        (
            "cursor type mismatch",
            json!({ "N": "1.0" }),
            json!({ "S": "1.0" }),
        ),
        (
            "predicate type mismatch",
            json!({ "S": "1.0" }),
            json!({ "N": "1" }),
        ),
        (
            "malformed predicate number",
            json!({ "N": "NaN" }),
            json!({ "N": "1" }),
        ),
        (
            "malformed cursor number",
            json!({ "N": "1.0" }),
            json!({ "N": "not-a-number" }),
        ),
    ] {
        assert!(
            extract_num(pk_cursor_query(pred, cursor)).is_err(),
            "{label} must fail closed"
        );
    }

    let bin_exec = StaticSchemaExecutor::with_schema(typed_tenant_schema(AttributeType::Binary));
    let extract_bin =
        |body: Value| extract_for_table(TargetOp::Query, "tenants", &body, bin_exec.as_ref());
    assert_eq!(
        extract_bin(pk_cursor_query(
            json!({ "B": "AQID" }),
            json!({ "B": "AQID" })
        ))
        .unwrap(),
        vec!["AQID"]
    );
    for (label, cursor) in [
        ("different binary value", json!({ "B": "AQIE" })),
        ("invalid base64 cursor", json!({ "B": "!!!" })),
        ("binary vs string mismatch", json!({ "S": "AQID" })),
    ] {
        assert!(
            extract_bin(pk_cursor_query(json!({ "B": "AQID" }), cursor)).is_err(),
            "{label} must fail closed"
        );
    }
}

#[test]
fn query_ambiguous_or_malformed_expressions_fail_closed() {
    let executor = StaticSchemaExecutor::with_schema(tenant_table_schema());

    let cases = [
        ("unresolved alias", "#pk = :v AND #missing = :s"),
        ("duplicate pk", "tenant = :v AND #pk = :s"),
        ("or predicate", "#pk = :v OR #pk = :s"),
        ("not predicate", "NOT #pk = :v"),
        ("non-eq pk comparison", "#pk > :v"),
        ("pk not-equal", "#pk <> :v"),
        ("pk between", "#pk BETWEEN :v AND :s"),
        ("pk begins_with", "begins_with(#pk, :v)"),
        ("missing pk clause", "#tenant = :v"),
        ("nested path", "nested.tenant = :v"),
        ("double equals", "tenant == :v"),
        ("three clauses", "tenant = :v AND id > :s AND id < :v"),
    ];

    for (label, expr) in cases {
        let body = json!({
            "TableName": "tenants",
            "KeyConditionExpression": expr,
            "ExpressionAttributeNames": { "#pk": "tenant", "#tenant": "id" },
            "ExpressionAttributeValues": { ":v": { "S": "tenant-good" }, ":s": { "S": "tenant-other" } }
        });
        let res = extract_for_table(TargetOp::Query, "tenants", &body, executor.as_ref());
        assert!(
            res.is_err(),
            "case '{label}' ({expr}) must fail closed, got {res:?}"
        );
    }
}

fn leading_keys_policy(qualifier: &str, allowed_key: &str) -> String {
    format!(
        r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"Allow","Action":"dynamodb:Query","Resource":"arn:aws:dynamodb:*:*:table/tenants","Condition":{{"{qualifier}:StringEquals":{{"dynamodb:LeadingKeys":["{allowed_key}"]}}}}}}]}}"#
    )
}

struct QueryAuthHarness {
    verifier: Arc<SigV4Verifier>,
    access_key: String,
    secret_key: String,
    executor: Arc<dyn PartitionExecutor>,
}

impl QueryAuthHarness {
    async fn new(schema: TableSchema, qualifier: &str, allowed_key: &str) -> Self {
        let policy = leading_keys_policy(qualifier, allowed_key);
        let (verifier, access_key, secret_key) = make_auth_verifier(Some(&policy)).await;
        Self {
            verifier,
            access_key,
            secret_key,
            executor: StaticSchemaExecutor::with_schema(schema),
        }
    }

    async fn authorize(&self, body: Value) -> std::result::Result<(), DynamoError> {
        let amz_date = "20260410T120000Z";
        let now_secs = auth::sigv4::parse_amz_date(amz_date, &amz_date[..8]).unwrap();
        let body = Arc::new(body);
        let (raw, headers) = signed_query(&self.access_key, &self.secret_key, amz_date, &body);
        let req = SigV4Request {
            method: "POST",
            path: "/",
            query: "",
            headers: &headers,
            body: &raw,
        };
        let ctx = TableAuthContext {
            op: Some(TargetOp::Query),
            body: Some(&body),
            executor: Some(&self.executor),
            ..Default::default()
        };
        self.verifier
            .verify_and_authorize_ctx_at(
                req,
                "dynamodb:Query",
                Some("tenants"),
                false,
                &ctx,
                now_secs,
            )
            .await
            .map(|_| ())
    }

    async fn allow(&self, body: Value, msg: &str) {
        self.authorize(body)
            .await
            .unwrap_or_else(|e| panic!("{msg}: {e:?}"));
    }

    async fn deny(&self, body: Value, msg: &str) {
        let err = self.authorize(body).await.expect_err(msg);
        assert_eq!(err.code, DynamoErrorCode::AccessDeniedException, "{msg}");
    }
}

#[tokio::test]
async fn for_any_value_leading_keys_denies_disallowed_table_partition_with_aliased_sort_key() {
    let h = QueryAuthHarness::new(tenant_table_schema(), "ForAnyValue", "tenant-good").await;
    h.deny(
        json!({
            "TableName": "tenants",
            "KeyConditionExpression": "#pk = :blocked AND #tenant = :allowed",
            "ExpressionAttributeNames": { "#pk": "tenant", "#tenant": "id" },
            "ExpressionAttributeValues": { ":blocked": { "S": "tenant-evil" }, ":allowed": { "S": "tenant-good" } }
        }),
        "disallowed partition must be denied even when aliased sort key matches",
    )
    .await;
    h.allow(
        json!({
            "TableName": "tenants",
            "KeyConditionExpression": "#pk = :allowed AND #tenant = :sk",
            "ExpressionAttributeNames": { "#pk": "tenant", "#tenant": "id" },
            "ExpressionAttributeValues": { ":allowed": { "S": "tenant-good" }, ":sk": { "S": "item-1" } }
        }),
        "authorized partition with aliased sort key must allow",
    )
    .await;
}

#[tokio::test]
async fn for_any_value_leading_keys_denies_disallowed_gsi_partition_with_aliased_sort_key() {
    let h = QueryAuthHarness::new(tenant_table_schema(), "ForAnyValue", "org-good").await;
    h.deny(
        json!({
            "TableName": "tenants",
            "IndexName": "by_org",
            "KeyConditionExpression": "#gpk = :blocked AND #org = :allowed",
            "ExpressionAttributeNames": { "#gpk": "org", "#org": "created_at" },
            "ExpressionAttributeValues": { ":blocked": { "S": "org-evil" }, ":allowed": { "S": "org-good" } }
        }),
        "disallowed GSI partition must be denied even when aliased sort key matches",
    )
    .await;
    h.allow(
        json!({
            "TableName": "tenants",
            "IndexName": "by_org",
            "KeyConditionExpression": "#gpk = :allowed AND begins_with(#org, :prefix)",
            "ExpressionAttributeNames": { "#gpk": "org", "#org": "created_at" },
            "ExpressionAttributeValues": { ":allowed": { "S": "org-good" }, ":prefix": { "S": "2026-" } }
        }),
        "authorized GSI partition with aliased sort key must allow",
    )
    .await;
}

#[tokio::test]
async fn query_cursor_predicate_disagreement_and_unresolved_expr_are_denied() {
    for qualifier in ["ForAnyValue", "ForAllValues"] {
        let h = QueryAuthHarness::new(tenant_table_schema(), qualifier, "tenant-good").await;
        let denied_cases = [
            (
                "allowed cursor with disallowed predicate",
                pk_cursor_query(json!({ "S": "tenant-evil" }), json!({ "S": "tenant-good" })),
            ),
            (
                "disallowed cursor with allowed predicate",
                pk_cursor_query(json!({ "S": "tenant-good" }), json!({ "S": "tenant-evil" })),
            ),
            (
                "allowed cursor with unresolved expression",
                json!({
                    "TableName": "tenants",
                    "KeyConditionExpression": "#missing = :v",
                    "ExpressionAttributeValues": { ":v": { "S": "tenant-evil" } },
                    "ExclusiveStartKey": { "tenant": { "S": "tenant-good" }, "id": { "S": "1" } }
                }),
            ),
            (
                "allowed cursor with malformed expression",
                json!({
                    "TableName": "tenants",
                    "KeyConditionExpression": "tenant = :a OR tenant = :b",
                    "ExpressionAttributeValues": { ":a": { "S": "tenant-evil" }, ":b": { "S": "tenant-good" } },
                    "ExclusiveStartKey": { "tenant": { "S": "tenant-good" }, "id": { "S": "1" } }
                }),
            ),
            (
                "allowed cursor without KeyConditionExpression",
                json!({
                    "TableName": "tenants",
                    "ExclusiveStartKey": { "tenant": { "S": "tenant-good" }, "id": { "S": "1" } }
                }),
            ),
        ];
        for (label, body) in denied_cases {
            h.deny(body, &format!("{qualifier}: {label}")).await;
        }
        h.allow(
            pk_cursor_query(json!({ "S": "tenant-good" }), json!({ "S": "tenant-good" })),
            &format!("{qualifier}: consistent allowed cursor must allow"),
        )
        .await;
    }

    let gsi = QueryAuthHarness::new(tenant_table_schema(), "ForAnyValue", "org-good").await;
    gsi.deny(
        json!({
            "TableName": "tenants",
            "IndexName": "by_org",
            "KeyConditionExpression": "org = :blocked",
            "ExpressionAttributeValues": { ":blocked": { "S": "org-evil" } },
            "ExclusiveStartKey": { "org": { "S": "org-good" }, "created_at": { "S": "2026" } }
        }),
        "GSI cursor disagreement must be denied under ForAnyValue:StringEquals",
    )
    .await;
}

#[tokio::test]
async fn query_numeric_cursor_canonical_equivalence_and_predicate_only_authz() {
    for qualifier in ["ForAnyValue", "ForAllValues"] {
        let h = QueryAuthHarness::new(typed_tenant_schema(AttributeType::Number), qualifier, "1.0")
            .await;
        h.allow(
            pk_cursor_query(json!({ "N": "1.0" }), json!({ "N": "1" })),
            &format!("{qualifier}: equivalent numeric cursor must allow"),
        )
        .await;
        for (label, pred, cursor) in [
            (
                "cursor cannot authorize disallowed predicate representation",
                json!({ "N": "1" }),
                json!({ "N": "1.0" }),
            ),
            (
                "different numeric cursor denied",
                json!({ "N": "1.0" }),
                json!({ "N": "2" }),
            ),
            (
                "mismatched cursor type denied",
                json!({ "N": "1.0" }),
                json!({ "S": "1.0" }),
            ),
            (
                "disallowed predicate with allowed cursor denied",
                json!({ "N": "2" }),
                json!({ "N": "1.0" }),
            ),
        ] {
            h.deny(
                pk_cursor_query(pred, cursor),
                &format!("{qualifier}: {label}"),
            )
            .await;
        }
    }
}

#[test]
fn query_alias_collision_routes_and_authorizes_same_partition_for_base_lsi_and_gsi() {
    use crate::{
        coordinator_2pc::TransactCoordinator,
        mapper::dispatch_target,
        test_support::{MapCluster, TestTablePort, split_dir, test_adm},
    };
    use contracts::table::{
        CompactVectorsReq, CompactVectorsResp, KeyScalar, LocalSecondaryIndex, QueryReq, QueryResp,
        VectorQueryReq, VectorQueryResp, VectorSearchPort,
    };
    use std::sync::atomic::{AtomicU64, Ordering};

    struct RecordingQueryPort {
        pid: PartitionId,
        last_hit: Arc<AtomicU64>,
    }

    impl TestTablePort for RecordingQueryPort {
        fn query(&self, _: &QueryReq) -> model::Result<QueryResp> {
            self.last_hit.store(self.pid.0, Ordering::SeqCst);
            Ok(QueryResp {
                items: vec![],
                last_evaluated_key: None,
                scanned_count: 0,
            })
        }
    }
    crate::test_support::impl_table_port!(RecordingQueryPort, scan);
    impl VectorSearchPort for RecordingQueryPort {
        fn vector_query(&self, _: &VectorQueryReq) -> model::Result<VectorQueryResp> {
            unreachable!()
        }
        fn compact_vectors(&self, _: &CompactVectorsReq) -> model::Result<CompactVectorsResp> {
            unreachable!()
        }
    }

    let mut schema = typed_tenant_schema(AttributeType::String);
    schema.lsis = vec![LocalSecondaryIndex {
        name: "lsi_ts".into(),
        sort_key: KeyAttribute {
            name: "ts".into(),
            kind: AttributeType::Number,
        },
        projection: Projection::All,
    }];
    let dir = split_dir(schema.id, 1, &["tenant-b", "tenant-m", "tenant-t"]);
    let last_hit = Arc::new(AtomicU64::new(0));
    let ports: BTreeMap<PartitionId, Arc<RecordingQueryPort>> = (1..=4)
        .map(|id| {
            let pid = PartitionId(id);
            (
                pid,
                Arc::new(RecordingQueryPort {
                    pid,
                    last_hit: Arc::clone(&last_hit),
                }),
            )
        })
        .collect();
    let cluster = MapCluster::with_ports(Some(schema), Some(dir.clone()), ports);
    let coord = TransactCoordinator::new(cluster.clone());
    let adm = test_adm();

    let org_a_bytes = KeyScalar::String("org-a".into())
        .encode_order_key()
        .unwrap();
    let expected_gsi_partition = dir.locate_gsi("by_org", &org_a_bytes).unwrap().id;
    let distinct_org_sk = (0..64)
        .map(|i| format!("org-other-{i}"))
        .find(|cand| {
            let bytes = KeyScalar::String(cand.clone()).encode_order_key().unwrap();
            dir.locate_gsi("by_org", &bytes).unwrap().id != expected_gsi_partition
        })
        .expect("distinct GSI partition value");
    // Sanity check that tenant-a and tenant-b land on distinct base shards (P1 vs P2).
    assert_eq!(
        dir.locate(
            &KeyScalar::String("tenant-a".into())
                .encode_order_key()
                .unwrap()
        )
        .unwrap()
        .id,
        PartitionId(1)
    );
    assert_eq!(
        dir.locate(
            &KeyScalar::String("tenant-b".into())
                .encode_order_key()
                .unwrap()
        )
        .unwrap()
        .id,
        PartitionId(2)
    );

    // 1. Base-table query: #pk -> tenant ("tenant-a" -> P1), #tenant -> id ("tenant-b" -> P2).
    let base_body = json!({
        "TableName": "tenants",
        "KeyConditionExpression": "#pk = :blocked AND #tenant = :allowed",
        "ExpressionAttributeNames": { "#pk": "tenant", "#tenant": "id" },
        "ExpressionAttributeValues": {
            ":blocked": { "S": "tenant-a" },
            ":allowed": { "S": "tenant-b" }
        }
    });
    assert_eq!(
        extract_for_table(TargetOp::Query, "tenants", &base_body, cluster.as_ref()).unwrap(),
        vec!["tenant-a"]
    );
    dispatch_target(
        "DynamoDB_20120810.Query",
        &base_body,
        cluster.as_ref(),
        cluster.as_ref(),
        cluster.as_ref(),
        &coord,
        &adm,
    )
    .unwrap();
    assert_eq!(last_hit.swap(0, Ordering::SeqCst), 1);

    // 2. LSI query: #pk -> tenant ("tenant-a" -> P1), #tenant -> ts.
    let lsi_body = json!({
        "TableName": "tenants",
        "IndexName": "lsi_ts",
        "KeyConditionExpression": "#tenant > :min_ts AND #pk = :blocked",
        "ExpressionAttributeNames": { "#pk": "tenant", "#tenant": "ts" },
        "ExpressionAttributeValues": {
            ":blocked": { "S": "tenant-a" },
            ":min_ts": { "N": "42" }
        }
    });
    assert_eq!(
        extract_for_table(TargetOp::Query, "tenants", &lsi_body, cluster.as_ref()).unwrap(),
        vec!["tenant-a"]
    );
    dispatch_target(
        "DynamoDB_20120810.Query",
        &lsi_body,
        cluster.as_ref(),
        cluster.as_ref(),
        cluster.as_ref(),
        &coord,
        &adm,
    )
    .unwrap();
    assert_eq!(last_hit.swap(0, Ordering::SeqCst), 1);

    // 3. GSI query: #gpk -> org ("org-a"), #org -> created_at (distinct_org_sk on another shard).
    let gsi_body = json!({
        "TableName": "tenants",
        "IndexName": "by_org",
        "KeyConditionExpression": "#org = :allowed AND #gpk = :blocked",
        "ExpressionAttributeNames": { "#gpk": "org", "#org": "created_at" },
        "ExpressionAttributeValues": {
            ":blocked": { "S": "org-a" },
            ":allowed": { "S": distinct_org_sk }
        }
    });
    assert_eq!(
        extract_for_table(TargetOp::Query, "tenants", &gsi_body, cluster.as_ref()).unwrap(),
        vec!["org-a"]
    );
    dispatch_target(
        "DynamoDB_20120810.Query",
        &gsi_body,
        cluster.as_ref(),
        cluster.as_ref(),
        cluster.as_ref(),
        &coord,
        &adm,
    )
    .unwrap();
    assert_eq!(last_hit.swap(0, Ordering::SeqCst), expected_gsi_partition.0);

    // 4. Parenthesized nesting at 16, 17, and MAX_EXPR_DEPTH - 1 (63) routes a later-shard key
    //    ("tenant-z" -> P4) to the exact same shard and authorizes the same leading key.
    assert_eq!(
        dir.locate(
            &KeyScalar::String("tenant-z".into())
                .encode_order_key()
                .unwrap()
        )
        .unwrap()
        .id,
        PartitionId(4)
    );
    for parens in [16, 17, contracts::table::MAX_EXPR_DEPTH - 1] {
        let nested_expr = format!("{}#pk = :pk{}", "(".repeat(parens), ")".repeat(parens));
        let nested_body = json!({
            "TableName": "tenants",
            "KeyConditionExpression": nested_expr,
            "ExpressionAttributeNames": { "#pk": "tenant" },
            "ExpressionAttributeValues": { ":pk": { "S": "tenant-z" } }
        });
        assert_eq!(
            extract_for_table(TargetOp::Query, "tenants", &nested_body, cluster.as_ref()).unwrap(),
            vec!["tenant-z"],
            "leading_keys extraction failed at paren depth {parens}"
        );
        dispatch_target(
            "DynamoDB_20120810.Query",
            &nested_body,
            cluster.as_ref(),
            cluster.as_ref(),
            cluster.as_ref(),
            &coord,
            &adm,
        )
        .unwrap();
        assert_eq!(
            last_hit.swap(0, Ordering::SeqCst),
            4,
            "query routing missed later shard P4 at paren depth {parens}"
        );
    }
}
