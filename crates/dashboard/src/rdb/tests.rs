#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::{
    NO_PRIMARY_KEY_NOTICE, RdbBrowser, RdbTarget, SQL_RUNNER_MAX_BYTES, SQL_RUNNER_MAX_ROWS,
    client::{
        AwsField, DataApiBatchExecuteRequest, DataApiBatchExecuteResponse, DataApiBeginTxRequest,
        DataApiBeginTxResponse, DataApiColumnMetadata, DataApiExecuteRequest,
        DataApiExecuteResponse, DataApiResultCap, DataApiRollbackTxRequest,
        DataApiRollbackTxResponse, DataApiSqlParameter, RdsDataApiTransport, field_to_value,
    },
};
use crate::data_source::{
    Collection, DataSource, DataSourceError, ItemKey, MAX_PAGE_LIMIT, PageRequest, Value,
};
use async_trait::async_trait;
use parking_lot::Mutex;
use std::{collections::VecDeque, sync::Arc};

#[derive(Clone, Debug)]
enum RecordedCall {
    BeginTx,
    Execute {
        sql: String,
        tx_id: Option<String>,
        cap: Option<DataApiResultCap>,
        params: Vec<DataApiSqlParameter>,
    },
    RollbackTx {
        tx_id: String,
    },
}

/// Deterministic scripted transport fixture for `RdbBrowser` client-side unit tests
/// (SQL construction, parameter binding, validation, and rollback retry policy).
/// Live SQL execution, paging, read-only enforcement, and IAM checks run against real
/// `gamja-agent` + `gamja-gw-rdb` in `apps/gateway-e2e/tests/integration/postgres/`.
struct ScriptedTransport {
    calls: Mutex<Vec<RecordedCall>>,
    execute_replies: Mutex<VecDeque<Result<DataApiExecuteResponse, DataSourceError>>>,
    rollback_replies: Mutex<VecDeque<Result<DataApiRollbackTxResponse, DataSourceError>>>,
}

impl ScriptedTransport {
    fn new(
        execute_replies: Vec<Result<DataApiExecuteResponse, DataSourceError>>,
        rollback_replies: Vec<Result<DataApiRollbackTxResponse, DataSourceError>>,
    ) -> Arc<Self> {
        Arc::new(Self {
            calls: Mutex::new(Vec::new()),
            execute_replies: Mutex::new(execute_replies.into()),
            rollback_replies: Mutex::new(rollback_replies.into()),
        })
    }

    fn calls(&self) -> Vec<RecordedCall> {
        self.calls.lock().clone()
    }
}

#[async_trait]
impl RdsDataApiTransport for ScriptedTransport {
    async fn execute_statement(
        &self,
        req: &DataApiExecuteRequest,
    ) -> Result<DataApiExecuteResponse, DataSourceError> {
        self.calls.lock().push(RecordedCall::Execute {
            sql: req.sql.clone(),
            tx_id: req.transaction_id.clone(),
            cap: req.result_cap,
            params: req.parameters.clone(),
        });
        self.execute_replies
            .lock()
            .pop_front()
            .unwrap_or_else(|| Ok(DataApiExecuteResponse::default()))
    }

    async fn batch_execute_statement(
        &self,
        _req: &DataApiBatchExecuteRequest,
    ) -> Result<DataApiBatchExecuteResponse, DataSourceError> {
        Ok(DataApiBatchExecuteResponse::default())
    }

    async fn begin_transaction(
        &self,
        _req: &DataApiBeginTxRequest,
    ) -> Result<DataApiBeginTxResponse, DataSourceError> {
        self.calls.lock().push(RecordedCall::BeginTx);
        Ok(DataApiBeginTxResponse {
            transaction_id: "tx-token-1".into(),
        })
    }

    async fn rollback_transaction(
        &self,
        req: &DataApiRollbackTxRequest,
    ) -> Result<DataApiRollbackTxResponse, DataSourceError> {
        self.calls.lock().push(RecordedCall::RollbackTx {
            tx_id: req.transaction_id.clone(),
        });
        self.rollback_replies.lock().pop_front().unwrap_or_else(|| {
            Ok(DataApiRollbackTxResponse {
                transaction_status: "Rollback Complete".into(),
            })
        })
    }
}

fn s(v: &str) -> AwsField {
    AwsField::String(v.to_owned())
}

fn n(v: i64) -> AwsField {
    AwsField::Long(v)
}

fn rows_reply(rows: Vec<Vec<AwsField>>) -> Result<DataApiExecuteResponse, DataSourceError> {
    Ok(DataApiExecuteResponse {
        records: Some(rows),
        ..Default::default()
    })
}

fn test_target() -> RdbTarget {
    RdbTarget {
        resource_arn: "arn:gamja:rdb:us-east-1:root:cluster:orders".into(),
        secret_arn: "arn:aws:secretsmanager:us-east-1:000000000000:secret:app-db".into(),
        database: "postgres".into(),
        schema: "public".into(),
    }
}

fn collection(name: &str) -> Collection {
    Collection {
        id: format!("public.{name}"),
        container_id: "appdb".into(),
        namespace: Some("public".into()),
        name: name.into(),
        kind: "BASE TABLE".into(),
    }
}

#[tokio::test]
async fn page_enforces_limit_bounds_and_builds_typed_composite_keyset_sql() {
    let transport = ScriptedTransport::new(vec![], vec![]);
    let browser = RdbBrowser::new(transport.clone(), test_target());
    for bad_limit in [0, MAX_PAGE_LIMIT + 1] {
        let err = browser
            .page(&PageRequest {
                collection: collection("items"),
                cursor: None,
                limit: bad_limit,
            })
            .await
            .unwrap_err();
        assert!(matches!(err, DataSourceError::InvalidArgument(_)));
    }
    assert!(transport.calls().is_empty());

    // Typed composite `(uuid, timestamptz)` PK keyset SQL emits CASTs and type hints.
    let typed_transport = ScriptedTransport::new(
        vec![
            rows_reply(vec![
                vec![s("id"), n(1), s("NO"), s("uuid")],
                vec![
                    s("created_at"),
                    n(2),
                    s("NO"),
                    s("timestamp with time zone"),
                ],
                vec![s("payload"), n(3), s("YES"), s("text")],
            ]),
            rows_reply(vec![vec![s("id")], vec![s("created_at")]]),
            rows_reply(vec![]),
        ],
        vec![],
    );
    let browser = RdbBrowser::new(typed_transport.clone(), test_target());
    let cursor = super::sql::encode_cursor(&[
        Value::String("00000000-0000-0000-0000-000000000001".into()),
        Value::String("2026-01-01T00:00:01Z".into()),
    ])
    .unwrap();
    browser
        .page(&PageRequest {
            collection: collection("uuid_events"),
            cursor: Some(cursor),
            limit: 25,
        })
        .await
        .unwrap();

    let page_call = typed_transport
        .calls()
        .into_iter()
        .find_map(|c| match c {
            RecordedCall::Execute { sql, params, .. }
                if sql.contains("\"public\".\"uuid_events\"") =>
            {
                Some((sql, params))
            }
            _ => None,
        })
        .expect("expected SELECT on uuid_events");
    assert!(
        page_call.0.contains(
            "WHERE (\"id\", \"created_at\") > (CAST(:pk0 AS uuid), CAST(:pk1 AS timestamptz))"
        ) && page_call
            .0
            .contains("ORDER BY \"id\" ASC, \"created_at\" ASC LIMIT 26"),
        "unexpected keyset SQL: {}",
        page_call.0
    );
    assert_eq!(page_call.1.len(), 2);
    assert_eq!(page_call.1[0].type_hint.as_deref(), Some("UUID"));
    assert_eq!(page_call.1[1].type_hint.as_deref(), Some("TIMESTAMP"));
}

#[tokio::test]
async fn keyless_table_and_get_item_key_validation_fail_before_row_query() {
    // Keyless table: describe marks paging unsupported, page returns PagingUnavailable,
    // get_item returns InvalidArgument — never issuing a row SELECT.
    let no_pk_cols = || {
        rows_reply(vec![
            vec![s("ts"), n(1), s("NO"), s("bigint")],
            vec![s("msg"), n(2), s("YES"), s("text")],
        ])
    };
    let transport = ScriptedTransport::new(
        vec![
            no_pk_cols(),
            rows_reply(vec![]),
            no_pk_cols(),
            rows_reply(vec![]),
            no_pk_cols(),
            rows_reply(vec![]),
        ],
        vec![],
    );
    let browser = RdbBrowser::new(transport.clone(), test_target());
    let no_pk = collection("no_pk_logs");
    let schema = browser.describe(&no_pk).await.unwrap();
    assert_eq!(schema.fields.len(), 2);
    assert!(schema.key_fields.is_empty());
    assert!(!schema.paging_supported);
    assert_eq!(schema.notice.as_deref(), Some(NO_PRIMARY_KEY_NOTICE));
    assert_eq!(
        browser
            .page(&PageRequest {
                collection: no_pk.clone(),
                cursor: None,
                limit: 50,
            })
            .await
            .unwrap_err(),
        DataSourceError::PagingUnavailable {
            message: NO_PRIMARY_KEY_NOTICE.into(),
        }
    );
    assert!(matches!(
        browser
            .get_item(
                &no_pk,
                &ItemKey {
                    values: vec![("ts".into(), Value::Int(1))],
                },
            )
            .await
            .unwrap_err(),
        DataSourceError::InvalidArgument(_)
    ));
    assert!(!transport.calls().iter().any(|c| matches!(
        c,
        RecordedCall::Execute { sql, .. } if sql.contains("\"no_pk_logs\"")
    )));

    // Single-PK and composite-PK validation: wrong column, duplicate column, NULL, partial key.
    let items_cols = || {
        rows_reply(vec![
            vec![s("id"), n(1), s("NO"), s("bigint")],
            vec![s("name"), n(2), s("NO"), s("text")],
        ])
    };
    let comp_cols = || {
        rows_reply(vec![
            vec![s("tenant_id"), n(1), s("NO"), s("text")],
            vec![s("id"), n(2), s("NO"), s("bigint")],
        ])
    };
    let validation_transport = ScriptedTransport::new(
        vec![
            items_cols(),
            rows_reply(vec![vec![s("id")]]),
            items_cols(),
            rows_reply(vec![vec![s("id")]]),
            items_cols(),
            rows_reply(vec![vec![s("id")]]),
            comp_cols(),
            rows_reply(vec![vec![s("tenant_id")], vec![s("id")]]),
        ],
        vec![],
    );
    let browser = RdbBrowser::new(validation_transport.clone(), test_target());
    for (col, key) in [
        (
            collection("items"),
            ItemKey {
                values: vec![("name".into(), Value::String("x".into()))],
            },
        ),
        (
            collection("items"),
            ItemKey {
                values: vec![("id".into(), Value::Int(1)), ("id".into(), Value::Int(2))],
            },
        ),
        (
            collection("items"),
            ItemKey {
                values: vec![("id".into(), Value::Null)],
            },
        ),
        (
            collection("composite_items"),
            ItemKey {
                values: vec![("tenant_id".into(), Value::String("t1".into()))],
            },
        ),
    ] {
        assert!(matches!(
            browser.get_item(&col, &key).await.unwrap_err(),
            DataSourceError::InvalidArgument(_)
        ));
    }
}

#[tokio::test]
async fn sql_runner_protocol_caps_and_rollback_retry_policy() {
    // 1. Happy path verifies exact wire sequence (BeginTx -> READ ONLY -> 30s timeout -> caps -> RollbackTx)
    //    and recovers from a single transient rollback failure (2 rollback attempts).
    let transport = ScriptedTransport::new(
        vec![
            Ok(DataApiExecuteResponse::default()),
            Ok(DataApiExecuteResponse::default()),
            Ok(DataApiExecuteResponse {
                column_metadata: Some(vec![DataApiColumnMetadata {
                    name: "count".into(),
                    label: "count".into(),
                    type_name: "int8".into(),
                    nullable: 0,
                }]),
                records: Some(vec![vec![n(1_000)]]),
                truncated: true,
                request_id: Some("req-ok-1".into()),
                ..Default::default()
            }),
        ],
        vec![Err(DataSourceError::Backend {
            message: "connection reset".into(),
            request_id: Some("req-rb-transient".into()),
        })],
    );
    let browser = RdbBrowser::new(transport.clone(), test_target());
    let res = browser
        .run_sql_readonly(Some("appdb"), Some("public"), "SELECT count(*) FROM items")
        .await
        .unwrap();
    assert_eq!(res.rows, vec![vec![Value::Int(1_000)]]);
    assert!(res.truncated);
    assert!(res.truncation_notice.is_some());
    let calls = transport.calls();
    assert!(matches!(calls[0], RecordedCall::BeginTx));
    assert!(matches!(
        &calls[1],
        RecordedCall::Execute { sql, tx_id: Some(t), .. }
            if sql == "SET TRANSACTION READ ONLY" && t == "tx-token-1"
    ));
    assert!(matches!(
        &calls[2],
        RecordedCall::Execute { sql, tx_id: Some(t), .. }
            if sql == "SET LOCAL statement_timeout = '30s'" && t == "tx-token-1"
    ));
    assert!(matches!(
        &calls[3],
        RecordedCall::Execute {
            sql,
            tx_id: Some(t),
            cap: Some(DataApiResultCap {
                max_rows: Some(SQL_RUNNER_MAX_ROWS),
                max_bytes: Some(SQL_RUNNER_MAX_BYTES),
            }),
            ..
        } if sql == "SELECT count(*) FROM items" && t == "tx-token-1"
    ));
    assert_eq!(
        calls
            .iter()
            .filter(|c| matches!(c, RecordedCall::RollbackTx { tx_id } if tx_id == "tx-token-1"))
            .count(),
        2
    );

    // 2. Rollback AccessDenied after successful statement fails immediately (1 attempt, no retry).
    let denied_rb = ScriptedTransport::new(
        vec![
            Ok(DataApiExecuteResponse::default()),
            Ok(DataApiExecuteResponse::default()),
            rows_reply(vec![vec![n(1)]]),
        ],
        vec![Err(DataSourceError::AccessDenied {
            message: "not authorized for rds-data:RollbackTransaction".into(),
            request_id: Some("req-rb-denied-1".into()),
        })],
    );
    let err = RdbBrowser::new(denied_rb.clone(), test_target())
        .run_sql_readonly(Some("appdb"), Some("public"), "SELECT 1")
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        DataSourceError::AccessDenied {
            ref message,
            request_id: Some(ref id),
        } if id == "req-rb-denied-1" && message.contains("rollback failed")
    ));
    assert_eq!(
        denied_rb
            .calls()
            .iter()
            .filter(|c| matches!(c, RecordedCall::RollbackTx { .. }))
            .count(),
        1
    );

    // 3. Persistent backend rollback failure exhausts all 3 attempts.
    let backend_err = || {
        Err(DataSourceError::Backend {
            message: "socket closed in transit".into(),
            request_id: Some("req-rb-net-2".into()),
        })
    };
    let transport_rb = ScriptedTransport::new(
        vec![
            Ok(DataApiExecuteResponse::default()),
            Ok(DataApiExecuteResponse::default()),
            rows_reply(vec![vec![n(1)]]),
        ],
        vec![backend_err(), backend_err(), backend_err()],
    );
    let err = RdbBrowser::new(transport_rb.clone(), test_target())
        .run_sql_readonly(Some("appdb"), Some("public"), "SELECT 1")
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        DataSourceError::Backend {
            ref message,
            request_id: Some(ref id),
        } if id == "req-rb-net-2" && message.contains("rollback failed")
    ));
    assert_eq!(
        transport_rb
            .calls()
            .iter()
            .filter(|c| matches!(c, RecordedCall::RollbackTx { .. }))
            .count(),
        3
    );

    // 4. Rollback failure after a failed statement preserves both errors and original request_id.
    let stmt_and_rb = ScriptedTransport::new(
        vec![
            Ok(DataApiExecuteResponse::default()),
            Ok(DataApiExecuteResponse::default()),
            Err(DataSourceError::ReadOnlyViolation {
                message: "cannot execute DELETE in a read-only transaction".into(),
                request_id: Some("req-ro-1".into()),
            }),
        ],
        vec![Err(DataSourceError::AccessDenied {
            message: "rollback denied".into(),
            request_id: Some("req-rb-after-fail".into()),
        })],
    );
    let err = RdbBrowser::new(stmt_and_rb, test_target())
        .run_sql_readonly(Some("appdb"), Some("public"), "DELETE FROM items")
        .await
        .unwrap_err();
    match err {
        DataSourceError::ReadOnlyViolation {
            message,
            request_id,
        } => {
            assert!(message.contains("cannot execute DELETE"));
            assert!(message.contains("rollback denied"));
            assert!(message.contains("req-rb-after-fail"));
            assert_eq!(request_id.as_deref(), Some("req-ro-1"));
        }
        other => panic!("expected ReadOnlyViolation with attached rollback error, got {other:?}"),
    }

    // 5. Timeout preserves request_id and still rolls back.
    let timeout_t = ScriptedTransport::new(
        vec![
            Ok(DataApiExecuteResponse::default()),
            Ok(DataApiExecuteResponse::default()),
            Err(DataSourceError::Timeout {
                message: "canceling statement due to statement timeout".into(),
                request_id: Some("req-timeout-30s".into()),
            }),
        ],
        vec![],
    );
    let err = RdbBrowser::new(timeout_t.clone(), test_target())
        .run_sql_readonly(Some("appdb"), Some("public"), "SELECT pg_sleep(60)")
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        DataSourceError::Timeout {
            request_id: Some(ref id),
            ..
        } if id == "req-timeout-30s"
    ));
    assert!(matches!(
        timeout_t.calls().last(),
        Some(RecordedCall::RollbackTx { tx_id }) if tx_id == "tx-token-1"
    ));
}

#[test]
fn value_int_serializes_losslessly_as_decimal_string_for_large_bigint() {
    let a = Value::Int(9_007_199_254_740_992); // Number.MAX_SAFE_INTEGER + 1
    let b = Value::Int(9_007_199_254_740_993); // Number.MAX_SAFE_INTEGER + 2
    let max = Value::Int(i64::MAX);
    let min = Value::Int(i64::MIN);

    let json_a = serde_json::to_string(&a).unwrap();
    let json_b = serde_json::to_string(&b).unwrap();
    assert_eq!(json_a, r#"{"type":"int","value":"9007199254740992"}"#);
    assert_eq!(json_b, r#"{"type":"int","value":"9007199254740993"}"#);
    assert_ne!(json_a, json_b);

    assert_eq!(serde_json::from_str::<Value>(&json_a).unwrap(), a);
    assert_eq!(serde_json::from_str::<Value>(&json_b).unwrap(), b);
    assert_eq!(
        serde_json::from_str::<Value>(&serde_json::to_string(&max).unwrap()).unwrap(),
        max
    );
    assert_eq!(
        serde_json::from_str::<Value>(&serde_json::to_string(&min).unwrap()).unwrap(),
        min
    );
}

#[test]
fn data_api_field_codec_valid_parity_and_malformed_rejection() {
    let resp: DataApiExecuteResponse = serde_json::from_str(
        r#"{"records":[[{"isNull":true},{"booleanValue":true},{"longValue":42},{"doubleValue":3.5},{"stringValue":"hello"},{"blobValue":"AQID"},{"arrayValue":{"stringValues":[]}},{"arrayValue":{"arrayValues":[{"longValues":[1,2]},{"booleanValues":[true,false]}]}}]]}"#,
    )
    .unwrap();
    let row: Vec<Value> = resp.records.unwrap()[0]
        .iter()
        .map(field_to_value)
        .collect();
    assert_eq!(
        row,
        [
            Value::Null,
            Value::Bool(true),
            Value::Int(42),
            Value::Float(3.5),
            Value::String("hello".into()),
            Value::Bytes(vec![1, 2, 3]),
            Value::Array(vec![]),
            Value::Array(vec![
                Value::Array(vec![Value::Int(1), Value::Int(2)]),
                Value::Array(vec![Value::Bool(true), Value::Bool(false)]),
            ]),
        ]
    );
    for (raw, expected) in [
        (r#"{"blobValue":"!!!bad"}"#, "invalid base64 blobValue"),
        (
            r#"{"stringValue":"x","blobValue":"!!!bad"}"#,
            "multiple contradictory",
        ),
        (r#"{"isNull":true,"longValue":1}"#, "multiple contradictory"),
        (r#"{}"#, "exactly one value member"),
        (r#"{"isNull":false}"#, "exactly one value member"),
        (r#"{"arrayValue":{}}"#, "expected"),
        (
            r#"{"arrayValue":{"longValues":[1],"stringValues":["a"]}}"#,
            "expected",
        ),
    ] {
        let body = format!(r#"{{"records":[[{raw}]]}}"#);
        let err = serde_json::from_str::<DataApiExecuteResponse>(&body).unwrap_err();
        assert!(err.to_string().contains(expected), "raw={raw}: {err}");
    }
}
