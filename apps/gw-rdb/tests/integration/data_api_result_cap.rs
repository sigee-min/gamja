//! Result cap header validation and uncapped writes.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use bytes::Bytes;
use contracts::{
    headers,
    rdb::{
        MAX_RDB_RESULT_CAP_BYTES, MAX_RDB_RESULT_CAP_ROWS, RdbBatchExecuteResp, RdbBeginTxResp,
        RdbColumnMeta, RdbColumnType, RdbCommandTag, RdbCopyOutResp, RdbError, RdbFuture,
        RdbIsolationLevel, RdbPort, RdbQueryResult, RdbRequest, RdbResponse, RdbResultCap,
        RdbRoleAuthInfo, RdbRow, RdbSessionContext, RdbTxId, RdbValue, apply_rdb_result_cap,
        decode_rdb_request, decode_rdb_response, encode_rdb_request, encode_rdb_response,
    },
};
use gamja_gw_rdb::{
    auth::RdsDataVerifier,
    data_api::{DataApiOptions, RdsDataApiApp},
};
use http::StatusCode;
use http_body_util::{BodyExt, Full};
use model::time::now_secs;
use parking_lot::Mutex;
use serde_json::Value;
use std::{sync::Arc, time::Duration};
use zeroize::Zeroizing;

/// Records cap forwarding for the small request validation fixture.
struct HeaderTestBackend {
    last_cap_received: Mutex<Option<RdbResultCap>>,
    last_params: Mutex<Vec<RdbValue>>,
}

impl HeaderTestBackend {
    fn new() -> Self {
        Self {
            last_cap_received: Mutex::new(None),
            last_params: Mutex::new(Vec::new()),
        }
    }

    fn last_cap_received(&self) -> Option<RdbResultCap> {
        *self.last_cap_received.lock()
    }

    fn last_params(&self) -> Vec<RdbValue> {
        self.last_params.lock().clone()
    }
}

impl RdbPort for HeaderTestBackend {
    fn execute_statement_capped<'a>(
        &'a self,
        session: &'a RdbSessionContext,
        sql: &'a str,
        params: &'a [RdbValue],
        result_cap: Option<RdbResultCap>,
    ) -> RdbFuture<'a, RdbQueryResult> {
        let req_wire = encode_rdb_request(&RdbRequest::ExecuteStatement {
            session: session.clone(),
            sql: sql.to_owned(),
            params: params.to_vec(),
            result_cap,
        })
        .expect("encode request");
        let RdbRequest::ExecuteStatement {
            sql,
            params,
            result_cap,
            ..
        } = decode_rdb_request(&req_wire).expect("decode request")
        else {
            unreachable!();
        };
        *self.last_cap_received.lock() = result_cap;
        *self.last_params.lock() = params;

        Box::pin(async move {
            if let Some(cap) = result_cap {
                cap.validate()?;
            }
            let res = if sql.trim().to_ascii_uppercase().starts_with("UPDATE") {
                RdbQueryResult {
                    columns: Vec::new(),
                    rows: Vec::new(),
                    command_tag: RdbCommandTag::Update(42),
                    rows_affected: 42,
                    tx_id: None,
                    truncated: false,
                }
            } else if sql.contains("small_table") {
                let cols = vec![
                    RdbColumnMeta::simple("id", RdbColumnType::Int8, false),
                    RdbColumnMeta::simple("name", RdbColumnType::Text, false),
                ];
                let rows: Vec<RdbRow> = (1..=3)
                    .map(|i| RdbRow {
                        values: vec![RdbValue::Int8(i), RdbValue::Text(format!("row-{i}"))],
                    })
                    .collect();
                let mut res = RdbQueryResult {
                    columns: cols,
                    rows,
                    command_tag: RdbCommandTag::Select(3),
                    rows_affected: 3,
                    tx_id: None,
                    truncated: false,
                };
                if let Some(cap) = result_cap {
                    apply_rdb_result_cap(&mut res, cap)?;
                }
                res
            } else {
                panic!("unexpected fixture SQL: {sql}")
            };

            let resp_wire = encode_rdb_response(&RdbResponse::Query(res))
                .expect("capped response must never exceed MAX_RDB_WIRE_FRAME_BYTES");
            let RdbResponse::Query(decoded) =
                decode_rdb_response(&resp_wire).expect("decode response")
            else {
                unreachable!();
            };
            Ok(decoded)
        })
    }

    fn batch_execute<'a>(
        &'a self,
        _session: &'a RdbSessionContext,
        _sql: &'a str,
        _param_sets: &'a [Vec<RdbValue>],
    ) -> RdbFuture<'a, RdbBatchExecuteResp> {
        Box::pin(async { Err(RdbError::internal("unused")) })
    }

    fn begin_tx<'a>(
        &'a self,
        _session: &'a RdbSessionContext,
        _isolation: RdbIsolationLevel,
        _read_only: bool,
    ) -> RdbFuture<'a, RdbBeginTxResp> {
        Box::pin(async { Err(RdbError::internal("unused")) })
    }

    fn commit_tx<'a>(
        &'a self,
        _session: &'a RdbSessionContext,
        _tx_id: RdbTxId,
    ) -> RdbFuture<'a, ()> {
        Box::pin(async { Err(RdbError::internal("unused")) })
    }

    fn rollback_tx<'a>(
        &'a self,
        _session: &'a RdbSessionContext,
        _tx_id: RdbTxId,
    ) -> RdbFuture<'a, ()> {
        Box::pin(async { Err(RdbError::internal("unused")) })
    }

    fn copy_in<'a>(
        &'a self,
        _session: &'a RdbSessionContext,
        _sql: &'a str,
        _payload: &'a [u8],
    ) -> RdbFuture<'a, RdbQueryResult> {
        Box::pin(async { Err(RdbError::internal("unused")) })
    }

    fn copy_out<'a>(
        &'a self,
        _session: &'a RdbSessionContext,
        _sql: &'a str,
    ) -> RdbFuture<'a, RdbCopyOutResp> {
        Box::pin(async { Err(RdbError::internal("unused")) })
    }

    fn get_role_auth_info<'a>(
        &'a self,
        _cluster: &'a str,
        role_name: &'a str,
    ) -> RdbFuture<'a, RdbRoleAuthInfo> {
        let name = role_name.to_owned();
        Box::pin(async move {
            Ok(RdbRoleAuthInfo {
                role_name: name,
                can_login: true,
                is_superuser: true,
                has_rds_iam: false,
                scram_verifier: Some(
                    contracts::rdb::hash_scram_sha256("fixture-password").unwrap(),
                ),
            })
        })
    }
}

fn build_app(
    backend: Arc<HeaderTestBackend>,
    authority: Arc<auth::Authority>,
) -> Arc<RdsDataApiApp> {
    RdsDataApiApp::new(
        backend,
        Arc::new(RdsDataVerifier::new("us-east-1", 300, Some(authority))),
        Some(Arc::new(
            gamja_gw_rdb::test_support::StubSecretResolver::role_from_arn(),
        )),
        DataApiOptions {
            cluster: "default".into(),
            tx_token_key: Zeroizing::new([0x44u8; 32]),
            plane: gateway_kit::PlaneIsolation::new(gateway_kit::PlaneIsolationLimits::default())
                .unwrap(),
            max_body_bytes: 1024 * 1024,
            max_inflight_body_bytes: 2 * 1024 * 1024,
            body_read_timeout: Duration::from_secs(5),
            request_timeout: Duration::from_secs(5),
        },
    )
}

async fn post_execute(
    app: &Arc<RdsDataApiApp>,
    ak: &str,
    sk: &str,
    body: Value,
    extra_headers: &[(&str, &str)],
) -> (StatusCode, http::HeaderMap, Bytes) {
    let raw = serde_json::to_vec(&body).unwrap();
    let mut builder = gateway_kit::http::test_support::data_request(
        "/Execute",
        &raw,
        "127.0.0.1:8086",
        ak,
        sk,
        &[],
        now_secs(),
    )
    .header(http::header::CONTENT_LENGTH, raw.len());
    for (k, v) in extra_headers {
        builder = builder.header(*k, *v);
    }
    let req = builder.body(Full::new(Bytes::from(raw))).unwrap();
    let resp = Arc::clone(app).handle_http_body(req).await;
    let status = resp.status();
    let hdrs = resp.headers().clone();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (status, hdrs, bytes)
}

use gateway_kit::http::test_support::{DATA_API_ALLOW_POLICY, execute_body};

#[tokio::test]
async fn data_api_no_headers_unchanged_invalid_headers_400_and_update_never_truncated() {
    let (authority, ak, sk) =
        gateway_kit::http::test_support::static_key_authority(DATA_API_ALLOW_POLICY).await;
    authority.authorizer().record_security_sync();

    let backend = Arc::new(HeaderTestBackend::new());
    let app = build_app(Arc::clone(&backend), authority);

    // AC 6: No headers => AWS-shaped response, no x-gamja-result-truncated header, cap is None.
    let (status, hdrs, body) = post_execute(
        &app,
        &ak,
        &sk,
        execute_body("SELECT * FROM small_table"),
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(hdrs.get(headers::RDB_RESULT_TRUNCATED).is_none());
    assert_eq!(backend.last_cap_received(), None);
    let parsed: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(parsed["records"].as_array().unwrap().len(), 3);
    assert_eq!(parsed["numberOfRecordsUpdated"], 0);
    assert!(parsed["columnMetadata"].as_array().unwrap().len() == 2);

    // AC 8: Capped UPDATE is never truncated and reports full numberOfRecordsUpdated.
    let (status, hdrs, body) = post_execute(
        &app,
        &ak,
        &sk,
        execute_body("UPDATE small_table SET name = 'updated'"),
        &[
            (headers::RDB_RESULT_MAX_ROWS, "1"),
            (headers::RDB_RESULT_MAX_BYTES, "64"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(hdrs.get(headers::RDB_RESULT_TRUNCATED).is_none());
    let parsed: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(parsed["numberOfRecordsUpdated"], 42);

    // AC 7: Invalid header values return 400 BadRequestException.
    let over_rows = (MAX_RDB_RESULT_CAP_ROWS + 1).to_string();
    let over_bytes = (MAX_RDB_RESULT_CAP_BYTES + 1).to_string();
    let invalid_cases: Vec<Vec<(&str, &str)>> = vec![
        vec![(headers::RDB_RESULT_MAX_ROWS, "0")],
        vec![(headers::RDB_RESULT_MAX_ROWS, "-5")],
        vec![(headers::RDB_RESULT_MAX_ROWS, "abc")],
        vec![(headers::RDB_RESULT_MAX_ROWS, "")],
        vec![(headers::RDB_RESULT_MAX_ROWS, over_rows.as_str())],
        vec![(headers::RDB_RESULT_MAX_BYTES, "0")],
        vec![(headers::RDB_RESULT_MAX_BYTES, "-1")],
        vec![(headers::RDB_RESULT_MAX_BYTES, "12.5")],
        vec![(headers::RDB_RESULT_MAX_BYTES, over_bytes.as_str())],
        vec![
            (headers::RDB_RESULT_MAX_ROWS, "10"),
            (headers::RDB_RESULT_MAX_ROWS, "20"),
        ],
    ];
    for hdr_case in invalid_cases {
        let (status, _, body) = post_execute(
            &app,
            &ak,
            &sk,
            execute_body("SELECT * FROM small_table"),
            &hdr_case,
        )
        .await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "expected 400 for headers {hdr_case:?}, got {status}: {}",
            String::from_utf8_lossy(&body)
        );
    }

    // Valid scalar, blob, explicit null, empty/nested array, and typeHint parity.
    let mut valid_params = execute_body("SELECT * FROM small_table");
    valid_params["parameters"] = serde_json::from_str(
        r#"[{"name":"p1","value":{"isNull":true}},{"name":"p2","value":{"booleanValue":true}},{"name":"p3","value":{"longValue":42}},{"name":"p4","value":{"doubleValue":3.5}},{"name":"p5","value":{"stringValue":"hello"}},{"name":"p6","value":{"blobValue":"AQID"}},{"name":"p7","value":{"arrayValue":{"stringValues":[]}}},{"name":"p8","value":{"arrayValue":{"arrayValues":[{"longValues":[1,2]},{"booleanValues":[true,false]}]}}},{"name":"p9","value":{"stringValue":"{\"a\":1}"},"typeHint":"JSON"}]"#,
    )
    .unwrap();
    let (status, _, body) = post_execute(&app, &ak, &sk, valid_params, &[]).await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    assert_eq!(
        backend.last_params(),
        [
            RdbValue::Null,
            RdbValue::Bool(true),
            RdbValue::Int8(42),
            RdbValue::Float8(3.5),
            RdbValue::Text("hello".into()),
            RdbValue::Bytea(vec![1, 2, 3]),
            RdbValue::Array(vec![]),
            RdbValue::Array(vec![
                RdbValue::Array(vec![RdbValue::Int8(1), RdbValue::Int8(2)]),
                RdbValue::Array(vec![RdbValue::Bool(true), RdbValue::Bool(false)]),
            ]),
            RdbValue::Jsonb("{\"a\":1}".into()),
        ]
    );
    // Malformed parameter unions and invalid base64 blobs return 400 BadRequestException.
    for (raw, expected) in [
        (r#"{"blobValue":"!!!bad"}"#, "invalid base64 blobValue"),
        (
            r#"{"stringValue":"x","blobValue":"!!!bad"}"#,
            "multiple contradictory",
        ),
        (r#"{"isNull":true,"longValue":1}"#, "multiple contradictory"),
        (r#"{}"#, "exactly one value member"),
        (r#"{"arrayValue":{}}"#, "expected"),
        (
            r#"{"arrayValue":{"longValues":[1],"stringValues":["a"]}}"#,
            "invalid",
        ),
    ] {
        let mut req_body = execute_body("SELECT * FROM small_table WHERE id = :p");
        req_body["parameters"] = serde_json::json!([{"name": "p", "value": serde_json::from_str::<Value>(raw).unwrap()}]);
        let (status, _, body) = post_execute(&app, &ak, &sk, req_body, &[]).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "raw={raw}");
        assert!(
            String::from_utf8_lossy(&body).contains(expected),
            "raw={raw}"
        );
    }
}
