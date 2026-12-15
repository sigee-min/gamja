//! Integration & regression tests for #1584 Data API result cap headers:
//! - `x-gamja-result-max-rows: 1000` against a 5M-row streaming `SELECT *` returns 1,000 rows,
//!   sets `x-gamja-result-truncated: true`, and keeps the internal `GJRDB1` RPC frame bounded.
//! - `x-gamja-result-max-bytes: 1048576` returns a whole-row prefix `<= 1 MiB` (both RPC frame
//!   and Data API JSON body) and sets `x-gamja-result-truncated: true`.
//! - Without headers, responses are AWS-shaped with no `x-gamja-result-truncated` header.
//! - Invalid header values (0, negative, non-integer, > ceilings, duplicate) return 400 `BadRequestException`.
//! - Capped `UPDATE` is never truncated and reports its full `numberOfRecordsUpdated`.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::common;

use auth::sigv4::{SigV4Credentials, sha256_hex};
use bytes::Bytes;
use common::{LiveRdbStack, mint_akia_key};
use contracts::{
    headers,
    rdb::{
        MAX_RDB_RESULT_CAP_BYTES, MAX_RDB_RESULT_CAP_ROWS, MAX_RDB_WIRE_FRAME_BYTES,
        RdbBatchExecuteResp, RdbBeginTxResp, RdbColumnMeta, RdbColumnType, RdbCommandTag,
        RdbCopyOutResp, RdbError, RdbFuture, RdbIsolationLevel, RdbPort, RdbQueryResult,
        RdbRequest, RdbResponse, RdbResultCap, RdbRoleAuthInfo, RdbRow, RdbSessionContext, RdbTxId,
        RdbValue, apply_rdb_result_cap, decode_rdb_request, decode_rdb_response,
        encode_rdb_request, encode_rdb_response,
    },
    table::ordered_i64,
};
use gamja_gw_rdb::{
    auth::RdsDataVerifier,
    data_api::{DataApiOptions, RdsDataApiApp},
};
use http::{Method, Request, StatusCode, header};
use http_body_util::{BodyExt, Full};
use model::{
    binary::{Endian, Magic, open_sealed_frame, seal_versioned_frame},
    time::{format_amz_date, now_secs},
};
use parking_lot::Mutex;
use serde_json::{Value, json};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};
use tokio_rustls::{TlsConnector, rustls::pki_types::ServerName};
use transport::{AgentEndpoint, AgentPool, AgentPoolConfig, bootstrap::load_committed_pki};
use volume::KvOp;
use zeroize::Zeroizing;

/// Records cap forwarding for the small request validation fixture.
struct HeaderTestBackend {
    last_cap_received: Mutex<Option<RdbResultCap>>,
}

impl HeaderTestBackend {
    fn new() -> Self {
        Self {
            last_cap_received: Mutex::new(None),
        }
    }

    fn last_cap_received(&self) -> Option<RdbResultCap> {
        *self.last_cap_received.lock()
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
            sql, result_cap, ..
        } = decode_rdb_request(&req_wire).expect("decode request")
        else {
            unreachable!();
        };
        *self.last_cap_received.lock() = result_cap;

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
                scram_verifier: None,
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
        None,
        DataApiOptions {
            default_cluster: "default".into(),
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
    let payload_hash = sha256_hex(&raw);
    let host = "127.0.0.1:8086";
    let amz_date = format_amz_date(now_secs());
    let signed_headers = [
        ("host", host),
        ("x-amz-content-sha256", payload_hash.as_str()),
        ("x-amz-date", amz_date.as_str()),
    ];
    let auth_header = auth::sigv4::sign_v4(
        SigV4Credentials {
            access_key: ak,
            secret_key: sk,
            region: "us-east-1",
            service: "rds-data",
        },
        "POST",
        "/Execute",
        "",
        &signed_headers,
        &amz_date,
        &payload_hash,
    );
    let mut builder = Request::builder()
        .method(Method::POST)
        .uri("/Execute")
        .header(header::HOST, host)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CONTENT_LENGTH, raw.len().to_string())
        .header("x-amz-date", amz_date)
        .header("x-amz-content-sha256", payload_hash)
        .header(header::AUTHORIZATION, auth_header);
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

async fn post_live_execute(
    stack: &LiveRdbStack,
    addr: SocketAddr,
    ak: &str,
    sk: &str,
    body_json: &Value,
    extra_headers: &[(&str, &str)],
) -> (u16, Vec<(String, String)>, Vec<u8>) {
    let body = serde_json::to_vec(body_json).unwrap();
    let payload_hash = sha256_hex(&body);
    let host = addr.to_string();
    let amz_date = format_amz_date(now_secs());
    let signed = [
        ("host", host.as_str()),
        ("x-amz-content-sha256", payload_hash.as_str()),
        ("x-amz-date", amz_date.as_str()),
    ];
    let auth_header = auth::sigv4::sign_v4(
        SigV4Credentials {
            access_key: ak,
            secret_key: sk,
            region: "us-east-1",
            service: "rds-data",
        },
        "POST",
        "/Execute",
        "",
        &signed,
        &amz_date,
        &payload_hash,
    );
    let mut req = format!(
        "POST /Execute HTTP/1.1\r\n\
         Host: {host}\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         X-Amz-Date: {amz_date}\r\n\
         X-Amz-Content-Sha256: {payload_hash}\r\n\
         Authorization: {auth_header}\r\n",
        body.len()
    );
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("Connection: close\r\n\r\n");

    let material = pki::tls::ClusterPeerMaterial::from_pem(
        &stack.edge_cert_pem,
        &stack.edge_key_pem,
        &stack.ca_pem,
    )
    .unwrap();
    let mut cfg = (*material.client_config().unwrap()).clone();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let tcp = TcpStream::connect(addr).await.unwrap();
    let mut stream = TlsConnector::from(Arc::new(cfg))
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap();
    stream.write_all(req.as_bytes()).await.unwrap();
    stream.write_all(&body).await.unwrap();
    stream.flush().await.unwrap();

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let head = std::str::from_utf8(&raw[..split]).unwrap();
    let status: u16 = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let resp_headers = head
        .lines()
        .skip(1)
        .filter_map(|line| {
            let (k, v) = line.split_once(':')?;
            Some((k.trim().to_ascii_lowercase(), v.trim().to_owned()))
        })
        .collect();
    (status, resp_headers, raw[split + 4..].to_vec())
}

fn execute_body(sql: &str) -> Value {
    json!({
        "resourceArn": "arn:aws:rds:us-east-1:123456789012:cluster:default",
        "secretArn": "arn:aws:secretsmanager:us-east-1:123456789012:secret:db-cred",
        "database": "postgres",
        "sql": sql,
        "includeResultMetadata": true
    })
}

const DATA_API_ALLOW_POLICY: &str = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["rds-data:*","secretsmanager:GetSecretValue"],"Resource":"*"}]}"#;

fn encode_five_million_row(schema_version: u64, id: i64, body: &[u8]) -> Vec<u8> {
    seal_versioned_frame(
        &Magic::RdbTupleV1.as_6(),
        1,
        Endian::Big,
        48 + body.len(),
        |w| {
            w.write_u64_be(schema_version);
            w.write_u16_be(2);
            w.write_u16_be(0);
            w.write_u8(0);
            w.write_bytes(&id.to_be_bytes());
            w.write_u8(0);
            w.write_bytes_u32(body, 16 * 1024 * 1024, "rdb_inline_col", Endian::Big)?;
            Ok(())
        },
    )
    .unwrap()
}

mod scale {
    use super::*;
    #[tokio::test]
    async fn data_api_max_rows_and_max_bytes_cap() {
        result_cap::<100_000>().await;
    }

    #[tokio::test]
    #[ignore = "heavy: five million rows"]
    async fn data_api_max_rows_and_max_bytes_cap_five_million_row_select() {
        result_cap::<5_000_000>().await;
    }
}

async fn result_cap<const TOTAL_ROWS: usize>() {
    const SQL: &str = "SELECT * FROM five_million_table ORDER BY id";
    const RDB_ROW_PREFIX: &[u8] = b"\x83rdb/r";
    const ROW_BODY: &[u8] = b"fixture";

    let stack =
        LiveRdbStack::start_with_shards_and_tuning(None, 4, Some(512 * 1024 * 1024), Some(0)).await;
    let authority = stack.authority();
    let (ak, sk) = mint_akia_key(&authority, "rdb-cap-tester", DATA_API_ALLOW_POLICY).await;
    authority.authorizer().record_security_sync();
    stack.sync_gw_authz();

    // The database is assigned to one shard. Give each image enough room for that assignment.
    let router = stack.agent.microstore_router();
    let shards = router.shards();
    for (idx, shard) in shards.iter().enumerate() {
        let path = stack._dir.path().join(format!("result-cap-data-{idx}.img"));
        shard.join_online_image(&path, 2 << 30).unwrap();
    }
    let material = load_committed_pki(&stack._dir.path().join("gw-rdb-pki"))
        .unwrap()
        .unwrap();
    let rpc = AgentPool::direct(
        AgentEndpoint::direct(stack.agent.rpc_addr()),
        AgentPoolConfig::mtls(&material.ca_pem, &material.cert_pem, &material.key_pem).unwrap(),
    )
    .unwrap()
    .rdb_client()
    .unwrap();
    let session = RdbSessionContext::default();
    rpc.execute_statement(
        &session,
        "CREATE TABLE five_million_table (id BIGINT PRIMARY KEY, body TEXT NOT NULL)",
        &[],
    )
    .await
    .unwrap();
    // Seed row 1 through the real COPY path so the engine creates the exact key prefix and tuple
    // encoding, then bulk-load rows 2..=TOTAL_ROWS into the owning shard's Store via commit_kv_ops.
    let first = rpc
        .copy_in(
            &session,
            "COPY five_million_table FROM STDIN",
            b"1\tfixture\n",
        )
        .await
        .unwrap();
    assert_eq!(first.rows_affected, 1);

    let (owner_store, row_prefix, schema_version, row_val_len) = {
        let mut found = None;
        for shard in shards.iter() {
            let store = shard.engine_composition_store().0;
            let scan = store.scan_prefix(RDB_ROW_PREFIX, None, 4).unwrap();
            if !scan.entries.is_empty() {
                assert_eq!(scan.entries.len(), 1);
                let (sample_key, sample_val) = &scan.entries[0];
                assert_eq!(sample_key.len(), RDB_ROW_PREFIX.len() + 8 + 1 + 8);
                assert_eq!(sample_key[RDB_ROW_PREFIX.len() + 8], 0x02);
                assert_eq!(
                    &sample_key[RDB_ROW_PREFIX.len() + 9..],
                    &ordered_i64(1).to_be_bytes()
                );
                let mut reader = open_sealed_frame(
                    sample_val,
                    &Magic::RdbTupleV1.as_6(),
                    1,
                    Endian::Big,
                    "rdb_tuple",
                )
                .unwrap();
                let schema_version = reader.read_u64_be().unwrap();
                assert_eq!(
                    encode_five_million_row(schema_version, 1, ROW_BODY),
                    *sample_val,
                    "bulk-seed tuple bytes must match engine COPY encoding byte-for-byte"
                );
                let mut prefix = [0u8; 14];
                prefix.copy_from_slice(&sample_key[..14]);
                found = Some((store, prefix, schema_version, sample_val.len()));
                break;
            }
        }
        found.expect("row 1 written by COPY must exist on one shard")
    };
    drop(shards);
    drop(router);

    let batch_rows = owner_store.limits().max_write_operations;
    let key_len = row_prefix.len() + 1 + 8;
    let mut keys_buf = Vec::with_capacity(batch_rows * key_len);
    let mut vals_buf = Vec::with_capacity(batch_rows * row_val_len);
    for start in (2..=TOTAL_ROWS).step_by(batch_rows) {
        keys_buf.clear();
        vals_buf.clear();
        let end = (start + batch_rows).min(TOTAL_ROWS + 1);
        for id in start..end {
            keys_buf.extend_from_slice(&row_prefix);
            keys_buf.push(0x02);
            keys_buf.extend_from_slice(&ordered_i64(id as i64).to_be_bytes());
            vals_buf.extend_from_slice(&encode_five_million_row(
                schema_version,
                id as i64,
                ROW_BODY,
            ));
        }
        let ops: Vec<KvOp<'_>> = keys_buf
            .chunks_exact(key_len)
            .zip(vals_buf.chunks_exact(row_val_len))
            .map(|(k, v)| KvOp::Put(k, v))
            .collect();
        owner_store
            .commit_kv_ops(&ops, Duration::from_secs(30))
            .unwrap_or_else(|err| panic!("bulk seed batch at {start}: {err}"));
    }

    // Check the exact encoded result from the agent's production RPC execution path.
    for (cap, frame_bound) in [
        (
            RdbResultCap {
                max_rows: Some(1_000),
                max_bytes: None,
            },
            3 * 1024 * 1024 - 1,
        ),
        (
            RdbResultCap {
                max_rows: None,
                max_bytes: Some(1_048_576),
            },
            1_048_576,
        ),
    ] {
        let result = rpc
            .execute_statement_capped(&session, SQL, &[], Some(cap))
            .await
            .unwrap();
        assert!(result.truncated);
        if let Some(max_rows) = cap.max_rows {
            assert_eq!(result.rows.len(), max_rows);
        }
        assert!(!result.rows.is_empty());
        let frame = encode_rdb_response(&RdbResponse::Query(result)).unwrap();
        assert!(frame.len() <= frame_bound && frame.len() <= MAX_RDB_WIRE_FRAME_BYTES);
    }

    let addr = stack.gw.data_api_addr();
    for (headers, format_json) in [
        ([(headers::RDB_RESULT_MAX_ROWS, "1000")], false),
        ([(headers::RDB_RESULT_MAX_BYTES, "1048576")], false),
        ([(headers::RDB_RESULT_MAX_BYTES, "65536")], true),
    ] {
        let mut request = execute_body(SQL);
        if format_json {
            request["formatRecordsAs"] = json!("JSON");
        }
        let (status, response_headers, body) =
            post_live_execute(&stack, addr, &ak, &sk, &request, &headers).await;
        assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
        assert!(
            response_headers
                .iter()
                .any(|(key, value)| key == headers::RDB_RESULT_TRUNCATED && value == "true")
        );
        let parsed: Value = serde_json::from_slice(&body).unwrap();
        if headers[0].0 == headers::RDB_RESULT_MAX_ROWS {
            assert_eq!(parsed["records"].as_array().unwrap().len(), 1_000);
            assert_eq!(parsed["records"][0][0]["longValue"], 1);
            assert_eq!(parsed["records"][999][0]["longValue"], 1_000);
        } else if format_json {
            assert!(body.len() <= 65_536);
            let rows: Value =
                serde_json::from_str(parsed["formattedRecords"].as_str().unwrap()).unwrap();
            assert!(!rows.as_array().unwrap().is_empty());
        } else {
            assert!(body.len() <= 1_048_576);
            let records = parsed["records"].as_array().unwrap();
            assert!(!records.is_empty());
            assert!(records.iter().all(|r| r.as_array().unwrap().len() == 2));
        }
    }

    let (status, response_headers, body) = post_live_execute(
        &stack,
        addr,
        &ak,
        &sk,
        &execute_body(&format!(
            "SELECT id, body FROM five_million_table WHERE id > {} ORDER BY id ASC LIMIT 10",
            TOTAL_ROWS - 10
        )),
        &[(headers::RDB_RESULT_MAX_ROWS, "10")],
    )
    .await;
    assert_eq!(status, 200);
    assert!(
        !response_headers
            .iter()
            .any(|(key, _)| key == headers::RDB_RESULT_TRUNCATED)
    );
    let parsed: Value = serde_json::from_slice(&body).unwrap();
    let records = parsed["records"].as_array().unwrap();
    assert_eq!(records.len(), 10);
    assert_eq!(records[0][0]["longValue"], TOTAL_ROWS - 9);
    assert_eq!(records[9][0]["longValue"], TOTAL_ROWS);

    stack.shutdown().await;
}

#[tokio::test]
async fn data_api_no_headers_unchanged_invalid_headers_400_and_update_never_truncated() {
    let stack = LiveRdbStack::start().await;
    let authority = stack.authority();
    let (ak, sk) = mint_akia_key(&authority, "rdb-cap-tester-2", DATA_API_ALLOW_POLICY).await;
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

    stack.shutdown().await;
}
