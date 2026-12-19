//! SigV4-signed HTTP client and transport port for the `gw-rdb` AWS RDS Data API.

use super::RdbSigningCredential;
use crate::data_source::{DataSourceError, Value};
use async_trait::async_trait;
use auth::sigv4::{SigV4Credentials, sha256_hex, sign_v4};
use contracts::headers::{
    AMZN_REQUEST_ID, RDB_RESULT_MAX_BYTES, RDB_RESULT_MAX_ROWS, RDB_RESULT_TRUNCATED, amz,
};
use contracts::rdb::{
    AMZN_ERROR_TYPE, DataApiErrorKind, ExecuteStatementRequest, ExecuteStatementResponse,
    RdbErrorCode, parse_sqlstate_prefix,
};
pub use contracts::rdb::{
    AwsArrayValue, AwsField, BatchExecuteStatementRequest as DataApiBatchExecuteRequest,
    BatchExecuteStatementResponse as DataApiBatchExecuteResponse,
    BeginTransactionRequest as DataApiBeginTxRequest,
    BeginTransactionResponse as DataApiBeginTxResponse, ColumnMetadata as DataApiColumnMetadata,
    RdbResultCap as DataApiResultCap, RollbackTransactionRequest as DataApiRollbackTxRequest,
    RollbackTransactionResponse as DataApiRollbackTxResponse, SqlParameter as DataApiSqlParameter,
    UpdateResult as DataApiBatchUpdateResult,
};
use model::time::{format_amz_date_utc, now_secs};
use serde::{Deserialize, Serialize};
use std::time::Duration;
use transport::http_client::{
    HttpClient, HttpClientConfig, HttpClientError, HttpRequest, Method, parse_http_url,
};

const RDS_DATA_SERVICE: &str = "rds-data";
const DEFAULT_HTTP_TIMEOUT_SECS: u64 = 35;
const MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

/// Convert a validated [`AwsField`] into a source-neutral [`Value`].
pub fn field_to_value(field: &AwsField) -> Value {
    match field {
        AwsField::Null => Value::Null,
        AwsField::Bool(b) => Value::Bool(*b),
        AwsField::Long(n) => Value::Int(*n),
        AwsField::Double(f) => Value::Float(*f),
        AwsField::String(s) => Value::String(s.clone()),
        AwsField::Blob(bytes) => Value::Bytes(bytes.clone()),
        AwsField::Array(arr) => Value::Array(array_to_values(arr)),
    }
}

fn array_to_values(arr: &AwsArrayValue) -> Vec<Value> {
    match arr {
        AwsArrayValue::BooleanValues(v) => v.iter().copied().map(Value::Bool).collect(),
        AwsArrayValue::LongValues(v) => v.iter().copied().map(Value::Int).collect(),
        AwsArrayValue::DoubleValues(v) => v.iter().copied().map(Value::Float).collect(),
        AwsArrayValue::StringValues(v) => v.iter().cloned().map(Value::String).collect(),
        AwsArrayValue::ArrayValues(v) => {
            v.iter().map(|a| Value::Array(array_to_values(a))).collect()
        }
    }
}

/// Convert a source-neutral [`Value`] into an [`AwsField`] for SQL parameter binding.
pub fn field_from_value(value: &Value) -> Result<AwsField, DataSourceError> {
    Ok(match value {
        Value::Null => AwsField::Null,
        Value::Bool(b) => AwsField::Bool(*b),
        Value::Int(n) => AwsField::Long(*n),
        Value::Float(f) => AwsField::Double(*f),
        Value::String(s) => AwsField::String(s.clone()),
        Value::Bytes(bytes) => AwsField::Blob(bytes.clone()),
        Value::Json(v) => AwsField::String(v.to_string()),
        Value::Array(_) => {
            return Err(DataSourceError::InvalidArgument(
                "array values are not supported as keyset cursor parameters".into(),
            ));
        }
    })
}

/// `ExecuteStatement` request paired with optional HTTP result-cap headers.
#[derive(Clone, Debug)]
pub struct DataApiExecuteRequest {
    pub request: ExecuteStatementRequest,
    pub result_cap: Option<DataApiResultCap>,
}

/// `ExecuteStatement` response paired with HTTP transport metadata headers.
#[derive(Clone, Debug, Default)]
pub struct DataApiExecuteResponse {
    pub response: ExecuteStatementResponse,
    pub truncated: bool,
    pub request_id: Option<String>,
}

/// Transport port for AWS RDS Data API calls (`gw-rdb` `/Execute`, `/BatchExecute`,
/// `/BeginTransaction`, `/RollbackTransaction`).
#[async_trait]
pub trait RdsDataApiTransport: Send + Sync {
    async fn execute_statement(
        &self,
        req: &DataApiExecuteRequest,
    ) -> Result<DataApiExecuteResponse, DataSourceError>;

    async fn batch_execute_statement(
        &self,
        req: &DataApiBatchExecuteRequest,
    ) -> Result<DataApiBatchExecuteResponse, DataSourceError>;

    async fn begin_transaction(
        &self,
        req: &DataApiBeginTxRequest,
    ) -> Result<DataApiBeginTxResponse, DataSourceError>;

    async fn rollback_transaction(
        &self,
        req: &DataApiRollbackTxRequest,
    ) -> Result<DataApiRollbackTxResponse, DataSourceError>;
}

/// Configuration for [`HttpRdsDataApiClient`].
#[derive(Clone, Debug)]
pub struct HttpRdsDataApiConfig {
    pub endpoint: String,
    pub region: String,
    pub allow_insecure_http: bool,
    pub request_timeout: Duration,
}

impl HttpRdsDataApiConfig {
    pub fn new(endpoint: impl Into<String>, region: impl Into<String>) -> Self {
        Self {
            endpoint: endpoint.into(),
            region: region.into(),
            allow_insecure_http: false,
            request_timeout: Duration::from_secs(DEFAULT_HTTP_TIMEOUT_SECS),
        }
    }
}

/// SigV4-signed HTTP/1.1 client for `gw-rdb` Data API using [`transport::http_client::HttpClient`].
pub struct HttpRdsDataApiClient {
    client: HttpClient,
    base_url: String,
    host_header: String,
    region: String,
    credentials: RdbSigningCredential,
}

impl HttpRdsDataApiClient {
    pub fn new(
        config: HttpRdsDataApiConfig,
        credentials: RdbSigningCredential,
    ) -> Result<Self, DataSourceError> {
        let base_url = config.endpoint.trim_end_matches('/').to_owned();
        let parsed = parse_http_url(&base_url)
            .map_err(|e| DataSourceError::InvalidArgument(format!("invalid RDB endpoint: {e}")))?;
        let host_header = parsed.authority;
        let http_cfg = HttpClientConfig {
            https_only: !config.allow_insecure_http,
            connect_timeout: Duration::from_secs(5),
            request_timeout: config.request_timeout,
            max_response_bytes: MAX_RESPONSE_BYTES,
            ..Default::default()
        };
        let client = HttpClient::new(http_cfg).map_err(|e| DataSourceError::Backend {
            message: format!("failed to initialize RDB HTTP client: {e}"),
            request_id: None,
        })?;
        Ok(Self {
            client,
            base_url,
            host_header,
            region: config.region,
            credentials,
        })
    }

    async fn post_signed<Req: Serialize>(
        &self,
        path: &str,
        payload: &Req,
        cap: Option<DataApiResultCap>,
    ) -> Result<(Vec<u8>, Option<String>, bool), DataSourceError> {
        let body_bytes = serde_json::to_vec(payload).map_err(|e| {
            DataSourceError::InvalidArgument(format!("failed to serialize Data API request: {e}"))
        })?;
        let amz_date = format_amz_date_utc(now_secs());
        let body_hash = sha256_hex(&body_bytes);

        let mut signed_headers: Vec<(&str, &str)> = vec![
            ("host", &self.host_header),
            (amz::CONTENT_SHA256, &body_hash),
            (amz::DATE, &amz_date),
        ];
        if let Some(tok) = &self.credentials.session_token {
            signed_headers.push((amz::SECURITY_TOKEN, tok.as_str()));
        }
        let auth_hdr = sign_v4(
            SigV4Credentials {
                access_key: &self.credentials.access_key,
                secret_key: self.credentials.secret_key.as_str(),
                region: &self.region,
                service: RDS_DATA_SERVICE,
            },
            "POST",
            path,
            "",
            &signed_headers,
            &amz_date,
            &body_hash,
        );

        let url = format!("{}{path}", self.base_url);
        let hdr_err = |e: HttpClientError| {
            DataSourceError::InvalidArgument(format!("invalid Data API request header: {e}"))
        };
        let mut req = HttpRequest::new(Method::POST, url)
            .header("content-type", "application/json")
            .map_err(hdr_err)?
            .header(amz::DATE, &amz_date)
            .map_err(hdr_err)?
            .header(amz::CONTENT_SHA256, &body_hash)
            .map_err(hdr_err)?
            .header("authorization", &auth_hdr)
            .map_err(hdr_err)?
            .body(body_bytes);
        if let Some(tok) = &self.credentials.session_token {
            req = req
                .header(amz::SECURITY_TOKEN, tok.as_str())
                .map_err(hdr_err)?;
        }
        if let Some(cap) = cap {
            if let Some(rows) = cap.max_rows {
                let rows_str = rows.to_string();
                req = req
                    .header(RDB_RESULT_MAX_ROWS, &rows_str)
                    .map_err(hdr_err)?;
            }
            if let Some(bytes) = cap.max_bytes {
                let bytes_str = bytes.to_string();
                req = req
                    .header(RDB_RESULT_MAX_BYTES, &bytes_str)
                    .map_err(hdr_err)?;
            }
        }

        let resp = self.client.send(req).await.map_err(map_transport_error)?;

        let status = resp.status.as_u16();
        let req_id = resp
            .headers
            .get(AMZN_REQUEST_ID)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let err_type = resp
            .headers
            .get(AMZN_ERROR_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let truncated = resp
            .headers
            .get(RDB_RESULT_TRUNCATED)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.eq_ignore_ascii_case("true"));

        if !(200..300).contains(&status) {
            return Err(map_data_api_error(
                status,
                err_type.as_deref(),
                req_id,
                &resp.body,
            ));
        }
        Ok((resp.body.to_vec(), req_id, truncated))
    }
}

#[async_trait]
impl RdsDataApiTransport for HttpRdsDataApiClient {
    async fn execute_statement(
        &self,
        req: &DataApiExecuteRequest,
    ) -> Result<DataApiExecuteResponse, DataSourceError> {
        let (body, request_id, truncated) = self
            .post_signed("/Execute", &req.request, req.result_cap)
            .await?;
        let response: ExecuteStatementResponse =
            serde_json::from_slice(&body).map_err(|e| DataSourceError::Backend {
                message: format!("invalid ExecuteStatement JSON response: {e}"),
                request_id: request_id.clone(),
            })?;
        Ok(DataApiExecuteResponse {
            response,
            truncated,
            request_id,
        })
    }

    async fn batch_execute_statement(
        &self,
        req: &DataApiBatchExecuteRequest,
    ) -> Result<DataApiBatchExecuteResponse, DataSourceError> {
        let (body, request_id, _) = self.post_signed("/BatchExecute", req, None).await?;
        serde_json::from_slice(&body).map_err(|e| DataSourceError::Backend {
            message: format!("invalid BatchExecuteStatement JSON response: {e}"),
            request_id,
        })
    }

    async fn begin_transaction(
        &self,
        req: &DataApiBeginTxRequest,
    ) -> Result<DataApiBeginTxResponse, DataSourceError> {
        let (body, request_id, _) = self.post_signed("/BeginTransaction", req, None).await?;
        serde_json::from_slice(&body).map_err(|e| DataSourceError::Backend {
            message: format!("invalid BeginTransaction JSON response: {e}"),
            request_id,
        })
    }

    async fn rollback_transaction(
        &self,
        req: &DataApiRollbackTxRequest,
    ) -> Result<DataApiRollbackTxResponse, DataSourceError> {
        let (body, request_id, _) = self.post_signed("/RollbackTransaction", req, None).await?;
        serde_json::from_slice(&body).map_err(|e| DataSourceError::Backend {
            message: format!("invalid RollbackTransaction JSON response: {e}"),
            request_id,
        })
    }
}

fn map_transport_error(e: HttpClientError) -> DataSourceError {
    match e {
        HttpClientError::Timeout => DataSourceError::Timeout {
            message: format!("Data API request timed out: {e}"),
            request_id: None,
        },
        other => DataSourceError::Backend {
            message: format!("Data API transport error: {other}"),
            request_id: None,
        },
    }
}

#[derive(Deserialize)]
struct AwsErrorPayload {
    #[serde(default)]
    message: Option<String>,
    #[serde(default, rename = "Message")]
    message_upper: Option<String>,
    #[serde(default, rename = "RequestId")]
    request_id: Option<String>,
}

/// Isolated fallback for wires that omit `x-amzn-errortype` and `[SQLSTATE]` prefixes.
fn classify_legacy_prose(message: &str, request_id: &Option<String>) -> Option<DataSourceError> {
    let lower = message.to_ascii_lowercase();
    if lower.contains("statement timeout") || lower.contains("canceling statement due to") {
        Some(DataSourceError::Timeout {
            message: message.to_owned(),
            request_id: request_id.clone(),
        })
    } else if lower.contains("read-only transaction") || lower.contains("25006") {
        Some(DataSourceError::ReadOnlyViolation {
            message: message.to_owned(),
            request_id: request_id.clone(),
        })
    } else {
        None
    }
}

fn map_data_api_error(
    status: u16,
    err_type: Option<&str>,
    header_request_id: Option<String>,
    body: &[u8],
) -> DataSourceError {
    let parsed = serde_json::from_slice::<AwsErrorPayload>(body).ok();
    let request_id =
        header_request_id.or_else(|| parsed.as_ref().and_then(|p| p.request_id.clone()));
    let message = parsed
        .and_then(|p| p.message.or(p.message_upper))
        .filter(|m| !m.trim().is_empty())
        .unwrap_or_else(|| format!("RDS Data API error (HTTP {status})"));

    let kind = err_type.and_then(DataApiErrorKind::from_aws_type);
    let sqlstate = parse_sqlstate_prefix(&message);

    if status == 403 || kind == Some(DataApiErrorKind::AccessDeniedException) {
        DataSourceError::AccessDenied {
            message,
            request_id,
        }
    } else if kind == Some(DataApiErrorKind::StatementTimeoutException)
        || sqlstate == Some(RdbErrorCode::QueryCanceled)
    {
        DataSourceError::Timeout {
            message,
            request_id,
        }
    } else if sqlstate == Some(RdbErrorCode::ReadOnlySqlTransaction) {
        DataSourceError::ReadOnlyViolation {
            message,
            request_id,
        }
    } else if let Some(err) = classify_legacy_prose(&message, &request_id) {
        err
    } else if status == 404 || kind == Some(DataApiErrorKind::NotFoundException) {
        DataSourceError::NotFound(message)
    } else {
        DataSourceError::Backend {
            message,
            request_id,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    type WireResp = (u16, Option<&'static str>, String, bool);

    fn read_http_req(sock: &mut std::net::TcpStream) -> (String, String) {
        let (mut buf, mut tmp) = (Vec::new(), [0u8; 2048]);
        let end = loop {
            let n = sock.read(&mut tmp).expect("read");
            assert!(n > 0, "eof");
            buf.extend_from_slice(&tmp[..n]);
            if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break i + 4;
            }
        };
        let head = String::from_utf8_lossy(&buf[..end]).into_owned();
        let cl = head
            .lines()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.eq_ignore_ascii_case("content-length")
                    .then(|| v.trim().parse().ok())?
            })
            .unwrap_or(0);
        while buf.len() < end + cl {
            let n = sock.read(&mut tmp).expect("read body");
            assert!(n > 0, "eof");
            buf.extend_from_slice(&tmp[..n]);
        }
        (
            head,
            String::from_utf8_lossy(&buf[end..end + cl]).into_owned(),
        )
    }

    fn spawn_http(
        resps: Vec<WireResp>,
    ) -> (String, std::thread::JoinHandle<Vec<(String, String)>>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let handle = std::thread::spawn(move || {
            resps
                .into_iter()
                .map(|(status, err_type, body, exec_hdrs)| {
                    let (mut sock, _) = listener.accept().expect("accept");
                    let (head, req_body) = read_http_req(&mut sock);
                    let mut raw = format!(
                        "HTTP/1.1 {status} T\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n",
                        body.len()
                    );
                    if exec_hdrs {
                        raw.push_str(&format!(
                            "{AMZN_REQUEST_ID}: req-exec-1\r\n{RDB_RESULT_TRUNCATED}: true\r\n"
                        ));
                    }
                    if let Some(v) = err_type {
                        raw.push_str(&format!("{AMZN_ERROR_TYPE}: {v}\r\n"));
                    }
                    let _ = sock.write_all(format!("{raw}\r\n{body}").as_bytes());
                    (head, req_body)
                })
                .collect()
        });
        (format!("http://{addr}"), handle)
    }

    #[tokio::test]
    async fn data_api_contracts_payloads_wire_and_errors() {
        use DataApiErrorKind as K;
        use HttpClientError as E;
        use contracts::rdb::{
            BeginTransactionRequest, CommitTransactionRequest, CommitTransactionResponse,
        };
        use serde_json::{Value as J, from_value, json, to_value};
        let (arn, sec) = ("arn:gamja:rdb:us-east-1:ns:cluster:c1", "arn:s");
        let (db, to, ro) = ("DatabaseError", "StatementTimeout", "ReadOnlyTransaction");

        // All 7 DataApiErrorKind mappings + SQLSTATE prefix parsing.
        for (k, s, st) in [
            (K::BadRequestException, "BadRequestException", 400),
            (K::AccessDeniedException, "AccessDeniedException", 403),
            (K::NotFoundException, "NotFoundException", 404),
            (K::ThrottlingException, "ThrottlingException", 429),
            (
                K::StatementTimeoutException,
                "StatementTimeoutException",
                400,
            ),
            (K::DatabaseErrorException, "DatabaseErrorException", 400),
            (
                K::InternalServerErrorException,
                "InternalServerErrorException",
                500,
            ),
        ] {
            assert_eq!(
                (k.aws_type(), k.http_status(), K::from_aws_type(s)),
                (s, st, Some(k))
            );
        }
        assert_eq!(K::from_aws_type("FutureUnknown"), None);
        for (msg, want) in [
            ("[57014] canceled", Some(RdbErrorCode::QueryCanceled)),
            ("[25006] ro", Some(RdbErrorCode::ReadOnlySqlTransaction)),
            ("no bracket", None),
            ("[57014 unclosed", None),
            ("[ZZZZZ] unknown", None),
        ] {
            assert_eq!(parse_sqlstate_prefix(msg), want, "{msg}");
        }

        // Transport errors classify strictly by HttpClientError variant (only Timeout maps to Timeout).
        for (err, want_code, want_status, want_prefix) in [
            (E::Timeout, to, 408, "Data API request timed out: "),
            (
                E::InvalidRequest("bad".into()),
                db,
                502,
                "Data API transport error: ",
            ),
            (
                E::InvalidRequest("timeout".into()),
                db,
                502,
                "Data API transport error: ",
            ),
            (E::InvalidUrl("bad"), db, 502, "Data API transport error: "),
            (
                E::InvalidUrl("timeout"),
                db,
                502,
                "Data API transport error: ",
            ),
            (
                E::Tls("handshake".into()),
                db,
                502,
                "Data API transport error: ",
            ),
            (
                E::Tls("timeout".into()),
                db,
                502,
                "Data API transport error: ",
            ),
            (
                E::Untrusted("cert".into()),
                db,
                502,
                "Data API transport error: ",
            ),
            (
                E::Untrusted("timeout".into()),
                db,
                502,
                "Data API transport error: ",
            ),
            (
                E::Connect("refused".into()),
                db,
                502,
                "Data API transport error: ",
            ),
            (
                E::Connect("timeout".into()),
                db,
                502,
                "Data API transport error: ",
            ),
            (E::BodyTooLarge(10), db, 502, "Data API transport error: "),
            (
                E::Transport("reset".into()),
                db,
                502,
                "Data API transport error: ",
            ),
            (
                E::Transport("timeout".into()),
                db,
                502,
                "Data API transport error: ",
            ),
        ] {
            let mapped = map_transport_error(err.clone());
            assert_eq!(
                (mapped.code(), mapped.http_status(), mapped.request_id()),
                (want_code, want_status, None),
                "{err:?}"
            );
            assert_eq!(mapped.to_string(), format!("{want_prefix}{err}"), "{err:?}");
        }

        // Canonical payload shape round trips & omission/default semantics.
        let b_in = json!({"resourceArn": arn, "database": "db"});
        let b_rt: BeginTransactionRequest = from_value(b_in.clone()).expect("begin");
        assert_eq!(to_value(&b_rt).expect("begin ser"), b_in);
        let c_in = json!({"resourceArn": arn, "secretArn": sec, "transactionId": "tx-1"});
        let c_rt: CommitTransactionRequest = from_value(c_in.clone()).expect("commit");
        assert_eq!(to_value(&c_rt).expect("commit ser"), c_in);
        let cr_in = json!({"transactionStatus": "Committed"});
        let cr_rt: CommitTransactionResponse = from_value(cr_in.clone()).expect("commit resp");
        assert_eq!(to_value(&cr_rt).expect("commit resp ser"), cr_in);

        let err_cases: &[(u16, Option<&'static str>, &str, &str)] = &[
            (400, Some("BadRequestException"), "", db),
            (403, Some("AccessDeniedException"), "denied", "AccessDenied"),
            (404, Some("NotFoundException"), "missing", "NotFound"),
            (429, Some("ThrottlingException"), "slow", db),
            (400, Some("StatementTimeoutException"), "timed out", to),
            (400, Some("DatabaseErrorException"), "[57014] canceled", to),
            (400, Some("DatabaseErrorException"), "[25006] blocked", ro),
            (500, Some("InternalServerErrorException"), "boom", db),
            (400, None, "statement timeout reached", to),
            (400, None, "canceling statement due to user request", to),
            (400, None, "INSERT in a read-only transaction", ro),
            (400, None, "ERROR: 25006: read only", ro),
            (500, Some("FutureUnknownException"), "mystery", db),
        ];
        let mut resps = vec![
            (
                200,
                None,
                r#"{"columnMetadata":[{"name":"id","typeName":"bigint"}],"records":[[{"longValue":7}]]}"#.into(),
                true,
            ),
            (200, None, r#"{"updateResults":[{"generatedFields":[{"longValue":9}]}]}"#.into(), false),
        ];
        for &(s, t, m, _) in err_cases {
            let body = if m.is_empty() {
                r#"{"Message":"bad","RequestId":"body-rid"}"#.into()
            } else {
                format!(r#"{{"message":"{m}"}}"#)
            };
            resps.push((s, t, body, false));
        }
        let (ep, srv) = spawn_http(resps);
        let mut cfg = HttpRdsDataApiConfig::new(ep, "us-east-1");
        cfg.allow_insecure_http = true;
        let cli = HttpRdsDataApiClient::new(cfg, RdbSigningCredential::new("AK", "SK", None))
            .expect("client");
        let exec_req = DataApiExecuteRequest {
            request: from_value(json!({"resourceArn": arn, "secretArn": sec, "sql": "SELECT 1"}))
                .expect("exec req"),
            result_cap: Some(DataApiResultCap {
                max_rows: Some(10),
                max_bytes: Some(1024),
            }),
        };
        assert!(exec_req.request.include_result_metadata);

        let resp = cli.execute_statement(&exec_req).await.expect("exec ok");
        assert!(resp.truncated && resp.request_id.as_deref() == Some("req-exec-1"));
        assert_eq!(resp.response.number_of_records_updated, 0);
        let col = &resp.response.column_metadata.expect("meta")[0];
        assert_eq!((col.name.as_str(), col.jdbc_type), ("id", 0));

        let batch_req: DataApiBatchExecuteRequest = from_value(
            json!({"resourceArn": arn, "secretArn": sec, "sql": "INSERT INTO t VALUES (1)"}),
        )
        .expect("batch req");
        let batch = cli
            .batch_execute_statement(&batch_req)
            .await
            .expect("batch ok");
        assert_eq!(
            batch.update_results[0].generated_fields,
            vec![AwsField::Long(9)]
        );

        for &(status, err_type, msg, want) in err_cases {
            let err = cli.execute_statement(&exec_req).await.expect_err("err");
            assert_eq!(err.code(), want, "{status} {err_type:?} {msg}");
            if msg.is_empty() {
                assert_eq!(err.request_id(), Some("body-rid"));
            }
        }

        let captured = srv.join().expect("server");
        let exec_json: J = serde_json::from_str(&captured[0].1).expect("exec");
        for k in [
            "database",
            "parameters",
            "continueAfterTimeout",
            "formatRecordsAs",
        ] {
            assert!(exec_json.get(k).is_none(), "{k}");
        }
        let head_l = captured[0].0.to_ascii_lowercase();
        assert!(head_l.contains("x-gamja-result-max-rows: 10"));
        assert!(head_l.contains("x-gamja-result-max-bytes: 1024"));
        let batch_json: J = serde_json::from_str(&captured[1].1).expect("batch");
        assert!(batch_json.get("parameterSets").is_none());
    }

    #[tokio::test]
    async fn data_api_loopback_timeout_and_rollback() {
        use crate::rdb::{RdbBrowser, RdbTarget};
        use std::sync::{Arc, mpsc};

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let (done_tx, done_rx) = mpsc::channel::<()>();
        let srv = std::thread::spawn(move || {
            let mut paths = Vec::new();
            let mut stalled_holders = Vec::new();
            let mut rollback_attempts = 0usize;
            for _ in 0..7 {
                let (mut sock, _) = listener.accept().expect("accept");
                let (head, _) = read_http_req(&mut sock);
                let path = head
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .expect("path")
                    .to_owned();
                paths.push(path.clone());
                let body = match (paths.len(), path.as_str()) {
                    // Direct client call stalls; browser SELECT 1 stalls.
                    (1, "/Execute") | (5, "/Execute") => None,
                    (_, "/BeginTransaction") => Some(r#"{"transactionId":"tx-1"}"#),
                    (_, "/Execute") => Some(r#"{"numberOfRecordsUpdated":0}"#),
                    (_, "/RollbackTransaction") => {
                        rollback_attempts += 1;
                        if rollback_attempts == 1 {
                            None
                        } else {
                            Some(r#"{"transactionStatus":"Rollback Complete"}"#)
                        }
                    }
                    other => panic!("unexpected request: {other:?}"),
                };
                if let Some(body) = body {
                    let raw = format!(
                        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(raw.as_bytes());
                } else {
                    // Keep stalled sockets open until the client finishes, without blocking accept().
                    stalled_holders.push(sock);
                }
            }
            let _ = done_tx.send(());
            let _ = release_rx.recv_timeout(Duration::from_secs(5));
            drop(stalled_holders);
            paths
        });

        let mut cfg = HttpRdsDataApiConfig::new(format!("http://{addr}"), "us-east-1");
        cfg.allow_insecure_http = true;
        cfg.request_timeout = Duration::from_millis(150);
        let cli = Arc::new(
            HttpRdsDataApiClient::new(cfg, RdbSigningCredential::new("AK", "SK", None))
                .expect("client"),
        );
        let exec_req = DataApiExecuteRequest {
            request: serde_json::from_value(serde_json::json!({
                "resourceArn": "arn:gamja:rdb:us-east-1:ns:cluster:c1",
                "secretArn": "arn:s",
                "sql": "SELECT 1"
            }))
            .expect("exec req"),
            result_cap: None,
        };

        // 1. Direct delayed loopback request hits client timeout (not the outer 5s guard).
        let err = tokio::time::timeout(Duration::from_secs(5), cli.execute_statement(&exec_req))
            .await
            .expect("outer test guard expired before client timeout")
            .expect_err("delayed execute should time out");
        assert_eq!(
            (err.code(), err.http_status(), err.request_id()),
            ("StatementTimeout", 408, None)
        );
        assert_eq!(
            err.to_string(),
            "Data API request timed out: HTTP request timed out"
        );

        // 2. RdbBrowser still rolls back after statement timeout and retries a timed-out rollback.
        let browser = RdbBrowser::new(
            cli,
            RdbTarget {
                resource_arn: "arn:gamja:rdb:us-east-1:ns:cluster:c1".into(),
                secret_arn: "arn:s".into(),
                database: "db".into(),
                schema: "public".into(),
            },
        );
        let run_err = tokio::time::timeout(
            Duration::from_secs(5),
            browser.run_sql_readonly(None, None, "SELECT 1"),
        )
        .await
        .expect("outer test guard expired before browser timeout")
        .expect_err("stalled SELECT should time out");
        assert_eq!(
            (run_err.code(), run_err.http_status(), run_err.request_id()),
            ("StatementTimeout", 408, None)
        );

        done_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("server did not observe all requests");
        let _ = release_tx.send(());
        let paths = srv.join().expect("server");
        assert_eq!(
            paths,
            vec![
                "/Execute",
                "/BeginTransaction",
                "/Execute",
                "/Execute",
                "/Execute",
                "/RollbackTransaction",
                "/RollbackTransaction",
            ]
        );
    }
}
