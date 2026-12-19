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
        let hdr_err = |e: transport::http_client::HttpClientError| {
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

        let resp = self.client.send(req).await.map_err(|e| match e {
            HttpClientError::Timeout => DataSourceError::Timeout {
                message: format!("Data API request timed out: {e}"),
                request_id: None,
            },
            other => DataSourceError::Backend {
                message: format!("Data API transport error: {other}"),
                request_id: None,
            },
        })?;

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

    fn spawn_http_once(
        status: u16,
        headers: &[(&str, &str)],
        body: &'static str,
        stall: Option<std::sync::mpsc::Receiver<()>>,
    ) -> (String, std::thread::JoinHandle<(String, String)>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        let hdrs: Vec<(String, String)> = headers
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        let handle = std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().expect("accept");
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            let hdr_end = loop {
                let n = sock.read(&mut chunk).expect("read req");
                assert!(n > 0, "unexpected EOF");
                buf.extend_from_slice(&chunk[..n]);
                if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break i + 4;
                }
            };
            let head = String::from_utf8_lossy(&buf[..hdr_end]).into_owned();
            let cl = head
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    k.eq_ignore_ascii_case("content-length")
                        .then(|| v.trim().parse::<usize>().ok())
                        .flatten()
                })
                .unwrap_or(0);
            while buf.len() < hdr_end + cl {
                let n = sock.read(&mut chunk).expect("read body");
                assert!(n > 0, "unexpected EOF in body");
                buf.extend_from_slice(&chunk[..n]);
            }
            let req_body = String::from_utf8_lossy(&buf[hdr_end..hdr_end + cl]).into_owned();
            if let Some(rx) = stall {
                let _ = rx.recv();
            }
            let mut raw = format!(
                "HTTP/1.1 {status} Test\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n",
                body.len()
            );
            for (k, v) in hdrs {
                raw.push_str(&format!("{k}: {v}\r\n"));
            }
            raw.push_str("\r\n");
            raw.push_str(body);
            let _ = sock.write_all(raw.as_bytes());
            (head, req_body)
        });
        (format!("http://{addr}"), handle)
    }

    fn client(endpoint: String, timeout: Duration) -> HttpRdsDataApiClient {
        let mut cfg = HttpRdsDataApiConfig::new(endpoint, "us-east-1");
        cfg.allow_insecure_http = true;
        cfg.request_timeout = timeout;
        HttpRdsDataApiClient::new(cfg, RdbSigningCredential::new("AK", "SK", None)).expect("client")
    }

    fn exec_req(result_cap: Option<DataApiResultCap>) -> DataApiExecuteRequest {
        DataApiExecuteRequest {
            request: ExecuteStatementRequest {
                resource_arn: "arn:gamja:rdb:us-east-1:ns:cluster:c1".into(),
                secret_arn: Some("arn:aws:secretsmanager:us-east-1:1:secret:s".into()),
                sql: "SELECT 1".into(),
                database: None,
                schema: None,
                parameters: Vec::new(),
                transaction_id: None,
                include_result_metadata: true,
                continue_after_timeout: false,
                format_records_as: None,
            },
            result_cap,
        }
    }

    #[tokio::test]
    async fn execute_and_batch_wire_omission_metadata_and_truncation() {
        let (ep, srv) = spawn_http_once(
            200,
            &[
                (AMZN_REQUEST_ID, "req-exec-1"),
                (RDB_RESULT_TRUNCATED, "true"),
            ],
            r#"{"columnMetadata":[{"name":"id","typeName":"bigint"}],"records":[[{"longValue":7}]]}"#,
            None,
        );
        let resp = client(ep, Duration::from_secs(5))
            .execute_statement(&exec_req(Some(DataApiResultCap {
                max_rows: Some(10),
                max_bytes: Some(1024),
            })))
            .await
            .expect("execute ok");
        let (head, body) = srv.join().expect("server");
        let parsed: serde_json::Value = serde_json::from_str(&body).expect("json req");
        assert!(parsed.get("database").is_none());
        assert!(parsed.get("parameters").is_none());
        assert!(parsed.get("continueAfterTimeout").is_none());
        assert!(parsed.get("formatRecordsAs").is_none());
        assert!(
            head.to_ascii_lowercase()
                .contains("x-gamja-result-max-rows: 10")
        );
        assert!(
            head.to_ascii_lowercase()
                .contains("x-gamja-result-max-bytes: 1024")
        );
        assert!(resp.truncated);
        assert_eq!(resp.request_id.as_deref(), Some("req-exec-1"));
        assert_eq!(resp.response.number_of_records_updated, 0);
        let col = &resp.response.column_metadata.expect("meta")[0];
        assert_eq!(col.name, "id");
        assert_eq!(col.jdbc_type, 0);

        let (ep, srv) = spawn_http_once(
            200,
            &[],
            r#"{"updateResults":[{"generatedFields":[{"longValue":9}]}]}"#,
            None,
        );
        let batch = client(ep, Duration::from_secs(5))
            .batch_execute_statement(&DataApiBatchExecuteRequest {
                resource_arn: "arn:gamja:rdb:us-east-1:ns:cluster:c1".into(),
                secret_arn: Some("arn:aws:secretsmanager:us-east-1:1:secret:s".into()),
                sql: "INSERT INTO t VALUES (1)".into(),
                database: None,
                schema: None,
                parameter_sets: Vec::new(),
                transaction_id: None,
            })
            .await
            .expect("batch ok");
        let (_, batch_body) = srv.join().expect("server");
        assert!(
            serde_json::from_str::<serde_json::Value>(&batch_body)
                .expect("json")
                .get("parameterSets")
                .is_none()
        );
        assert_eq!(
            batch.update_results[0].generated_fields,
            vec![AwsField::Long(9)]
        );
    }

    #[tokio::test]
    async fn error_classification_typed_sqlstate_legacy_prose_and_http_timeout() {
        let cases: &[(u16, Option<&str>, &str, &str)] = &[
            (
                403,
                Some("AccessDeniedException"),
                r#"{"message":"denied"}"#,
                "AccessDenied",
            ),
            (
                400,
                Some("StatementTimeoutException"),
                r#"{"message":"timed out"}"#,
                "StatementTimeout",
            ),
            (
                400,
                Some("DatabaseErrorException"),
                r#"{"message":"[57014] canceled"}"#,
                "StatementTimeout",
            ),
            (
                400,
                Some("DatabaseErrorException"),
                r#"{"message":"[25006] write blocked"}"#,
                "ReadOnlyTransaction",
            ),
            (
                400,
                None,
                r#"{"message":"ERROR: statement timeout reached"}"#,
                "StatementTimeout",
            ),
            (
                400,
                None,
                r#"{"message":"ERROR: canceling statement due to user request"}"#,
                "StatementTimeout",
            ),
            (
                400,
                None,
                r#"{"message":"ERROR: cannot execute INSERT in a read-only transaction"}"#,
                "ReadOnlyTransaction",
            ),
            (
                400,
                None,
                r#"{"message":"ERROR: 25006: read only"}"#,
                "ReadOnlyTransaction",
            ),
            (
                404,
                Some("NotFoundException"),
                r#"{"message":"missing"}"#,
                "NotFound",
            ),
            (
                500,
                Some("FutureUnknownException"),
                r#"{"message":"mystery"}"#,
                "DatabaseError",
            ),
            (
                400,
                Some("BadRequestException"),
                r#"{"Message":"bad","RequestId":"body-rid"}"#,
                "DatabaseError",
            ),
        ];
        for &(status, err_type, body, expected_code) in cases {
            let hdrs: Vec<(&str, &str)> =
                err_type.into_iter().map(|v| (AMZN_ERROR_TYPE, v)).collect();
            let (ep, srv) = spawn_http_once(status, &hdrs, body, None);
            let err = client(ep, Duration::from_secs(5))
                .execute_statement(&exec_req(None))
                .await
                .expect_err("expected error");
            let _ = srv.join();
            assert_eq!(
                err.code(),
                expected_code,
                "status={status} err_type={err_type:?} body={body}"
            );
            if body.contains("body-rid") {
                assert_eq!(err.request_id(), Some("body-rid"));
            }
        }

        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let (ep, srv) = spawn_http_once(200, &[], r#"{}"#, Some(release_rx));
        let err = client(ep, Duration::from_millis(50))
            .execute_statement(&exec_req(None))
            .await
            .expect_err("expected http timeout");
        drop(release_tx);
        let _ = srv.join();
        assert_eq!(err.code(), "StatementTimeout");
    }
}
