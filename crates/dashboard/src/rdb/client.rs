//! SigV4-signed HTTP client and transport port for the `gw-rdb` AWS RDS Data API.

use super::RdbSigningCredential;
use crate::data_source::{DataSourceError, Value};
use async_trait::async_trait;
use auth::sigv4::{SigV4Credentials, sha256_hex, sign_v4};
use contracts::headers::{
    AMZN_REQUEST_ID, RDB_RESULT_MAX_BYTES, RDB_RESULT_MAX_ROWS, RDB_RESULT_TRUNCATED, amz,
};
pub use contracts::rdb::{
    AwsArrayValue, AwsField, BatchExecuteStatementResponse as DataApiBatchExecuteResponse,
    BeginTransactionResponse as DataApiBeginTxResponse,
    RollbackTransactionRequest as DataApiRollbackTxRequest,
    RollbackTransactionResponse as DataApiRollbackTxResponse, SqlParameter as DataApiSqlParameter,
    UpdateResult as DataApiBatchUpdateResult,
};
use model::time::{format_amz_date_utc, now_secs};
use serde::{Deserialize, Serialize};
use std::time::Duration;
use transport::http_client::{HttpClient, HttpClientConfig, HttpRequest, Method, parse_http_url};

const RDS_DATA_SERVICE: &str = "rds-data";
const AMZN_ERROR_TYPE: &str = "x-amzn-errortype";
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

/// Optional Gamja Data API result bounds (`x-gamja-result-max-rows`, `x-gamja-result-max-bytes`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DataApiResultCap {
    pub max_rows: Option<usize>,
    pub max_bytes: Option<usize>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DataApiExecuteRequest {
    pub resource_arn: String,
    pub secret_arn: String,
    pub sql: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub database: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub schema: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub parameters: Vec<DataApiSqlParameter>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transaction_id: Option<String>,
    pub include_result_metadata: bool,
    #[serde(skip)]
    pub result_cap: Option<DataApiResultCap>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DataApiColumnMetadata {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub type_name: String,
    #[serde(default)]
    pub nullable: i32,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DataApiExecuteResponse {
    #[serde(default)]
    pub column_metadata: Option<Vec<DataApiColumnMetadata>>,
    #[serde(default)]
    pub records: Option<Vec<Vec<AwsField>>>,
    #[serde(default)]
    pub number_of_records_updated: i64,
    #[serde(skip)]
    pub truncated: bool,
    #[serde(skip)]
    pub request_id: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DataApiBatchExecuteRequest {
    pub resource_arn: String,
    pub secret_arn: String,
    pub sql: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub database: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub schema: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub parameter_sets: Vec<Vec<DataApiSqlParameter>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transaction_id: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DataApiBeginTxRequest {
    pub resource_arn: String,
    pub secret_arn: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub database: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub schema: Option<String>,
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

        let resp = self.client.send(req).await.map_err(|e| {
            if e.to_string().to_ascii_lowercase().contains("timeout") {
                DataSourceError::Timeout {
                    message: format!("Data API request timed out: {e}"),
                    request_id: None,
                }
            } else {
                DataSourceError::Backend {
                    message: format!("Data API transport error: {e}"),
                    request_id: None,
                }
            }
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
        let (body, request_id, truncated) =
            self.post_signed("/Execute", req, req.result_cap).await?;
        let mut parsed: DataApiExecuteResponse =
            serde_json::from_slice(&body).map_err(|e| DataSourceError::Backend {
                message: format!("invalid ExecuteStatement JSON response: {e}"),
                request_id: request_id.clone(),
            })?;
        parsed.truncated = truncated;
        parsed.request_id = request_id;
        Ok(parsed)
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

    let lower_msg = message.to_ascii_lowercase();
    if status == 403 || err_type == Some("AccessDeniedException") {
        return DataSourceError::AccessDenied {
            message,
            request_id,
        };
    }
    if err_type == Some("StatementTimeoutException")
        || lower_msg.contains("statement timeout")
        || lower_msg.contains("canceling statement due to")
    {
        return DataSourceError::Timeout {
            message,
            request_id,
        };
    }
    if lower_msg.contains("read-only transaction") || lower_msg.contains("25006") {
        return DataSourceError::ReadOnlyViolation {
            message,
            request_id,
        };
    }
    if status == 404 || err_type == Some("NotFoundException") {
        return DataSourceError::NotFound(message);
    }
    DataSourceError::Backend {
        message,
        request_id,
    }
}
