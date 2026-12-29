//! SigV4-signed HTTP/1.1 client for the `gw-rdb` AWS RDS Data API.

use crate::user::sigv4_http::{SigV4HttpRequest, build_signed_request};
use auth::sigv4::SigV4Credentials;
use contracts::headers::{
    AMZN_REQUEST_ID, RDB_RESULT_MAX_BYTES, RDB_RESULT_MAX_ROWS, RDB_RESULT_TRUNCATED,
};
use contracts::rdb::{
    AMZN_ERROR_TYPE, AwsArrayValue, AwsField, BeginTransactionRequest, BeginTransactionResponse,
    DataApiErrorKind, ExecuteStatementRequest, ExecuteStatementResponse, RdbErrorCode,
    RdbResultCap, RollbackTransactionRequest, RollbackTransactionResponse, parse_sqlstate_prefix,
};
use dashboard::data_source::{DataSourceError, Value};
use model::time::{format_amz_date_utc, now_secs};
use serde::{Deserialize, Serialize};
use std::time::Duration;
use transport::http_client::{
    HttpClient, HttpClientConfig, HttpClientError, Method, parse_http_url,
};
use zeroize::Zeroizing;

const RDS_DATA_SERVICE: &str = "rds-data";
const DEFAULT_HTTP_TIMEOUT_SECS: u64 = 35;
const MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

pub(crate) fn build_http_client(allow_insecure_http: bool) -> model::Result<HttpClient> {
    build_http_client_with_timeout(
        allow_insecure_http,
        Duration::from_secs(DEFAULT_HTTP_TIMEOUT_SECS),
    )
}

pub(super) fn build_http_client_with_timeout(
    allow_insecure_http: bool,
    request_timeout: Duration,
) -> model::Result<HttpClient> {
    HttpClient::new(HttpClientConfig {
        https_only: !allow_insecure_http,
        connect_timeout: Duration::from_secs(5),
        request_timeout,
        max_response_bytes: MAX_RESPONSE_BYTES,
        ..Default::default()
    })
}

pub(super) struct RdbCredentials {
    pub access_key: String,
    pub secret_key: Zeroizing<String>,
    pub session_token: Option<Zeroizing<String>>,
}

pub(super) struct ExecuteOutput {
    pub response: ExecuteStatementResponse,
    pub truncated: bool,
    pub request_id: Option<String>,
}

pub(super) fn field_to_value(field: &AwsField) -> Value {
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

pub(super) fn field_from_value(value: &Value) -> Result<AwsField, DataSourceError> {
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

pub(super) struct RdbClient {
    client: HttpClient,
    base_url: String,
    host_header: String,
    region: String,
    credentials: RdbCredentials,
}

impl RdbClient {
    pub(super) fn new(
        client: HttpClient,
        endpoint: &str,
        region: String,
        credentials: RdbCredentials,
    ) -> Result<Self, DataSourceError> {
        let base_url = endpoint.trim_end_matches('/').to_owned();
        let parsed = parse_http_url(&base_url)
            .map_err(|e| DataSourceError::InvalidArgument(format!("invalid RDB endpoint: {e}")))?;
        Ok(Self {
            client,
            base_url,
            host_header: parsed.authority,
            region,
            credentials,
        })
    }

    async fn post_json<Req: Serialize, Resp: for<'de> Deserialize<'de>>(
        &self,
        path: &str,
        op: &str,
        payload: &Req,
        cap: Option<RdbResultCap>,
    ) -> Result<(Resp, Option<String>, bool), DataSourceError> {
        let body_bytes = serde_json::to_vec(payload).map_err(|e| {
            DataSourceError::InvalidArgument(format!("failed to serialize Data API request: {e}"))
        })?;
        let amz_date = format_amz_date_utc(now_secs());
        let hdr_err = |e: HttpClientError| {
            DataSourceError::InvalidArgument(format!("invalid Data API request header: {e}"))
        };
        let mut req = build_signed_request(SigV4HttpRequest {
            method: Method::POST,
            url: format!("{}{path}", self.base_url),
            host: &self.host_header,
            path,
            query: "",
            body: body_bytes,
            content_type: "application/json",
            credentials: SigV4Credentials {
                access_key: &self.credentials.access_key,
                secret_key: self.credentials.secret_key.as_str(),
                region: &self.region,
                service: RDS_DATA_SERVICE,
            },
            session_token: self
                .credentials
                .session_token
                .as_deref()
                .map(String::as_str),
            amz_date: &amz_date,
            extra_signed_headers: &[],
        })
        .map_err(hdr_err)?;
        if let Some(cap) = cap {
            for (k, opt) in [
                (RDB_RESULT_MAX_ROWS, cap.max_rows),
                (RDB_RESULT_MAX_BYTES, cap.max_bytes),
            ] {
                if let Some(val) = opt {
                    req = req.header(k, &val.to_string()).map_err(hdr_err)?;
                }
            }
        }

        let resp = self.client.send(req).await.map_err(map_transport_error)?;
        let status = resp.status.as_u16();
        let hdr = |name| resp.headers.get(name).and_then(|v| v.to_str().ok());
        let request_id = hdr(AMZN_REQUEST_ID).map(str::to_owned);
        let err_type = hdr(AMZN_ERROR_TYPE).map(str::to_owned);
        let truncated = hdr(RDB_RESULT_TRUNCATED).is_some_and(|v| v.eq_ignore_ascii_case("true"));

        if !(200..300).contains(&status) {
            return Err(map_data_api_error(
                status,
                err_type.as_deref(),
                request_id,
                &resp.body,
            ));
        }
        let parsed = serde_json::from_slice(&resp.body).map_err(|e| DataSourceError::Backend {
            message: format!("invalid {op} JSON response: {e}"),
            request_id: request_id.clone(),
        })?;
        Ok((parsed, request_id, truncated))
    }

    pub(super) async fn execute_statement(
        &self,
        req: &ExecuteStatementRequest,
        cap: Option<RdbResultCap>,
    ) -> Result<ExecuteOutput, DataSourceError> {
        let (response, request_id, truncated) = self
            .post_json("/Execute", "ExecuteStatement", req, cap)
            .await?;
        Ok(ExecuteOutput {
            response,
            truncated,
            request_id,
        })
    }

    pub(super) async fn begin_transaction(
        &self,
        req: &BeginTransactionRequest,
    ) -> Result<BeginTransactionResponse, DataSourceError> {
        Ok(self
            .post_json("/BeginTransaction", "BeginTransaction", req, None)
            .await?
            .0)
    }

    pub(super) async fn rollback_transaction(
        &self,
        req: &RollbackTransactionRequest,
    ) -> Result<RollbackTransactionResponse, DataSourceError> {
        Ok(self
            .post_json("/RollbackTransaction", "RollbackTransaction", req, None)
            .await?
            .0)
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
    } else if status == 404 || kind == Some(DataApiErrorKind::NotFoundException) {
        DataSourceError::NotFound(message)
    } else {
        DataSourceError::Backend {
            message,
            request_id,
        }
    }
}
