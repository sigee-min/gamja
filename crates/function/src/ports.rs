//! Ports implemented by the metadata store, code bundle store, function runtime, and internal
//! platform bridge.

mod async_invocation;

pub use async_invocation::{AsyncInvocationDelivery, AsyncInvocationQueue};

use crate::aws::{
    error::FunctionResult,
    types::{LogType, SupportedRuntime},
    validation::MIN_MEMORY_MB,
};
use async_trait::async_trait;
use auth::TemporaryCredentials;
use bytes::Bytes;
use http::{HeaderMap, Method, StatusCode};
use std::{
    collections::BTreeMap,
    ops::RangeInclusive,
    sync::Arc,
    time::{Duration, Instant},
};

/// One page of records in ascending key order. The next marker is the last item's key.
#[derive(Clone, Debug)]
pub struct Page<T> {
    pub items: Vec<T>,
    /// Whether more records follow the last item. Never `true` for an empty page.
    pub has_more: bool,
}

/// Durable intent to reclaim bundles and deleted function invocation rows.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct CleanupIntent {
    pub id: String,
    pub namespace: String,
    pub function_name: String,
    pub deleted_blob_keys: Vec<String>,
    pub versions: Vec<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deleted_instance_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deleted_invocation_partition: Option<String>,
}

/// Filter and pagination parameters for listing event source mappings.
#[derive(Clone, Copy, Debug)]
pub(crate) struct EsmListQuery<'a> {
    pub namespace: &'a str,
    pub event_source_arn: Option<&'a str>,
    pub function_arn: Option<&'a str>,
    pub function_name: Option<&'a str>,
    pub marker: Option<&'a str>,
    pub max_items: usize,
}

/// Parameters for acquiring or renewing an event source mapping poll lease.
#[derive(Clone, Copy, Debug)]
pub struct EsmLeaseRequest<'a> {
    pub namespace: &'a str,
    pub uuid: &'a str,
    pub owner: &'a str,
    pub now_ms: u64,
    pub ttl_ms: u64,
}

/// Digest and size of a stored bundle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct StoredBundleMeta {
    /// Standard base64 SHA-256 of the bundle, as reported in `CodeSha256`.
    pub sha256_base64: String,
    pub code_size: u64,
}

/// Fetches deployment ZIP packages from Gamja's S3 gateway on behalf of an authorized caller.
#[async_trait]
pub trait S3CodeFetcher: Send + Sync + 'static {
    /// Fetch an S3 object up to `max_bytes`, aborting early if the response exceeds `max_bytes`.
    async fn fetch_zip(
        &self,
        namespace: &str,
        bucket: &str,
        key: &str,
        max_bytes: usize,
    ) -> FunctionResult<Bytes>;
}

/// One synchronous invocation. Deliberately not `Debug`: it carries payload and environment
/// secrets.
#[derive(Clone)]
pub struct InvocationRequest {
    pub request_id: String,
    pub namespace: String,
    /// ARN as invoked, including the request qualifier.
    pub function_arn: String,
    pub function_name: String,
    /// `$LATEST` or the resolved version number.
    pub executed_version: String,
    pub role_arn: String,
    /// Validated handler; split it with [`crate::aws::validation::parse_handler`].
    pub handler: String,
    pub runtime: SupportedRuntime,
    pub memory_mb: u32,
    pub timeout_secs: u32,
    pub environment: BTreeMap<String, String>,
    /// ZIP bundle.
    pub code_bytes: Bytes,
    /// Base64 SHA-256 of `code_bytes`, usable as a compiled-code cache key.
    pub code_sha256: String,
    /// Valid JSON event.
    pub payload: Bytes,
    pub log_type: LogType,
    /// Instant at which execution must be terminated.
    pub deadline: Instant,
}

/// `X-Amz-Function-Error` value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FunctionErrorKind {
    Unhandled,
}

impl FunctionErrorKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unhandled => "Unhandled",
        }
    }
}

/// Completed invocation, whether the function returned or failed.
#[derive(Clone)]
pub struct InvocationOutcome {
    /// JSON result, or the JSON error object when `function_error` is set.
    pub payload: Bytes,
    pub function_error: Option<FunctionErrorKind>,
    /// Raw log text when [`LogType::Tail`] was requested; the service trims and encodes it.
    pub log_tail: Option<String>,
    pub executed_version: String,
}

/// Executes function bundles.
#[async_trait]
pub trait FunctionRuntime: Send + Sync + 'static {
    type Slot: Send;

    fn acquire_slot(&self) -> FunctionResult<Self::Slot>;

    async fn invoke_with_slot(
        &self,
        slot: Self::Slot,
        req: InvocationRequest,
    ) -> FunctionResult<InvocationOutcome>;
    /// Run one invocation. Faults caused by the function (throw, timeout, out of memory, bad
    /// bundle) are an `Ok` outcome with `function_error`; `Err` is for platform faults, with
    /// `TooManyRequests` when no isolate is available.
    async fn invoke(&self, req: InvocationRequest) -> FunctionResult<InvocationOutcome> {
        self.invoke_with_slot(self.acquire_slot()?, req).await
    }

    /// Evict cached execution-role STS credentials for `(namespace, function_name)`.
    async fn invalidate_credentials(&self, _namespace: &str, _function_name: &str) {}
}

/// Gamja gateways reachable from functions. A closed set: callers never supply a host or URL.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum InternalService {
    S3,
    Sqs,
    Table,
}

impl InternalService {
    /// SigV4 service name the target gateway verifies.
    pub(crate) const fn signing_name(self) -> &'static str {
        match self {
            Self::S3 => "s3",
            Self::Sqs => "sqs",
            Self::Table => "dynamodb",
        }
    }
}

/// Call to an internal gateway, signed by the bridge with the execution role's credentials.
#[derive(Clone)]
pub struct InternalCallRequest {
    pub service: InternalService,
    pub method: Method,
    /// Percent-encoded absolute path, starting with `/` and without a query.
    pub path: String,
    /// Percent-encoded query without the leading `?`; may be empty.
    pub query: String,
    /// Function-supplied headers. The bridge owns `Host`, `Authorization`, and SigV4 `X-Amz-*`
    /// headers and must overwrite any supplied here.
    pub headers: HeaderMap,
    pub body: Bytes,
    pub credentials: Arc<TemporaryCredentials>,
    pub timeout: Duration,
}

#[derive(Clone, Debug)]
pub struct InternalCallResponse {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Bytes,
}

/// Function access to Gamja's own gateways, separate from public `fetch()` egress.
#[async_trait]
pub trait InternalPlatformBridge: Send + Sync + 'static {
    /// Send one call. Any HTTP response is `Ok`; `Err` means no response was received.
    async fn call(&self, req: InternalCallRequest) -> FunctionResult<InternalCallResponse>;
}

/// Runtime and request bounds from `gw-function.toml`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuntimePolicyConfig {
    /// `[runtime] max_isolates`
    pub max_isolates: usize,
    /// `[runtime] max_memory_mb`
    pub max_memory_mb: u32,
    /// `[runtime] max_timeout_seconds`
    pub max_timeout_seconds: u64,
    /// `[runtime] code_cache_bytes`
    pub code_cache_bytes: u64,
    /// `[egress] enabled`
    pub egress_enabled: bool,
    /// `max_payload_bytes`: invoke request and response payload cap
    pub max_payload_bytes: usize,
    /// `max_body_bytes`: HTTP request body cap
    pub max_body_bytes: usize,
}

impl Default for RuntimePolicyConfig {
    fn default() -> Self {
        Self {
            max_isolates: 4,
            max_memory_mb: 256,
            max_timeout_seconds: 60,
            code_cache_bytes: 64 * 1024 * 1024,
            egress_enabled: false,
            max_payload_bytes: 6 * 1024 * 1024,
            max_body_bytes: 70 * 1024 * 1024,
        }
    }
}

impl RuntimePolicyConfig {
    /// Check the bounds published in the Helm values schema.
    pub fn validate(&self) -> model::Result<()> {
        fn check<T: PartialOrd + std::fmt::Display>(
            name: &'static str,
            value: T,
            bounds: RangeInclusive<T>,
        ) -> model::Result<()> {
            if bounds.contains(&value) {
                return Ok(());
            }
            let msg = format!(
                "{name} must be between {} and {}",
                bounds.start(),
                bounds.end()
            );
            Err(model::Error::InvalidArgument(msg.into()))
        }
        check("max_isolates", self.max_isolates, 1..=256)?;
        check("max_memory_mb", self.max_memory_mb, MIN_MEMORY_MB..=10_240)?;
        check("max_timeout_seconds", self.max_timeout_seconds, 1..=598)?;
        check("code_cache_bytes", self.code_cache_bytes, 1 << 20..=1 << 34)?;
        check(
            "max_payload_bytes",
            self.max_payload_bytes,
            1 << 10..=1 << 26,
        )?;
        check("max_body_bytes", self.max_body_bytes, 1 << 12..=1 << 27)
    }
}
