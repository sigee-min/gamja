//! CloudEvents 1.0 live trace envelope for functions, ESMs, S3 notifications, and schedules.
//!
//! Single canonical envelope type used by every data-plane event producer. The `data` payload is
//! strictly typed and bounded to identifiers, lifecycle status, durations, coarse error types, and
//! SHA-256 payload digests — never raw payload bytes or secrets.

use crate::{
    Ulid,
    authz::{Arn, parse_arn},
};
use model::{
    Error, Result,
    crypto::sha256,
    pattern::glob_match,
    time::{format_rfc3339_utc, now_ms, parse_rfc3339_utc},
};
use serde::{Deserialize, Serialize};

use super::CLOUD_EVENT_SPEC_VERSION;

/// Canonical CloudEvents 1.0 `datacontenttype` for live trace events.
pub const TRACE_CLOUDEVENT_DATA_CONTENT_TYPE: &str = "application/json";

/// Maximum UTF-8 byte length for any string metadata field inside [`TraceEventData`].
pub const MAX_TRACE_FIELD_BYTES: usize = 256;

/// Maximum UTF-8 byte length for coarse [`TraceEventData::error_type`] tags.
pub const MAX_TRACE_ERROR_TYPE_BYTES: usize = 128;

/// Required byte length of lowercase hexadecimal SHA-256 payload digests.
pub const SHA256_HEX_LEN: usize = 64;

/// Canonical CloudEvents 1.0 `type` values emitted by functions, ESMs, S3 events, and schedules.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TraceEventType {
    #[serde(rename = "gamja.function.invocation.started")]
    FunctionInvocationStarted,
    #[serde(rename = "gamja.function.invocation.succeeded")]
    FunctionInvocationSucceeded,
    #[serde(rename = "gamja.function.invocation.failed")]
    FunctionInvocationFailed,
    #[serde(rename = "gamja.function.invocation.retrying")]
    FunctionInvocationRetrying,
    #[serde(rename = "gamja.function.invocation.dead_lettered")]
    FunctionInvocationDeadLettered,
    #[serde(rename = "gamja.esm.batch.polled")]
    EsmBatchPolled,
    #[serde(rename = "gamja.esm.batch.settled")]
    EsmBatchSettled,
    #[serde(rename = "gamja.esm.batch.failed")]
    EsmBatchFailed,
    #[serde(rename = "gamja.esm.checkpoint.advanced")]
    EsmCheckpointAdvanced,
    #[serde(rename = "gamja.s3.event.dispatched")]
    S3EventDispatched,
    #[serde(rename = "gamja.schedule.fired")]
    ScheduleFired,
}

impl TraceEventType {
    /// Complete registry of canonical live trace CloudEvent types.
    pub const ALL: &'static [Self] = &[
        Self::FunctionInvocationStarted,
        Self::FunctionInvocationSucceeded,
        Self::FunctionInvocationFailed,
        Self::FunctionInvocationRetrying,
        Self::FunctionInvocationDeadLettered,
        Self::EsmBatchPolled,
        Self::EsmBatchSettled,
        Self::EsmBatchFailed,
        Self::EsmCheckpointAdvanced,
        Self::S3EventDispatched,
        Self::ScheduleFired,
    ];

    /// Canonical wire string for the CloudEvents `type` attribute.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FunctionInvocationStarted => "gamja.function.invocation.started",
            Self::FunctionInvocationSucceeded => "gamja.function.invocation.succeeded",
            Self::FunctionInvocationFailed => "gamja.function.invocation.failed",
            Self::FunctionInvocationRetrying => "gamja.function.invocation.retrying",
            Self::FunctionInvocationDeadLettered => "gamja.function.invocation.dead_lettered",
            Self::EsmBatchPolled => "gamja.esm.batch.polled",
            Self::EsmBatchSettled => "gamja.esm.batch.settled",
            Self::EsmBatchFailed => "gamja.esm.batch.failed",
            Self::EsmCheckpointAdvanced => "gamja.esm.checkpoint.advanced",
            Self::S3EventDispatched => "gamja.s3.event.dispatched",
            Self::ScheduleFired => "gamja.schedule.fired",
        }
    }

    /// Default status string associated with this lifecycle transition.
    pub const fn default_status(self) -> &'static str {
        match self {
            Self::FunctionInvocationStarted => "started",
            Self::FunctionInvocationSucceeded => "succeeded",
            Self::FunctionInvocationFailed => "failed",
            Self::FunctionInvocationRetrying => "retrying",
            Self::FunctionInvocationDeadLettered => "dead_lettered",
            Self::EsmBatchPolled => "polled",
            Self::EsmBatchSettled => "settled",
            Self::EsmBatchFailed => "failed",
            Self::EsmCheckpointAdvanced => "advanced",
            Self::S3EventDispatched => "dispatched",
            Self::ScheduleFired => "fired",
        }
    }
}

/// Strictly typed, non-sensitive metadata payload for [`TraceCloudEvent`].
///
/// `#[serde(deny_unknown_fields)]` guarantees that raw payload bodies, environment variables,
/// headers, or secret tokens cannot be smuggled into event `data`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TraceEventData {
    /// Owning account identifier used for server-side account isolation.
    pub account: String,
    /// Owning namespace identifier used for server-side namespace isolation.
    pub namespace: String,
    /// Target function name checked against `lambda:GetFunction`.
    pub function_name: String,
    /// Optional region for ARN construction.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    /// Optional canonical function ARN.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub function_arn: Option<String>,
    /// Optional invocation or request identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invocation_id: Option<String>,
    /// Start time of this invocation attempt, paired with invocation_id for history lookup.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_ms: Option<u64>,
    /// Optional event source mapping UUID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub esm_uuid: Option<String>,
    /// Optional schedule identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schedule_id: Option<String>,
    /// Optional S3 bucket name (identifier only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bucket: Option<String>,
    /// Optional S3 notification event name (e.g. `s3:ObjectCreated:Put`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub s3_event_name: Option<String>,
    /// Short lifecycle status string.
    pub status: String,
    /// Optional execution or batch duration in milliseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
    /// Optional 1-based attempt number.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attempt: Option<u32>,
    /// Optional batch item count (ESM).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub batch_size: Option<u32>,
    /// Optional settled item count (ESM).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settled_count: Option<u32>,
    /// Optional failed item count (ESM).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failed_count: Option<u32>,
    /// Optional coarse error classification (never raw error messages or stack traces).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_type: Option<String>,
    /// Optional lowercase 64-character SHA-256 hex digest of the payload.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload_digest: Option<String>,
}

impl TraceEventData {
    /// Construct minimal required metadata for a function-scoped event.
    pub fn for_function(
        account: impl Into<String>,
        namespace: impl Into<String>,
        function_name: impl Into<String>,
        status: impl Into<String>,
    ) -> Self {
        Self {
            account: account.into(),
            namespace: namespace.into(),
            function_name: function_name.into(),
            region: None,
            function_arn: None,
            invocation_id: None,
            started_ms: None,
            esm_uuid: None,
            schedule_id: None,
            bucket: None,
            s3_event_name: None,
            status: status.into(),
            duration_ms: None,
            attempt: None,
            batch_size: None,
            settled_count: None,
            failed_count: None,
            error_type: None,
            payload_digest: None,
        }
    }

    /// Resolve the canonical Gamja function ARN used for `lambda:GetFunction` IAM evaluation.
    pub fn canonical_function_arn(&self, default_region: &str) -> String {
        if let Some(raw_arn) = &self.function_arn
            && let Ok(parsed) = parse_arn(raw_arn)
            && parsed.canonical_service() == "function"
            && parsed.namespace == self.namespace
        {
            return parsed.to_gamja_arn();
        }
        let region = self
            .region
            .as_deref()
            .filter(|r| !r.is_empty())
            .unwrap_or(default_region);
        Arn::function(region, &self.namespace, &self.function_name, None).to_gamja_arn()
    }

    /// Validate bounds and reject non-digest payloads or malformed error types.
    pub fn validate(&self) -> Result<()> {
        validate_required_field("data.account", &self.account)?;
        validate_required_field("data.namespace", &self.namespace)?;
        validate_required_field("data.function_name", &self.function_name)?;
        validate_required_field("data.status", &self.status)?;
        validate_opt_field("data.region", self.region.as_deref())?;
        validate_opt_field("data.function_arn", self.function_arn.as_deref())?;
        validate_opt_field("data.invocation_id", self.invocation_id.as_deref())?;
        validate_opt_field("data.esm_uuid", self.esm_uuid.as_deref())?;
        validate_opt_field("data.schedule_id", self.schedule_id.as_deref())?;
        validate_opt_field("data.bucket", self.bucket.as_deref())?;
        validate_opt_field("data.s3_event_name", self.s3_event_name.as_deref())?;

        if let Some(error_type) = &self.error_type
            && (error_type.is_empty()
                || error_type.len() > MAX_TRACE_ERROR_TYPE_BYTES
                || error_type
                    .bytes()
                    .any(|b| b.is_ascii_control() || b.is_ascii_whitespace()))
        {
            return Err(Error::InvalidArgument(
                "data.error_type must be a short non-whitespace identifier".into(),
            ));
        }

        if let Some(digest) = &self.payload_digest
            && !is_valid_sha256_hex(digest)
        {
            return Err(Error::InvalidArgument(
                "data.payload_digest must be a 64-char lowercase hex SHA-256 digest".into(),
            ));
        }
        Ok(())
    }
}

/// Canonical CloudEvents 1.0 JSON envelope for function, ESM, S3-event, and schedule live traces.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TraceCloudEvent {
    pub specversion: String,
    pub id: String,
    pub source: String,
    #[serde(rename = "type")]
    pub event_type: TraceEventType,
    pub time: String,
    pub subject: String,
    pub datacontenttype: String,
    pub data: TraceEventData,
}

impl TraceCloudEvent {
    /// Build a CloudEvents 1.0 live trace envelope stamped with a fresh ULID and current UTC time.
    pub fn new(
        source: impl Into<String>,
        event_type: TraceEventType,
        subject: impl Into<String>,
        data: TraceEventData,
    ) -> Self {
        Self::new_at(
            generate_trace_event_id(),
            source,
            event_type,
            format_rfc3339_ms_utc(now_ms()),
            subject,
            data,
        )
    }

    /// Build a CloudEvents 1.0 live trace envelope with explicit `id` and RFC 3339 UTC `time`.
    pub fn new_at(
        id: impl Into<String>,
        source: impl Into<String>,
        event_type: TraceEventType,
        time: impl Into<String>,
        subject: impl Into<String>,
        data: TraceEventData,
    ) -> Self {
        Self {
            specversion: CLOUD_EVENT_SPEC_VERSION.to_owned(),
            id: id.into(),
            source: source.into(),
            event_type,
            time: time.into(),
            subject: subject.into(),
            datacontenttype: TRACE_CLOUDEVENT_DATA_CONTENT_TYPE.to_owned(),
            data,
        }
    }

    /// Build a canonical `gamja.schedule.fired` CloudEvent envelope.
    pub fn schedule_fired(
        account: impl Into<String>,
        namespace: impl Into<String>,
        region: impl Into<String>,
        function_name: impl Into<String>,
        schedule_id: impl Into<String>,
        invocation_id: Option<String>,
    ) -> Self {
        let account = account.into();
        let namespace = namespace.into();
        let region = region.into();
        let function_name = function_name.into();
        let schedule_id = schedule_id.into();
        let subject = format!("{namespace}/function/{function_name}");
        let fn_arn = Arn::function(&region, &namespace, &function_name, None).to_gamja_arn();
        let mut data = TraceEventData::for_function(
            account,
            namespace,
            function_name,
            TraceEventType::ScheduleFired.default_status(),
        );
        data.region = Some(region);
        data.function_arn = Some(fn_arn);
        data.schedule_id = Some(schedule_id);
        data.invocation_id = invocation_id;
        Self::new(
            "/gamja/schedule",
            TraceEventType::ScheduleFired,
            subject,
            data,
        )
    }

    /// Validate CloudEvents 1.0 framing and strict metadata-only `data` bounds.
    pub fn validate(&self) -> Result<()> {
        if self.specversion != CLOUD_EVENT_SPEC_VERSION {
            return Err(Error::InvalidArgument(
                "CloudEvent specversion must be \"1.0\"".into(),
            ));
        }
        if self.datacontenttype != TRACE_CLOUDEVENT_DATA_CONTENT_TYPE {
            return Err(Error::InvalidArgument(
                "CloudEvent datacontenttype must be \"application/json\"".into(),
            ));
        }
        validate_required_field("id", &self.id)?;
        validate_required_field("source", &self.source)?;
        validate_required_field("subject", &self.subject)?;
        if parse_rfc3339_utc(&self.time).is_err() {
            return Err(Error::InvalidArgument(
                "CloudEvent time must be valid RFC 3339 UTC".into(),
            ));
        }
        self.data.validate()
    }

    /// Server-side scope and query filter predicate (account + namespace are always mandatory).
    pub fn matches_filter(
        &self,
        account: &str,
        namespace: &str,
        types_glob: Option<&str>,
        function_name: Option<&str>,
    ) -> bool {
        if self.data.account != account || self.data.namespace != namespace {
            return false;
        }
        if let Some(target_fn) = function_name
            && !target_fn.is_empty()
            && self.data.function_name != target_fn
        {
            return false;
        }
        if let Some(raw_patterns) = types_glob
            && !raw_patterns.trim().is_empty()
        {
            let event_type = self.event_type.as_str();
            let matched = raw_patterns
                .split(',')
                .map(str::trim)
                .filter(|p| !p.is_empty())
                .any(|pattern| glob_match(pattern, event_type));
            if !matched {
                return false;
            }
        }
        true
    }
}

/// Non-blocking, best-effort sink for live trace [`TraceCloudEvent`]s.
///
/// Implementations must never block the caller on network or ring overflow; durable execution
/// records remain in `_gamja.function.invocations`.
pub trait TraceEventPublisher: Send + Sync {
    fn publish(&self, event: TraceCloudEvent);
}

/// Default no-op publisher used in unit tests and standalone configurations without a ring sink.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoopTraceEventPublisher;

impl TraceEventPublisher for NoopTraceEventPublisher {
    fn publish(&self, _event: TraceCloudEvent) {}
}

/// Generate a monotonic, globally unique event id (`ULID`).
pub fn generate_trace_event_id() -> String {
    static FALLBACK_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    Ulid::try_new()
        .unwrap_or_else(|_| {
            Ulid::from_parts(
                now_ms(),
                0,
                FALLBACK_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            )
        })
        .to_string()
}

/// Compute a 64-character lowercase hexadecimal SHA-256 payload digest.
pub fn payload_digest_sha256(payload: &[u8]) -> String {
    model::hex::encode(&sha256(payload))
}

fn format_rfc3339_ms_utc(unix_ms: u64) -> String {
    let secs = unix_ms / 1_000;
    let millis = unix_ms % 1_000;
    let base = format_rfc3339_utc(secs);
    let stem = base.strip_suffix('Z').unwrap_or(&base);
    format!("{stem}.{millis:03}Z")
}

fn is_valid_sha256_hex(raw: &str) -> bool {
    raw.len() == SHA256_HEX_LEN && raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn validate_required_field(field: &str, value: &str) -> Result<()> {
    if value.is_empty() || value.len() > MAX_TRACE_FIELD_BYTES {
        return Err(Error::InvalidArgument(
            format!("{field} must be 1..={MAX_TRACE_FIELD_BYTES} bytes").into(),
        ));
    }
    if value.bytes().any(|b| b.is_ascii_control()) {
        return Err(Error::InvalidArgument(
            format!("{field} must not contain control characters").into(),
        ));
    }
    Ok(())
}

fn validate_opt_field(field: &str, value: Option<&str>) -> Result<()> {
    if let Some(v) = value {
        validate_required_field(field, v)?;
    }
    Ok(())
}

