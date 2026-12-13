//! Public invocation history. Only the projection below crosses the HTTP boundary.
use crate::record::{InvocationRecord, InvocationSource, InvocationStatus};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ListInvocationsRequest {
    pub function: String,
    pub since_ms: Option<u64>,
    pub until_ms: Option<u64>,
    pub status: Option<InvocationStatus>,
    pub page: Option<String>,
    pub page_size: Option<usize>,
}

impl From<&str> for ListInvocationsRequest {
    fn from(function: &str) -> Self {
        Self {
            function: function.into(),
            ..Self::default()
        }
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct GetInvocationRequest {
    pub function: String,
    pub started_ms: u64,
    pub request_id: String,
}

#[derive(Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct InvocationSummary {
    pub request_id: String,
    pub function_name: String,
    pub started_ms: u64,
    pub status: InvocationStatus,
    pub attempts: u32,
    pub duration_ms: u64,
    pub source: InvocationSource,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_type: Option<String>,
    pub payload_digest: String,
}

impl From<InvocationRecord> for InvocationSummary {
    fn from(r: InvocationRecord) -> Self {
        Self {
            request_id: r.request_id,
            function_name: r.function_name,
            started_ms: r.started_ms,
            status: r.status,
            attempts: r.attempts,
            duration_ms: r.duration_ms,
            source: r.source,
            error_type: r.error_type,
            payload_digest: r.payload_digest,
        }
    }
}

#[derive(Debug, Deserialize, Serialize, Default)]
pub struct ListInvocationsResponse {
    pub invocations: Vec<InvocationSummary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_page: Option<String>,
}
