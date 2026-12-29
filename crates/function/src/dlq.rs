//! Default per-account Function dead-letter queue port and wire DTOs (`GamjaFunction_20260101`).
#![forbid(unsafe_code)]

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use crate::{
    FunctionResult,
    record::{AsyncInvocationEnvelope, DeadLetterFailure},
};

/// Default page size for `ListDeadLetters`.
pub(crate) const DEFAULT_DLQ_PAGE_SIZE: usize = 50;
/// Hard upper bound on dead letters returned by a single `ListDeadLetters` call.
pub(crate) const MAX_DLQ_PAGE_SIZE: usize = 100;

/// Request body for `GamjaFunction_20260101.ListDeadLetters`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListDeadLettersRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub function: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub page: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub page_size: Option<usize>,
}

/// Summary of one dead-lettered event returned by `ListDeadLetters`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeadLetterSummary {
    pub message_id: String,
    pub request_id: String,
    pub function_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qualifier: Option<String>,
    pub enqueued_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure: Option<DeadLetterFailure>,
}

/// Response body for `GamjaFunction_20260101.ListDeadLetters`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListDeadLettersResponse {
    pub dead_letters: Vec<DeadLetterSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_page: Option<String>,
}

/// Request body for `GamjaFunction_20260101.RedriveDeadLetters`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedriveDeadLettersRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub function: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_messages: Option<usize>,
    /// Resume a bounded synchronous scan using the prior response token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub page: Option<String>,
}

/// Response body for `GamjaFunction_20260101.RedriveDeadLetters`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedriveDeadLettersResponse {
    /// SQS move task handle when unfiltered `StartMessageMoveTask` was started.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_handle: Option<String>,
    /// Number of messages synchronously re-enqueued (filtered or capped redrive).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redriven_count: Option<u64>,
    /// Continue filtered/capped redrive after the last scanned entry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_page: Option<String>,
}

/// Durable per-account dead-letter queue operations backed by `_gamja.function.dlq.<account>`.
#[async_trait]
pub trait DeadLetterQueue: Send + Sync + 'static {
    /// Enqueue a failed event envelope (including its `failure` block) into `namespace`'s default DLQ,
    /// creating the queue lazily on first use.
    async fn enqueue_dead_letter(
        &self,
        namespace: &str,
        envelope: AsyncInvocationEnvelope,
    ) -> FunctionResult<()>;

    /// Non-destructively list dead-lettered events in `namespace`'s default DLQ.
    async fn list_dead_letters(
        &self,
        namespace: &str,
        function: Option<&str>,
        page: Option<&str>,
        page_size: usize,
    ) -> FunctionResult<ListDeadLettersResponse>;

    /// Redrive dead-lettered events from `namespace`'s default DLQ back to `_gamja.function.async`.
    async fn redrive_dead_letters(
        &self,
        namespace: &str,
        function: Option<&str>,
        max_messages: Option<usize>,
        page: Option<&str>,
    ) -> FunctionResult<RedriveDeadLettersResponse>;

    /// Drain up to `max_messages` safety-net dead-lettered events from the shared system DLQ
    /// (`_gamja.function.dlq`) into their respective per-account DLQs (`_gamja.function.dlq.<ns>`).
    async fn drain_safety_net_dlq(&self, _max_messages: usize) -> FunctionResult<u64> {
        Ok(0)
    }
}
