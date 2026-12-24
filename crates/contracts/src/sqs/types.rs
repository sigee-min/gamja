//! Shared AWS SQS request/response DTOs across `crates/sqs`, `transport`, and `apps/gw-sqs`.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Typed AWS SQS message attribute or system attribute value.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SqsMessageAttributeValue {
    pub data_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub string_value: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binary_value: Option<Vec<u8>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub string_list_values: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub binary_list_values: Vec<Vec<u8>>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateQueueReq {
    pub namespace: String,
    pub queue_name: String,
    #[serde(default)]
    pub attributes: BTreeMap<String, String>,
    #[serde(default)]
    pub tags: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateQueueResp {
    pub queue_url: String,
    pub queue_arn: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeleteQueueReq {
    pub queue_url: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GetQueueUrlReq {
    pub namespace: String,
    pub queue_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub queue_owner_aws_account_id: Option<String>,
}

impl GetQueueUrlReq {
    /// The namespace used for authorization, shard placement and catalog lookup.
    pub fn effective_namespace(&self) -> super::SqsResult<&str> {
        let owner = self
            .queue_owner_aws_account_id
            .as_deref()
            .unwrap_or_default();
        for ns in [self.namespace.as_str(), owner] {
            if !ns.is_empty() && ns != super::SYSTEM_QUEUE_NAMESPACE {
                crate::authz::validate_namespace(ns)
                    .map_err(|_| super::SqsError::invalid_param("Invalid queue namespace"))?;
            }
        }
        Ok(match owner {
            "" if self.namespace.is_empty() => "root",
            "" => &self.namespace,
            account => crate::authz::arn::normalize_account_to_namespace(account),
        })
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GetQueueUrlResp {
    pub queue_url: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GetQueueAttributesReq {
    pub queue_url: String,
    #[serde(default)]
    pub attribute_names: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GetQueueAttributesResp {
    pub generation: u64,
    pub revision: u64,
    pub attributes: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetQueueAttributesReq {
    pub queue_url: String,
    pub attributes: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListQueuesReq {
    pub namespace: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub queue_name_prefix: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_results: Option<u32>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListQueuesResp {
    pub queue_urls: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_token: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PurgeQueueReq {
    pub queue_url: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SendMessageReq {
    pub queue_url: String,
    pub message_body: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delay_seconds: Option<u32>,
    #[serde(default)]
    pub message_attributes: BTreeMap<String, SqsMessageAttributeValue>,
    #[serde(default)]
    pub message_system_attributes: BTreeMap<String, SqsMessageAttributeValue>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message_deduplication_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message_group_id: Option<String>,
}

/// Internal send with a caller-supplied durable idempotency key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SendMessageByIdReq {
    pub message: SendMessageReq,
    pub dedup_id: String,
}

/// Internal transfer of a claimed source message to its destination queue owner.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SendRedrivenMessageReq {
    pub message: SendMessageReq,
    pub source_queue_url: String,
    pub source_message_id: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SendMessageResp {
    pub message_id: String,
    pub md5_of_message_body: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub md5_of_message_attributes: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub md5_of_message_system_attributes: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sequence_number: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SendMessageBatchEntry {
    pub id: String,
    pub message_body: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delay_seconds: Option<u32>,
    #[serde(default)]
    pub message_attributes: BTreeMap<String, SqsMessageAttributeValue>,
    #[serde(default)]
    pub message_system_attributes: BTreeMap<String, SqsMessageAttributeValue>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message_deduplication_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message_group_id: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SendMessageBatchReq {
    pub queue_url: String,
    pub entries: Vec<SendMessageBatchEntry>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SendMessageBatchResultEntry {
    pub id: String,
    pub message_id: String,
    pub md5_of_message_body: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub md5_of_message_attributes: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub md5_of_message_system_attributes: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sequence_number: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchResultErrorEntry {
    pub id: String,
    pub sender_fault: bool,
    pub code: String,
    pub message: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SendMessageBatchResp {
    pub successful: Vec<SendMessageBatchResultEntry>,
    pub failed: Vec<BatchResultErrorEntry>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReceiveMessageReq {
    pub queue_url: String,
    #[serde(default)]
    pub attribute_names: Vec<String>,
    #[serde(default)]
    pub message_system_attribute_names: Vec<String>,
    #[serde(default)]
    pub message_attribute_names: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_number_of_messages: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub visibility_timeout: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wait_time_seconds: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receive_request_attempt_id: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SqsMessage {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution: Option<ExecutionAdmission>,
    pub message_id: String,
    pub receipt_handle: String,
    pub md5_of_body: String,
    pub body: String,
    #[serde(default)]
    pub attributes: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub md5_of_message_attributes: Option<String>,
    #[serde(default)]
    pub message_attributes: BTreeMap<String, SqsMessageAttributeValue>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReceiveMessageResp {
    pub messages: Vec<SqsMessage>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeleteMessageReq {
    pub queue_url: String,
    pub receipt_handle: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeleteMessageBatchEntry {
    pub id: String,
    pub receipt_handle: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeleteMessageBatchReq {
    pub queue_url: String,
    pub entries: Vec<DeleteMessageBatchEntry>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeleteMessageBatchResultEntry {
    pub id: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeleteMessageBatchResp {
    pub successful: Vec<DeleteMessageBatchResultEntry>,
    pub failed: Vec<BatchResultErrorEntry>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionCondition {
    pub message_id: String,
    pub expires_at_ms: u64,
    pub max_attempts: u32,
}

/// Durable ordinal and receipt fence for the current message lifecycle.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionAdmission {
    pub ordinal: u32,
    pub first_ms: u64,
    pub last_ms: u64,
    pub receipt_gen: u64,
}

impl ExecutionCondition {
    pub fn admit(
        &self,
        previous: Option<ExecutionAdmission>,
        receipt_gen: u64,
        now: u64,
    ) -> Option<ExecutionAdmission> {
        if now >= self.expires_at_ms || previous.is_some_and(|p| p.receipt_gen >= receipt_gen) {
            return None;
        }
        let ordinal = previous.map_or(0, |p| p.ordinal).checked_add(1)?;
        (ordinal <= self.max_attempts).then_some(ExecutionAdmission {
            ordinal,
            first_ms: previous.map_or(now, |p| p.first_ms),
            last_ms: previous.map_or(now, |p| now.max(p.last_ms)),
            receipt_gen,
        })
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangeMessageVisibilityReq {
    /// Internal RPC only. Public SQS parsers always leave this absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution: Option<ExecutionCondition>,
    pub queue_url: String,
    pub receipt_handle: String,
    pub visibility_timeout: u32,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangeMessageVisibilityBatchEntry {
    pub id: String,
    pub receipt_handle: String,
    pub visibility_timeout: u32,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangeMessageVisibilityBatchReq {
    pub queue_url: String,
    pub entries: Vec<ChangeMessageVisibilityBatchEntry>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangeMessageVisibilityBatchResultEntry {
    pub id: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangeMessageVisibilityBatchResp {
    pub successful: Vec<ChangeMessageVisibilityBatchResultEntry>,
    pub failed: Vec<BatchResultErrorEntry>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddPermissionReq {
    pub queue_url: String,
    pub label: String,
    pub aws_account_ids: Vec<String>,
    pub actions: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemovePermissionReq {
    pub queue_url: String,
    pub label: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TagQueueReq {
    pub queue_url: String,
    pub tags: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UntagQueueReq {
    pub queue_url: String,
    pub tag_keys: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListQueueTagsReq {
    pub queue_url: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListQueueTagsResp {
    pub tags: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListDeadLetterSourceQueuesReq {
    pub queue_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_results: Option<u32>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListDeadLetterSourceQueuesResp {
    pub queue_urls: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_token: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartMessageMoveTaskReq {
    pub source_arn: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub destination_arn: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_number_of_messages_per_second: Option<u32>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartMessageMoveTaskResp {
    pub task_handle: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CancelMessageMoveTaskReq {
    pub task_handle: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CancelMessageMoveTaskResp {
    pub approximate_number_of_messages_moved: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListMessageMoveTasksReq {
    pub source_arn: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_results: Option<u32>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MessageMoveTaskInfo {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_handle: Option<String>,
    pub status: String,
    pub source_arn: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub destination_arn: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_number_of_messages_per_second: Option<u32>,
    pub approximate_number_of_messages_moved: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approximate_number_of_messages_to_move: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_reason: Option<String>,
    pub started_timestamp: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListMessageMoveTasksResp {
    pub results: Vec<MessageMoveTaskInfo>,
}

/// Internal non-destructive cursor-paginated queue inspection request.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeekMessagesReq {
    pub queue_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_number_of_messages: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
}

/// One non-destructively inspected queue message together with its opaque position cursor.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeekedSqsMessage {
    pub cursor: String,
    pub message: SqsMessage,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeekMessagesResp {
    pub messages: Vec<PeekedSqsMessage>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
}

/// Original source execution metadata copied only by the automatic DLQ transfer.
const DLQ_SOURCE_FIRST_ADMISSION_TIMESTAMP: &str = "GamjaDlqSourceFirstAdmissionTimestamp";
const DLQ_SOURCE_LAST_ADMISSION_TIMESTAMP: &str = "GamjaDlqSourceLastAdmissionTimestamp";
const DLQ_SOURCE_ADMISSION_COUNT: &str = "GamjaDlqSourceAdmissionCount";
const DLQ_SOURCE_SENT_TIMESTAMP: &str = "GamjaDlqSourceSentTimestamp";

/// Original attempt metadata on an automatic, internal queue-to-DLQ transfer.
/// The destination's ordinary receive counters/timestamps describe a new lifecycle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DlqSourceExecutionMetadata {
    pub sent_ms: u64,
    pub attempts: u32,
    pub first_ms: Option<u64>,
    pub last_ms: Option<u64>,
}

impl DlqSourceExecutionMetadata {
    pub fn attribute_names() -> Vec<String> {
        [
            DLQ_SOURCE_SENT_TIMESTAMP,
            DLQ_SOURCE_ADMISSION_COUNT,
            DLQ_SOURCE_FIRST_ADMISSION_TIMESTAMP,
            DLQ_SOURCE_LAST_ADMISSION_TIMESTAMP,
        ]
        .into_iter()
        .map(str::to_owned)
        .collect()
    }

    pub fn from_attributes(attrs: &BTreeMap<String, String>) -> Option<Self> {
        let timestamp = |name| attrs.get(name).and_then(|v| v.parse::<u64>().ok());
        Some(Self {
            sent_ms: timestamp(DLQ_SOURCE_SENT_TIMESTAMP)?,
            attempts: attrs.get(DLQ_SOURCE_ADMISSION_COUNT)?.parse().ok()?,
            first_ms: timestamp(DLQ_SOURCE_FIRST_ADMISSION_TIMESTAMP),
            last_ms: timestamp(DLQ_SOURCE_LAST_ADMISSION_TIMESTAMP),
        })
    }

    pub fn insert_system_attributes(self, attrs: &mut BTreeMap<String, SqsMessageAttributeValue>) {
        for (name, value) in [
            (DLQ_SOURCE_SENT_TIMESTAMP, Some(self.sent_ms)),
            (DLQ_SOURCE_ADMISSION_COUNT, Some(u64::from(self.attempts))),
            (DLQ_SOURCE_FIRST_ADMISSION_TIMESTAMP, self.first_ms),
            (DLQ_SOURCE_LAST_ADMISSION_TIMESTAMP, self.last_ms),
        ] {
            if let Some(value) = value {
                attrs.insert(
                    name.into(),
                    SqsMessageAttributeValue {
                        data_type: "String".into(),
                        string_value: Some(value.to_string()),
                        ..Default::default()
                    },
                );
            }
        }
    }
}

/// Internal exclusive claim of a previously peeked message by exact cursor and message ID.
/// Routed strictly to the source queue's owner; callers deliver to the destination queue's
/// owner via `SendMessage` before deleting (or releasing via `ChangeMessageVisibility(0)`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClaimMessageByCursorReq {
    pub queue_url: String,
    pub cursor: String,
    pub message_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub visibility_timeout: Option<u32>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClaimMessageByCursorResp {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<SqsMessage>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueueAuthzInfo {
    pub queue_arn: String,
    pub namespace: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_json: Option<String>,
}
