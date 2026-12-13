//! Hexagonal `SqsPort` trait bridging stateless gateways (`gamja-gw-sqs`, `gamja-gw-s3`)
//! and the storage-side `crates/sqs` engine over `:7000` `/v1/sqs/*`.

use super::{
    SendMessageByIdReq, SendRedrivenMessageReq,
    error::{SqsError, SqsResult},
    types::{
        AddPermissionReq, CancelMessageMoveTaskReq, CancelMessageMoveTaskResp,
        ChangeMessageVisibilityBatchReq, ChangeMessageVisibilityBatchResp,
        ChangeMessageVisibilityReq, ClaimMessageByCursorReq, ClaimMessageByCursorResp,
        CreateQueueReq, CreateQueueResp, DeleteMessageBatchReq, DeleteMessageBatchResp,
        DeleteMessageReq, DeleteQueueReq, GetQueueAttributesReq, GetQueueAttributesResp,
        GetQueueUrlReq, GetQueueUrlResp, ListDeadLetterSourceQueuesReq,
        ListDeadLetterSourceQueuesResp, ListMessageMoveTasksReq, ListMessageMoveTasksResp,
        ListQueueTagsReq, ListQueueTagsResp, ListQueuesReq, ListQueuesResp, PeekMessagesReq,
        PeekMessagesResp, PurgeQueueReq, QueueAuthzInfo, ReceiveMessageReq, ReceiveMessageResp,
        RemovePermissionReq, SendMessageBatchReq, SendMessageBatchResp, SendMessageReq,
        SendMessageResp, SetQueueAttributesReq, StartMessageMoveTaskReq, StartMessageMoveTaskResp,
        TagQueueReq, UntagQueueReq,
    },
};
use std::{future::Future, pin::Pin};

/// Boxed async future returned by [`SqsPort`] methods.
pub type SqsFuture<'a, T> = Pin<Box<dyn Future<Output = SqsResult<T>> + Send + 'a>>;

/// Asynchronous SQS service port implemented by `crates/sqs::SqsEngine` and `transport::SqsRpcClient`.
pub trait SqsPort: Send + Sync {
    fn create_queue<'a>(&'a self, req: &'a CreateQueueReq) -> SqsFuture<'a, CreateQueueResp>;
    fn delete_queue<'a>(&'a self, req: &'a DeleteQueueReq) -> SqsFuture<'a, ()>;
    fn get_queue_url<'a>(&'a self, req: &'a GetQueueUrlReq) -> SqsFuture<'a, GetQueueUrlResp>;
    fn get_queue_attributes<'a>(
        &'a self,
        req: &'a GetQueueAttributesReq,
    ) -> SqsFuture<'a, GetQueueAttributesResp>;
    fn set_queue_attributes<'a>(&'a self, req: &'a SetQueueAttributesReq) -> SqsFuture<'a, ()>;
    fn list_queues<'a>(&'a self, req: &'a ListQueuesReq) -> SqsFuture<'a, ListQueuesResp>;
    fn purge_queue<'a>(&'a self, req: &'a PurgeQueueReq) -> SqsFuture<'a, ()>;

    fn send_message<'a>(&'a self, req: &'a SendMessageReq) -> SqsFuture<'a, SendMessageResp>;
    fn send_message_batch<'a>(
        &'a self,
        req: &'a SendMessageBatchReq,
    ) -> SqsFuture<'a, SendMessageBatchResp>;
    fn receive_message<'a>(
        &'a self,
        req: &'a ReceiveMessageReq,
    ) -> SqsFuture<'a, ReceiveMessageResp>;
    fn delete_message<'a>(&'a self, req: &'a DeleteMessageReq) -> SqsFuture<'a, ()>;
    fn delete_message_batch<'a>(
        &'a self,
        req: &'a DeleteMessageBatchReq,
    ) -> SqsFuture<'a, DeleteMessageBatchResp>;
    /// Only a freshly committed conditional visibility change can return an admission.
    fn claim_execution<'a>(
        &'a self,
        _req: &'a ChangeMessageVisibilityReq,
    ) -> SqsFuture<'a, super::ExecutionAdmission> {
        Box::pin(async { Err(SqsError::internal("Execution claims unsupported")) })
    }

    fn change_message_visibility<'a>(
        &'a self,
        req: &'a ChangeMessageVisibilityReq,
    ) -> SqsFuture<'a, ()>;
    fn change_message_visibility_batch<'a>(
        &'a self,
        req: &'a ChangeMessageVisibilityBatchReq,
    ) -> SqsFuture<'a, ChangeMessageVisibilityBatchResp>;

    fn add_permission<'a>(&'a self, req: &'a AddPermissionReq) -> SqsFuture<'a, ()>;
    fn remove_permission<'a>(&'a self, req: &'a RemovePermissionReq) -> SqsFuture<'a, ()>;
    fn tag_queue<'a>(&'a self, req: &'a TagQueueReq) -> SqsFuture<'a, ()>;
    fn untag_queue<'a>(&'a self, req: &'a UntagQueueReq) -> SqsFuture<'a, ()>;
    fn list_queue_tags<'a>(&'a self, req: &'a ListQueueTagsReq)
    -> SqsFuture<'a, ListQueueTagsResp>;

    fn list_dead_letter_source_queues<'a>(
        &'a self,
        req: &'a ListDeadLetterSourceQueuesReq,
    ) -> SqsFuture<'a, ListDeadLetterSourceQueuesResp>;
    fn start_message_move_task<'a>(
        &'a self,
        req: &'a StartMessageMoveTaskReq,
    ) -> SqsFuture<'a, StartMessageMoveTaskResp>;
    fn cancel_message_move_task<'a>(
        &'a self,
        req: &'a CancelMessageMoveTaskReq,
    ) -> SqsFuture<'a, CancelMessageMoveTaskResp>;
    fn list_message_move_tasks<'a>(
        &'a self,
        req: &'a ListMessageMoveTasksReq,
    ) -> SqsFuture<'a, ListMessageMoveTasksResp>;

    /// Resolve a queue's ARN, owning namespace, and IAM resource policy for gateway authorization.
    fn get_queue_authz_info<'a>(&'a self, queue_url: &'a str) -> SqsFuture<'a, QueueAuthzInfo>;

    /// Non-destructively scan durable messages in monotonic `(cell, seq)` cursor order without
    /// modifying visibility timeouts or receive counts. Restricted to internal system callers.
    fn peek_messages<'a>(&'a self, _req: &'a PeekMessagesReq) -> SqsFuture<'a, PeekMessagesResp> {
        Box::pin(async {
            Err(SqsError::internal(
                "peek_messages is not implemented by this SqsPort",
            ))
        })
    }

    /// Durably enqueue one message per deduplication ID within the marker lifetime.
    /// Restricted to internal system callers.
    fn send_message_by_id<'a>(&'a self, _req: &'a SendMessageByIdReq) -> SqsFuture<'a, ()> {
        Box::pin(async {
            Err(SqsError::internal(
                "send_message_by_id is not implemented by this SqsPort",
            ))
        })
    }

    /// Durably forward a claimed message, idempotent by source queue and message ID.
    /// Restricted to internal system callers.
    fn send_redriven_message<'a>(&'a self, _req: &'a SendRedrivenMessageReq) -> SqsFuture<'a, ()> {
        Box::pin(async {
            Err(SqsError::internal(
                "send_redriven_message is not implemented by this SqsPort",
            ))
        })
    }

    /// Exclusively claim a previously peeked message on its source owner without incrementing
    /// receive counters. Restricted to internal system callers.
    fn claim_message_by_cursor<'a>(
        &'a self,
        _req: &'a ClaimMessageByCursorReq,
    ) -> SqsFuture<'a, ClaimMessageByCursorResp> {
        Box::pin(async {
            Err(SqsError::internal(
                "claim_message_by_cursor is not implemented by this SqsPort",
            ))
        })
    }
}
