//! Exhaustive SQS operation inventory, hexagonal [`SqsPort`] trait, and single typed
//! request-to-port dispatcher bridging stateless gateways and `crates/sqs` over `:7000` `/v1/sqs/*`.

use super::{
    ExecutionAdmission, SqsRpcRequest, SqsRpcResponse,
    error::{SqsError, SqsResult},
    types::*,
};
use crate::iam_actions::sqs as iam;
use std::{future::Future, pin::Pin};

/// Boxed async future returned by [`SqsPort`] methods.
pub type SqsFuture<'a, T> = Pin<Box<dyn Future<Output = SqsResult<T>> + Send + 'a>>;

/// Single source of truth for all tuple-variant SQS operations (27 variants; `GetQueueAuthzInfo`
/// is the 28th struct-variant internal operation handled alongside this table).
///
/// Columns:
/// `(Variant, method, Req, Resp|(), rpc_path, owns_path, public|internal, IAM_ACTION, is_write, is_control_plane, url_kind, client_mode)`
#[doc(hidden)]
#[macro_export]
macro_rules! for_each_sqs_op {
    ($cb:ident) => {
        $cb! {
            (CreateQueue, create_queue, CreateQueueReq, CreateQueueResp, "/v1/sqs/create_queue", true, public, CREATE_QUEUE, true, true, none, std),
            (DeleteQueue, delete_queue, DeleteQueueReq, (), "/v1/sqs/delete_queue", true, public, DELETE_QUEUE, true, true, url, std),
            (GetQueueUrl, get_queue_url, GetQueueUrlReq, GetQueueUrlResp, "/v1/sqs/get_queue_url", true, public, GET_QUEUE_URL, false, true, none, std),
            (GetQueueAttributes, get_queue_attributes, GetQueueAttributesReq, GetQueueAttributesResp, "/v1/sqs/get_queue_attributes", true, public, GET_QUEUE_ATTRIBUTES, false, true, url, std),
            (SetQueueAttributes, set_queue_attributes, SetQueueAttributesReq, (), "/v1/sqs/set_queue_attributes", true, public, SET_QUEUE_ATTRIBUTES, true, true, url, std),
            (ListQueues, list_queues, ListQueuesReq, ListQueuesResp, "/v1/sqs/list_queues", true, public, LIST_QUEUES, false, true, none, custom),
            (PurgeQueue, purge_queue, PurgeQueueReq, (), "/v1/sqs/purge_queue", true, public, PURGE_QUEUE, true, true, url, std),
            (SendMessage, send_message, SendMessageReq, SendMessageResp, "/v1/sqs/send_message", true, public, SEND_MESSAGE, true, false, url, std),
            (SendMessageBatch, send_message_batch, SendMessageBatchReq, SendMessageBatchResp, "/v1/sqs/send_message_batch", true, public, SEND_MESSAGE, true, false, url, std),
            (ReceiveMessage, receive_message, ReceiveMessageReq, ReceiveMessageResp, "/v1/sqs/receive_message", true, public, RECEIVE_MESSAGE, false, false, url, std),
            (DeleteMessage, delete_message, DeleteMessageReq, (), "/v1/sqs/delete_message", true, public, DELETE_MESSAGE, true, false, url, std),
            (DeleteMessageBatch, delete_message_batch, DeleteMessageBatchReq, DeleteMessageBatchResp, "/v1/sqs/delete_message_batch", true, public, DELETE_MESSAGE, true, false, url, std),
            (ChangeMessageVisibility, change_message_visibility, ChangeMessageVisibilityReq, (), "/v1/sqs/change_visibility", true, public, CHANGE_MESSAGE_VISIBILITY, true, false, url, std),
            (ChangeMessageVisibilityBatch, change_message_visibility_batch, ChangeMessageVisibilityBatchReq, ChangeMessageVisibilityBatchResp, "/v1/sqs/change_visibility_batch", true, public, CHANGE_MESSAGE_VISIBILITY, true, false, url, std),
            (AddPermission, add_permission, AddPermissionReq, (), "/v1/sqs/add_permission", true, public, ADD_PERMISSION, true, true, url, std),
            (RemovePermission, remove_permission, RemovePermissionReq, (), "/v1/sqs/remove_permission", true, public, REMOVE_PERMISSION, true, true, url, std),
            (TagQueue, tag_queue, TagQueueReq, (), "/v1/sqs/tag_queue", true, public, TAG_QUEUE, true, true, url, std),
            (UntagQueue, untag_queue, UntagQueueReq, (), "/v1/sqs/untag_queue", true, public, UNTAG_QUEUE, true, true, url, std),
            (ListQueueTags, list_queue_tags, ListQueueTagsReq, ListQueueTagsResp, "/v1/sqs/list_queue_tags", true, public, LIST_QUEUE_TAGS, false, true, url, std),
            (ListDeadLetterSourceQueues, list_dead_letter_source_queues, ListDeadLetterSourceQueuesReq, ListDeadLetterSourceQueuesResp, "/v1/sqs/list_dlq_sources", true, public, LIST_DEAD_LETTER_SOURCE_QUEUES, false, true, url, std),
            (StartMessageMoveTask, start_message_move_task, StartMessageMoveTaskReq, StartMessageMoveTaskResp, "/v1/sqs/start_move_task", true, public, START_MESSAGE_MOVE_TASK, true, true, none, std),
            (CancelMessageMoveTask, cancel_message_move_task, CancelMessageMoveTaskReq, CancelMessageMoveTaskResp, "/v1/sqs/cancel_move_task", true, public, CANCEL_MESSAGE_MOVE_TASK, true, true, none, std),
            (ListMessageMoveTasks, list_message_move_tasks, ListMessageMoveTasksReq, ListMessageMoveTasksResp, "/v1/sqs/list_move_tasks", true, public, LIST_MESSAGE_MOVE_TASKS, false, true, none, std),
            (PeekMessages, peek_messages, PeekMessagesReq, PeekMessagesResp, "/v1/sqs/peek_messages", true, internal, ALL, true, false, url, std),
            (ClaimMessageByCursor, claim_message_by_cursor, ClaimMessageByCursorReq, ClaimMessageByCursorResp, "/v1/sqs/claim_message_by_cursor", true, internal, ALL, true, false, url, std),
            (SendRedrivenMessage, send_redriven_message, SendRedrivenMessageReq, (), "/v1/sqs/send_redriven_message", true, internal, ALL, true, false, msg_url, std),
            (SendMessageById, send_message_by_id, SendMessageByIdReq, (), "/v1/sqs/send_message", false, internal, ALL, true, false, msg_url, std),
        }
    };
}

macro_rules! is_public_flag {
    (public) => {
        true
    };
    (internal) => {
        false
    };
}

macro_rules! sqs_port_method {
    (public, $method:ident, $req:ty, $resp:ty) => {
        fn $method<'a>(&'a self, req: &'a $req) -> SqsFuture<'a, $resp>;
    };
    (internal, $method:ident, $req:ty, $resp:ty) => {
        fn $method<'a>(&'a self, _req: &'a $req) -> SqsFuture<'a, $resp> {
            Box::pin(async {
                Err(SqsError::internal(concat!(
                    stringify!($method),
                    " is not implemented by this SqsPort"
                )))
            })
        }
    };
}

macro_rules! dispatch_call {
    ($port:expr, $variant:ident, $method:ident, $r:ident, ()) => {{
        $port.$method(&$r).await?;
        SqsRpcResponse::Ack
    }};
    ($port:expr, $variant:ident, $method:ident, $r:ident, $resp:ty) => {
        SqsRpcResponse::$variant($port.$method(&$r).await?)
    };
}

macro_rules! define_sqs_ops_and_port {
    ($(($variant:ident, $method:ident, $req:ty, $resp:tt, $path:literal, $owns_path:literal, $vis:ident, $iam:ident, $is_write:literal, $is_cp:literal, $url_kind:ident, $client_mode:ident),)+) => {
        /// Exhaustive inventory of all 28 SQS RPC operations.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum SqsOperation {
            $($variant,)+
            GetQueueAuthzInfo,
        }

        impl SqsOperation {
            /// Every SQS operation in canonical inventory order.
            pub const ALL: &'static [Self] = &[$(Self::$variant,)+ Self::GetQueueAuthzInfo];

            /// AWS wire operation name (or variant name for internal operations).
            #[must_use]
            pub const fn wire_name(self) -> &'static str {
                match self {
                    $(Self::$variant => stringify!($variant),)+
                    Self::GetQueueAuthzInfo => "GetQueueAuthzInfo",
                }
            }

            /// Look up a public AWS SQS operation by wire name; returns `None` for unknown or
            /// internal-only operations.
            #[must_use]
            pub fn from_wire_name(name: &str) -> Option<Self> {
                match name {
                    $(stringify!($variant) if is_public_flag!($vis) => Some(Self::$variant),)+
                    _ => None,
                }
            }

            /// Internal `:7000` `/v1/sqs/*` RPC route path (`SendMessageById` shares
            /// `/v1/sqs/send_message` with `SendMessage`).
            #[must_use]
            pub const fn rpc_path(self) -> &'static str {
                match self {
                    $(Self::$variant => $path,)+
                    Self::GetQueueAuthzInfo => "/v1/sqs/authz_info",
                }
            }

            /// Whether this operation owns its distinct RPC route registration (false only for
            /// `SendMessageById`, which shares `SendMessage`'s route).
            #[must_use]
            pub const fn owns_rpc_path(self) -> bool {
                match self {
                    $(Self::$variant => $owns_path,)+
                    Self::GetQueueAuthzInfo => true,
                }
            }

            /// Whether this operation is exposed on the public AWS SQS HTTP gateway.
            #[must_use]
            pub const fn is_public(self) -> bool {
                match self {
                    $(Self::$variant => is_public_flag!($vis),)+
                    Self::GetQueueAuthzInfo => false,
                }
            }

            /// Canonical IAM action identifier (`sqs:*` for internal-only operations).
            #[must_use]
            pub const fn iam_action(self) -> &'static str {
                match self {
                    $(Self::$variant => iam::$iam,)+
                    Self::GetQueueAuthzInfo => iam::ALL,
                }
            }

            /// Whether the operation mutates state for SigV4 write classification and freshness.
            #[must_use]
            pub const fn is_write(self) -> bool {
                match self {
                    $(Self::$variant => $is_write,)+
                    Self::GetQueueAuthzInfo => true,
                }
            }

            /// Whether the operation belongs to the SQS control plane (vs. data plane).
            #[must_use]
            pub const fn is_control_plane(self) -> bool {
                match self {
                    $(Self::$variant => $is_cp,)+
                    Self::GetQueueAuthzInfo => false,
                }
            }
        }

        /// Asynchronous SQS service port implemented by `crates/sqs::SqsEngine` and
        /// `transport::SqsRpcClient`.
        pub trait SqsPort: Send + Sync {
            $(sqs_port_method!($vis, $method, $req, $resp);)+

            /// Only a freshly committed conditional visibility change can return an admission.
            fn claim_execution<'a>(
                &'a self,
                _req: &'a ChangeMessageVisibilityReq,
            ) -> SqsFuture<'a, ExecutionAdmission> {
                Box::pin(async { Err(SqsError::internal("Execution claims unsupported")) })
            }

            /// Resolve a queue's ARN, owning namespace, and IAM resource policy for gateway
            /// authorization.
            fn get_queue_authz_info<'a>(&'a self, queue_url: &'a str) -> SqsFuture<'a, QueueAuthzInfo>;
        }

        /// Single typed invocation path dispatching an [`SqsRpcRequest`] to any [`SqsPort`].
        pub async fn dispatch_sqs_port(
            port: &(impl SqsPort + ?Sized),
            req: SqsRpcRequest,
        ) -> SqsResult<SqsRpcResponse> {
            Ok(match req {
                SqsRpcRequest::ChangeMessageVisibility(r) if r.execution.is_some() => {
                    SqsRpcResponse::ExecutionAdmitted(port.claim_execution(&r).await?)
                }
                $(SqsRpcRequest::$variant(r) => dispatch_call!(port, $variant, $method, r, $resp),)+
                SqsRpcRequest::GetQueueAuthzInfo { queue_url } => {
                    SqsRpcResponse::GetQueueAuthzInfo(port.get_queue_authz_info(&queue_url).await?)
                }
            })
        }
    };
}

crate::for_each_sqs_op!(define_sqs_ops_and_port);
