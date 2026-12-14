//! Binary `:7000` `/v1/sqs/*` keep-alive RPC client over `Connection` / `DirectPeerPool` / `AgentPool`.

use super::{ClientConfig, Connection};
use contracts::sqs::{
    AddPermissionReq, CancelMessageMoveTaskReq, CancelMessageMoveTaskResp,
    ChangeMessageVisibilityBatchReq, ChangeMessageVisibilityBatchResp, ChangeMessageVisibilityReq,
    ClaimMessageByCursorReq, ClaimMessageByCursorResp, CreateQueueReq, CreateQueueResp,
    DeleteMessageBatchReq, DeleteMessageBatchResp, DeleteMessageReq, DeleteQueueReq,
    GetQueueAttributesReq, GetQueueAttributesResp, GetQueueUrlReq, GetQueueUrlResp,
    ListDeadLetterSourceQueuesReq, ListDeadLetterSourceQueuesResp, ListMessageMoveTasksReq,
    ListMessageMoveTasksResp, ListQueueTagsReq, ListQueueTagsResp, ListQueuesReq, ListQueuesResp,
    MAX_SQS_WIRE_FRAME_BYTES, PeekMessagesReq, PeekMessagesResp, PurgeQueueReq, QueueAuthzInfo,
    ReceiveMessageReq, ReceiveMessageResp, RemovePermissionReq, SendMessageBatchReq,
    SendMessageBatchResp, SendMessageByIdReq, SendMessageReq, SendMessageResp,
    SendRedrivenMessageReq, SetQueueAttributesReq, SqsError, SqsFuture, SqsPort, SqsResult,
    SqsRpcRequest, SqsRpcResponse, StartMessageMoveTaskReq, StartMessageMoveTaskResp, TagQueueReq,
    UntagQueueReq, decode_rpc_response, encode_rpc_request, parse_queue_arn, parse_queue_url_parts,
};
use model::Result;
use pki::tls::ClientTlsConfig;

pub const PATH_SQS_CREATE_QUEUE: &str = "/v1/sqs/create_queue";
pub const PATH_SQS_DELETE_QUEUE: &str = "/v1/sqs/delete_queue";
pub const PATH_SQS_GET_QUEUE_URL: &str = "/v1/sqs/get_queue_url";
pub const PATH_SQS_GET_QUEUE_ATTRIBUTES: &str = "/v1/sqs/get_queue_attributes";
pub const PATH_SQS_SET_QUEUE_ATTRIBUTES: &str = "/v1/sqs/set_queue_attributes";
pub const PATH_SQS_LIST_QUEUES: &str = "/v1/sqs/list_queues";
pub const PATH_SQS_PURGE_QUEUE: &str = "/v1/sqs/purge_queue";
pub const PATH_SQS_SEND_MESSAGE: &str = "/v1/sqs/send_message";
pub const PATH_SQS_SEND_REDRIVEN_MESSAGE: &str = "/v1/sqs/send_redriven_message";
pub const PATH_SQS_SEND_MESSAGE_BATCH: &str = "/v1/sqs/send_message_batch";
pub const PATH_SQS_RECEIVE_MESSAGE: &str = "/v1/sqs/receive_message";
pub const PATH_SQS_DELETE_MESSAGE: &str = "/v1/sqs/delete_message";
pub const PATH_SQS_DELETE_MESSAGE_BATCH: &str = "/v1/sqs/delete_message_batch";
pub const PATH_SQS_CHANGE_VISIBILITY: &str = "/v1/sqs/change_visibility";
pub const PATH_SQS_CHANGE_VISIBILITY_BATCH: &str = "/v1/sqs/change_visibility_batch";
pub const PATH_SQS_ADD_PERMISSION: &str = "/v1/sqs/add_permission";
pub const PATH_SQS_REMOVE_PERMISSION: &str = "/v1/sqs/remove_permission";
pub const PATH_SQS_TAG_QUEUE: &str = "/v1/sqs/tag_queue";
pub const PATH_SQS_UNTAG_QUEUE: &str = "/v1/sqs/untag_queue";
pub const PATH_SQS_LIST_QUEUE_TAGS: &str = "/v1/sqs/list_queue_tags";
pub const PATH_SQS_LIST_DLQ_SOURCES: &str = "/v1/sqs/list_dlq_sources";
pub const PATH_SQS_START_MOVE_TASK: &str = "/v1/sqs/start_move_task";
pub const PATH_SQS_CANCEL_MOVE_TASK: &str = "/v1/sqs/cancel_move_task";
pub const PATH_SQS_LIST_MOVE_TASKS: &str = "/v1/sqs/list_move_tasks";
pub const PATH_SQS_PEEK_MESSAGES: &str = "/v1/sqs/peek_messages";
pub const PATH_SQS_CLAIM_MESSAGE_BY_CURSOR: &str = "/v1/sqs/claim_message_by_cursor";
pub const PATH_SQS_AUTHZ_INFO: &str = "/v1/sqs/authz_info";

#[derive(Clone)]
enum SqsRpcTarget {
    Direct(Connection),
    Pooled(crate::AgentPool),
}

/// Keep-alive `:7000` `/v1/sqs/*` RPC client implementing [`SqsPort`].
#[derive(Clone)]
pub struct SqsRpcClient {
    target: SqsRpcTarget,
}

impl SqsRpcClient {
    pub fn with_config(config: ClientConfig) -> Result<Self> {
        Self::with_tls_config(config, None)
    }

    pub(crate) fn with_tls_config(
        config: ClientConfig,
        tls: Option<ClientTlsConfig>,
    ) -> Result<Self> {
        Ok(Self::from_connection(Connection::peer(config, tls)?))
    }

    pub(crate) fn from_connection(connection: Connection) -> Self {
        Self {
            target: SqsRpcTarget::Direct(connection),
        }
    }

    pub(crate) fn from_pool(pool: crate::AgentPool) -> Self {
        Self {
            target: SqsRpcTarget::Pooled(pool),
        }
    }

    fn connection_for_request(&self, req: &SqsRpcRequest) -> Result<Connection> {
        match &self.target {
            SqsRpcTarget::Direct(conn) => Ok(conn.clone()),
            SqsRpcTarget::Pooled(pool) => match sqs_shard_key(req) {
                Some(key) => pool.connection_for_key(&key),
                None => pool.primary_connection(),
            },
        }
    }

    fn all_connections(&self) -> Result<Vec<Connection>> {
        match &self.target {
            SqsRpcTarget::Direct(conn) => Ok(vec![conn.clone()]),
            SqsRpcTarget::Pooled(pool) => pool.all_group_leader_connections(),
        }
    }

    /// Returns `true` when `self` and `other` share the same underlying keep-alive transport.
    pub fn shares_connection(&self, other: &Self) -> bool {
        let conn = |c: &Self| match &c.target {
            SqsRpcTarget::Direct(conn) => Ok(conn.clone()),
            SqsRpcTarget::Pooled(pool) => pool.primary_connection(),
        };
        match (conn(self), conn(other)) {
            (Ok(a), Ok(b)) => a.shares_transport(&b),
            _ => false,
        }
    }

    async fn call_on(
        connection: Connection,
        path: &str,
        payload: Vec<u8>,
    ) -> SqsResult<SqsRpcResponse> {
        let raw = connection
            .raw_binary_async(path, payload, MAX_SQS_WIRE_FRAME_BYTES)
            .await
            .map_err(SqsError::from_model_error)?;
        let resp = decode_rpc_response(&raw).map_err(SqsError::from_model_error)?;
        if let SqsRpcResponse::SqsErr(err) = resp {
            return Err(err);
        }
        Ok(resp)
    }

    async fn call_raw(&self, path: &str, req: &SqsRpcRequest) -> SqsResult<SqsRpcResponse> {
        let payload = encode_rpc_request(req).map_err(SqsError::from_model_error)?;
        let connection = self
            .connection_for_request(req)
            .map_err(SqsError::from_model_error)?;
        Self::call_on(connection, path, payload).await
    }
}

pub(super) fn format_sqs_shard_key(ns: &str, name: &str) -> Vec<u8> {
    let ns = if ns.is_empty() { "root" } else { ns };
    let mut key = Vec::with_capacity(6 + ns.len() + name.len());
    key.extend_from_slice(b"sqs\0");
    key.extend_from_slice(ns.as_bytes());
    key.push(0);
    key.extend_from_slice(name.as_bytes());
    key
}

fn sqs_url_shard_key(queue_url: &str) -> Vec<u8> {
    match parse_queue_url_parts(queue_url, "root") {
        Ok((ns, name)) => format_sqs_shard_key(&ns, &name),
        Err(_) => queue_url.as_bytes().to_vec(),
    }
}

fn sqs_shard_key(req: &SqsRpcRequest) -> Option<Vec<u8>> {
    match req {
        SqsRpcRequest::CreateQueue(r) => Some(format_sqs_shard_key(&r.namespace, &r.queue_name)),
        SqsRpcRequest::GetQueueUrl(r) => {
            let ns = r
                .queue_owner_aws_account_id
                .as_deref()
                .filter(|s| !s.is_empty())
                .unwrap_or(&r.namespace);
            Some(format_sqs_shard_key(ns, &r.queue_name))
        }
        SqsRpcRequest::StartMessageMoveTask(r) => Some(sqs_arn_shard_key(&r.source_arn)),
        SqsRpcRequest::ListMessageMoveTasks(r) => Some(sqs_arn_shard_key(&r.source_arn)),
        SqsRpcRequest::CancelMessageMoveTask(r) => Some(r.task_handle.as_bytes().to_vec()),
        SqsRpcRequest::ListQueues(_) => None,
        other => request_queue_url(other).map(sqs_url_shard_key),
    }
}

fn sqs_arn_shard_key(arn: &str) -> Vec<u8> {
    parse_queue_arn(arn)
        .map(|(_, ns, name)| format_sqs_shard_key(&ns, &name))
        .unwrap_or_else(|_| arn.as_bytes().to_vec())
}

fn request_queue_url(req: &SqsRpcRequest) -> Option<&str> {
    match req {
        SqsRpcRequest::DeleteQueue(r) => Some(&r.queue_url),
        SqsRpcRequest::GetQueueAttributes(r) => Some(&r.queue_url),
        SqsRpcRequest::SetQueueAttributes(r) => Some(&r.queue_url),
        SqsRpcRequest::PurgeQueue(r) => Some(&r.queue_url),
        SqsRpcRequest::SendMessage(r) => Some(&r.queue_url),
        SqsRpcRequest::SendMessageById(r) => Some(&r.message.queue_url),
        SqsRpcRequest::SendRedrivenMessage(r) => Some(&r.message.queue_url),
        SqsRpcRequest::SendMessageBatch(r) => Some(&r.queue_url),
        SqsRpcRequest::ReceiveMessage(r) => Some(&r.queue_url),
        SqsRpcRequest::DeleteMessage(r) => Some(&r.queue_url),
        SqsRpcRequest::DeleteMessageBatch(r) => Some(&r.queue_url),
        SqsRpcRequest::ChangeMessageVisibility(r) => Some(&r.queue_url),
        SqsRpcRequest::ChangeMessageVisibilityBatch(r) => Some(&r.queue_url),
        SqsRpcRequest::AddPermission(r) => Some(&r.queue_url),
        SqsRpcRequest::RemovePermission(r) => Some(&r.queue_url),
        SqsRpcRequest::TagQueue(r) => Some(&r.queue_url),
        SqsRpcRequest::UntagQueue(r) => Some(&r.queue_url),
        SqsRpcRequest::ListQueueTags(r) => Some(&r.queue_url),
        SqsRpcRequest::ListDeadLetterSourceQueues(r) => Some(&r.queue_url),
        SqsRpcRequest::PeekMessages(r) => Some(&r.queue_url),
        SqsRpcRequest::ClaimMessageByCursor(r) => Some(&r.queue_url),
        SqsRpcRequest::GetQueueAuthzInfo { queue_url } => Some(queue_url),
        _ => None,
    }
}

fn unexpected_resp() -> SqsError {
    SqsError::internal("unexpected SQS RPC response variant")
}

macro_rules! sqs_unary {
    ($fn_name:ident, $req_ty:ty, $resp_ty:ty, $path:ident, $variant:ident) => {
        fn $fn_name<'a>(&'a self, req: &'a $req_ty) -> SqsFuture<'a, $resp_ty> {
            Box::pin(async move {
                match self
                    .call_raw($path, &SqsRpcRequest::$variant(req.clone()))
                    .await?
                {
                    SqsRpcResponse::$variant(r) => Ok(r),
                    _ => Err(unexpected_resp()),
                }
            })
        }
    };
}

macro_rules! sqs_ack {
    ($fn_name:ident, $req_ty:ty, $path:ident, $variant:ident) => {
        fn $fn_name<'a>(&'a self, req: &'a $req_ty) -> SqsFuture<'a, ()> {
            Box::pin(async move {
                match self
                    .call_raw($path, &SqsRpcRequest::$variant(req.clone()))
                    .await?
                {
                    SqsRpcResponse::Ack => Ok(()),
                    _ => Err(unexpected_resp()),
                }
            })
        }
    };
}

impl SqsPort for SqsRpcClient {
    sqs_unary!(
        create_queue,
        CreateQueueReq,
        CreateQueueResp,
        PATH_SQS_CREATE_QUEUE,
        CreateQueue
    );
    sqs_ack!(
        delete_queue,
        DeleteQueueReq,
        PATH_SQS_DELETE_QUEUE,
        DeleteQueue
    );
    sqs_unary!(
        get_queue_url,
        GetQueueUrlReq,
        GetQueueUrlResp,
        PATH_SQS_GET_QUEUE_URL,
        GetQueueUrl
    );
    sqs_unary!(
        get_queue_attributes,
        GetQueueAttributesReq,
        GetQueueAttributesResp,
        PATH_SQS_GET_QUEUE_ATTRIBUTES,
        GetQueueAttributes
    );
    sqs_ack!(
        set_queue_attributes,
        SetQueueAttributesReq,
        PATH_SQS_SET_QUEUE_ATTRIBUTES,
        SetQueueAttributes
    );

    fn list_queues<'a>(&'a self, req: &'a ListQueuesReq) -> SqsFuture<'a, ListQueuesResp> {
        Box::pin(async move {
            let conns = self.all_connections().map_err(SqsError::from_model_error)?;
            if conns.len() <= 1 {
                return match self
                    .call_raw(
                        PATH_SQS_LIST_QUEUES,
                        &SqsRpcRequest::ListQueues(req.clone()),
                    )
                    .await?
                {
                    SqsRpcResponse::ListQueues(r) => Ok(r),
                    _ => Err(unexpected_resp()),
                };
            }
            let payload = encode_rpc_request(&SqsRpcRequest::ListQueues(ListQueuesReq {
                namespace: req.namespace.clone(),
                queue_name_prefix: req.queue_name_prefix.clone(),
                next_token: None,
                max_results: None,
            }))
            .map_err(SqsError::from_model_error)?;
            let mut set = tokio::task::JoinSet::new();
            for conn in conns {
                let body = payload.clone();
                set.spawn(async move { Self::call_on(conn, PATH_SQS_LIST_QUEUES, body).await });
            }
            let mut merged = std::collections::BTreeSet::new();
            while let Some(res) = set.join_next().await {
                let resp =
                    res.map_err(|_| SqsError::internal("sqs list_queues fan-out panicked"))??;
                match resp {
                    SqsRpcResponse::ListQueues(page) => merged.extend(page.queue_urls),
                    _ => return Err(unexpected_resp()),
                }
            }
            let mut urls: Vec<String> = merged.into_iter().collect();
            if let Some(after) = req.next_token.as_deref() {
                urls.retain(|u| u.as_str() > after);
            }
            let limit = req.max_results.unwrap_or(1000).clamp(1, 1000) as usize;
            let next_token = if urls.len() > limit {
                urls.truncate(limit);
                urls.last().cloned()
            } else {
                None
            };
            Ok(ListQueuesResp {
                queue_urls: urls,
                next_token,
            })
        })
    }

    sqs_ack!(purge_queue, PurgeQueueReq, PATH_SQS_PURGE_QUEUE, PurgeQueue);
    sqs_unary!(
        send_message,
        SendMessageReq,
        SendMessageResp,
        PATH_SQS_SEND_MESSAGE,
        SendMessage
    );
    sqs_unary!(
        send_message_batch,
        SendMessageBatchReq,
        SendMessageBatchResp,
        PATH_SQS_SEND_MESSAGE_BATCH,
        SendMessageBatch
    );
    sqs_unary!(
        receive_message,
        ReceiveMessageReq,
        ReceiveMessageResp,
        PATH_SQS_RECEIVE_MESSAGE,
        ReceiveMessage
    );
    sqs_ack!(
        delete_message,
        DeleteMessageReq,
        PATH_SQS_DELETE_MESSAGE,
        DeleteMessage
    );
    sqs_unary!(
        delete_message_batch,
        DeleteMessageBatchReq,
        DeleteMessageBatchResp,
        PATH_SQS_DELETE_MESSAGE_BATCH,
        DeleteMessageBatch
    );
    fn claim_execution<'a>(
        &'a self,
        req: &'a ChangeMessageVisibilityReq,
    ) -> SqsFuture<'a, contracts::sqs::ExecutionAdmission> {
        Box::pin(async move {
            match self
                .call_raw(
                    PATH_SQS_CHANGE_VISIBILITY,
                    &SqsRpcRequest::ChangeMessageVisibility(req.clone()),
                )
                .await?
            {
                SqsRpcResponse::ExecutionAdmitted(admission) => Ok(admission),
                _ => Err(unexpected_resp()),
            }
        })
    }

    sqs_ack!(
        change_message_visibility,
        ChangeMessageVisibilityReq,
        PATH_SQS_CHANGE_VISIBILITY,
        ChangeMessageVisibility
    );
    sqs_unary!(
        change_message_visibility_batch,
        ChangeMessageVisibilityBatchReq,
        ChangeMessageVisibilityBatchResp,
        PATH_SQS_CHANGE_VISIBILITY_BATCH,
        ChangeMessageVisibilityBatch
    );
    sqs_ack!(
        add_permission,
        AddPermissionReq,
        PATH_SQS_ADD_PERMISSION,
        AddPermission
    );
    sqs_ack!(
        remove_permission,
        RemovePermissionReq,
        PATH_SQS_REMOVE_PERMISSION,
        RemovePermission
    );
    sqs_ack!(tag_queue, TagQueueReq, PATH_SQS_TAG_QUEUE, TagQueue);
    sqs_ack!(untag_queue, UntagQueueReq, PATH_SQS_UNTAG_QUEUE, UntagQueue);
    sqs_unary!(
        list_queue_tags,
        ListQueueTagsReq,
        ListQueueTagsResp,
        PATH_SQS_LIST_QUEUE_TAGS,
        ListQueueTags
    );
    sqs_unary!(
        list_dead_letter_source_queues,
        ListDeadLetterSourceQueuesReq,
        ListDeadLetterSourceQueuesResp,
        PATH_SQS_LIST_DLQ_SOURCES,
        ListDeadLetterSourceQueues
    );
    sqs_unary!(
        start_message_move_task,
        StartMessageMoveTaskReq,
        StartMessageMoveTaskResp,
        PATH_SQS_START_MOVE_TASK,
        StartMessageMoveTask
    );
    sqs_unary!(
        cancel_message_move_task,
        CancelMessageMoveTaskReq,
        CancelMessageMoveTaskResp,
        PATH_SQS_CANCEL_MOVE_TASK,
        CancelMessageMoveTask
    );
    sqs_unary!(
        list_message_move_tasks,
        ListMessageMoveTasksReq,
        ListMessageMoveTasksResp,
        PATH_SQS_LIST_MOVE_TASKS,
        ListMessageMoveTasks
    );
    sqs_unary!(
        peek_messages,
        PeekMessagesReq,
        PeekMessagesResp,
        PATH_SQS_PEEK_MESSAGES,
        PeekMessages
    );
    sqs_unary!(
        claim_message_by_cursor,
        ClaimMessageByCursorReq,
        ClaimMessageByCursorResp,
        PATH_SQS_CLAIM_MESSAGE_BY_CURSOR,
        ClaimMessageByCursor
    );

    sqs_ack!(
        send_message_by_id,
        SendMessageByIdReq,
        PATH_SQS_SEND_MESSAGE,
        SendMessageById
    );

    sqs_ack!(
        send_redriven_message,
        SendRedrivenMessageReq,
        PATH_SQS_SEND_REDRIVEN_MESSAGE,
        SendRedrivenMessage
    );

    fn get_queue_authz_info<'a>(&'a self, queue_url: &'a str) -> SqsFuture<'a, QueueAuthzInfo> {
        Box::pin(async move {
            match self
                .call_raw(
                    PATH_SQS_AUTHZ_INFO,
                    &SqsRpcRequest::GetQueueAuthzInfo {
                        queue_url: queue_url.to_owned(),
                    },
                )
                .await?
            {
                SqsRpcResponse::GetQueueAuthzInfo(r) => Ok(r),
                _ => Err(unexpected_resp()),
            }
        })
    }
}
