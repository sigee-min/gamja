//! `:7000` `/v1/sqs/*` `RpcServiceExtension` mounting [`SqsEngine`] on `MultiplexRouter`.

use crate::{SqsEngine, rpc_authz::authorize_sqs_rpc_request};
use bytes::Bytes;
use contracts::sqs::{
    SqsPort, SqsRpcRequest, SqsRpcResponse, decode_rpc_request, encode_rpc_response,
};
use model::{Result, io::Class};
use pki::PeerRole;
use std::sync::Arc;
use transport::{
    CustomRouteHandler, ExtensionContext, ExtensionRbacPolicy, ExtensionRoute, MultiplexRouter,
    QosTier, RpcServiceExtension, client::sqs as paths,
};

/// Allowed SPIFFE peer roles for internal `:7000` `/v1/sqs/*` RPC endpoints.
const SQS_RPC_ALLOWED_ROLES: [PeerRole; 5] = [
    PeerRole::GatewaySqs,
    PeerRole::GatewayS3,
    PeerRole::GatewayFunction,
    PeerRole::Agent,
    PeerRole::Controller,
];

/// `:7000` `RpcServiceExtension` exposing all 24 SQS operations backed by [`SqsEngine`].
#[derive(Clone)]
pub struct SqsRpcExtension {
    engine: Arc<SqsEngine>,
}

impl SqsRpcExtension {
    pub fn new(engine: Arc<SqsEngine>) -> Self {
        Self { engine }
    }

    pub fn engine(&self) -> &Arc<SqsEngine> {
        &self.engine
    }
}

impl RpcServiceExtension for SqsRpcExtension {
    fn name(&self) -> &str {
        "gamja-sqs-v1"
    }

    fn register(&self, router: &mut MultiplexRouter) -> Result<()> {
        let handler: Arc<dyn CustomRouteHandler> = Arc::new(SqsRouteHandler {
            engine: Arc::clone(&self.engine),
        });
        let rbac = ExtensionRbacPolicy::roles(SQS_RPC_ALLOWED_ROLES);

        for (path, qos, io_class) in SQS_ROUTE_TABLE {
            router.register(
                ExtensionRoute::new(*path, rbac.clone(), Arc::clone(&handler))
                    .with_qos(*qos)
                    .with_io_class(*io_class),
            )?;
        }
        Ok(())
    }
}

const SQS_ROUTE_TABLE: &[(&str, QosTier, Class)] = &[
    (paths::PATH_SQS_CREATE_QUEUE, QosTier::P1, Class::Control),
    (paths::PATH_SQS_DELETE_QUEUE, QosTier::P1, Class::Control),
    (paths::PATH_SQS_GET_QUEUE_URL, QosTier::P1, Class::Control),
    (
        paths::PATH_SQS_GET_QUEUE_ATTRIBUTES,
        QosTier::P1,
        Class::Control,
    ),
    (
        paths::PATH_SQS_SET_QUEUE_ATTRIBUTES,
        QosTier::P1,
        Class::Control,
    ),
    (paths::PATH_SQS_LIST_QUEUES, QosTier::P1, Class::Control),
    (paths::PATH_SQS_PURGE_QUEUE, QosTier::P1, Class::Other),
    (paths::PATH_SQS_SEND_MESSAGE, QosTier::P0, Class::Other),
    (
        paths::PATH_SQS_SEND_REDRIVEN_MESSAGE,
        QosTier::P0,
        Class::Other,
    ),
    (
        paths::PATH_SQS_SEND_MESSAGE_BATCH,
        QosTier::P0,
        Class::Other,
    ),
    (paths::PATH_SQS_RECEIVE_MESSAGE, QosTier::P0, Class::Other),
    (paths::PATH_SQS_DELETE_MESSAGE, QosTier::P0, Class::Other),
    (
        paths::PATH_SQS_DELETE_MESSAGE_BATCH,
        QosTier::P0,
        Class::Other,
    ),
    (paths::PATH_SQS_CHANGE_VISIBILITY, QosTier::P0, Class::Other),
    (
        paths::PATH_SQS_CHANGE_VISIBILITY_BATCH,
        QosTier::P0,
        Class::Other,
    ),
    (paths::PATH_SQS_ADD_PERMISSION, QosTier::P1, Class::Control),
    (
        paths::PATH_SQS_REMOVE_PERMISSION,
        QosTier::P1,
        Class::Control,
    ),
    (paths::PATH_SQS_TAG_QUEUE, QosTier::P1, Class::Control),
    (paths::PATH_SQS_UNTAG_QUEUE, QosTier::P1, Class::Control),
    (paths::PATH_SQS_LIST_QUEUE_TAGS, QosTier::P1, Class::Control),
    (
        paths::PATH_SQS_LIST_DLQ_SOURCES,
        QosTier::P1,
        Class::Control,
    ),
    (paths::PATH_SQS_START_MOVE_TASK, QosTier::P1, Class::Other),
    (paths::PATH_SQS_CANCEL_MOVE_TASK, QosTier::P1, Class::Other),
    (paths::PATH_SQS_LIST_MOVE_TASKS, QosTier::P1, Class::Control),
    (paths::PATH_SQS_PEEK_MESSAGES, QosTier::P1, Class::Other),
    (
        paths::PATH_SQS_CLAIM_MESSAGE_BY_CURSOR,
        QosTier::P1,
        Class::Other,
    ),
    (paths::PATH_SQS_AUTHZ_INFO, QosTier::P0, Class::Control),
];

struct SqsRouteHandler {
    engine: Arc<SqsEngine>,
}

impl CustomRouteHandler for SqsRouteHandler {
    fn handle(&self, ctx: ExtensionContext) -> transport::CustomRouteFuture {
        let engine = Arc::clone(&self.engine);
        Box::pin(async move {
            let req = decode_rpc_request(&ctx.body)?;
            authorize_sqs_rpc_request(&engine, ctx.peer.as_ref(), &req).await?;
            let resp = dispatch_request(&engine, &ctx.path, req).await?;
            let encoded = encode_rpc_response(&resp)?;
            Ok(Bytes::from(encoded))
        })
    }
}

fn map_res<T>(
    res: contracts::sqs::SqsResult<T>,
    ok: impl FnOnce(T) -> SqsRpcResponse,
) -> SqsRpcResponse {
    match res {
        Ok(v) => ok(v),
        Err(e) => SqsRpcResponse::SqsErr(e),
    }
}

async fn dispatch_request(
    engine: &SqsEngine,
    path: &str,
    req: SqsRpcRequest,
) -> Result<SqsRpcResponse> {
    let resp = match req {
        SqsRpcRequest::CreateQueue(r) => {
            map_res(engine.create_queue(&r).await, SqsRpcResponse::CreateQueue)
        }
        SqsRpcRequest::DeleteQueue(r) => {
            map_res(engine.delete_queue(&r).await, |()| SqsRpcResponse::Ack)
        }
        SqsRpcRequest::GetQueueUrl(r) => {
            map_res(engine.get_queue_url(&r).await, SqsRpcResponse::GetQueueUrl)
        }
        SqsRpcRequest::GetQueueAttributes(r) => map_res(
            engine.get_queue_attributes(&r).await,
            SqsRpcResponse::GetQueueAttributes,
        ),
        SqsRpcRequest::SetQueueAttributes(r) => {
            map_res(engine.set_queue_attributes(&r).await, |()| {
                SqsRpcResponse::Ack
            })
        }
        SqsRpcRequest::ListQueues(r) => {
            map_res(engine.list_queues(&r).await, SqsRpcResponse::ListQueues)
        }
        SqsRpcRequest::PurgeQueue(r) => {
            map_res(engine.purge_queue(&r).await, |()| SqsRpcResponse::Ack)
        }
        SqsRpcRequest::SendMessage(r) => {
            map_res(engine.send_message(&r).await, SqsRpcResponse::SendMessage)
        }
        SqsRpcRequest::SendMessageById(r) => map_res(engine.send_message_by_id(&r).await, |()| {
            SqsRpcResponse::Ack
        }),
        SqsRpcRequest::SendRedrivenMessage(r) => {
            map_res(engine.send_redriven_message(&r).await, |()| {
                SqsRpcResponse::Ack
            })
        }
        SqsRpcRequest::SendMessageBatch(r) => map_res(
            engine.send_message_batch(&r).await,
            SqsRpcResponse::SendMessageBatch,
        ),
        SqsRpcRequest::ReceiveMessage(r) => map_res(
            engine.receive_message(&r).await,
            SqsRpcResponse::ReceiveMessage,
        ),
        SqsRpcRequest::DeleteMessage(r) => {
            map_res(engine.delete_message(&r).await, |()| SqsRpcResponse::Ack)
        }
        SqsRpcRequest::DeleteMessageBatch(r) => map_res(
            engine.delete_message_batch(&r).await,
            SqsRpcResponse::DeleteMessageBatch,
        ),
        SqsRpcRequest::ChangeMessageVisibility(r) if r.execution.is_some() => map_res(
            engine.claim_execution(&r).await,
            SqsRpcResponse::ExecutionAdmitted,
        ),
        SqsRpcRequest::ChangeMessageVisibility(r) => {
            map_res(engine.change_message_visibility(&r).await, |()| {
                SqsRpcResponse::Ack
            })
        }
        SqsRpcRequest::ChangeMessageVisibilityBatch(r) => map_res(
            engine.change_message_visibility_batch(&r).await,
            SqsRpcResponse::ChangeMessageVisibilityBatch,
        ),
        SqsRpcRequest::AddPermission(r) => {
            map_res(engine.add_permission(&r).await, |()| SqsRpcResponse::Ack)
        }
        SqsRpcRequest::RemovePermission(r) => {
            map_res(engine.remove_permission(&r).await, |()| SqsRpcResponse::Ack)
        }
        SqsRpcRequest::TagQueue(r) => map_res(engine.tag_queue(&r).await, |()| SqsRpcResponse::Ack),
        SqsRpcRequest::UntagQueue(r) => {
            map_res(engine.untag_queue(&r).await, |()| SqsRpcResponse::Ack)
        }
        SqsRpcRequest::ListQueueTags(r) => map_res(
            engine.list_queue_tags(&r).await,
            SqsRpcResponse::ListQueueTags,
        ),
        SqsRpcRequest::ListDeadLetterSourceQueues(r) => map_res(
            engine.list_dead_letter_source_queues(&r).await,
            SqsRpcResponse::ListDeadLetterSourceQueues,
        ),
        SqsRpcRequest::StartMessageMoveTask(r) => map_res(
            engine.start_message_move_task(&r).await,
            SqsRpcResponse::StartMessageMoveTask,
        ),
        SqsRpcRequest::CancelMessageMoveTask(r) => map_res(
            engine.cancel_message_move_task(&r).await,
            SqsRpcResponse::CancelMessageMoveTask,
        ),
        SqsRpcRequest::ListMessageMoveTasks(r) => map_res(
            engine.list_message_move_tasks(&r).await,
            SqsRpcResponse::ListMessageMoveTasks,
        ),
        SqsRpcRequest::PeekMessages(r) => {
            map_res(engine.peek_messages(&r).await, SqsRpcResponse::PeekMessages)
        }
        SqsRpcRequest::ClaimMessageByCursor(r) => map_res(
            engine.claim_message_by_cursor(&r).await,
            SqsRpcResponse::ClaimMessageByCursor,
        ),
        SqsRpcRequest::GetQueueAuthzInfo { queue_url } => map_res(
            engine.get_queue_authz_info(&queue_url).await,
            SqsRpcResponse::GetQueueAuthzInfo,
        ),
    };
    let _ = path;
    Ok(resp)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SqsConfig;
    use contracts::{
        slab::SlabPort,
        sqs::{
            AddPermissionReq, CancelMessageMoveTaskReq, ChangeMessageVisibilityBatchReq,
            ChangeMessageVisibilityReq, ClaimMessageByCursorReq, CreateQueueReq,
            DeleteMessageBatchReq, DeleteMessageReq, DeleteQueueReq, FUNCTION_ASYNC_QUEUE_NAME,
            GetQueueAttributesReq, GetQueueUrlReq, ListDeadLetterSourceQueuesReq,
            ListMessageMoveTasksReq, ListQueueTagsReq, ListQueuesReq, PeekMessagesReq,
            PurgeQueueReq, ReceiveMessageReq, RemovePermissionReq, SYSTEM_QUEUE_NAMESPACE,
            SendMessageBatchReq, SendMessageReq, SetQueueAttributesReq, StartMessageMoveTaskReq,
            TagQueueReq, UntagQueueReq, decode_rpc_response, encode_rpc_request,
            function_account_dlq_queue_name, queue_aws_arn, queue_gamja_arn,
        },
    };
    use model::Error;
    use pki::PeerPrincipal;
    use std::collections::BTreeMap;
    use table::engine::TableEngine;
    use volume::{Limits, Store, device::Group};

    use contracts::test_support::InlineOnly;

    fn open_test_engine() -> (tempfile::TempDir, Arc<SqsEngine>, SqsRouteHandler) {
        let dir = tempfile::tempdir().unwrap();
        let group = Group::create_image(dir.path().join("sqs.img"), 32 << 20).unwrap();
        let (engine, handler) = test_engine_from_group(group);
        (dir, engine, handler)
    }

    fn test_engine_from_group(group: Group) -> (Arc<SqsEngine>, SqsRouteHandler) {
        let store = Arc::new(Store::new(group, Limits::default()).unwrap());
        let slab: Arc<dyn SlabPort> = Arc::new(InlineOnly);
        let tables = Arc::new(TableEngine::new(store.clone(), slab.clone()));
        let engine = SqsEngine::open(store, slab, tables.clone(), tables, SqsConfig::default());
        let handler = SqsRouteHandler {
            engine: Arc::clone(&engine),
        };
        (engine, handler)
    }

    fn peer(role: PeerRole) -> PeerPrincipal {
        PeerPrincipal {
            role,
            node_id: "node-1".into(),
            fingerprint: [0u8; 16],
        }
    }

    async fn call_rpc(
        handler: &SqsRouteHandler,
        role: PeerRole,
        req: &SqsRpcRequest,
    ) -> Result<SqsRpcResponse> {
        let body = Bytes::from(encode_rpc_request(req)?);
        let raw = handler
            .handle(ExtensionContext {
                path: "/v1/sqs/test".into(),
                headers: Default::default(),
                peer: Some(peer(role)),
                fingerprint: Some([0u8; 16]),
                body,
            })
            .await?;
        decode_rpc_response(&raw)
    }

    fn create_queue_req(
        namespace: &str,
        queue_name: impl Into<String>,
        attributes: BTreeMap<String, String>,
    ) -> SqsRpcRequest {
        SqsRpcRequest::CreateQueue(CreateQueueReq {
            namespace: namespace.into(),
            queue_name: queue_name.into(),
            attributes,
            ..Default::default()
        })
    }

    fn send_req(queue_url: &str, body: &str) -> SqsRpcRequest {
        SqsRpcRequest::SendMessage(SendMessageReq {
            queue_url: queue_url.into(),
            message_body: body.into(),
            ..Default::default()
        })
    }

    fn peek_req(queue_url: &str, max: u32, cursor: Option<String>) -> SqsRpcRequest {
        SqsRpcRequest::PeekMessages(PeekMessagesReq {
            queue_url: queue_url.into(),
            max_number_of_messages: Some(max),
            cursor,
        })
    }

    fn claim_req(queue_url: &str, cursor: &str, message_id: &str) -> SqsRpcRequest {
        SqsRpcRequest::ClaimMessageByCursor(ClaimMessageByCursorReq {
            queue_url: queue_url.into(),
            cursor: cursor.into(),
            message_id: message_id.into(),
            visibility_timeout: Some(30),
        })
    }

    fn redrive_attrs(target_arn: &str, max_receive_count: u32) -> BTreeMap<String, String> {
        BTreeMap::from([(
            "RedrivePolicy".into(),
            format!(
                r#"{{"deadLetterTargetArn":"{target_arn}","maxReceiveCount":{max_receive_count}}}"#
            ),
        )])
    }

    async fn assert_denied(handler: &SqsRouteHandler, roles: &[PeerRole], reqs: &[SqsRpcRequest]) {
        for &role in roles {
            for req in reqs {
                assert!(
                    matches!(call_rpc(handler, role, req).await, Err(Error::Unauthorized)),
                    "{role:?} unexpectedly allowed for {req:?}"
                );
            }
        }
    }

    async fn wait_move_task_settled(
        engine: &SqsEngine,
        source_arn: &str,
    ) -> contracts::sqs::MessageMoveTaskInfo {
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            let tasks = engine
                .list_message_move_tasks(&ListMessageMoveTasksReq {
                    source_arn: source_arn.into(),
                    max_results: Some(5),
                })
                .await
                .unwrap();
            if let Some(task) = tasks.results.into_iter().next()
                && task.status != "RUNNING"
            {
                return task;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for move task to settle"
            );
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    }

    #[tokio::test]
    async fn function_send_by_id_reuses_the_durable_queue_marker() {
        let (dir, engine, handler) = open_test_engine();
        let role = PeerRole::GatewayFunction;
        let queue = engine
            .create_queue(&CreateQueueReq {
                namespace: SYSTEM_QUEUE_NAMESPACE.into(),
                queue_name: FUNCTION_ASYNC_QUEUE_NAME.into(),
                ..Default::default()
            })
            .await
            .unwrap();
        let req = SqsRpcRequest::SendMessageById(contracts::sqs::SendMessageByIdReq {
            message: SendMessageReq {
                queue_url: queue.queue_url.clone(),
                message_body: "scheduled event".into(),
                ..Default::default()
            },
            dedup_id: "schedule:uuid-60000".into(),
        });
        assert_eq!(
            call_rpc(&handler, role, &req).await.unwrap(),
            SqsRpcResponse::Ack
        );
        drop(handler);
        drop(engine);
        let (engine, handler) =
            test_engine_from_group(Group::open(&[dir.path().join("sqs.img")]).unwrap());
        assert_eq!(
            call_rpc(&handler, role, &req).await.unwrap(),
            SqsRpcResponse::Ack
        );
        assert!(matches!(
            call_rpc(&handler, PeerRole::GatewaySqs, &req).await,
            Err(Error::Unauthorized)
        ));
        let deliveries = engine
            .receive_message(&ReceiveMessageReq {
                queue_url: queue.queue_url,
                max_number_of_messages: Some(10),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(deliveries.messages.len(), 1);
        assert_eq!(deliveries.messages[0].body, "scheduled event");
    }

    #[tokio::test]
    async fn gateway_function_scope_enforces_namespace_prefix_ops_and_redrive() {
        let (_dir, _engine, handler) = open_test_engine();
        let sys_url = format!("/{SYSTEM_QUEUE_NAMESPACE}/{FUNCTION_ASYNC_QUEUE_NAME}");
        let fn_role = PeerRole::GatewayFunction;

        // 1. Minimal required operations succeed on (_gamja, _gamja.function.async).
        assert!(matches!(
            call_rpc(
                &handler,
                fn_role,
                &create_queue_req(
                    SYSTEM_QUEUE_NAMESPACE,
                    FUNCTION_ASYNC_QUEUE_NAME,
                    BTreeMap::new()
                ),
            )
            .await
            .unwrap(),
            SqsRpcResponse::CreateQueue(_)
        ));
        assert!(matches!(
            call_rpc(
                &handler,
                fn_role,
                &SqsRpcRequest::GetQueueUrl(GetQueueUrlReq {
                    namespace: SYSTEM_QUEUE_NAMESPACE.into(),
                    queue_name: FUNCTION_ASYNC_QUEUE_NAME.into(),
                    ..Default::default()
                }),
            )
            .await
            .unwrap(),
            SqsRpcResponse::GetQueueUrl(_)
        ));
        assert!(matches!(
            call_rpc(&handler, fn_role, &send_req(&sys_url, r#"{"ok":true}"#))
                .await
                .unwrap(),
            SqsRpcResponse::SendMessage(_)
        ));
        let SqsRpcResponse::ReceiveMessage(recv) = call_rpc(
            &handler,
            fn_role,
            &SqsRpcRequest::ReceiveMessage(ReceiveMessageReq {
                queue_url: sys_url.clone(),
                max_number_of_messages: Some(1),
                ..Default::default()
            }),
        )
        .await
        .unwrap() else {
            panic!("expected ReceiveMessage response");
        };
        let rh = recv.messages[0].receipt_handle.clone();
        let claim = SqsRpcRequest::ChangeMessageVisibility(ChangeMessageVisibilityReq {
            queue_url: sys_url.clone(),
            receipt_handle: rh.clone(),
            visibility_timeout: 30,
            execution: Some(contracts::sqs::ExecutionCondition {
                message_id: recv.messages[0].message_id.clone(),
                expires_at_ms: u64::MAX,
                max_attempts: 2,
            }),
        });
        assert!(matches!(
            call_rpc(&handler, fn_role, &claim).await.unwrap(),
            SqsRpcResponse::ExecutionAdmitted(a) if a.ordinal == 1
        ));
        assert!(matches!(
            call_rpc(&handler, fn_role, &claim).await.unwrap(),
            SqsRpcResponse::SqsErr(_)
        ));
        assert!(matches!(
            call_rpc(
                &handler,
                fn_role,
                &SqsRpcRequest::ChangeMessageVisibility(ChangeMessageVisibilityReq {
                    execution: None,
                    queue_url: sys_url.clone(),
                    receipt_handle: rh.clone(),
                    visibility_timeout: 10,
                }),
            )
            .await
            .unwrap(),
            SqsRpcResponse::Ack
        ));
        assert!(matches!(
            call_rpc(
                &handler,
                fn_role,
                &SqsRpcRequest::DeleteMessage(DeleteMessageReq {
                    queue_url: sys_url.clone(),
                    receipt_handle: rh,
                }),
            )
            .await
            .unwrap(),
            SqsRpcResponse::Ack
        ));
        assert!(matches!(
            call_rpc(
                &handler,
                fn_role,
                &create_queue_req(
                    SYSTEM_QUEUE_NAMESPACE,
                    "_gamja.function.dlq.acme",
                    BTreeMap::new()
                ),
            )
            .await
            .unwrap(),
            SqsRpcResponse::CreateQueue(_)
        ));
        let dlq_arn = queue_gamja_arn(
            "us-east-1",
            SYSTEM_QUEUE_NAMESPACE,
            "_gamja.function.dlq.acme",
        );
        let sys_arn = queue_gamja_arn(
            "us-east-1",
            SYSTEM_QUEUE_NAMESPACE,
            FUNCTION_ASYNC_QUEUE_NAME,
        );
        assert!(matches!(
            call_rpc(
                &handler,
                fn_role,
                &SqsRpcRequest::SetQueueAttributes(SetQueueAttributesReq {
                    queue_url: sys_url.clone(),
                    attributes: redrive_attrs(&dlq_arn, 100),
                }),
            )
            .await
            .unwrap(),
            SqsRpcResponse::Ack
        ));
        assert!(matches!(
            call_rpc(&handler, fn_role, &peek_req(&sys_url, 10, None))
                .await
                .unwrap(),
            SqsRpcResponse::PeekMessages(_)
        ));
        assert!(matches!(
            call_rpc(
                &handler,
                fn_role,
                &claim_req(&sys_url, "00000000000000000001", "nonexistent"),
            )
            .await
            .unwrap(),
            SqsRpcResponse::ClaimMessageByCursor(_)
        ));
        assert!(matches!(
            call_rpc(
                &handler,
                fn_role,
                &SqsRpcRequest::StartMessageMoveTask(StartMessageMoveTaskReq {
                    source_arn: dlq_arn.clone(),
                    destination_arn: Some(sys_arn.clone()),
                    max_number_of_messages_per_second: None,
                }),
            )
            .await
            .unwrap(),
            SqsRpcResponse::StartMessageMoveTask(_)
        ));

        // 2. Out-of-scope namespaces, prefixes, redrive associations, and non-required ops fail closed.
        let tenant_arn = queue_gamja_arn("us-east-1", "root", "tenant-dlq");
        let bad_redrive = redrive_attrs(&tenant_arn, 1);
        let denied = [
            // Wrong namespace despite _gamja.function.* name.
            create_queue_req("root", FUNCTION_ASYNC_QUEUE_NAME, BTreeMap::new()),
            SqsRpcRequest::GetQueueUrl(GetQueueUrlReq {
                namespace: SYSTEM_QUEUE_NAMESPACE.into(),
                queue_name: FUNCTION_ASYNC_QUEUE_NAME.into(),
                queue_owner_aws_account_id: Some("root".into()),
            }),
            send_req(&format!("/root/{FUNCTION_ASYNC_QUEUE_NAME}"), "x"),
            // Wrong prefix despite _gamja namespace.
            create_queue_req(
                SYSTEM_QUEUE_NAMESPACE,
                "_gamja.other.queue",
                BTreeMap::new(),
            ),
            SqsRpcRequest::ReceiveMessage(ReceiveMessageReq {
                queue_url: format!("/{SYSTEM_QUEUE_NAMESPACE}/orders"),
                ..Default::default()
            }),
            // Cross-scope RedrivePolicy on CreateQueue / SetQueueAttributes and tenant Peek/DeleteByCursor.
            create_queue_req(
                SYSTEM_QUEUE_NAMESPACE,
                "_gamja.function.dlq",
                bad_redrive.clone(),
            ),
            SqsRpcRequest::SetQueueAttributes(SetQueueAttributesReq {
                queue_url: sys_url.clone(),
                attributes: bad_redrive,
            }),
            SqsRpcRequest::SetQueueAttributes(SetQueueAttributesReq {
                queue_url: "/root/orders".into(),
                attributes: BTreeMap::new(),
            }),
            peek_req("/root/orders", 10, None),
            claim_req("/root/orders", "00000000000000000001", "x"),
            // Non-required operations rejected even on (_gamja, _gamja.function.async).
            SqsRpcRequest::GetQueueAttributes(GetQueueAttributesReq {
                queue_url: sys_url.clone(),
                attribute_names: vec![],
            }),
            SqsRpcRequest::DeleteQueue(DeleteQueueReq {
                queue_url: sys_url.clone(),
            }),
            SqsRpcRequest::PurgeQueue(PurgeQueueReq {
                queue_url: sys_url.clone(),
            }),
            SqsRpcRequest::SendMessageBatch(SendMessageBatchReq {
                queue_url: sys_url.clone(),
                entries: vec![],
            }),
            SqsRpcRequest::DeleteMessageBatch(DeleteMessageBatchReq {
                queue_url: sys_url.clone(),
                entries: vec![],
            }),
            SqsRpcRequest::ChangeMessageVisibilityBatch(ChangeMessageVisibilityBatchReq {
                queue_url: sys_url.clone(),
                entries: vec![],
            }),
            SqsRpcRequest::ListQueues(ListQueuesReq {
                namespace: SYSTEM_QUEUE_NAMESPACE.into(),
                ..Default::default()
            }),
            SqsRpcRequest::AddPermission(AddPermissionReq {
                queue_url: sys_url.clone(),
                ..Default::default()
            }),
            SqsRpcRequest::RemovePermission(RemovePermissionReq {
                queue_url: sys_url.clone(),
                ..Default::default()
            }),
            SqsRpcRequest::TagQueue(TagQueueReq {
                queue_url: sys_url.clone(),
                ..Default::default()
            }),
            SqsRpcRequest::UntagQueue(UntagQueueReq {
                queue_url: sys_url.clone(),
                ..Default::default()
            }),
            SqsRpcRequest::ListQueueTags(ListQueueTagsReq {
                queue_url: sys_url.clone(),
            }),
            SqsRpcRequest::ListDeadLetterSourceQueues(ListDeadLetterSourceQueuesReq {
                queue_url: sys_url.clone(),
                ..Default::default()
            }),
            SqsRpcRequest::StartMessageMoveTask(StartMessageMoveTaskReq {
                source_arn: sys_arn.clone(),
                ..Default::default()
            }),
            SqsRpcRequest::StartMessageMoveTask(StartMessageMoveTaskReq {
                source_arn: dlq_arn,
                destination_arn: Some(tenant_arn),
                max_number_of_messages_per_second: None,
            }),
            SqsRpcRequest::ListMessageMoveTasks(ListMessageMoveTasksReq {
                source_arn: sys_arn,
                ..Default::default()
            }),
            SqsRpcRequest::CancelMessageMoveTask(CancelMessageMoveTaskReq {
                task_handle: "any".into(),
            }),
            SqsRpcRequest::GetQueueAuthzInfo { queue_url: sys_url },
        ];
        assert_denied(&handler, &[fn_role], &denied).await;
    }

    #[tokio::test]
    async fn tenant_gateways_cannot_touch_internal_system_queues_across_all_ops() {
        let (_dir, _engine, handler) = open_test_engine();
        let sys_url = format!("/{SYSTEM_QUEUE_NAMESPACE}/{FUNCTION_ASYNC_QUEUE_NAME}");
        let sys_arn = queue_gamja_arn(
            "us-east-1",
            SYSTEM_QUEUE_NAMESPACE,
            FUNCTION_ASYNC_QUEUE_NAME,
        );
        let tenant_url = "/root/orders".to_owned();
        let tenant_arn = queue_gamja_arn("us-east-1", "root", "orders");

        // Provision the internal queue and a tenant queue.
        call_rpc(
            &handler,
            PeerRole::GatewayFunction,
            &create_queue_req(
                SYSTEM_QUEUE_NAMESPACE,
                FUNCTION_ASYNC_QUEUE_NAME,
                BTreeMap::new(),
            ),
        )
        .await
        .unwrap();
        call_rpc(
            &handler,
            PeerRole::GatewaySqs,
            &create_queue_req("root", "orders", BTreeMap::new()),
        )
        .await
        .unwrap();

        // Create a real move task on the system queue via Controller so CancelMessageMoveTask is tested against a live handle.
        let SqsRpcResponse::StartMessageMoveTask(r) = call_rpc(
            &handler,
            PeerRole::Controller,
            &SqsRpcRequest::StartMessageMoveTask(StartMessageMoveTaskReq {
                source_arn: sys_arn.clone(),
                destination_arn: Some(sys_arn.clone()),
                ..Default::default()
            }),
        )
        .await
        .unwrap() else {
            panic!("expected StartMessageMoveTask");
        };
        let sys_move_handle = r.task_handle;

        let redrive_to_sys = redrive_attrs(&sys_arn, 1);
        let allow_sys = BTreeMap::from([(
            "RedriveAllowPolicy".into(),
            format!(r#"{{"redrivePermission":"byQueue","sourceQueueArns":["{sys_arn}"]}}"#),
        )]);

        let denied = [
            create_queue_req(SYSTEM_QUEUE_NAMESPACE, "anything", BTreeMap::new()),
            create_queue_req("root", FUNCTION_ASYNC_QUEUE_NAME, BTreeMap::new()),
            create_queue_req("root", "tenant-linked", redrive_to_sys.clone()),
            SqsRpcRequest::SetQueueAttributes(SetQueueAttributesReq {
                queue_url: tenant_url.clone(),
                attributes: redrive_to_sys,
            }),
            SqsRpcRequest::SetQueueAttributes(SetQueueAttributesReq {
                queue_url: tenant_url.clone(),
                attributes: allow_sys,
            }),
            SqsRpcRequest::GetQueueUrl(GetQueueUrlReq {
                namespace: "root".into(),
                queue_name: FUNCTION_ASYNC_QUEUE_NAME.into(),
                queue_owner_aws_account_id: Some(SYSTEM_QUEUE_NAMESPACE.into()),
            }),
            SqsRpcRequest::ListQueues(ListQueuesReq {
                namespace: SYSTEM_QUEUE_NAMESPACE.into(),
                ..Default::default()
            }),
            SqsRpcRequest::ListQueues(ListQueuesReq {
                namespace: "root".into(),
                queue_name_prefix: Some("_gamja.".into()),
                ..Default::default()
            }),
            SqsRpcRequest::AddPermission(AddPermissionReq {
                queue_url: sys_url.clone(),
                ..Default::default()
            }),
            SqsRpcRequest::RemovePermission(RemovePermissionReq {
                queue_url: sys_url.clone(),
                ..Default::default()
            }),
            SqsRpcRequest::TagQueue(TagQueueReq {
                queue_url: sys_url.clone(),
                ..Default::default()
            }),
            SqsRpcRequest::UntagQueue(UntagQueueReq {
                queue_url: sys_url.clone(),
                ..Default::default()
            }),
            SqsRpcRequest::ListQueueTags(ListQueueTagsReq {
                queue_url: sys_url.clone(),
            }),
            SqsRpcRequest::ListDeadLetterSourceQueues(ListDeadLetterSourceQueuesReq {
                queue_url: sys_url.clone(),
                ..Default::default()
            }),
            SqsRpcRequest::StartMessageMoveTask(StartMessageMoveTaskReq {
                source_arn: sys_arn.clone(),
                ..Default::default()
            }),
            SqsRpcRequest::StartMessageMoveTask(StartMessageMoveTaskReq {
                source_arn: sys_arn.clone(),
                destination_arn: Some(tenant_arn.clone()),
                max_number_of_messages_per_second: None,
            }),
            SqsRpcRequest::StartMessageMoveTask(StartMessageMoveTaskReq {
                source_arn: tenant_arn,
                destination_arn: Some(sys_arn.clone()),
                ..Default::default()
            }),
            SqsRpcRequest::ListMessageMoveTasks(ListMessageMoveTasksReq {
                source_arn: sys_arn,
                ..Default::default()
            }),
            SqsRpcRequest::CancelMessageMoveTask(CancelMessageMoveTaskReq {
                task_handle: sys_move_handle,
            }),
            SqsRpcRequest::CancelMessageMoveTask(CancelMessageMoveTaskReq {
                task_handle: "unresolved-handle".into(),
            }),
            SqsRpcRequest::GetQueueAuthzInfo { queue_url: sys_url },
            send_req("", "bad"),
            peek_req(&tenant_url, 10, None),
            claim_req(&tenant_url, "00000000000000000001", "x"),
        ];
        assert_denied(
            &handler,
            &[PeerRole::GatewaySqs, PeerRole::GatewayS3],
            &denied,
        )
        .await;

        // Legitimate tenant operations still succeed.
        assert!(matches!(
            call_rpc(&handler, PeerRole::GatewaySqs, &send_req(&tenant_url, "ok"))
                .await
                .unwrap(),
            SqsRpcResponse::SendMessage(_)
        ));
    }

    #[tokio::test]
    async fn tenant_move_task_omitted_destination_resolving_to_system_queue_is_blocked() {
        let (_dir, engine, handler) = open_test_engine();
        let sys_url = format!("/{SYSTEM_QUEUE_NAMESPACE}/{FUNCTION_ASYNC_QUEUE_NAME}");
        let dlq_url = "/root/tenant-dlq".to_owned();
        let dlq_arn = queue_gamja_arn("us-east-1", "root", "tenant-dlq");

        // Provision a tenant DLQ and a system queue whose RedrivePolicy targets that DLQ (via Controller).
        call_rpc(
            &handler,
            PeerRole::GatewaySqs,
            &create_queue_req("root", "tenant-dlq", BTreeMap::new()),
        )
        .await
        .unwrap();
        call_rpc(
            &handler,
            PeerRole::Controller,
            &create_queue_req(
                SYSTEM_QUEUE_NAMESPACE,
                FUNCTION_ASYNC_QUEUE_NAME,
                redrive_attrs(&dlq_arn, 1),
            ),
        )
        .await
        .unwrap();

        // 1. Queue-metadata fallback: omitted destination_arn resolves to _gamja.function.async -> rejected pre-dispatch.
        let omitted_move = SqsRpcRequest::StartMessageMoveTask(StartMessageMoveTaskReq {
            source_arn: dlq_arn.clone(),
            destination_arn: None,
            ..Default::default()
        });
        assert!(matches!(
            call_rpc(&handler, PeerRole::GatewaySqs, &omitted_move).await,
            Err(Error::Unauthorized)
        ));

        // 2. Message-metadata DeadLetterSourceArn fallback: redrive one message into tenant-dlq,
        //    then clear RedrivePolicy on the system queue so pre-dispatch fallback list is empty.
        call_rpc(
            &handler,
            PeerRole::Controller,
            &send_req(&sys_url, "poison"),
        )
        .await
        .unwrap();
        let first = call_rpc(
            &handler,
            PeerRole::Controller,
            &SqsRpcRequest::ReceiveMessage(ReceiveMessageReq {
                queue_url: sys_url.clone(),
                max_number_of_messages: Some(1),
                visibility_timeout: Some(1),
                ..Default::default()
            }),
        )
        .await
        .unwrap();
        assert!(matches!(first, SqsRpcResponse::ReceiveMessage(r) if r.messages.len() == 1));
        // Wait for visibility expiry so the engine redrives into tenant-dlq with DeadLetterSourceArn = system queue.
        let redriven = engine
            .receive_message(&ReceiveMessageReq {
                queue_url: dlq_url.clone(),
                max_number_of_messages: Some(1),
                visibility_timeout: Some(0),
                wait_time_seconds: Some(3),
                attribute_names: vec!["All".into()],
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(redriven.messages.len(), 1);
        assert_eq!(
            redriven.messages[0]
                .attributes
                .get("DeadLetterSourceArn")
                .map(String::as_str),
            // `DeadLetterSourceArn` is an AWS SQS wire attribute.
            Some(
                queue_aws_arn(
                    "us-east-1",
                    SYSTEM_QUEUE_NAMESPACE,
                    FUNCTION_ASYNC_QUEUE_NAME
                )
                .as_str()
            )
        );

        // Clear RedrivePolicy so list_dlq_source_queues(&dlq_arn) is empty.
        call_rpc(
            &handler,
            PeerRole::Controller,
            &SqsRpcRequest::SetQueueAttributes(SetQueueAttributesReq {
                queue_url: sys_url.clone(),
                attributes: BTreeMap::from([("RedrivePolicy".into(), String::new())]),
            }),
        )
        .await
        .unwrap();

        // StartMessageMoveTask with omitted destination_arn must fail in engine without moving to _gamja.function.async.
        let started = call_rpc(&handler, PeerRole::GatewaySqs, &omitted_move)
            .await
            .unwrap();
        assert!(matches!(started, SqsRpcResponse::StartMessageMoveTask(_)));

        let task = wait_move_task_settled(&engine, &dlq_arn).await;
        assert_eq!(task.status, "FAILED");
        assert_eq!(task.approximate_number_of_messages_moved, 0);

        // System queue received 0 messages, and the message remains in tenant-dlq.
        let sys_recv = engine
            .receive_message(&ReceiveMessageReq {
                queue_url: sys_url,
                max_number_of_messages: Some(1),
                wait_time_seconds: Some(0),
                ..Default::default()
            })
            .await
            .unwrap();
        assert!(sys_recv.messages.is_empty());

        let dlq_recv = engine
            .receive_message(&ReceiveMessageReq {
                queue_url: dlq_url,
                max_number_of_messages: Some(1),
                wait_time_seconds: Some(0),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(dlq_recv.messages.len(), 1);
    }

    #[tokio::test]
    async fn peek_and_cursor_move_share_exclusive_move_task_claims() {
        let (_dir, engine, handler) = open_test_engine();
        let fn_role = PeerRole::GatewayFunction;
        let SqsRpcResponse::CreateQueue(src) = call_rpc(
            &handler,
            fn_role,
            &create_queue_req(
                SYSTEM_QUEUE_NAMESPACE,
                function_account_dlq_queue_name("acct-peek"),
                BTreeMap::new(),
            ),
        )
        .await
        .unwrap() else {
            panic!("expected CreateQueue");
        };
        let SqsRpcResponse::CreateQueue(dst) = call_rpc(
            &handler,
            fn_role,
            &create_queue_req(
                SYSTEM_QUEUE_NAMESPACE,
                FUNCTION_ASYNC_QUEUE_NAME,
                BTreeMap::new(),
            ),
        )
        .await
        .unwrap() else {
            panic!("expected CreateQueue");
        };

        // Finding 1: GatewayFunction can upgrade pre-existing _gamja.function.async via SetQueueAttributes.
        let mut upgrade_attrs = redrive_attrs(&src.queue_arn, 100);
        upgrade_attrs.insert("MessageRetentionPeriod".into(), "86400".into());
        call_rpc(
            &handler,
            fn_role,
            &SqsRpcRequest::SetQueueAttributes(SetQueueAttributesReq {
                queue_url: dst.queue_url.clone(),
                attributes: upgrade_attrs,
            }),
        )
        .await
        .unwrap();

        // Tenant gateways cannot call PeekMessages or ClaimMessageByCursor even on tenant queues.
        assert_denied(
            &handler,
            &[PeerRole::GatewaySqs],
            &[
                peek_req(&src.queue_url, 5, None),
                claim_req(&src.queue_url, "00000000000000000001", "m1"),
            ],
        )
        .await;

        // Enqueue 7 messages across cells.
        for i in 0..7 {
            engine
                .send_message(&SendMessageReq {
                    queue_url: src.queue_url.clone(),
                    message_body: format!("dlq-msg-{i}"),
                    ..Default::default()
                })
                .await
                .unwrap();
        }

        // Paginate via PeekMessages (page size 3 -> 3 + 3 + 1 = 7) without mutating visibility or receive count.
        let mut seen = Vec::new();
        let mut cursor = None;
        loop {
            let SqsRpcResponse::PeekMessages(page) = call_rpc(
                &handler,
                fn_role,
                &peek_req(&src.queue_url, 3, cursor.clone()),
            )
            .await
            .unwrap() else {
                panic!("expected PeekMessages");
            };
            for item in page.messages {
                assert_eq!(
                    item.message
                        .attributes
                        .get("ApproximateReceiveCount")
                        .map(String::as_str),
                    Some("0"),
                    "peek must not increment ApproximateReceiveCount"
                );
                seen.push(item);
            }
            if page.next_cursor.is_none() {
                break;
            }
            cursor = page.next_cursor;
        }
        assert_eq!(seen.len(), 7);

        // A mismatched message ID cannot claim a source record.
        let target = &seen[3];
        assert!(matches!(
            call_rpc(&handler, fn_role, &claim_req(&src.queue_url, &target.cursor, "wrong-id"))
                .await
                .unwrap(),
            SqsRpcResponse::ClaimMessageByCursor(r) if r.message.is_none()
        ));

        // An exact cursor claim succeeds once; a repeat while claimed returns None.
        let exact_claim = claim_req(&src.queue_url, &target.cursor, &target.message.message_id);
        let SqsRpcResponse::ClaimMessageByCursor(claimed_once) =
            call_rpc(&handler, fn_role, &exact_claim).await.unwrap()
        else {
            panic!("expected ClaimMessageByCursor");
        };
        let claimed_msg = claimed_once.message.expect("claimed message");
        assert_eq!(claimed_msg.message_id, target.message.message_id);
        assert!(matches!(
            call_rpc(&handler, fn_role, &exact_claim).await.unwrap(),
            SqsRpcResponse::ClaimMessageByCursor(r) if r.message.is_none()
        ));

        // Send to destination via SendMessage, then ack source via DeleteMessage.
        call_rpc(
            &handler,
            fn_role,
            &SqsRpcRequest::SendMessage(SendMessageReq {
                queue_url: dst.queue_url.clone(),
                message_body: claimed_msg.body.clone(),
                message_attributes: claimed_msg.message_attributes.clone(),
                delay_seconds: Some(0),
                ..Default::default()
            }),
        )
        .await
        .unwrap();
        call_rpc(
            &handler,
            fn_role,
            &SqsRpcRequest::DeleteMessage(DeleteMessageReq {
                queue_url: src.queue_url.clone(),
                receipt_handle: claimed_msg.receipt_handle.clone(),
            }),
        )
        .await
        .unwrap();

        // Remaining 6 messages are all still visible (not inflight) and immediately movable via StartMessageMoveTask.
        let attrs = engine
            .get_queue_attributes(&GetQueueAttributesReq {
                queue_url: src.queue_url.clone(),
                attribute_names: vec![
                    "ApproximateNumberOfMessages".into(),
                    "ApproximateNumberOfMessagesNotVisible".into(),
                ],
            })
            .await
            .unwrap();
        assert_eq!(
            attrs
                .attributes
                .get("ApproximateNumberOfMessages")
                .map(String::as_str),
            Some("6")
        );
        assert_eq!(
            attrs
                .attributes
                .get("ApproximateNumberOfMessagesNotVisible")
                .map(String::as_str),
            Some("0")
        );

        let moved = call_rpc(
            &handler,
            fn_role,
            &SqsRpcRequest::StartMessageMoveTask(StartMessageMoveTaskReq {
                source_arn: src.queue_arn.clone(),
                destination_arn: Some(dst.queue_arn.clone()),
                max_number_of_messages_per_second: None,
            }),
        )
        .await
        .unwrap();
        assert!(matches!(moved, SqsRpcResponse::StartMessageMoveTask(_)));

        let task = wait_move_task_settled(&engine, &src.queue_arn).await;
        assert_eq!(task.status, "COMPLETED");
        assert_eq!(task.approximate_number_of_messages_moved, 6);

        let destination = engine
            .get_queue_attributes(&GetQueueAttributesReq {
                queue_url: dst.queue_url,
                attribute_names: vec!["ApproximateNumberOfMessages".into()],
            })
            .await
            .unwrap();
        assert_eq!(destination.attributes["ApproximateNumberOfMessages"], "7");
    }
}
