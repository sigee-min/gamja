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
        slab::{CompactReport, ExtentPtr, SlabPort},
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
    use model::{Error, cdc::Sketch};
    use pki::PeerPrincipal;
    use std::{collections::BTreeMap, io::Read};
    use table::engine::TableEngine;
    use volume::{Limits, Store, device::Group};

    struct InlineSlab;
    impl SlabPort for InlineSlab {
        fn put(&self, _: &[u8]) -> Result<ExtentPtr> {
            unreachable!()
        }
        fn put_batch(&self, _: &[(&[u8], Sketch)]) -> Result<Vec<ExtentPtr>> {
            unreachable!()
        }
        fn put_stream(&self, _: &mut dyn Read) -> Result<Vec<ExtentPtr>> {
            unreachable!()
        }
        fn put_aligned(&self, _: &[u8], _: usize) -> Result<Vec<ExtentPtr>> {
            unreachable!()
        }
        fn pin(&self, _: &ExtentPtr) -> Result<ExtentPtr> {
            unreachable!()
        }
        fn get(&self, _: &ExtentPtr) -> Result<Bytes> {
            unreachable!()
        }
        fn get_batch(&self, _: &[ExtentPtr]) -> Result<Vec<Bytes>> {
            unreachable!()
        }
        fn release(&self, _: &ExtentPtr) -> Result<()> {
            unreachable!()
        }
        fn compact(&self) -> Result<CompactReport> {
            unreachable!()
        }
    }

    fn open_test_engine() -> (tempfile::TempDir, Arc<SqsEngine>, SqsRouteHandler) {
        let dir = tempfile::tempdir().unwrap();
        let group = Group::create_image(dir.path().join("sqs.img"), 32 << 20).unwrap();
        let (engine, handler) = test_engine_from_group(group);
        (dir, engine, handler)
    }

    fn test_engine_from_group(group: Group) -> (Arc<SqsEngine>, SqsRouteHandler) {
        let store = Arc::new(Store::new(group, Limits::default()).unwrap());
        let slab: Arc<dyn SlabPort> = Arc::new(InlineSlab);
        let tables = Arc::new(TableEngine::new(
            store.clone(),
            slab.clone(),
            contracts::branch::BranchFrameFormatSource::new_gjbr02(),
        ));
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

        // 1. Minimal required operations succeed on (_gamja, _gamja.function.async).
        let created = call_rpc(
            &handler,
            PeerRole::GatewayFunction,
            &SqsRpcRequest::CreateQueue(CreateQueueReq {
                namespace: SYSTEM_QUEUE_NAMESPACE.into(),
                queue_name: FUNCTION_ASYNC_QUEUE_NAME.into(),
                ..Default::default()
            }),
        )
        .await
        .unwrap();
        assert!(matches!(created, SqsRpcResponse::CreateQueue(_)));

        assert!(matches!(
            call_rpc(
                &handler,
                PeerRole::GatewayFunction,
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
            call_rpc(
                &handler,
                PeerRole::GatewayFunction,
                &SqsRpcRequest::SendMessage(SendMessageReq {
                    queue_url: sys_url.clone(),
                    message_body: r#"{"ok":true}"#.into(),
                    ..Default::default()
                }),
            )
            .await
            .unwrap(),
            SqsRpcResponse::SendMessage(_)
        ));
        let received = call_rpc(
            &handler,
            PeerRole::GatewayFunction,
            &SqsRpcRequest::ReceiveMessage(ReceiveMessageReq {
                queue_url: sys_url.clone(),
                max_number_of_messages: Some(1),
                ..Default::default()
            }),
        )
        .await
        .unwrap();
        let SqsRpcResponse::ReceiveMessage(recv) = received else {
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
        assert!(
            matches!(call_rpc(&handler,PeerRole::GatewayFunction,&claim).await.unwrap(),SqsRpcResponse::ExecutionAdmitted(a) if a.ordinal==1)
        );
        assert!(matches!(
            call_rpc(&handler, PeerRole::GatewayFunction, &claim)
                .await
                .unwrap(),
            SqsRpcResponse::SqsErr(_)
        ));
        assert!(matches!(
            call_rpc(
                &handler,
                PeerRole::GatewayFunction,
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
                PeerRole::GatewayFunction,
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
                PeerRole::GatewayFunction,
                &SqsRpcRequest::CreateQueue(CreateQueueReq {
                    namespace: SYSTEM_QUEUE_NAMESPACE.into(),
                    queue_name: "_gamja.function.dlq.acme".into(),
                    ..Default::default()
                }),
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
                PeerRole::GatewayFunction,
                &SqsRpcRequest::SetQueueAttributes(SetQueueAttributesReq {
                    queue_url: sys_url.clone(),
                    attributes: BTreeMap::from([(
                        "RedrivePolicy".into(),
                        format!(r#"{{"deadLetterTargetArn":"{dlq_arn}","maxReceiveCount":100}}"#),
                    )]),
                }),
            )
            .await
            .unwrap(),
            SqsRpcResponse::Ack
        ));
        assert!(matches!(
            call_rpc(
                &handler,
                PeerRole::GatewayFunction,
                &SqsRpcRequest::PeekMessages(PeekMessagesReq {
                    queue_url: sys_url.clone(),
                    max_number_of_messages: Some(10),
                    cursor: None,
                }),
            )
            .await
            .unwrap(),
            SqsRpcResponse::PeekMessages(_)
        ));
        assert!(matches!(
            call_rpc(
                &handler,
                PeerRole::GatewayFunction,
                &SqsRpcRequest::ClaimMessageByCursor(ClaimMessageByCursorReq {
                    queue_url: sys_url.clone(),
                    cursor: "00000000000000000001".into(),
                    message_id: "nonexistent".into(),
                    visibility_timeout: Some(30),
                }),
            )
            .await
            .unwrap(),
            SqsRpcResponse::ClaimMessageByCursor(_)
        ));
        assert!(matches!(
            call_rpc(
                &handler,
                PeerRole::GatewayFunction,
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
        let mut bad_redrive = BTreeMap::new();
        bad_redrive.insert(
            "RedrivePolicy".into(),
            format!(r#"{{"deadLetterTargetArn":"{tenant_arn}","maxReceiveCount":1}}"#),
        );
        let denied = [
            // Wrong namespace despite _gamja.function.* name.
            SqsRpcRequest::CreateQueue(CreateQueueReq {
                namespace: "root".into(),
                queue_name: FUNCTION_ASYNC_QUEUE_NAME.into(),
                ..Default::default()
            }),
            SqsRpcRequest::GetQueueUrl(GetQueueUrlReq {
                namespace: SYSTEM_QUEUE_NAMESPACE.into(),
                queue_name: FUNCTION_ASYNC_QUEUE_NAME.into(),
                queue_owner_aws_account_id: Some("root".into()),
            }),
            SqsRpcRequest::SendMessage(SendMessageReq {
                queue_url: format!("/root/{FUNCTION_ASYNC_QUEUE_NAME}"),
                message_body: "x".into(),
                ..Default::default()
            }),
            // Wrong prefix despite _gamja namespace.
            SqsRpcRequest::CreateQueue(CreateQueueReq {
                namespace: SYSTEM_QUEUE_NAMESPACE.into(),
                queue_name: "_gamja.other.queue".into(),
                ..Default::default()
            }),
            SqsRpcRequest::ReceiveMessage(ReceiveMessageReq {
                queue_url: format!("/{SYSTEM_QUEUE_NAMESPACE}/orders"),
                ..Default::default()
            }),
            // Cross-scope RedrivePolicy on CreateQueue / SetQueueAttributes and tenant Peek/DeleteByCursor.
            SqsRpcRequest::CreateQueue(CreateQueueReq {
                namespace: SYSTEM_QUEUE_NAMESPACE.into(),
                queue_name: "_gamja.function.dlq".into(),
                attributes: bad_redrive.clone(),
                ..Default::default()
            }),
            SqsRpcRequest::SetQueueAttributes(SetQueueAttributesReq {
                queue_url: sys_url.clone(),
                attributes: bad_redrive,
            }),
            SqsRpcRequest::SetQueueAttributes(SetQueueAttributesReq {
                queue_url: "/root/orders".into(),
                attributes: BTreeMap::new(),
            }),
            SqsRpcRequest::PeekMessages(PeekMessagesReq {
                queue_url: "/root/orders".into(),
                max_number_of_messages: Some(10),
                cursor: None,
            }),
            SqsRpcRequest::ClaimMessageByCursor(ClaimMessageByCursorReq {
                queue_url: "/root/orders".into(),
                cursor: "00000000000000000001".into(),
                message_id: "x".into(),
                visibility_timeout: Some(30),
            }),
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
        for req in &denied {
            assert!(
                matches!(
                    call_rpc(&handler, PeerRole::GatewayFunction, req).await,
                    Err(Error::Unauthorized)
                ),
                "GatewayFunction unexpectedly allowed for {req:?}"
            );
        }
    }

    #[tokio::test]
    async fn tenant_gateways_cannot_touch_internal_system_queues_across_all_ops() {
        let (_dir, engine, handler) = open_test_engine();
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
            &SqsRpcRequest::CreateQueue(CreateQueueReq {
                namespace: SYSTEM_QUEUE_NAMESPACE.into(),
                queue_name: FUNCTION_ASYNC_QUEUE_NAME.into(),
                ..Default::default()
            }),
        )
        .await
        .unwrap();
        call_rpc(
            &handler,
            PeerRole::GatewaySqs,
            &SqsRpcRequest::CreateQueue(CreateQueueReq {
                namespace: "root".into(),
                queue_name: "orders".into(),
                ..Default::default()
            }),
        )
        .await
        .unwrap();

        // Create a real move task on the system queue via Controller so CancelMessageMoveTask is tested against a live handle.
        let sys_move_handle = match call_rpc(
            &handler,
            PeerRole::Controller,
            &SqsRpcRequest::StartMessageMoveTask(StartMessageMoveTaskReq {
                source_arn: sys_arn.clone(),
                destination_arn: Some(sys_arn.clone()),
                ..Default::default()
            }),
        )
        .await
        .unwrap()
        {
            SqsRpcResponse::StartMessageMoveTask(r) => r.task_handle,
            other => panic!("unexpected response: {other:?}"),
        };
        let _ = engine;

        let mut redrive_to_sys = BTreeMap::new();
        redrive_to_sys.insert(
            "RedrivePolicy".into(),
            format!(r#"{{"deadLetterTargetArn":"{sys_arn}","maxReceiveCount":1}}"#),
        );
        let mut allow_sys = BTreeMap::new();
        allow_sys.insert(
            "RedriveAllowPolicy".into(),
            format!(r#"{{"redrivePermission":"byQueue","sourceQueueArns":["{sys_arn}"]}}"#),
        );

        let denied = [
            SqsRpcRequest::CreateQueue(CreateQueueReq {
                namespace: SYSTEM_QUEUE_NAMESPACE.into(),
                queue_name: "anything".into(),
                ..Default::default()
            }),
            SqsRpcRequest::CreateQueue(CreateQueueReq {
                namespace: "root".into(),
                queue_name: FUNCTION_ASYNC_QUEUE_NAME.into(),
                ..Default::default()
            }),
            SqsRpcRequest::CreateQueue(CreateQueueReq {
                namespace: "root".into(),
                queue_name: "tenant-linked".into(),
                attributes: redrive_to_sys.clone(),
                ..Default::default()
            }),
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
            SqsRpcRequest::GetQueueAuthzInfo {
                queue_url: sys_url.clone(),
            },
            SqsRpcRequest::SendMessage(SendMessageReq {
                queue_url: "".into(),
                message_body: "bad".into(),
                ..Default::default()
            }),
            SqsRpcRequest::PeekMessages(PeekMessagesReq {
                queue_url: tenant_url.clone(),
                max_number_of_messages: Some(10),
                cursor: None,
            }),
            SqsRpcRequest::ClaimMessageByCursor(ClaimMessageByCursorReq {
                queue_url: tenant_url.clone(),
                cursor: "00000000000000000001".into(),
                message_id: "x".into(),
                visibility_timeout: Some(30),
            }),
        ];

        for role in [PeerRole::GatewaySqs, PeerRole::GatewayS3] {
            for req in &denied {
                assert!(
                    matches!(
                        call_rpc(&handler, role, req).await,
                        Err(Error::Unauthorized)
                    ),
                    "{role:?} unexpectedly allowed for {req:?}"
                );
            }
        }

        // Legitimate tenant operations still succeed.
        assert!(matches!(
            call_rpc(
                &handler,
                PeerRole::GatewaySqs,
                &SqsRpcRequest::SendMessage(SendMessageReq {
                    queue_url: tenant_url,
                    message_body: "ok".into(),
                    ..Default::default()
                }),
            )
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
            &SqsRpcRequest::CreateQueue(CreateQueueReq {
                namespace: "root".into(),
                queue_name: "tenant-dlq".into(),
                ..Default::default()
            }),
        )
        .await
        .unwrap();
        let mut sys_attrs = BTreeMap::new();
        sys_attrs.insert(
            "RedrivePolicy".into(),
            format!(r#"{{"deadLetterTargetArn":"{dlq_arn}","maxReceiveCount":1}}"#),
        );
        call_rpc(
            &handler,
            PeerRole::Controller,
            &SqsRpcRequest::CreateQueue(CreateQueueReq {
                namespace: SYSTEM_QUEUE_NAMESPACE.into(),
                queue_name: FUNCTION_ASYNC_QUEUE_NAME.into(),
                attributes: sys_attrs,
                ..Default::default()
            }),
        )
        .await
        .unwrap();

        // 1. Queue-metadata fallback: omitted destination_arn resolves to _gamja.function.async -> rejected pre-dispatch.
        assert!(matches!(
            call_rpc(
                &handler,
                PeerRole::GatewaySqs,
                &SqsRpcRequest::StartMessageMoveTask(StartMessageMoveTaskReq {
                    source_arn: dlq_arn.clone(),
                    destination_arn: None,
                    ..Default::default()
                }),
            )
            .await,
            Err(Error::Unauthorized)
        ));

        // 2. Message-metadata DeadLetterSourceArn fallback: redrive one message into tenant-dlq,
        //    then clear RedrivePolicy on the system queue so pre-dispatch fallback list is empty.
        call_rpc(
            &handler,
            PeerRole::Controller,
            &SqsRpcRequest::SendMessage(SendMessageReq {
                queue_url: sys_url.clone(),
                message_body: "poison".into(),
                ..Default::default()
            }),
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
        let mut clear = BTreeMap::new();
        clear.insert("RedrivePolicy".into(), String::new());
        call_rpc(
            &handler,
            PeerRole::Controller,
            &SqsRpcRequest::SetQueueAttributes(SetQueueAttributesReq {
                queue_url: sys_url.clone(),
                attributes: clear,
            }),
        )
        .await
        .unwrap();

        // StartMessageMoveTask with omitted destination_arn must fail in engine without moving to _gamja.function.async.
        let started = call_rpc(
            &handler,
            PeerRole::GatewaySqs,
            &SqsRpcRequest::StartMessageMoveTask(StartMessageMoveTaskReq {
                source_arn: dlq_arn.clone(),
                destination_arn: None,
                ..Default::default()
            }),
        )
        .await
        .unwrap();
        assert!(matches!(started, SqsRpcResponse::StartMessageMoveTask(_)));

        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            let tasks = engine
                .list_message_move_tasks(&ListMessageMoveTasksReq {
                    source_arn: dlq_arn.clone(),
                    max_results: Some(5),
                })
                .await
                .unwrap();
            if let Some(task) = tasks.results.first()
                && task.status != "RUNNING"
            {
                assert_eq!(task.status, "FAILED");
                assert_eq!(task.approximate_number_of_messages_moved, 0);
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for move task to fail"
            );
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }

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
        let src = call_rpc(
            &handler,
            PeerRole::GatewayFunction,
            &SqsRpcRequest::CreateQueue(CreateQueueReq {
                namespace: SYSTEM_QUEUE_NAMESPACE.into(),
                queue_name: function_account_dlq_queue_name("acct-peek"),
                attributes: BTreeMap::new(),
                tags: BTreeMap::new(),
            }),
        )
        .await
        .unwrap();
        let SqsRpcResponse::CreateQueue(src) = src else {
            panic!("expected CreateQueue");
        };
        let dst = call_rpc(
            &handler,
            PeerRole::GatewayFunction,
            &SqsRpcRequest::CreateQueue(CreateQueueReq {
                namespace: SYSTEM_QUEUE_NAMESPACE.into(),
                queue_name: FUNCTION_ASYNC_QUEUE_NAME.into(),
                attributes: BTreeMap::new(),
                tags: BTreeMap::new(),
            }),
        )
        .await
        .unwrap();
        let SqsRpcResponse::CreateQueue(dst) = dst else {
            panic!("expected CreateQueue");
        };

        // Finding 1: GatewayFunction can upgrade pre-existing _gamja.function.async via SetQueueAttributes.
        let mut upgrade_attrs = BTreeMap::new();
        upgrade_attrs.insert("MessageRetentionPeriod".into(), "86400".into());
        upgrade_attrs.insert(
            "RedrivePolicy".into(),
            serde_json::json!({
                "deadLetterTargetArn": src.queue_arn,
                "maxReceiveCount": 100
            })
            .to_string(),
        );
        call_rpc(
            &handler,
            PeerRole::GatewayFunction,
            &SqsRpcRequest::SetQueueAttributes(SetQueueAttributesReq {
                queue_url: dst.queue_url.clone(),
                attributes: upgrade_attrs,
            }),
        )
        .await
        .unwrap();

        // Tenant gateways cannot call PeekMessages or ClaimMessageByCursor even on tenant queues.
        assert!(matches!(
            call_rpc(
                &handler,
                PeerRole::GatewaySqs,
                &SqsRpcRequest::PeekMessages(PeekMessagesReq {
                    queue_url: src.queue_url.clone(),
                    max_number_of_messages: Some(5),
                    cursor: None,
                }),
            )
            .await,
            Err(model::Error::Unauthorized)
        ));
        assert!(matches!(
            call_rpc(
                &handler,
                PeerRole::GatewaySqs,
                &SqsRpcRequest::ClaimMessageByCursor(ClaimMessageByCursorReq {
                    queue_url: src.queue_url.clone(),
                    cursor: "00000000000000000001".into(),
                    message_id: "m1".into(),
                    visibility_timeout: Some(30),
                }),
            )
            .await,
            Err(model::Error::Unauthorized)
        ));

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
            let resp = call_rpc(
                &handler,
                PeerRole::GatewayFunction,
                &SqsRpcRequest::PeekMessages(PeekMessagesReq {
                    queue_url: src.queue_url.clone(),
                    max_number_of_messages: Some(3),
                    cursor: cursor.clone(),
                }),
            )
            .await
            .unwrap();
            let SqsRpcResponse::PeekMessages(page) = resp else {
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
        let mismatch = call_rpc(
            &handler,
            PeerRole::GatewayFunction,
            &SqsRpcRequest::ClaimMessageByCursor(ClaimMessageByCursorReq {
                queue_url: src.queue_url.clone(),
                cursor: target.cursor.clone(),
                message_id: "wrong-id".into(),
                visibility_timeout: Some(30),
            }),
        )
        .await
        .unwrap();
        assert!(matches!(
            mismatch,
            SqsRpcResponse::ClaimMessageByCursor(r) if r.message.is_none()
        ));

        // An exact cursor claim succeeds once; a repeat while claimed returns None.
        let claimed_once = call_rpc(
            &handler,
            PeerRole::GatewayFunction,
            &SqsRpcRequest::ClaimMessageByCursor(ClaimMessageByCursorReq {
                queue_url: src.queue_url.clone(),
                cursor: target.cursor.clone(),
                message_id: target.message.message_id.clone(),
                visibility_timeout: Some(30),
            }),
        )
        .await
        .unwrap();
        let SqsRpcResponse::ClaimMessageByCursor(claimed_once) = claimed_once else {
            panic!("expected ClaimMessageByCursor");
        };
        let claimed_msg = claimed_once.message.expect("claimed message");
        assert_eq!(claimed_msg.message_id, target.message.message_id);
        let claimed_again = call_rpc(
            &handler,
            PeerRole::GatewayFunction,
            &SqsRpcRequest::ClaimMessageByCursor(ClaimMessageByCursorReq {
                queue_url: src.queue_url.clone(),
                cursor: target.cursor.clone(),
                message_id: target.message.message_id.clone(),
                visibility_timeout: Some(30),
            }),
        )
        .await
        .unwrap();
        assert!(matches!(
            claimed_again,
            SqsRpcResponse::ClaimMessageByCursor(r) if r.message.is_none()
        ));

        // Send to destination via SendMessage, then ack source via DeleteMessage.
        call_rpc(
            &handler,
            PeerRole::GatewayFunction,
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
            PeerRole::GatewayFunction,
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
            PeerRole::GatewayFunction,
            &SqsRpcRequest::StartMessageMoveTask(StartMessageMoveTaskReq {
                source_arn: src.queue_arn.clone(),
                destination_arn: Some(dst.queue_arn.clone()),
                max_number_of_messages_per_second: None,
            }),
        )
        .await
        .unwrap();
        assert!(matches!(moved, SqsRpcResponse::StartMessageMoveTask(_)));

        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            let tasks = engine
                .list_message_move_tasks(&ListMessageMoveTasksReq {
                    source_arn: src.queue_arn.clone(),
                    max_results: Some(5),
                })
                .await
                .unwrap();
            if let Some(task) = tasks.results.first()
                && task.status == "COMPLETED"
            {
                assert_eq!(task.approximate_number_of_messages_moved, 6);
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for move task to complete"
            );
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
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
