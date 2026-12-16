//! Unit test for #589: `bind_caller_namespace` + `authz_context` binds the authenticated caller
//! namespace before building the canonical queue ARN for both JSON and Query wire decoders.
//! Stateful HTTP namespace-authz and queue-policy suites run in `apps/gateway-e2e` against `sqs::SqsEngine`.

use crate::{
    gateway::authz::{authz_context, bind_caller_namespace},
    wire_json::decode_json_request,
    wire_xml::decode_query_request,
};
use contracts::sqs::{
    QueueAuthzInfo, SqsError, SqsErrorCode, SqsFuture, SqsPort, SqsResult, SqsRpcRequest,
    parse_queue_url_parts,
};
use gateway_kit::security::FrontDoorTransport;

/// Non-storing `SqsPort` resolving static authz metadata for pure `authz_context` unit tests.
struct StaticAuthzSqs;

impl SqsPort for StaticAuthzSqs {
    fn get_queue_authz_info<'a>(&'a self, queue_url: &'a str) -> SqsFuture<'a, QueueAuthzInfo> {
        Box::pin(async move {
            let (ns, name) = parse_queue_url_parts(queue_url, "root")?;
            if matches!(
                (ns.as_str(), name.as_str()),
                ("tenant-a" | "tenant-b", "orders")
            ) {
                Ok(QueueAuthzInfo {
                    queue_arn: format!("arn:aws:sqs:us-east-1:{ns}:{name}"),
                    namespace: ns,
                    policy_json: None,
                })
            } else {
                Err(SqsError::non_existent_queue())
            }
        })
    }
    contracts::reject_sqs_ops! {
        create_queue(contracts::sqs::CreateQueueReq) -> contracts::sqs::CreateQueueResp,
        delete_queue(contracts::sqs::DeleteQueueReq) -> (),
        get_queue_url(contracts::sqs::GetQueueUrlReq) -> contracts::sqs::GetQueueUrlResp,
        get_queue_attributes(contracts::sqs::GetQueueAttributesReq) -> contracts::sqs::GetQueueAttributesResp,
        set_queue_attributes(contracts::sqs::SetQueueAttributesReq) -> (),
        list_queues(contracts::sqs::ListQueuesReq) -> contracts::sqs::ListQueuesResp,
        purge_queue(contracts::sqs::PurgeQueueReq) -> (),
        send_message(contracts::sqs::SendMessageReq) -> contracts::sqs::SendMessageResp,
        send_message_batch(contracts::sqs::SendMessageBatchReq) -> contracts::sqs::SendMessageBatchResp,
        receive_message(contracts::sqs::ReceiveMessageReq) -> contracts::sqs::ReceiveMessageResp,
        delete_message(contracts::sqs::DeleteMessageReq) -> (),
        delete_message_batch(contracts::sqs::DeleteMessageBatchReq) -> contracts::sqs::DeleteMessageBatchResp,
        change_message_visibility(contracts::sqs::ChangeMessageVisibilityReq) -> (),
        change_message_visibility_batch(contracts::sqs::ChangeMessageVisibilityBatchReq) -> contracts::sqs::ChangeMessageVisibilityBatchResp,
        add_permission(contracts::sqs::AddPermissionReq) -> (),
        remove_permission(contracts::sqs::RemovePermissionReq) -> (),
        tag_queue(contracts::sqs::TagQueueReq) -> (),
        untag_queue(contracts::sqs::UntagQueueReq) -> (),
        list_queue_tags(contracts::sqs::ListQueueTagsReq) -> contracts::sqs::ListQueueTagsResp,
        list_dead_letter_source_queues(contracts::sqs::ListDeadLetterSourceQueuesReq) -> contracts::sqs::ListDeadLetterSourceQueuesResp,
        start_message_move_task(contracts::sqs::StartMessageMoveTaskReq) -> contracts::sqs::StartMessageMoveTaskResp,
        cancel_message_move_task(contracts::sqs::CancelMessageMoveTaskReq) -> contracts::sqs::CancelMessageMoveTaskResp,
        list_message_move_tasks(contracts::sqs::ListMessageMoveTasksReq) -> contracts::sqs::ListMessageMoveTasksResp,
    }
}

/// Decode with both wire formats (JSON op + body, Query form), bind `caller_ns`, and build the
/// authorization context exactly as the router does.
async fn bound_ctx(
    backend: &dyn SqsPort,
    caller_ns: Option<&str>,
    json: (&str, serde_json::Value),
    query: (&str, &str),
) -> Vec<SqsResult<(SqsRpcRequest, String)>> {
    let decoded = [
        decode_json_request(json.0, json.1.to_string().as_bytes()),
        decode_query_request(query.0, "", query.1.as_bytes()).map(|(_, r)| r),
    ];
    let mut out = Vec::new();
    for req in decoded {
        let res = async {
            let req = bind_caller_namespace(req?, caller_ns)?;
            let ctx = authz_context(
                backend,
                "us-east-1",
                &req,
                caller_ns,
                FrontDoorTransport::default(),
            )
            .await?;
            Ok((req, ctx.resource_arn))
        }
        .await;
        out.push(res);
    }
    out
}

#[tokio::test]
async fn tenant_caller_binds_namespace_before_building_queue_arn() {
    let backend = StaticAuthzSqs;
    let tenant = Some("tenant-a");
    let arn_a = "arn:gamja:sqs:us-east-1:tenant-a:orders";

    let create = bound_ctx(
        &backend,
        tenant,
        ("CreateQueue", serde_json::json!({ "QueueName": "orders" })),
        ("/", "Action=CreateQueue&QueueName=orders"),
    )
    .await;
    for res in create {
        let (req, arn) = res.unwrap();
        let SqsRpcRequest::CreateQueue(r) = req else {
            panic!("expected CreateQueue")
        };
        assert_eq!(r.namespace, "tenant-a");
        assert_eq!(arn, arn_a);
    }

    let get_same = bound_ctx(
        &backend,
        tenant,
        ("GetQueueUrl", serde_json::json!({ "QueueName": "orders" })),
        ("/", "Action=GetQueueUrl&QueueName=orders"),
    )
    .await;
    for res in get_same {
        assert_eq!(res.unwrap().1, arn_a);
    }

    let get_cross = bound_ctx(
        &backend,
        tenant,
        (
            "GetQueueUrl",
            serde_json::json!({ "QueueName": "orders", "QueueOwnerAWSAccountId": "tenant-b" }),
        ),
        (
            "/",
            "Action=GetQueueUrl&QueueName=orders&QueueOwnerAWSAccountId=tenant-b",
        ),
    )
    .await;
    for res in get_cross {
        assert_eq!(res.unwrap_err().code, SqsErrorCode::AccessDenied);
    }

    let send_same = bound_ctx(
        &backend,
        tenant,
        (
            "SendMessage",
            serde_json::json!({ "QueueUrl": "/tenant-a/orders", "MessageBody": "m" }),
        ),
        ("/tenant-a/orders", "Action=SendMessage&MessageBody=m"),
    )
    .await;
    for res in send_same {
        assert_eq!(res.unwrap().1, arn_a);
    }

    let send_cross = bound_ctx(
        &backend,
        tenant,
        (
            "SendMessage",
            serde_json::json!({ "QueueUrl": "/tenant-b/orders", "MessageBody": "m" }),
        ),
        ("/tenant-b/orders", "Action=SendMessage&MessageBody=m"),
    )
    .await;
    for res in send_cross {
        assert_eq!(res.unwrap_err().code, SqsErrorCode::AccessDenied);
    }

    // A message move may not write into another namespace's queue (`DestinationArn`).
    let src = "arn:aws:sqs:us-east-1:tenant-a:orders";
    for (dest, allowed) in [
        ("arn:aws:sqs:us-east-1:tenant-a:orders", true),
        ("arn:aws:sqs:us-east-1:tenant-b:orders", false),
    ] {
        let moves = bound_ctx(
            &backend,
            tenant,
            (
                "StartMessageMoveTask",
                serde_json::json!({ "SourceArn": src, "DestinationArn": dest }),
            ),
            (
                "/",
                &format!("Action=StartMessageMoveTask&SourceArn={src}&DestinationArn={dest}"),
            ),
        )
        .await;
        for res in moves {
            match (allowed, res) {
                (true, Ok((_, arn))) => assert_eq!(arn, arn_a),
                (false, Err(e)) => assert_eq!(e.code, SqsErrorCode::AccessDenied),
                (_, other) => panic!("destination {dest}: unexpected {other:?}"),
            }
        }
    }

    // Anonymous callers own no namespace: namespace-scoped operations fail closed.
    let anon = bound_ctx(
        &backend,
        None,
        ("CreateQueue", serde_json::json!({ "QueueName": "orders" })),
        ("/", "Action=CreateQueue&QueueName=orders"),
    )
    .await;
    for res in anon {
        assert_eq!(res.unwrap_err().code, SqsErrorCode::AccessDenied);
    }
}
