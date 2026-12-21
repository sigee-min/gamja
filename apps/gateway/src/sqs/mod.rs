//! Stateless dual AWS SQS (`awsJson1_0` + `2012-11-05` Query XML) HTTP gateway (`:8085` + `:9090`).

pub mod auth_sigv4;
mod config;
mod error;
pub mod gateway;
mod wire_json;
mod wire_xml;

pub use config::SqsGatewayConfig;
pub use gateway::SqsGatewayNode;

use contracts::sqs::{SqsOperation as Op, SqsRpcRequest as Req, *};
use gateway_kit::GatewayRuntime;
use std::collections::BTreeMap;

type MsgAttrs = BTreeMap<String, SqsMessageAttributeValue>;

trait SqsRequestReader {
    fn url(&self) -> SqsResult<String>;
    fn req(&self, key: &str) -> SqsResult<String>;
    fn opt(&self, key: &str) -> SqsResult<Option<String>>;
    fn opt_u32(&self, key: &str) -> SqsResult<Option<u32>>;
    fn req_u32(&self, key: &str) -> SqsResult<u32> {
        self.opt_u32(key)?
            .ok_or_else(|| SqsError::missing_param(format!("Missing {key}")))
    }
    fn list(&self, jk: &str, qk: &str) -> SqsResult<Vec<String>>;
    fn map(&self, jk: &str, qk: &str, kn: &str, vn: &str) -> SqsResult<BTreeMap<String, String>>;
    fn attrs(&self, jk: &str, qk: &str) -> SqsResult<MsgAttrs>;
    fn batch<T>(&self, qk: &str, f: impl Fn(&Self) -> SqsResult<T>) -> SqsResult<Vec<T>>;
}

fn build_sqs_request<R: SqsRequestReader>(op: Op, r: &R) -> SqsResult<Req> {
    let url = || r.url();
    Ok(match op {
        Op::CreateQueue => Req::CreateQueue(CreateQueueReq {
            namespace: String::new(),
            queue_name: r.req("QueueName")?,
            attributes: r.map("Attributes", "Attribute", "Name", "Value")?,
            tags: r.map("tags", "Tag", "Key", "Value")?,
        }),
        Op::DeleteQueue => Req::DeleteQueue(DeleteQueueReq { queue_url: url()? }),
        Op::GetQueueUrl => Req::GetQueueUrl(GetQueueUrlReq {
            namespace: String::new(),
            queue_name: r.req("QueueName")?,
            queue_owner_aws_account_id: r.opt("QueueOwnerAWSAccountId")?,
        }),
        Op::GetQueueAttributes => Req::GetQueueAttributes(GetQueueAttributesReq {
            queue_url: url()?,
            attribute_names: r.list("AttributeNames", "AttributeName")?,
        }),
        Op::SetQueueAttributes => Req::SetQueueAttributes(SetQueueAttributesReq {
            queue_url: url()?,
            attributes: r.map("Attributes", "Attribute", "Name", "Value")?,
        }),
        Op::ListQueues => Req::ListQueues(ListQueuesReq {
            namespace: String::new(),
            queue_name_prefix: r.opt("QueueNamePrefix")?,
            next_token: r.opt("NextToken")?,
            max_results: r.opt_u32("MaxResults")?,
        }),
        Op::PurgeQueue => Req::PurgeQueue(PurgeQueueReq { queue_url: url()? }),
        Op::SendMessage => Req::SendMessage(SendMessageReq {
            queue_url: url()?,
            message_body: r.req("MessageBody")?,
            delay_seconds: r.opt_u32("DelaySeconds")?,
            message_attributes: r.attrs("MessageAttributes", "MessageAttribute")?,
            message_system_attributes: r
                .attrs("MessageSystemAttributes", "MessageSystemAttribute")?,
            message_deduplication_id: r.opt("MessageDeduplicationId")?,
            message_group_id: r.opt("MessageGroupId")?,
        }),
        Op::SendMessageBatch => Req::SendMessageBatch(SendMessageBatchReq {
            queue_url: url()?,
            entries: r.batch("SendMessageBatchRequestEntry", |e| {
                Ok(SendMessageBatchEntry {
                    id: e.req("Id")?,
                    message_body: e.req("MessageBody")?,
                    delay_seconds: e.opt_u32("DelaySeconds")?,
                    message_attributes: e.attrs("MessageAttributes", "MessageAttribute")?,
                    message_system_attributes: e
                        .attrs("MessageSystemAttributes", "MessageSystemAttribute")?,
                    message_deduplication_id: e.opt("MessageDeduplicationId")?,
                    message_group_id: e.opt("MessageGroupId")?,
                })
            })?,
        }),
        Op::ReceiveMessage => {
            let mut attribute_names = r.list("AttributeNames", "AttributeName")?;
            let message_system_attribute_names =
                r.list("MessageSystemAttributeNames", "MessageSystemAttributeName")?;
            attribute_names.extend(message_system_attribute_names.iter().cloned());
            Req::ReceiveMessage(ReceiveMessageReq {
                queue_url: url()?,
                attribute_names,
                message_system_attribute_names,
                message_attribute_names: r.list("MessageAttributeNames", "MessageAttributeName")?,
                max_number_of_messages: r.opt_u32("MaxNumberOfMessages")?,
                visibility_timeout: r.opt_u32("VisibilityTimeout")?,
                wait_time_seconds: r.opt_u32("WaitTimeSeconds")?,
                receive_request_attempt_id: r.opt("ReceiveRequestAttemptId")?,
            })
        }
        Op::DeleteMessage => Req::DeleteMessage(DeleteMessageReq {
            queue_url: url()?,
            receipt_handle: r.req("ReceiptHandle")?,
        }),
        Op::DeleteMessageBatch => Req::DeleteMessageBatch(DeleteMessageBatchReq {
            queue_url: url()?,
            entries: r.batch("DeleteMessageBatchRequestEntry", |e| {
                Ok(DeleteMessageBatchEntry {
                    id: e.req("Id")?,
                    receipt_handle: e.req("ReceiptHandle")?,
                })
            })?,
        }),
        Op::ChangeMessageVisibility => Req::ChangeMessageVisibility(ChangeMessageVisibilityReq {
            execution: None,
            queue_url: url()?,
            receipt_handle: r.req("ReceiptHandle")?,
            visibility_timeout: r.req_u32("VisibilityTimeout")?,
        }),
        Op::ChangeMessageVisibilityBatch => {
            Req::ChangeMessageVisibilityBatch(ChangeMessageVisibilityBatchReq {
                queue_url: url()?,
                entries: r.batch("ChangeMessageVisibilityBatchRequestEntry", |e| {
                    Ok(ChangeMessageVisibilityBatchEntry {
                        id: e.req("Id")?,
                        receipt_handle: e.req("ReceiptHandle")?,
                        visibility_timeout: e.req_u32("VisibilityTimeout")?,
                    })
                })?,
            })
        }
        Op::AddPermission => Req::AddPermission(AddPermissionReq {
            queue_url: url()?,
            label: r.req("Label")?,
            aws_account_ids: r.list("AWSAccountIds", "AWSAccountId")?,
            actions: r.list("Actions", "ActionName")?,
        }),
        Op::RemovePermission => Req::RemovePermission(RemovePermissionReq {
            queue_url: url()?,
            label: r.req("Label")?,
        }),
        Op::TagQueue => Req::TagQueue(TagQueueReq {
            queue_url: url()?,
            tags: r.map("Tags", "Tag", "Key", "Value")?,
        }),
        Op::UntagQueue => Req::UntagQueue(UntagQueueReq {
            queue_url: url()?,
            tag_keys: r.list("TagKeys", "TagKey")?,
        }),
        Op::ListQueueTags => Req::ListQueueTags(ListQueueTagsReq { queue_url: url()? }),
        Op::ListDeadLetterSourceQueues => {
            Req::ListDeadLetterSourceQueues(ListDeadLetterSourceQueuesReq {
                queue_url: url()?,
                next_token: r.opt("NextToken")?,
                max_results: r.opt_u32("MaxResults")?,
            })
        }
        Op::StartMessageMoveTask => Req::StartMessageMoveTask(StartMessageMoveTaskReq {
            source_arn: r.req("SourceArn")?,
            destination_arn: r.opt("DestinationArn")?,
            max_number_of_messages_per_second: r.opt_u32("MaxNumberOfMessagesPerSecond")?,
        }),
        Op::CancelMessageMoveTask => Req::CancelMessageMoveTask(CancelMessageMoveTaskReq {
            task_handle: r.req("TaskHandle")?,
        }),
        Op::ListMessageMoveTasks => Req::ListMessageMoveTasks(ListMessageMoveTasksReq {
            source_arn: r.req("SourceArn")?,
            max_results: r.opt_u32("MaxResults")?,
        }),
        Op::PeekMessages
        | Op::ClaimMessageByCursor
        | Op::SendRedrivenMessage
        | Op::SendMessageById
        | Op::GetQueueAuthzInfo => {
            return Err(SqsError::new(
                SqsErrorCode::UnsupportedOperation,
                "Internal SQS operations are not exposed by the AWS HTTP gateway",
            ));
        }
    })
}

crate::impl_async_gateway!(
    SqsGatewayNode,
    SqsGatewayConfig,
    "gamja-gw-sqs",
    "http",
    http_addr,
    |config| GatewayRuntime::from_io_limits(config.io_worker_threads, config.max_blocking_workers),
    |node| node
        .lifecycle
        .exit_future("SQS HTTP listener stopped unexpectedly"),
);
