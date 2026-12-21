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
use std::{collections::BTreeMap, io};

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

type F<'a> = (&'static str, &'static str, V<'a>);
const fn f<'a>(k: &'static str, v: V<'a>) -> F<'a> {
    (k, k, v)
}
const fn fj<'a>(k: &'static str, v: V<'a>) -> F<'a> {
    (k, "", v)
}

#[derive(Clone, Copy)]
enum V<'a> {
    S(&'a str),
    Os(Option<&'a str>),
    U(u64),
    Ou(Option<u64>),
    B(bool),
    B64(Option<&'a [u8]>),
    Sl(&'a [String], bool),
    Bl(&'a [Vec<u8>]),
    M(&'a BTreeMap<String, String>, &'static str, bool),
    A(&'a BTreeMap<String, SqsMessageAttributeValue>),
}

impl V<'_> {
    fn present(self) -> bool {
        match self {
            Self::Os(o) => o.is_some(),
            Self::Ou(o) => o.is_some(),
            Self::B64(o) => o.is_some(),
            Self::Sl(s, omit) => !omit || !s.is_empty(),
            Self::Bl(b) => !b.is_empty(),
            Self::M(m, _, omit) => !omit || !m.is_empty(),
            Self::A(a) => !a.is_empty(),
            Self::S(_) | Self::U(_) | Self::B(_) => true,
        }
    }
}

struct RespOut<'a, W> {
    out: &'a mut W,
    json: bool,
}

impl<W: io::Write> RespOut<'_, W> {
    fn obj(&mut self, fs: &[F<'_>], sort: bool) -> io::Result<()> {
        if self.json {
            wire_json::write_obj(self.out, fs, sort)
        } else {
            wire_xml::write_obj(self.out, fs)
        }
    }
    fn wrap(&mut self, xr: &str, f: impl FnOnce(&mut Self) -> io::Result<()>) -> io::Result<()> {
        if self.json {
            return f(self);
        }
        wire_xml::open(self.out, xr)?;
        f(self)?;
        wire_xml::close(self.out, xr)
    }
    fn res(&mut self, xr: &str, fs: &[F<'_>]) -> io::Result<()> {
        self.wrap(xr, |s| s.obj(fs, true))
    }
    fn seq<T>(
        &mut self,
        xi: &str,
        xs: &[T],
        mut w: impl FnMut(&mut Self, &T) -> io::Result<()>,
    ) -> io::Result<()> {
        if self.json {
            self.out.write_all(b"[")?;
        }
        for (i, x) in xs.iter().enumerate() {
            if self.json {
                wire_json::comma(self.out, i)?;
                w(self, x)?;
            } else {
                self.wrap(xi, |s| w(s, x))?;
            }
        }
        if self.json {
            self.out.write_all(b"]")?;
        }
        Ok(())
    }
    fn list<T>(
        &mut self,
        jk: &str,
        xr: &str,
        xi: &str,
        xs: &[T],
        w: impl FnMut(&mut Self, &T) -> io::Result<()>,
    ) -> io::Result<()> {
        if self.json {
            self.out.write_all(b"{")?;
            wire_json::jkey(self.out, jk)?;
            self.seq(xi, xs, w)?;
            self.out.write_all(b"}")
        } else {
            self.wrap(xr, |s| s.seq(xi, xs, w))
        }
    }
    fn batch<T>(
        &mut self,
        xr: &str,
        xi: &str,
        ok: &[T],
        err: &[BatchResultErrorEntry],
        w: impl FnMut(&mut Self, &T) -> io::Result<()>,
    ) -> io::Result<()> {
        if self.json {
            self.out.write_all(b"{\"Failed\":")?;
            self.seq("", err, |s, e| s.obj(&err_row(e), true))?;
            self.out.write_all(b",\"Successful\":")?;
            self.seq("", ok, w)?;
            self.out.write_all(b"}")
        } else {
            self.wrap(xr, |s| {
                s.seq(xi, ok, w)?;
                s.seq("BatchResultErrorEntry", err, |s, e| {
                    s.obj(&err_row(e), false)
                })
            })
        }
    }
}

fn attr_row(v: &SqsMessageAttributeValue) -> [F<'_>; 5] {
    [
        f("DataType", V::S(&v.data_type)),
        f("StringValue", V::Os(v.string_value.as_deref())),
        f("BinaryValue", V::B64(v.binary_value.as_deref())),
        fj("StringListValues", V::Sl(&v.string_list_values, true)),
        fj("BinaryListValues", V::Bl(&v.binary_list_values)),
    ]
}
fn err_row(e: &BatchResultErrorEntry) -> [F<'_>; 4] {
    [
        f("Id", V::S(&e.id)),
        f("SenderFault", V::B(e.sender_fault)),
        f("Code", V::S(&e.code)),
        f("Message", V::S(&e.message)),
    ]
}
fn msg_row(m: &SqsMessage) -> [F<'_>; 7] {
    [
        f("MessageId", V::S(&m.message_id)),
        f("ReceiptHandle", V::S(&m.receipt_handle)),
        f("MD5OfBody", V::S(&m.md5_of_body)),
        f("Body", V::S(&m.body)),
        ("Attributes", "Attribute", V::M(&m.attributes, "Name", true)),
        f(
            "MD5OfMessageAttributes",
            V::Os(m.md5_of_message_attributes.as_deref()),
        ),
        (
            "MessageAttributes",
            "MessageAttribute",
            V::A(&m.message_attributes),
        ),
    ]
}
fn task_row(t: &MessageMoveTaskInfo) -> [F<'_>; 9] {
    [
        f("TaskHandle", V::Os(t.task_handle.as_deref())),
        f("Status", V::S(&t.status)),
        f("SourceArn", V::S(&t.source_arn)),
        f("DestinationArn", V::Os(t.destination_arn.as_deref())),
        fj(
            "MaxNumberOfMessagesPerSecond",
            V::Ou(t.max_number_of_messages_per_second.map(u64::from)),
        ),
        f(
            "ApproximateNumberOfMessagesMoved",
            V::U(t.approximate_number_of_messages_moved),
        ),
        fj(
            "ApproximateNumberOfMessagesToMove",
            V::Ou(t.approximate_number_of_messages_to_move),
        ),
        fj("FailureReason", V::Os(t.failure_reason.as_deref())),
        f("StartedTimestamp", V::U(t.started_timestamp)),
    ]
}
macro_rules! send_row {
    ($id:expr, $sx:literal, $r:expr) => {
        &[
            f("Id", V::Os($id)),
            f("MessageId", V::S(&$r.message_id)),
            f("MD5OfMessageBody", V::S(&$r.md5_of_message_body)),
            f(
                "MD5OfMessageAttributes",
                V::Os($r.md5_of_message_attributes.as_deref()),
            ),
            (
                "MD5OfMessageSystemAttributes",
                $sx,
                V::Os($r.md5_of_message_system_attributes.as_deref()),
            ),
            f("SequenceNumber", V::Os($r.sequence_number.as_deref())),
        ]
    };
}

fn write_sqs_response(
    out: &mut impl io::Write,
    resp: &SqsRpcResponse,
    fmt: error::SqsWireFormat,
    op: &str,
    req_id: &str,
) -> io::Result<()> {
    use SqsRpcResponse as R;
    let mut s = RespOut {
        out,
        json: fmt == error::SqsWireFormat::Json10,
    };
    if !s.json {
        wire_xml::write_start(s.out, op)?;
    }
    match resp {
        R::Ack | R::SqsErr(_) if s.json => s.out.write_all(b"{}")?,
        R::Ack | R::SqsErr(_) => {}
        R::GetQueueAuthzInfo(i) if s.json => s.obj(
            &[
                fj("queue_arn", V::S(&i.queue_arn)),
                fj("namespace", V::S(&i.namespace)),
                fj("policy_json", V::Os(i.policy_json.as_deref())),
            ],
            true,
        )?,
        R::GetQueueAuthzInfo(_) => {}
        R::CreateQueue(r) => s.res("CreateQueueResult", &[f("QueueUrl", V::S(&r.queue_url))])?,
        R::GetQueueUrl(r) => s.res("GetQueueUrlResult", &[f("QueueUrl", V::S(&r.queue_url))])?,
        R::GetQueueAttributes(r) => s.res(
            "GetQueueAttributesResult",
            &[
                (
                    "Attributes",
                    "Attribute",
                    V::M(&r.attributes, "Name", false),
                ),
                fj("GamjaGeneration", V::U(r.generation)),
                fj("GamjaRevision", V::U(r.revision)),
            ],
        )?,
        R::ListQueues(r) => s.res(
            "ListQueuesResult",
            &[
                ("QueueUrls", "QueueUrl", V::Sl(&r.queue_urls, true)),
                f("NextToken", V::Os(r.next_token.as_deref())),
            ],
        )?,
        R::ListDeadLetterSourceQueues(r) => s.res(
            "ListDeadLetterSourceQueuesResult",
            &[
                ("queueUrls", "QueueUrl", V::Sl(&r.queue_urls, false)),
                f("NextToken", V::Os(r.next_token.as_deref())),
            ],
        )?,
        R::SendMessage(r) => s.res(
            "SendMessageResult",
            send_row!(None, "MD5OfMessageSystemAttributes", r),
        )?,
        R::SendMessageBatch(r) => s.batch(
            "SendMessageBatchResult",
            "SendMessageBatchResultEntry",
            &r.successful,
            &r.failed,
            |s, e| s.obj(send_row!(Some(&e.id), "", e), true),
        )?,
        R::ReceiveMessage(r) => s.list(
            "Messages",
            "ReceiveMessageResult",
            "Message",
            &r.messages,
            |s, m| s.obj(&msg_row(m), false),
        )?,
        R::DeleteMessageBatch(r) => s.batch(
            "DeleteMessageBatchResult",
            "DeleteMessageBatchResultEntry",
            &r.successful,
            &r.failed,
            |s, e| s.obj(&[f("Id", V::S(&e.id))], true),
        )?,
        R::ChangeMessageVisibilityBatch(r) => s.batch(
            "ChangeMessageVisibilityBatchResult",
            "ChangeMessageVisibilityBatchResultEntry",
            &r.successful,
            &r.failed,
            |s, e| s.obj(&[f("Id", V::S(&e.id))], true),
        )?,
        R::ListQueueTags(r) => s.res(
            "ListQueueTagsResult",
            &[("Tags", "Tag", V::M(&r.tags, "Key", false))],
        )?,
        R::StartMessageMoveTask(r) => s.res(
            "StartMessageMoveTaskResult",
            &[f("TaskHandle", V::S(&r.task_handle))],
        )?,
        R::CancelMessageMoveTask(r) => s.res(
            "CancelMessageMoveTaskResult",
            &[f(
                "ApproximateNumberOfMessagesMoved",
                V::U(r.approximate_number_of_messages_moved),
            )],
        )?,
        R::ListMessageMoveTasks(r) => s.list(
            "Results",
            "ListMessageMoveTasksResult",
            "ListMessageMoveTasksResultEntry",
            &r.results,
            |s, t| s.obj(&task_row(t), true),
        )?,
        R::ExecutionAdmitted(_) | R::PeekMessages(_) | R::ClaimMessageByCursor(_) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                if s.json {
                    wire_json::INTERNAL_ERR
                } else {
                    wire_xml::INTERNAL_ERR
                },
            ));
        }
    }
    if s.json {
        Ok(())
    } else {
        wire_xml::write_end(s.out, op, req_id)
    }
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
