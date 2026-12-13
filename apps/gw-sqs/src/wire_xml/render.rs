//! Legacy `2012-11-05` AWS SQS XML response builder.

use base64::{display::Base64Display, engine::general_purpose::STANDARD as B64};
use contracts::sqs::{BatchResultErrorEntry, SqsMessage, SqsMessageAttributeValue, SqsRpcResponse};
use model::encoding::write_xml_escaped;
use std::io::{self, Write};

const SQS_XMLNS: &str = "http://queue.amazonaws.com/doc/2012-11-05/";

fn tag(out: &mut impl Write, name: &str, value: &str) -> io::Result<()> {
    write!(out, "<{name}>")?;
    write_xml_escaped(out, value)?;
    write!(out, "</{name}>")
}

fn write_msg_attr(
    out: &mut impl Write,
    name: &str,
    value: &SqsMessageAttributeValue,
) -> io::Result<()> {
    out.write_all(b"<MessageAttribute>")?;
    tag(out, "Name", name)?;
    out.write_all(b"<Value>")?;
    tag(out, "DataType", &value.data_type)?;
    if let Some(ref s) = value.string_value {
        tag(out, "StringValue", s)?;
    }
    if let Some(ref b) = value.binary_value {
        write!(
            out,
            "<BinaryValue>{}</BinaryValue>",
            Base64Display::new(b, &B64)
        )?;
    }
    out.write_all(b"</Value></MessageAttribute>")
}

fn write_batch_errors(out: &mut impl Write, failed: &[BatchResultErrorEntry]) -> io::Result<()> {
    for f in failed {
        out.write_all(b"<BatchResultErrorEntry>")?;
        tag(out, "Id", &f.id)?;
        tag(out, "SenderFault", &f.sender_fault.to_string())?;
        tag(out, "Code", &f.code)?;
        tag(out, "Message", &f.message)?;
        out.write_all(b"</BatchResultErrorEntry>")?;
    }
    Ok(())
}

fn write_message(out: &mut impl Write, m: &SqsMessage) -> io::Result<()> {
    out.write_all(b"<Message>")?;
    tag(out, "MessageId", &m.message_id)?;
    tag(out, "ReceiptHandle", &m.receipt_handle)?;
    tag(out, "MD5OfBody", &m.md5_of_body)?;
    tag(out, "Body", &m.body)?;
    for (k, v) in &m.attributes {
        out.write_all(b"<Attribute>")?;
        tag(out, "Name", k)?;
        tag(out, "Value", v)?;
        out.write_all(b"</Attribute>")?;
    }
    if let Some(ref md5) = m.md5_of_message_attributes {
        tag(out, "MD5OfMessageAttributes", md5)?;
    }
    for (k, v) in &m.message_attributes {
        write_msg_attr(out, k, v)?;
    }
    out.write_all(b"</Message>")
}

/// Encode [`SqsRpcResponse`] into an AWS `2012-11-05` Query XML response document.
pub fn encode_xml_response(
    out: &mut impl Write,
    op: &str,
    resp: &SqsRpcResponse,
    req_id: &str,
) -> io::Result<()> {
    write!(
        out,
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
<{op}Response xmlns=\"{SQS_XMLNS}\">"
    )?;
    match resp {
        SqsRpcResponse::CreateQueue(r) => {
            out.write_all(b"<CreateQueueResult>")?;
            tag(out, "QueueUrl", &r.queue_url)?;
            out.write_all(b"</CreateQueueResult>")?;
        }
        SqsRpcResponse::GetQueueUrl(r) => {
            out.write_all(b"<GetQueueUrlResult>")?;
            tag(out, "QueueUrl", &r.queue_url)?;
            out.write_all(b"</GetQueueUrlResult>")?;
        }
        SqsRpcResponse::GetQueueAttributes(r) => {
            out.write_all(b"<GetQueueAttributesResult>")?;
            for (k, v) in &r.attributes {
                out.write_all(b"<Attribute>")?;
                tag(out, "Name", k)?;
                tag(out, "Value", v)?;
                out.write_all(b"</Attribute>")?;
            }
            out.write_all(b"</GetQueueAttributesResult>")?;
        }
        SqsRpcResponse::ListQueues(r) => {
            out.write_all(b"<ListQueuesResult>")?;
            for u in &r.queue_urls {
                tag(out, "QueueUrl", u)?;
            }
            if let Some(ref t) = r.next_token {
                tag(out, "NextToken", t)?;
            }
            out.write_all(b"</ListQueuesResult>")?;
        }
        SqsRpcResponse::SendMessage(r) => {
            out.write_all(b"<SendMessageResult>")?;
            tag(out, "MessageId", &r.message_id)?;
            tag(out, "MD5OfMessageBody", &r.md5_of_message_body)?;
            if let Some(ref a) = r.md5_of_message_attributes {
                tag(out, "MD5OfMessageAttributes", a)?;
            }
            if let Some(ref s) = r.md5_of_message_system_attributes {
                tag(out, "MD5OfMessageSystemAttributes", s)?;
            }
            if let Some(ref seq) = r.sequence_number {
                tag(out, "SequenceNumber", seq)?;
            }
            out.write_all(b"</SendMessageResult>")?;
        }
        SqsRpcResponse::SendMessageBatch(r) => {
            out.write_all(b"<SendMessageBatchResult>")?;
            for e in &r.successful {
                out.write_all(b"<SendMessageBatchResultEntry>")?;
                tag(out, "Id", &e.id)?;
                tag(out, "MessageId", &e.message_id)?;
                tag(out, "MD5OfMessageBody", &e.md5_of_message_body)?;
                if let Some(ref a) = e.md5_of_message_attributes {
                    tag(out, "MD5OfMessageAttributes", a)?;
                }
                if let Some(ref seq) = e.sequence_number {
                    tag(out, "SequenceNumber", seq)?;
                }
                out.write_all(b"</SendMessageBatchResultEntry>")?;
            }
            write_batch_errors(out, &r.failed)?;
            out.write_all(b"</SendMessageBatchResult>")?;
        }
        SqsRpcResponse::ReceiveMessage(r) => {
            out.write_all(b"<ReceiveMessageResult>")?;
            for m in &r.messages {
                write_message(out, m)?;
            }
            out.write_all(b"</ReceiveMessageResult>")?;
        }
        SqsRpcResponse::DeleteMessageBatch(r) => {
            out.write_all(b"<DeleteMessageBatchResult>")?;
            for e in &r.successful {
                out.write_all(b"<DeleteMessageBatchResultEntry>")?;
                tag(out, "Id", &e.id)?;
                out.write_all(b"</DeleteMessageBatchResultEntry>")?;
            }
            write_batch_errors(out, &r.failed)?;
            out.write_all(b"</DeleteMessageBatchResult>")?;
        }
        SqsRpcResponse::ChangeMessageVisibilityBatch(r) => {
            out.write_all(b"<ChangeMessageVisibilityBatchResult>")?;
            for e in &r.successful {
                out.write_all(b"<ChangeMessageVisibilityBatchResultEntry>")?;
                tag(out, "Id", &e.id)?;
                out.write_all(b"</ChangeMessageVisibilityBatchResultEntry>")?;
            }
            write_batch_errors(out, &r.failed)?;
            out.write_all(b"</ChangeMessageVisibilityBatchResult>")?;
        }
        SqsRpcResponse::ListQueueTags(r) => {
            out.write_all(b"<ListQueueTagsResult>")?;
            for (k, v) in &r.tags {
                out.write_all(b"<Tag>")?;
                tag(out, "Key", k)?;
                tag(out, "Value", v)?;
                out.write_all(b"</Tag>")?;
            }
            out.write_all(b"</ListQueueTagsResult>")?;
        }
        SqsRpcResponse::ListDeadLetterSourceQueues(r) => {
            out.write_all(b"<ListDeadLetterSourceQueuesResult>")?;
            for u in &r.queue_urls {
                tag(out, "QueueUrl", u)?;
            }
            if let Some(ref t) = r.next_token {
                tag(out, "NextToken", t)?;
            }
            out.write_all(b"</ListDeadLetterSourceQueuesResult>")?;
        }
        SqsRpcResponse::StartMessageMoveTask(r) => {
            out.write_all(b"<StartMessageMoveTaskResult>")?;
            tag(out, "TaskHandle", &r.task_handle)?;
            out.write_all(b"</StartMessageMoveTaskResult>")?;
        }
        SqsRpcResponse::CancelMessageMoveTask(r) => {
            out.write_all(b"<CancelMessageMoveTaskResult>")?;
            tag(
                out,
                "ApproximateNumberOfMessagesMoved",
                &r.approximate_number_of_messages_moved.to_string(),
            )?;
            out.write_all(b"</CancelMessageMoveTaskResult>")?;
        }
        SqsRpcResponse::ListMessageMoveTasks(r) => {
            out.write_all(b"<ListMessageMoveTasksResult>")?;
            for t in &r.results {
                out.write_all(b"<ListMessageMoveTasksResultEntry>")?;
                if let Some(ref h) = t.task_handle {
                    tag(out, "TaskHandle", h)?;
                }
                tag(out, "Status", &t.status)?;
                tag(out, "SourceArn", &t.source_arn)?;
                if let Some(ref d) = t.destination_arn {
                    tag(out, "DestinationArn", d)?;
                }
                tag(
                    out,
                    "ApproximateNumberOfMessagesMoved",
                    &t.approximate_number_of_messages_moved.to_string(),
                )?;
                tag(out, "StartedTimestamp", &t.started_timestamp.to_string())?;
                out.write_all(b"</ListMessageMoveTasksResultEntry>")?;
            }
            out.write_all(b"</ListMessageMoveTasksResult>")?;
        }
        SqsRpcResponse::ExecutionAdmitted(_)
        | SqsRpcResponse::PeekMessages(_)
        | SqsRpcResponse::ClaimMessageByCursor(_) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Internal SQS response has no AWS Query XML representation",
            ));
        }
        SqsRpcResponse::Ack | SqsRpcResponse::GetQueueAuthzInfo(_) | SqsRpcResponse::SqsErr(_) => {}
    }
    out.write_all(b"<ResponseMetadata>")?;
    tag(out, "RequestId", req_id)?;
    write!(out, "</ResponseMetadata></{op}Response>")
}
