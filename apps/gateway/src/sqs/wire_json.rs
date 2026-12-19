//! `awsJson1_0` (`X-Amz-Target: AmazonSQS.<Op>`, `application/x-amz-json-1.0`) request
//! decoding and response encoding for all 23 SQS operations.

mod receive;

use base64::{Engine, engine::general_purpose::STANDARD as B64};
use contracts::sqs::{
    AddPermissionReq, BatchResultErrorEntry, CancelMessageMoveTaskReq, CancelMessageMoveTaskResp,
    ChangeMessageVisibilityBatchEntry, ChangeMessageVisibilityBatchReq,
    ChangeMessageVisibilityBatchResp, ChangeMessageVisibilityReq, CreateQueueReq, CreateQueueResp,
    DeleteMessageBatchEntry, DeleteMessageBatchReq, DeleteMessageBatchResp, DeleteMessageReq,
    DeleteQueueReq, GetQueueAttributesReq, GetQueueAttributesResp, GetQueueUrlReq, GetQueueUrlResp,
    ListDeadLetterSourceQueuesReq, ListDeadLetterSourceQueuesResp, ListMessageMoveTasksReq,
    ListMessageMoveTasksResp, ListQueueTagsReq, ListQueueTagsResp, ListQueuesReq, ListQueuesResp,
    PurgeQueueReq, ReceiveMessageReq, ReceiveMessageResp, RemovePermissionReq,
    SendMessageBatchEntry, SendMessageBatchReq, SendMessageBatchResp, SendMessageReq,
    SendMessageResp, SetQueueAttributesReq, SqsError, SqsErrorCode, SqsMessageAttributeValue,
    SqsResult, SqsRpcRequest, SqsRpcResponse, StartMessageMoveTaskReq, StartMessageMoveTaskResp,
    TagQueueReq, UntagQueueReq,
};
use serde_json::{Map, Value, json};
use std::{collections::BTreeMap, io};

fn req_str(obj: &Map<String, Value>, key: &str) -> SqsResult<String> {
    obj.get(key)
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| SqsError::missing_param(format!("Missing required parameter {key}")))
}

fn opt_str(obj: &Map<String, Value>, key: &str) -> SqsResult<Option<String>> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(SqsError::invalid_param(format!("{key} must be a string"))),
    }
}

fn opt_u32(obj: &Map<String, Value>, key: &str) -> SqsResult<Option<u32>> {
    let Some(v) = obj.get(key) else {
        return Ok(None);
    };
    let n = v
        .as_u64()
        .ok_or_else(|| SqsError::invalid_param(format!("{key} must be a non-negative integer")))?;
    u32::try_from(n)
        .map(Some)
        .map_err(|_| SqsError::invalid_param(format!("{key} out of range")))
}

fn str_list(obj: &Map<String, Value>, key: &str) -> SqsResult<Vec<String>> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(arr)) => arr
            .iter()
            .map(|v| {
                v.as_str().map(str::to_owned).ok_or_else(|| {
                    SqsError::invalid_param(format!("{key} entries must be strings"))
                })
            })
            .collect(),
        Some(_) => Err(SqsError::invalid_param(format!(
            "{key} must be a JSON array"
        ))),
    }
}

fn str_map(obj: &Map<String, Value>, key: &str) -> SqsResult<BTreeMap<String, String>> {
    let Some(val) = obj.get(key) else {
        return Ok(BTreeMap::new());
    };
    let map = val
        .as_object()
        .ok_or_else(|| SqsError::invalid_param(format!("{key} must be a JSON object")))?;
    let mut out = BTreeMap::new();
    for (k, v) in map {
        let s = v
            .as_str()
            .ok_or_else(|| SqsError::invalid_param(format!("{key}.{k} must be a string")))?;
        out.insert(k.clone(), s.to_owned());
    }
    Ok(out)
}

fn parse_msg_attrs(
    obj: &Map<String, Value>,
    key: &str,
) -> SqsResult<BTreeMap<String, SqsMessageAttributeValue>> {
    let Some(val) = obj.get(key) else {
        return Ok(BTreeMap::new());
    };
    let map = val
        .as_object()
        .ok_or_else(|| SqsError::invalid_param(format!("{key} must be a JSON object")))?;
    let mut out = BTreeMap::new();
    for (name, raw) in map {
        let attr_obj = raw
            .as_object()
            .ok_or_else(|| SqsError::invalid_param(format!("Invalid attribute {name}")))?;
        let data_type = req_str(attr_obj, "DataType")?;
        let binary_value = opt_str(attr_obj, "BinaryValue")?
            .map(|b| B64.decode(b))
            .transpose()
            .map_err(|_| SqsError::invalid_param("Invalid base64 BinaryValue"))?;
        let binary_list_values = str_list(attr_obj, "BinaryListValues")?
            .into_iter()
            .map(|b| B64.decode(b))
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|_| SqsError::invalid_param("Invalid base64 BinaryListValues"))?;
        out.insert(
            name.clone(),
            SqsMessageAttributeValue {
                data_type,
                string_value: opt_str(attr_obj, "StringValue")?,
                binary_value,
                string_list_values: str_list(attr_obj, "StringListValues")?,
                binary_list_values,
            },
        );
    }
    Ok(out)
}

fn parse_batch_entries<T>(
    obj: &Map<String, Value>,
    parse: impl Fn(&Map<String, Value>) -> SqsResult<T>,
) -> SqsResult<Vec<T>> {
    let arr = obj
        .get("Entries")
        .and_then(Value::as_array)
        .ok_or_else(|| SqsError::missing_param("Missing Entries"))?;
    arr.iter()
        .map(|item| {
            let eo = item
                .as_object()
                .ok_or_else(|| SqsError::invalid_param("Invalid batch entry"))?;
            parse(eo)
        })
        .collect()
}

/// Decode an `AmazonSQS.<Op>` JSON request body into [`SqsRpcRequest`].
pub fn decode_json_request(op: &str, body: &[u8]) -> SqsResult<SqsRpcRequest> {
    let val: Value = if body.is_empty() {
        json!({})
    } else {
        serde_json::from_slice(body)
            .map_err(|_| SqsError::invalid_param("Malformed JSON request body"))?
    };
    let obj = val
        .as_object()
        .ok_or_else(|| SqsError::invalid_param("Request body must be a JSON object"))?;

    match op {
        "CreateQueue" => Ok(SqsRpcRequest::CreateQueue(CreateQueueReq {
            namespace: String::new(),
            queue_name: req_str(obj, "QueueName")?,
            attributes: str_map(obj, "Attributes")?,
            tags: str_map(obj, "tags")?,
        })),
        "DeleteQueue" => Ok(SqsRpcRequest::DeleteQueue(DeleteQueueReq {
            queue_url: req_str(obj, "QueueUrl")?,
        })),
        "GetQueueUrl" => Ok(SqsRpcRequest::GetQueueUrl(GetQueueUrlReq {
            namespace: String::new(),
            queue_name: req_str(obj, "QueueName")?,
            queue_owner_aws_account_id: opt_str(obj, "QueueOwnerAWSAccountId")?,
        })),
        "GetQueueAttributes" => Ok(SqsRpcRequest::GetQueueAttributes(GetQueueAttributesReq {
            queue_url: req_str(obj, "QueueUrl")?,
            attribute_names: str_list(obj, "AttributeNames")?,
        })),
        "SetQueueAttributes" => Ok(SqsRpcRequest::SetQueueAttributes(SetQueueAttributesReq {
            queue_url: req_str(obj, "QueueUrl")?,
            attributes: str_map(obj, "Attributes")?,
        })),
        "ListQueues" => Ok(SqsRpcRequest::ListQueues(ListQueuesReq {
            namespace: String::new(),
            queue_name_prefix: opt_str(obj, "QueueNamePrefix")?,
            next_token: opt_str(obj, "NextToken")?,
            max_results: opt_u32(obj, "MaxResults")?,
        })),
        "PurgeQueue" => Ok(SqsRpcRequest::PurgeQueue(PurgeQueueReq {
            queue_url: req_str(obj, "QueueUrl")?,
        })),
        "SendMessage" => Ok(SqsRpcRequest::SendMessage(SendMessageReq {
            queue_url: req_str(obj, "QueueUrl")?,
            message_body: req_str(obj, "MessageBody")?,
            delay_seconds: opt_u32(obj, "DelaySeconds")?,
            message_attributes: parse_msg_attrs(obj, "MessageAttributes")?,
            message_system_attributes: parse_msg_attrs(obj, "MessageSystemAttributes")?,
            message_deduplication_id: opt_str(obj, "MessageDeduplicationId")?,
            message_group_id: opt_str(obj, "MessageGroupId")?,
        })),
        "SendMessageBatch" => Ok(SqsRpcRequest::SendMessageBatch(SendMessageBatchReq {
            queue_url: req_str(obj, "QueueUrl")?,
            entries: parse_batch_entries(obj, |eo| {
                Ok(SendMessageBatchEntry {
                    id: req_str(eo, "Id")?,
                    message_body: req_str(eo, "MessageBody")?,
                    delay_seconds: opt_u32(eo, "DelaySeconds")?,
                    message_attributes: parse_msg_attrs(eo, "MessageAttributes")?,
                    message_system_attributes: parse_msg_attrs(eo, "MessageSystemAttributes")?,
                    message_deduplication_id: opt_str(eo, "MessageDeduplicationId")?,
                    message_group_id: opt_str(eo, "MessageGroupId")?,
                })
            })?,
        })),
        "ReceiveMessage" => {
            let mut attribute_names = str_list(obj, "AttributeNames")?;
            let message_system_attribute_names = str_list(obj, "MessageSystemAttributeNames")?;
            attribute_names.extend(message_system_attribute_names.iter().cloned());
            Ok(SqsRpcRequest::ReceiveMessage(ReceiveMessageReq {
                queue_url: req_str(obj, "QueueUrl")?,
                attribute_names,
                message_system_attribute_names,
                message_attribute_names: str_list(obj, "MessageAttributeNames")?,
                max_number_of_messages: opt_u32(obj, "MaxNumberOfMessages")?,
                visibility_timeout: opt_u32(obj, "VisibilityTimeout")?,
                wait_time_seconds: opt_u32(obj, "WaitTimeSeconds")?,
                receive_request_attempt_id: opt_str(obj, "ReceiveRequestAttemptId")?,
            }))
        }
        "DeleteMessage" => Ok(SqsRpcRequest::DeleteMessage(DeleteMessageReq {
            queue_url: req_str(obj, "QueueUrl")?,
            receipt_handle: req_str(obj, "ReceiptHandle")?,
        })),
        "DeleteMessageBatch" => Ok(SqsRpcRequest::DeleteMessageBatch(DeleteMessageBatchReq {
            queue_url: req_str(obj, "QueueUrl")?,
            entries: parse_batch_entries(obj, |eo| {
                Ok(DeleteMessageBatchEntry {
                    id: req_str(eo, "Id")?,
                    receipt_handle: req_str(eo, "ReceiptHandle")?,
                })
            })?,
        })),
        "ChangeMessageVisibility" => Ok(SqsRpcRequest::ChangeMessageVisibility(
            ChangeMessageVisibilityReq {
                execution: None,
                queue_url: req_str(obj, "QueueUrl")?,
                receipt_handle: req_str(obj, "ReceiptHandle")?,
                visibility_timeout: opt_u32(obj, "VisibilityTimeout")?
                    .ok_or_else(|| SqsError::missing_param("Missing VisibilityTimeout"))?,
            },
        )),
        "ChangeMessageVisibilityBatch" => Ok(SqsRpcRequest::ChangeMessageVisibilityBatch(
            ChangeMessageVisibilityBatchReq {
                queue_url: req_str(obj, "QueueUrl")?,
                entries: parse_batch_entries(obj, |eo| {
                    Ok(ChangeMessageVisibilityBatchEntry {
                        id: req_str(eo, "Id")?,
                        receipt_handle: req_str(eo, "ReceiptHandle")?,
                        visibility_timeout: opt_u32(eo, "VisibilityTimeout")?
                            .ok_or_else(|| SqsError::missing_param("Missing VisibilityTimeout"))?,
                    })
                })?,
            },
        )),
        "AddPermission" => Ok(SqsRpcRequest::AddPermission(AddPermissionReq {
            queue_url: req_str(obj, "QueueUrl")?,
            label: req_str(obj, "Label")?,
            aws_account_ids: str_list(obj, "AWSAccountIds")?,
            actions: str_list(obj, "Actions")?,
        })),
        "RemovePermission" => Ok(SqsRpcRequest::RemovePermission(RemovePermissionReq {
            queue_url: req_str(obj, "QueueUrl")?,
            label: req_str(obj, "Label")?,
        })),
        "TagQueue" => Ok(SqsRpcRequest::TagQueue(TagQueueReq {
            queue_url: req_str(obj, "QueueUrl")?,
            tags: str_map(obj, "Tags")?,
        })),
        "UntagQueue" => Ok(SqsRpcRequest::UntagQueue(UntagQueueReq {
            queue_url: req_str(obj, "QueueUrl")?,
            tag_keys: str_list(obj, "TagKeys")?,
        })),
        "ListQueueTags" => Ok(SqsRpcRequest::ListQueueTags(ListQueueTagsReq {
            queue_url: req_str(obj, "QueueUrl")?,
        })),
        "ListDeadLetterSourceQueues" => Ok(SqsRpcRequest::ListDeadLetterSourceQueues(
            ListDeadLetterSourceQueuesReq {
                queue_url: req_str(obj, "QueueUrl")?,
                next_token: opt_str(obj, "NextToken")?,
                max_results: opt_u32(obj, "MaxResults")?,
            },
        )),
        "StartMessageMoveTask" => Ok(SqsRpcRequest::StartMessageMoveTask(
            StartMessageMoveTaskReq {
                source_arn: req_str(obj, "SourceArn")?,
                destination_arn: opt_str(obj, "DestinationArn")?,
                max_number_of_messages_per_second: opt_u32(obj, "MaxNumberOfMessagesPerSecond")?,
            },
        )),
        "CancelMessageMoveTask" => Ok(SqsRpcRequest::CancelMessageMoveTask(
            CancelMessageMoveTaskReq {
                task_handle: req_str(obj, "TaskHandle")?,
            },
        )),
        "ListMessageMoveTasks" => Ok(SqsRpcRequest::ListMessageMoveTasks(
            ListMessageMoveTasksReq {
                source_arn: req_str(obj, "SourceArn")?,
                max_results: opt_u32(obj, "MaxResults")?,
            },
        )),
        _ => Err(SqsError::new(
            SqsErrorCode::UnsupportedOperation,
            format!("Unsupported SQS JSON action: {op}"),
        )),
    }
}

fn encode_batch_errors(failed: &[BatchResultErrorEntry]) -> Value {
    Value::Array(
        failed
            .iter()
            .map(|f| {
                json!({
                    "Id": f.id,
                    "SenderFault": f.sender_fault,
                    "Code": f.code,
                    "Message": f.message,
                })
            })
            .collect(),
    )
}

fn insert_opt<T: serde::Serialize>(m: &mut Map<String, Value>, key: &str, val: Option<&T>) {
    if let Some(v) = val {
        m.insert(key.into(), json!(v));
    }
}

fn encode_send_fields(
    id: Option<&str>,
    message_id: &str,
    md5_body: &str,
    md5_attrs: Option<&String>,
    md5_sys: Option<&String>,
    seq: Option<&String>,
) -> Value {
    let mut m = Map::new();
    insert_opt(&mut m, "Id", id.as_ref());
    m.insert("MessageId".into(), json!(message_id));
    m.insert("MD5OfMessageBody".into(), json!(md5_body));
    insert_opt(&mut m, "MD5OfMessageAttributes", md5_attrs);
    insert_opt(&mut m, "MD5OfMessageSystemAttributes", md5_sys);
    insert_opt(&mut m, "SequenceNumber", seq);
    Value::Object(m)
}

fn encode_batch_ids(
    ids: impl Iterator<Item = impl serde::Serialize>,
    failed: &[BatchResultErrorEntry],
) -> Value {
    let ok: Vec<Value> = ids.map(|id| json!({ "Id": id })).collect();
    json!({ "Successful": ok, "Failed": encode_batch_errors(failed) })
}

/// Encode [`SqsRpcResponse`] into AWS SQS `awsJson1_0` PascalCase JSON payload bytes.
pub fn encode_json_response(out: &mut impl io::Write, resp: &SqsRpcResponse) -> io::Result<()> {
    let val = match resp {
        SqsRpcResponse::Ack | SqsRpcResponse::SqsErr(_) => json!({}),
        SqsRpcResponse::CreateQueue(CreateQueueResp { queue_url, .. })
        | SqsRpcResponse::GetQueueUrl(GetQueueUrlResp { queue_url }) => {
            json!({ "QueueUrl": queue_url })
        }
        SqsRpcResponse::GetQueueAttributes(GetQueueAttributesResp {
            attributes,
            generation,
            revision,
        }) => {
            json!({ "Attributes": attributes, "GamjaGeneration": generation, "GamjaRevision": revision })
        }
        SqsRpcResponse::ListQueues(ListQueuesResp {
            queue_urls,
            next_token,
        }) => {
            let mut m = Map::new();
            if !queue_urls.is_empty() {
                m.insert("QueueUrls".into(), json!(queue_urls));
            }
            insert_opt(&mut m, "NextToken", next_token.as_ref());
            Value::Object(m)
        }
        SqsRpcResponse::SendMessage(SendMessageResp {
            message_id,
            md5_of_message_body,
            md5_of_message_attributes,
            md5_of_message_system_attributes,
            sequence_number,
        }) => encode_send_fields(
            None,
            message_id,
            md5_of_message_body,
            md5_of_message_attributes.as_ref(),
            md5_of_message_system_attributes.as_ref(),
            sequence_number.as_ref(),
        ),
        SqsRpcResponse::SendMessageBatch(SendMessageBatchResp { successful, failed }) => {
            let ok: Vec<Value> = successful
                .iter()
                .map(|e| {
                    encode_send_fields(
                        Some(&e.id),
                        &e.message_id,
                        &e.md5_of_message_body,
                        e.md5_of_message_attributes.as_ref(),
                        e.md5_of_message_system_attributes.as_ref(),
                        e.sequence_number.as_ref(),
                    )
                })
                .collect();
            json!({ "Successful": ok, "Failed": encode_batch_errors(failed) })
        }
        SqsRpcResponse::ReceiveMessage(ReceiveMessageResp { messages }) => {
            return serde_json::to_writer(out, &receive::Messages { messages }).map_err(Into::into);
        }
        SqsRpcResponse::DeleteMessageBatch(DeleteMessageBatchResp { successful, failed }) => {
            encode_batch_ids(successful.iter().map(|e| &e.id), failed)
        }
        SqsRpcResponse::ChangeMessageVisibilityBatch(ChangeMessageVisibilityBatchResp {
            successful,
            failed,
        }) => encode_batch_ids(successful.iter().map(|e| &e.id), failed),
        SqsRpcResponse::ListQueueTags(ListQueueTagsResp { tags }) => json!({ "Tags": tags }),
        SqsRpcResponse::ListDeadLetterSourceQueues(ListDeadLetterSourceQueuesResp {
            queue_urls,
            next_token,
        }) => {
            let mut m = Map::new();
            m.insert("queueUrls".into(), json!(queue_urls));
            insert_opt(&mut m, "NextToken", next_token.as_ref());
            Value::Object(m)
        }
        SqsRpcResponse::StartMessageMoveTask(StartMessageMoveTaskResp { task_handle }) => {
            json!({ "TaskHandle": task_handle })
        }
        SqsRpcResponse::CancelMessageMoveTask(CancelMessageMoveTaskResp {
            approximate_number_of_messages_moved,
        }) => {
            json!({ "ApproximateNumberOfMessagesMoved": approximate_number_of_messages_moved })
        }
        SqsRpcResponse::ListMessageMoveTasks(ListMessageMoveTasksResp { results }) => {
            let arr: Vec<Value> = results
                .iter()
                .map(|r| {
                    let mut m = Map::new();
                    insert_opt(&mut m, "TaskHandle", r.task_handle.as_ref());
                    m.insert("Status".into(), json!(r.status));
                    m.insert("SourceArn".into(), json!(r.source_arn));
                    insert_opt(&mut m, "DestinationArn", r.destination_arn.as_ref());
                    insert_opt(
                        &mut m,
                        "MaxNumberOfMessagesPerSecond",
                        r.max_number_of_messages_per_second.as_ref(),
                    );
                    m.insert(
                        "ApproximateNumberOfMessagesMoved".into(),
                        json!(r.approximate_number_of_messages_moved),
                    );
                    insert_opt(
                        &mut m,
                        "ApproximateNumberOfMessagesToMove",
                        r.approximate_number_of_messages_to_move.as_ref(),
                    );
                    insert_opt(&mut m, "FailureReason", r.failure_reason.as_ref());
                    m.insert("StartedTimestamp".into(), json!(r.started_timestamp));
                    Value::Object(m)
                })
                .collect();
            json!({ "Results": arr })
        }
        SqsRpcResponse::ExecutionAdmitted(_)
        | SqsRpcResponse::PeekMessages(_)
        | SqsRpcResponse::ClaimMessageByCursor(_) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Internal SQS response has no AWS JSON representation",
            ));
        }
        SqsRpcResponse::GetQueueAuthzInfo(info) => json!(info),
    };
    serde_json::to_writer(out, &val).map_err(Into::into)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode(op: &str, body: Value) -> SqsResult<SqsRpcRequest> {
        decode_json_request(op, body.to_string().as_bytes())
    }

    #[test]
    fn decode_rejects_wrong_optional_strings_lists_and_nested_attributes() {
        let cases: &[(&str, Value)] = &[
            // Wrong scalar shapes for optional strings
            (
                "StartMessageMoveTask",
                json!({"SourceArn": "arn:dlq", "DestinationArn": 123}),
            ),
            (
                "StartMessageMoveTask",
                json!({"SourceArn": "arn:dlq", "DestinationArn": ["arn:dest"]}),
            ),
            (
                "GetQueueUrl",
                json!({"QueueName": "q", "QueueOwnerAWSAccountId": 123456}),
            ),
            ("ListQueues", json!({"QueueNamePrefix": true})),
            ("ListQueues", json!({"NextToken": 42})),
            (
                "ListDeadLetterSourceQueues",
                json!({"QueueUrl": "/root/dlq", "NextToken": {}}),
            ),
            (
                "SendMessage",
                json!({"QueueUrl": "/root/q.fifo", "MessageBody": "b", "MessageGroupId": 1}),
            ),
            (
                "SendMessage",
                json!({"QueueUrl": "/root/q.fifo", "MessageBody": "b", "MessageDeduplicationId": false}),
            ),
            (
                "SendMessageBatch",
                json!({"QueueUrl": "/root/q.fifo", "Entries": [{"Id": "1", "MessageBody": "b", "MessageGroupId": 1}]}),
            ),
            (
                "SendMessageBatch",
                json!({"QueueUrl": "/root/q.fifo", "Entries": [{"Id": "1", "MessageBody": "b", "MessageDeduplicationId": ["d"]}]}),
            ),
            (
                "ReceiveMessage",
                json!({"QueueUrl": "/root/q.fifo", "ReceiveRequestAttemptId": 7}),
            ),
            // Wrong array shapes (non-array) and mixed-type string lists
            ("UntagQueue", json!({"QueueUrl": "/root/q", "TagKeys": "k"})),
            (
                "UntagQueue",
                json!({"QueueUrl": "/root/q", "TagKeys": ["k1", 2]}),
            ),
            (
                "UntagQueue",
                json!({"QueueUrl": "/root/q", "TagKeys": ["k1", null]}),
            ),
            (
                "GetQueueAttributes",
                json!({"QueueUrl": "/root/q", "AttributeNames": "All"}),
            ),
            (
                "GetQueueAttributes",
                json!({"QueueUrl": "/root/q", "AttributeNames": ["All", 1]}),
            ),
            (
                "ReceiveMessage",
                json!({"QueueUrl": "/root/q", "AttributeNames": "All"}),
            ),
            (
                "ReceiveMessage",
                json!({"QueueUrl": "/root/q", "MessageSystemAttributeNames": ["All", null]}),
            ),
            (
                "ReceiveMessage",
                json!({"QueueUrl": "/root/q", "MessageAttributeNames": ["a", {}]}),
            ),
            (
                "AddPermission",
                json!({"QueueUrl": "/root/q", "Label": "l", "AWSAccountIds": ["111", 222], "Actions": ["SendMessage"]}),
            ),
            (
                "AddPermission",
                json!({"QueueUrl": "/root/q", "Label": "l", "AWSAccountIds": ["111"], "Actions": "SendMessage"}),
            ),
            // Malformed nested message attributes (single, system, batch) & base64
            (
                "SendMessage",
                json!({"QueueUrl": "/root/q", "MessageBody": "b", "MessageAttributes": {"a": {"DataType": "String", "StringValue": 123}}}),
            ),
            (
                "SendMessage",
                json!({"QueueUrl": "/root/q", "MessageBody": "b", "MessageAttributes": {"a": {"DataType": "Binary", "BinaryValue": 123}}}),
            ),
            (
                "SendMessage",
                json!({"QueueUrl": "/root/q", "MessageBody": "b", "MessageAttributes": {"a": {"DataType": "Binary", "BinaryValue": "not-base64!"}}}),
            ),
            (
                "SendMessage",
                json!({"QueueUrl": "/root/q", "MessageBody": "b", "MessageAttributes": {"a": {"DataType": "String", "StringListValues": "x"}}}),
            ),
            (
                "SendMessage",
                json!({"QueueUrl": "/root/q", "MessageBody": "b", "MessageAttributes": {"a": {"DataType": "String", "StringListValues": ["x", 1]}}}),
            ),
            (
                "SendMessage",
                json!({"QueueUrl": "/root/q", "MessageBody": "b", "MessageAttributes": {"a": {"DataType": "Binary", "BinaryListValues": "YQ=="}}}),
            ),
            (
                "SendMessage",
                json!({"QueueUrl": "/root/q", "MessageBody": "b", "MessageAttributes": {"a": {"DataType": "Binary", "BinaryListValues": ["YQ==", 99]}}}),
            ),
            (
                "SendMessage",
                json!({"QueueUrl": "/root/q", "MessageBody": "b", "MessageAttributes": {"a": {"DataType": "Binary", "BinaryListValues": ["YQ==", null]}}}),
            ),
            (
                "SendMessage",
                json!({"QueueUrl": "/root/q", "MessageBody": "b", "MessageAttributes": {"a": {"DataType": "Binary", "BinaryListValues": ["YQ==", "bad!"]}}}),
            ),
            (
                "SendMessage",
                json!({"QueueUrl": "/root/q", "MessageBody": "b", "MessageSystemAttributes": {"a": {"DataType": "String", "StringValue": true}}}),
            ),
            (
                "SendMessageBatch",
                json!({"QueueUrl": "/root/q", "Entries": [{"Id": "1", "MessageBody": "b", "MessageAttributes": {"a": {"DataType": "Binary", "BinaryListValues": ["YQ==", 7]}}}]}),
            ),
        ];

        for (op, body) in cases {
            let err = decode(op, body.clone()).expect_err(&format!("{op} {body} should fail"));
            assert_eq!(
                err.code,
                SqsErrorCode::InvalidParameterValue,
                "{op} {body}: {err:?}"
            );
        }
    }

    #[test]
    fn decode_preserves_omission_null_empty_and_valid_base64() {
        // Omission, explicit null, and valid explicit string
        for (body, expected) in [
            (json!({"SourceArn": "arn:dlq"}), None),
            (
                json!({"SourceArn": "arn:dlq", "DestinationArn": null}),
                None,
            ),
            (
                json!({"SourceArn": "arn:dlq", "DestinationArn": "arn:dest"}),
                Some("arn:dest".to_owned()),
            ),
        ] {
            let SqsRpcRequest::StartMessageMoveTask(req) =
                decode("StartMessageMoveTask", body).unwrap()
            else {
                panic!("unexpected variant");
            };
            assert_eq!(req.destination_arn, expected);
        }

        // Omission, explicit null, and empty list
        for body in [
            json!({"QueueUrl": "/root/q"}),
            json!({"QueueUrl": "/root/q", "TagKeys": null}),
            json!({"QueueUrl": "/root/q", "TagKeys": []}),
        ] {
            let SqsRpcRequest::UntagQueue(req) = decode("UntagQueue", body).unwrap() else {
                panic!("unexpected variant");
            };
            assert!(req.tag_keys.is_empty());
        }

        // Valid empty string, valid base64, and explicit nulls in nested attributes
        let SqsRpcRequest::SendMessage(req) = decode(
            "SendMessage",
            json!({
                "QueueUrl": "/root/q",
                "MessageBody": "b",
                "MessageGroupId": null,
                "MessageDeduplicationId": "",
                "MessageAttributes": {
                    "bin": {
                        "DataType": "Binary",
                        "StringValue": "",
                        "BinaryValue": "YQ==",
                        "StringListValues": ["a", ""],
                        "BinaryListValues": ["YQ==", ""]
                    },
                    "nul": {
                        "DataType": "String",
                        "StringValue": null,
                        "BinaryValue": null,
                        "StringListValues": null,
                        "BinaryListValues": null
                    }
                }
            }),
        )
        .unwrap() else {
            panic!("unexpected variant");
        };
        assert_eq!(req.message_group_id, None);
        assert_eq!(req.message_deduplication_id.as_deref(), Some(""));
        let bin = &req.message_attributes["bin"];
        assert_eq!(bin.string_value.as_deref(), Some(""));
        assert_eq!(bin.binary_value.as_deref(), Some(b"a".as_slice()));
        assert_eq!(bin.string_list_values, vec!["a", ""]);
        assert_eq!(bin.binary_list_values, vec![b"a".to_vec(), Vec::new()]);
        let nul = &req.message_attributes["nul"];
        assert_eq!(nul.string_value, None);
        assert_eq!(nul.binary_value, None);
        assert!(nul.string_list_values.is_empty());
        assert!(nul.binary_list_values.is_empty());
    }
}
