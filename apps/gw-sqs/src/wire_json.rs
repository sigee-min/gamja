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

fn opt_str(obj: &Map<String, Value>, key: &str) -> Option<String> {
    obj.get(key).and_then(Value::as_str).map(str::to_owned)
}

fn opt_str_strict(obj: &Map<String, Value>, key: &str) -> SqsResult<Option<String>> {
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

fn str_list(obj: &Map<String, Value>, key: &str) -> Vec<String> {
    obj.get(key)
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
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
        let binary_value = attr_obj
            .get("BinaryValue")
            .and_then(Value::as_str)
            .map(|b| B64.decode(b))
            .transpose()
            .map_err(|_| SqsError::invalid_param("Invalid base64 BinaryValue"))?;
        let binary_list_values = attr_obj
            .get("BinaryListValues")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(|b| B64.decode(b))
                    .collect::<std::result::Result<Vec<_>, _>>()
            })
            .transpose()
            .map_err(|_| SqsError::invalid_param("Invalid base64 BinaryListValues"))?
            .unwrap_or_default();
        out.insert(
            name.clone(),
            SqsMessageAttributeValue {
                data_type,
                string_value: opt_str(attr_obj, "StringValue"),
                binary_value,
                string_list_values: str_list(attr_obj, "StringListValues"),
                binary_list_values,
            },
        );
    }
    Ok(out)
}

fn parse_send_entry_obj(obj: &Map<String, Value>) -> SqsResult<SendMessageBatchEntry> {
    Ok(SendMessageBatchEntry {
        id: req_str(obj, "Id")?,
        message_body: req_str(obj, "MessageBody")?,
        delay_seconds: opt_u32(obj, "DelaySeconds")?,
        message_attributes: parse_msg_attrs(obj, "MessageAttributes")?,
        message_system_attributes: parse_msg_attrs(obj, "MessageSystemAttributes")?,
        message_deduplication_id: opt_str(obj, "MessageDeduplicationId"),
        message_group_id: opt_str(obj, "MessageGroupId"),
    })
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
            queue_owner_aws_account_id: opt_str(obj, "QueueOwnerAWSAccountId"),
        })),
        "GetQueueAttributes" => Ok(SqsRpcRequest::GetQueueAttributes(GetQueueAttributesReq {
            queue_url: req_str(obj, "QueueUrl")?,
            attribute_names: str_list(obj, "AttributeNames"),
        })),
        "SetQueueAttributes" => Ok(SqsRpcRequest::SetQueueAttributes(SetQueueAttributesReq {
            queue_url: req_str(obj, "QueueUrl")?,
            attributes: str_map(obj, "Attributes")?,
        })),
        "ListQueues" => Ok(SqsRpcRequest::ListQueues(ListQueuesReq {
            namespace: String::new(),
            queue_name_prefix: opt_str(obj, "QueueNamePrefix"),
            next_token: opt_str(obj, "NextToken"),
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
            message_deduplication_id: opt_str(obj, "MessageDeduplicationId"),
            message_group_id: opt_str(obj, "MessageGroupId"),
        })),
        "SendMessageBatch" => {
            let arr = obj
                .get("Entries")
                .and_then(Value::as_array)
                .ok_or_else(|| SqsError::missing_param("Missing Entries"))?;
            let mut entries = Vec::with_capacity(arr.len());
            for item in arr {
                let eo = item
                    .as_object()
                    .ok_or_else(|| SqsError::invalid_param("Invalid batch entry"))?;
                entries.push(parse_send_entry_obj(eo)?);
            }
            Ok(SqsRpcRequest::SendMessageBatch(SendMessageBatchReq {
                queue_url: req_str(obj, "QueueUrl")?,
                entries,
            }))
        }
        "ReceiveMessage" => {
            let mut attribute_names = str_list(obj, "AttributeNames");
            attribute_names.extend(str_list(obj, "MessageSystemAttributeNames"));
            Ok(SqsRpcRequest::ReceiveMessage(ReceiveMessageReq {
                queue_url: req_str(obj, "QueueUrl")?,
                attribute_names,
                message_system_attribute_names: str_list(obj, "MessageSystemAttributeNames"),
                message_attribute_names: str_list(obj, "MessageAttributeNames"),
                max_number_of_messages: opt_u32(obj, "MaxNumberOfMessages")?,
                visibility_timeout: opt_u32(obj, "VisibilityTimeout")?,
                wait_time_seconds: opt_u32(obj, "WaitTimeSeconds")?,
                receive_request_attempt_id: opt_str_strict(obj, "ReceiveRequestAttemptId")?,
            }))
        }
        "DeleteMessage" => Ok(SqsRpcRequest::DeleteMessage(DeleteMessageReq {
            queue_url: req_str(obj, "QueueUrl")?,
            receipt_handle: req_str(obj, "ReceiptHandle")?,
        })),
        "DeleteMessageBatch" => {
            let arr = obj
                .get("Entries")
                .and_then(Value::as_array)
                .ok_or_else(|| SqsError::missing_param("Missing Entries"))?;
            let mut entries = Vec::with_capacity(arr.len());
            for item in arr {
                let eo = item
                    .as_object()
                    .ok_or_else(|| SqsError::invalid_param("Invalid batch entry"))?;
                entries.push(DeleteMessageBatchEntry {
                    id: req_str(eo, "Id")?,
                    receipt_handle: req_str(eo, "ReceiptHandle")?,
                });
            }
            Ok(SqsRpcRequest::DeleteMessageBatch(DeleteMessageBatchReq {
                queue_url: req_str(obj, "QueueUrl")?,
                entries,
            }))
        }
        "ChangeMessageVisibility" => Ok(SqsRpcRequest::ChangeMessageVisibility(
            ChangeMessageVisibilityReq {
                execution: None,
                queue_url: req_str(obj, "QueueUrl")?,
                receipt_handle: req_str(obj, "ReceiptHandle")?,
                visibility_timeout: opt_u32(obj, "VisibilityTimeout")?
                    .ok_or_else(|| SqsError::missing_param("Missing VisibilityTimeout"))?,
            },
        )),
        "ChangeMessageVisibilityBatch" => {
            let arr = obj
                .get("Entries")
                .and_then(Value::as_array)
                .ok_or_else(|| SqsError::missing_param("Missing Entries"))?;
            let mut entries = Vec::with_capacity(arr.len());
            for item in arr {
                let eo = item
                    .as_object()
                    .ok_or_else(|| SqsError::invalid_param("Invalid batch entry"))?;
                entries.push(ChangeMessageVisibilityBatchEntry {
                    id: req_str(eo, "Id")?,
                    receipt_handle: req_str(eo, "ReceiptHandle")?,
                    visibility_timeout: opt_u32(eo, "VisibilityTimeout")?
                        .ok_or_else(|| SqsError::missing_param("Missing VisibilityTimeout"))?,
                });
            }
            Ok(SqsRpcRequest::ChangeMessageVisibilityBatch(
                ChangeMessageVisibilityBatchReq {
                    queue_url: req_str(obj, "QueueUrl")?,
                    entries,
                },
            ))
        }
        "AddPermission" => Ok(SqsRpcRequest::AddPermission(AddPermissionReq {
            queue_url: req_str(obj, "QueueUrl")?,
            label: req_str(obj, "Label")?,
            aws_account_ids: str_list(obj, "AWSAccountIds"),
            actions: str_list(obj, "Actions"),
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
            tag_keys: str_list(obj, "TagKeys"),
        })),
        "ListQueueTags" => Ok(SqsRpcRequest::ListQueueTags(ListQueueTagsReq {
            queue_url: req_str(obj, "QueueUrl")?,
        })),
        "ListDeadLetterSourceQueues" => Ok(SqsRpcRequest::ListDeadLetterSourceQueues(
            ListDeadLetterSourceQueuesReq {
                queue_url: req_str(obj, "QueueUrl")?,
                next_token: opt_str(obj, "NextToken"),
                max_results: opt_u32(obj, "MaxResults")?,
            },
        )),
        "StartMessageMoveTask" => Ok(SqsRpcRequest::StartMessageMoveTask(
            StartMessageMoveTaskReq {
                source_arn: req_str(obj, "SourceArn")?,
                destination_arn: opt_str(obj, "DestinationArn"),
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

/// Encode [`SqsRpcResponse`] into AWS SQS `awsJson1_0` PascalCase JSON payload bytes.
pub fn encode_json_response(out: &mut impl io::Write, resp: &SqsRpcResponse) -> io::Result<()> {
    let val = match resp {
        SqsRpcResponse::Ack => json!({}),
        SqsRpcResponse::CreateQueue(CreateQueueResp { queue_url, .. }) => {
            json!({ "QueueUrl": queue_url })
        }
        SqsRpcResponse::GetQueueUrl(GetQueueUrlResp { queue_url }) => {
            json!({ "QueueUrl": queue_url })
        }
        SqsRpcResponse::GetQueueAttributes(GetQueueAttributesResp {
            attributes,
            generation,
            revision,
        }) => {
            json!({ "Attributes": attributes, "GamjaGeneration":generation,"GamjaRevision":revision })
        }
        SqsRpcResponse::ListQueues(ListQueuesResp {
            queue_urls,
            next_token,
        }) => {
            let mut m = Map::new();
            if !queue_urls.is_empty() {
                m.insert("QueueUrls".into(), json!(queue_urls));
            }
            if let Some(t) = next_token {
                m.insert("NextToken".into(), json!(t));
            }
            Value::Object(m)
        }
        SqsRpcResponse::SendMessage(SendMessageResp {
            message_id,
            md5_of_message_body,
            md5_of_message_attributes,
            md5_of_message_system_attributes,
            sequence_number,
        }) => {
            let mut m = Map::new();
            m.insert("MessageId".into(), json!(message_id));
            m.insert("MD5OfMessageBody".into(), json!(md5_of_message_body));
            if let Some(a) = md5_of_message_attributes {
                m.insert("MD5OfMessageAttributes".into(), json!(a));
            }
            if let Some(s) = md5_of_message_system_attributes {
                m.insert("MD5OfMessageSystemAttributes".into(), json!(s));
            }
            if let Some(seq) = sequence_number {
                m.insert("SequenceNumber".into(), json!(seq));
            }
            Value::Object(m)
        }
        SqsRpcResponse::SendMessageBatch(SendMessageBatchResp { successful, failed }) => {
            let ok: Vec<Value> = successful
                .iter()
                .map(|e| {
                    let mut m = Map::new();
                    m.insert("Id".into(), json!(e.id));
                    m.insert("MessageId".into(), json!(e.message_id));
                    m.insert("MD5OfMessageBody".into(), json!(e.md5_of_message_body));
                    if let Some(ref a) = e.md5_of_message_attributes {
                        m.insert("MD5OfMessageAttributes".into(), json!(a));
                    }
                    if let Some(ref s) = e.md5_of_message_system_attributes {
                        m.insert("MD5OfMessageSystemAttributes".into(), json!(s));
                    }
                    if let Some(ref seq) = e.sequence_number {
                        m.insert("SequenceNumber".into(), json!(seq));
                    }
                    Value::Object(m)
                })
                .collect();
            json!({ "Successful": ok, "Failed": encode_batch_errors(failed) })
        }
        SqsRpcResponse::ReceiveMessage(ReceiveMessageResp { messages }) => {
            return serde_json::to_writer(out, &receive::Messages { messages }).map_err(Into::into);
        }
        SqsRpcResponse::DeleteMessageBatch(DeleteMessageBatchResp { successful, failed }) => {
            let ok: Vec<Value> = successful.iter().map(|e| json!({ "Id": e.id })).collect();
            json!({ "Successful": ok, "Failed": encode_batch_errors(failed) })
        }
        SqsRpcResponse::ChangeMessageVisibilityBatch(ChangeMessageVisibilityBatchResp {
            successful,
            failed,
        }) => {
            let ok: Vec<Value> = successful.iter().map(|e| json!({ "Id": e.id })).collect();
            json!({ "Successful": ok, "Failed": encode_batch_errors(failed) })
        }
        SqsRpcResponse::ListQueueTags(ListQueueTagsResp { tags }) => json!({ "Tags": tags }),
        SqsRpcResponse::ListDeadLetterSourceQueues(ListDeadLetterSourceQueuesResp {
            queue_urls,
            next_token,
        }) => {
            let mut m = Map::new();
            m.insert("queueUrls".into(), json!(queue_urls));
            if let Some(t) = next_token {
                m.insert("NextToken".into(), json!(t));
            }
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
                    if let Some(ref h) = r.task_handle {
                        m.insert("TaskHandle".into(), json!(h));
                    }
                    m.insert("Status".into(), json!(r.status));
                    m.insert("SourceArn".into(), json!(r.source_arn));
                    if let Some(ref d) = r.destination_arn {
                        m.insert("DestinationArn".into(), json!(d));
                    }
                    if let Some(rate) = r.max_number_of_messages_per_second {
                        m.insert("MaxNumberOfMessagesPerSecond".into(), json!(rate));
                    }
                    m.insert(
                        "ApproximateNumberOfMessagesMoved".into(),
                        json!(r.approximate_number_of_messages_moved),
                    );
                    if let Some(tot) = r.approximate_number_of_messages_to_move {
                        m.insert("ApproximateNumberOfMessagesToMove".into(), json!(tot));
                    }
                    if let Some(ref fr) = r.failure_reason {
                        m.insert("FailureReason".into(), json!(fr));
                    }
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
        SqsRpcResponse::SqsErr(_) => json!({}),
    };
    serde_json::to_writer(out, &val).map_err(Into::into)
}
