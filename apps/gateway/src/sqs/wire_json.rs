//! `awsJson1_0` (`X-Amz-Target: AmazonSQS.<Op>`, `application/x-amz-json-1.0`) request
//! decoding and response encoding for all 23 SQS operations.

mod receive;

use super::{MsgAttrs, SqsRequestReader, build_sqs_request};
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use contracts::sqs::{
    BatchResultErrorEntry, CancelMessageMoveTaskResp, ChangeMessageVisibilityBatchResp,
    CreateQueueResp, DeleteMessageBatchResp, GetQueueAttributesResp, GetQueueUrlResp,
    ListDeadLetterSourceQueuesResp, ListMessageMoveTasksResp, ListQueueTagsResp, ListQueuesResp,
    ReceiveMessageResp, SendMessageBatchResp, SendMessageResp, SqsError, SqsErrorCode,
    SqsMessageAttributeValue, SqsOperation, SqsResult, SqsRpcRequest, SqsRpcResponse,
    StartMessageMoveTaskResp,
};
use serde_json::{Map, Value, json};
use std::{collections::BTreeMap, io};

struct JsonReader<'a>(&'a Map<String, Value>);

impl SqsRequestReader for JsonReader<'_> {
    fn url(&self) -> SqsResult<String> {
        self.req("QueueUrl")
    }

    fn req(&self, key: &str) -> SqsResult<String> {
        self.0
            .get(key)
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| SqsError::missing_param(format!("Missing required parameter {key}")))
    }

    fn opt(&self, key: &str) -> SqsResult<Option<String>> {
        match self.0.get(key) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::String(s)) => Ok(Some(s.clone())),
            Some(_) => Err(SqsError::invalid_param(format!("{key} must be a string"))),
        }
    }

    fn opt_u32(&self, key: &str) -> SqsResult<Option<u32>> {
        let Some(v) = self.0.get(key) else {
            return Ok(None);
        };
        let n = v.as_u64().ok_or_else(|| {
            SqsError::invalid_param(format!("{key} must be a non-negative integer"))
        })?;
        u32::try_from(n)
            .map(Some)
            .map_err(|_| SqsError::invalid_param(format!("{key} out of range")))
    }

    fn list(&self, jk: &str, _qk: &str) -> SqsResult<Vec<String>> {
        match self.0.get(jk) {
            None | Some(Value::Null) => Ok(Vec::new()),
            Some(Value::Array(arr)) => arr
                .iter()
                .map(|v| {
                    v.as_str().map(str::to_owned).ok_or_else(|| {
                        SqsError::invalid_param(format!("{jk} entries must be strings"))
                    })
                })
                .collect(),
            Some(_) => Err(SqsError::invalid_param(format!(
                "{jk} must be a JSON array"
            ))),
        }
    }

    fn map(
        &self,
        jk: &str,
        _qk: &str,
        _kn: &str,
        _vn: &str,
    ) -> SqsResult<BTreeMap<String, String>> {
        let Some(val) = self.0.get(jk) else {
            return Ok(BTreeMap::new());
        };
        let map = val
            .as_object()
            .ok_or_else(|| SqsError::invalid_param(format!("{jk} must be a JSON object")))?;
        map.iter()
            .map(|(k, v)| {
                let s = v
                    .as_str()
                    .ok_or_else(|| SqsError::invalid_param(format!("{jk}.{k} must be a string")))?;
                Ok((k.clone(), s.to_owned()))
            })
            .collect()
    }

    fn attrs(&self, jk: &str, _qk: &str) -> SqsResult<MsgAttrs> {
        let Some(val) = self.0.get(jk) else {
            return Ok(BTreeMap::new());
        };
        let map = val
            .as_object()
            .ok_or_else(|| SqsError::invalid_param(format!("{jk} must be a JSON object")))?;
        map.iter()
            .map(|(name, raw)| {
                let attr =
                    JsonReader(raw.as_object().ok_or_else(|| {
                        SqsError::invalid_param(format!("Invalid attribute {name}"))
                    })?);
                let data_type = attr.req("DataType")?;
                let binary_value = attr
                    .opt("BinaryValue")?
                    .map(|b| B64.decode(b))
                    .transpose()
                    .map_err(|_| SqsError::invalid_param("Invalid base64 BinaryValue"))?;
                let binary_list_values = attr
                    .list("BinaryListValues", "")?
                    .into_iter()
                    .map(|b| B64.decode(b))
                    .collect::<std::result::Result<Vec<_>, _>>()
                    .map_err(|_| SqsError::invalid_param("Invalid base64 BinaryListValues"))?;
                Ok((
                    name.clone(),
                    SqsMessageAttributeValue {
                        data_type,
                        string_value: attr.opt("StringValue")?,
                        binary_value,
                        string_list_values: attr.list("StringListValues", "")?,
                        binary_list_values,
                    },
                ))
            })
            .collect()
    }

    fn batch<T>(&self, _qk: &str, f: impl Fn(&Self) -> SqsResult<T>) -> SqsResult<Vec<T>> {
        let arr = self
            .0
            .get("Entries")
            .and_then(Value::as_array)
            .ok_or_else(|| SqsError::missing_param("Missing Entries"))?;
        arr.iter()
            .map(|item| {
                let eo = item
                    .as_object()
                    .ok_or_else(|| SqsError::invalid_param("Invalid batch entry"))?;
                f(&JsonReader(eo))
            })
            .collect()
    }
}

/// Decode an `AmazonSQS.<Op>` JSON request body into [`SqsRpcRequest`].
pub fn decode_json_request(op: &str, body: &[u8]) -> SqsResult<SqsRpcRequest> {
    let val: Value = if body.is_empty() {
        Value::Object(Map::new())
    } else {
        serde_json::from_slice(body)
            .map_err(|_| SqsError::invalid_param("Malformed JSON request body"))?
    };
    let obj = val
        .as_object()
        .ok_or_else(|| SqsError::invalid_param("Request body must be a JSON object"))?;
    let sqs_op = SqsOperation::from_wire_name(op).ok_or_else(|| {
        SqsError::new(
            SqsErrorCode::UnsupportedOperation,
            format!("Unsupported SQS JSON action: {op}"),
        )
    })?;
    build_sqs_request(sqs_op, &JsonReader(obj))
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
