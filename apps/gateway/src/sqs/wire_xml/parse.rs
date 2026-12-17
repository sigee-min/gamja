//! Legacy `2012-11-05` `application/x-www-form-urlencoded` parameter parser for SQS Query API.

use base64::{Engine, engine::general_purpose::STANDARD as B64};
use contracts::sqs::{
    AddPermissionReq, CancelMessageMoveTaskReq, ChangeMessageVisibilityBatchEntry,
    ChangeMessageVisibilityBatchReq, ChangeMessageVisibilityReq, CreateQueueReq,
    DeleteMessageBatchEntry, DeleteMessageBatchReq, DeleteMessageReq, DeleteQueueReq,
    GetQueueAttributesReq, GetQueueUrlReq, ListDeadLetterSourceQueuesReq, ListMessageMoveTasksReq,
    ListQueueTagsReq, ListQueuesReq, PurgeQueueReq, ReceiveMessageReq, RemovePermissionReq,
    SendMessageBatchEntry, SendMessageBatchReq, SendMessageReq, SetQueueAttributesReq, SqsError,
    SqsErrorCode, SqsMessageAttributeValue, SqsResult, SqsRpcRequest, StartMessageMoveTaskReq,
    TagQueueReq, UntagQueueReq,
};
use std::collections::{BTreeMap, HashMap};

const MAX_SQS_FORM_PARAMS: usize = 512;

pub(super) fn parse_form_params(query: &str, body: &[u8]) -> HashMap<String, String> {
    let mut map: HashMap<String, String> =
        model::encoding::parse_urlencoded_map(query.as_bytes(), MAX_SQS_FORM_PARAMS)
            .into_iter()
            .collect();
    for (k, v) in model::encoding::parse_urlencoded_map(body, MAX_SQS_FORM_PARAMS) {
        if map.len() >= MAX_SQS_FORM_PARAMS && !map.contains_key(&k) {
            break;
        }
        map.insert(k, v);
    }
    map
}

fn infer_queue_url(params: &HashMap<String, String>, path: &str) -> SqsResult<String> {
    if let Some(u) = params.get("QueueUrl").filter(|s| !s.is_empty()) {
        return Ok(u.clone());
    }
    let trimmed = path.trim_matches('/');
    if !trimmed.is_empty() && trimmed.contains('/') {
        return Ok(format!("https://sqs.local/{trimmed}"));
    }
    Err(SqsError::missing_param(
        "Missing required parameter QueueUrl",
    ))
}

fn req_param(params: &HashMap<String, String>, key: &str) -> SqsResult<String> {
    params
        .get(key)
        .filter(|s| !s.is_empty())
        .cloned()
        .ok_or_else(|| SqsError::missing_param(format!("Missing required parameter {key}")))
}

fn opt_u32(params: &HashMap<String, String>, key: &str) -> SqsResult<Option<u32>> {
    let Some(s) = params.get(key) else {
        return Ok(None);
    };
    s.parse::<u32>()
        .map(Some)
        .map_err(|_| SqsError::invalid_param(format!("Invalid integer parameter {key}")))
}

fn indexed_strings(params: &HashMap<String, String>, prefix: &str) -> Vec<String> {
    let mut items: Vec<(usize, String)> = Vec::new();
    let dot_prefix = format!("{prefix}.");
    for (k, v) in params {
        if let Some(rest) = k.strip_prefix(&dot_prefix)
            && let Ok(idx) = rest.parse::<usize>()
        {
            items.push((idx, v.clone()));
        }
    }
    items.sort_by_key(|(idx, _)| *idx);
    items.into_iter().map(|(_, v)| v).collect()
}

fn indexed_pairs(
    params: &HashMap<String, String>,
    prefix: &str,
    k_name: &str,
    v_name: &str,
) -> BTreeMap<String, String> {
    let mut indices = Vec::new();
    let dot_prefix = format!("{prefix}.");
    let suffix = format!(".{k_name}");
    for k in params.keys() {
        if let Some(rest) = k.strip_prefix(&dot_prefix)
            && let Some(idx_str) = rest.strip_suffix(&suffix)
            && let Ok(idx) = idx_str.parse::<usize>()
        {
            indices.push(idx);
        }
    }
    indices.sort_unstable();
    let mut out = BTreeMap::new();
    for idx in indices {
        if let Some(name) = params.get(&format!("{prefix}.{idx}.{k_name}")) {
            let val = params
                .get(&format!("{prefix}.{idx}.{v_name}"))
                .cloned()
                .unwrap_or_default();
            out.insert(name.clone(), val);
        }
    }
    out
}

fn indexed_msg_attrs(
    params: &HashMap<String, String>,
    prefix: &str,
) -> SqsResult<BTreeMap<String, SqsMessageAttributeValue>> {
    let mut indices = Vec::new();
    let dot_prefix = format!("{prefix}.");
    for k in params.keys() {
        if let Some(rest) = k.strip_prefix(&dot_prefix)
            && let Some(idx_str) = rest.strip_suffix(".Name")
            && let Ok(idx) = idx_str.parse::<usize>()
        {
            indices.push(idx);
        }
    }
    indices.sort_unstable();
    let mut out = BTreeMap::new();
    for idx in indices {
        let base = format!("{prefix}.{idx}");
        let Some(name) = params.get(&format!("{base}.Name")) else {
            continue;
        };
        let data_type = params
            .get(&format!("{base}.Value.DataType"))
            .cloned()
            .unwrap_or_else(|| "String".to_owned());
        let string_value = params.get(&format!("{base}.Value.StringValue")).cloned();
        let binary_value = params
            .get(&format!("{base}.Value.BinaryValue"))
            .map(|b| B64.decode(b))
            .transpose()
            .map_err(|_| SqsError::invalid_param("Invalid base64 BinaryValue"))?;
        out.insert(
            name.clone(),
            SqsMessageAttributeValue {
                data_type,
                string_value,
                binary_value,
                ..Default::default()
            },
        );
    }
    Ok(out)
}

fn collect_batch_indices(params: &HashMap<String, String>, prefix: &str) -> Vec<usize> {
    let dot_prefix = format!("{prefix}.");
    let mut indices = Vec::new();
    for k in params.keys() {
        if let Some(rest) = k.strip_prefix(&dot_prefix)
            && let Some((idx_s, _)) = rest.split_once('.')
            && let Ok(idx) = idx_s.parse::<usize>()
            && !indices.contains(&idx)
        {
            indices.push(idx);
        }
    }
    indices.sort_unstable();
    indices
}

/// Parse an AWS Query `2012-11-05` request into `(action_name, SqsRpcRequest)`.
pub fn decode_query_request(
    path: &str,
    query: &str,
    body: &[u8],
) -> SqsResult<(String, SqsRpcRequest)> {
    let params = parse_form_params(query, body);
    let action = req_param(&params, "Action")?;

    let req = match action.as_str() {
        "CreateQueue" => SqsRpcRequest::CreateQueue(CreateQueueReq {
            namespace: String::new(),
            queue_name: req_param(&params, "QueueName")?,
            attributes: indexed_pairs(&params, "Attribute", "Name", "Value"),
            tags: indexed_pairs(&params, "Tag", "Key", "Value"),
        }),
        "DeleteQueue" => SqsRpcRequest::DeleteQueue(DeleteQueueReq {
            queue_url: infer_queue_url(&params, path)?,
        }),
        "GetQueueUrl" => SqsRpcRequest::GetQueueUrl(GetQueueUrlReq {
            namespace: String::new(),
            queue_name: req_param(&params, "QueueName")?,
            queue_owner_aws_account_id: params.get("QueueOwnerAWSAccountId").cloned(),
        }),
        "GetQueueAttributes" => SqsRpcRequest::GetQueueAttributes(GetQueueAttributesReq {
            queue_url: infer_queue_url(&params, path)?,
            attribute_names: indexed_strings(&params, "AttributeName"),
        }),
        "SetQueueAttributes" => SqsRpcRequest::SetQueueAttributes(SetQueueAttributesReq {
            queue_url: infer_queue_url(&params, path)?,
            attributes: indexed_pairs(&params, "Attribute", "Name", "Value"),
        }),
        "ListQueues" => SqsRpcRequest::ListQueues(ListQueuesReq {
            namespace: String::new(),
            queue_name_prefix: params.get("QueueNamePrefix").cloned(),
            next_token: params.get("NextToken").cloned(),
            max_results: opt_u32(&params, "MaxResults")?,
        }),
        "PurgeQueue" => SqsRpcRequest::PurgeQueue(PurgeQueueReq {
            queue_url: infer_queue_url(&params, path)?,
        }),
        "SendMessage" => SqsRpcRequest::SendMessage(SendMessageReq {
            queue_url: infer_queue_url(&params, path)?,
            message_body: req_param(&params, "MessageBody")?,
            delay_seconds: opt_u32(&params, "DelaySeconds")?,
            message_attributes: indexed_msg_attrs(&params, "MessageAttribute")?,
            message_system_attributes: indexed_msg_attrs(&params, "MessageSystemAttribute")?,
            message_deduplication_id: params.get("MessageDeduplicationId").cloned(),
            message_group_id: params.get("MessageGroupId").cloned(),
        }),
        "SendMessageBatch" => {
            let prefix = "SendMessageBatchRequestEntry";
            let indices = collect_batch_indices(&params, prefix);
            let mut entries = Vec::with_capacity(indices.len());
            for idx in indices {
                let p = format!("{prefix}.{idx}");
                entries.push(SendMessageBatchEntry {
                    id: req_param(&params, &format!("{p}.Id"))?,
                    message_body: req_param(&params, &format!("{p}.MessageBody"))?,
                    delay_seconds: opt_u32(&params, &format!("{p}.DelaySeconds"))?,
                    message_attributes: indexed_msg_attrs(
                        &params,
                        &format!("{p}.MessageAttribute"),
                    )?,
                    message_system_attributes: indexed_msg_attrs(
                        &params,
                        &format!("{p}.MessageSystemAttribute"),
                    )?,
                    message_deduplication_id: params
                        .get(&format!("{p}.MessageDeduplicationId"))
                        .cloned(),
                    message_group_id: params.get(&format!("{p}.MessageGroupId")).cloned(),
                });
            }
            SqsRpcRequest::SendMessageBatch(SendMessageBatchReq {
                queue_url: infer_queue_url(&params, path)?,
                entries,
            })
        }
        "ReceiveMessage" => {
            let mut attrs = indexed_strings(&params, "AttributeName");
            let sys_attrs = indexed_strings(&params, "MessageSystemAttributeName");
            attrs.extend(sys_attrs.iter().cloned());
            SqsRpcRequest::ReceiveMessage(ReceiveMessageReq {
                queue_url: infer_queue_url(&params, path)?,
                attribute_names: attrs,
                message_system_attribute_names: sys_attrs,
                message_attribute_names: indexed_strings(&params, "MessageAttributeName"),
                max_number_of_messages: opt_u32(&params, "MaxNumberOfMessages")?,
                visibility_timeout: opt_u32(&params, "VisibilityTimeout")?,
                wait_time_seconds: opt_u32(&params, "WaitTimeSeconds")?,
                receive_request_attempt_id: params.get("ReceiveRequestAttemptId").cloned(),
            })
        }
        "DeleteMessage" => SqsRpcRequest::DeleteMessage(DeleteMessageReq {
            queue_url: infer_queue_url(&params, path)?,
            receipt_handle: req_param(&params, "ReceiptHandle")?,
        }),
        "DeleteMessageBatch" => {
            let prefix = "DeleteMessageBatchRequestEntry";
            let indices = collect_batch_indices(&params, prefix);
            let mut entries = Vec::with_capacity(indices.len());
            for idx in indices {
                let p = format!("{prefix}.{idx}");
                entries.push(DeleteMessageBatchEntry {
                    id: req_param(&params, &format!("{p}.Id"))?,
                    receipt_handle: req_param(&params, &format!("{p}.ReceiptHandle"))?,
                });
            }
            SqsRpcRequest::DeleteMessageBatch(DeleteMessageBatchReq {
                queue_url: infer_queue_url(&params, path)?,
                entries,
            })
        }
        "ChangeMessageVisibility" => {
            SqsRpcRequest::ChangeMessageVisibility(ChangeMessageVisibilityReq {
                execution: None,
                queue_url: infer_queue_url(&params, path)?,
                receipt_handle: req_param(&params, "ReceiptHandle")?,
                visibility_timeout: opt_u32(&params, "VisibilityTimeout")?
                    .ok_or_else(|| SqsError::missing_param("Missing VisibilityTimeout"))?,
            })
        }
        "ChangeMessageVisibilityBatch" => {
            let prefix = "ChangeMessageVisibilityBatchRequestEntry";
            let indices = collect_batch_indices(&params, prefix);
            let mut entries = Vec::with_capacity(indices.len());
            for idx in indices {
                let p = format!("{prefix}.{idx}");
                entries.push(ChangeMessageVisibilityBatchEntry {
                    id: req_param(&params, &format!("{p}.Id"))?,
                    receipt_handle: req_param(&params, &format!("{p}.ReceiptHandle"))?,
                    visibility_timeout: opt_u32(&params, &format!("{p}.VisibilityTimeout"))?
                        .ok_or_else(|| SqsError::missing_param("Missing VisibilityTimeout"))?,
                });
            }
            SqsRpcRequest::ChangeMessageVisibilityBatch(ChangeMessageVisibilityBatchReq {
                queue_url: infer_queue_url(&params, path)?,
                entries,
            })
        }
        "AddPermission" => SqsRpcRequest::AddPermission(AddPermissionReq {
            queue_url: infer_queue_url(&params, path)?,
            label: req_param(&params, "Label")?,
            aws_account_ids: indexed_strings(&params, "AWSAccountId"),
            actions: indexed_strings(&params, "ActionName"),
        }),
        "RemovePermission" => SqsRpcRequest::RemovePermission(RemovePermissionReq {
            queue_url: infer_queue_url(&params, path)?,
            label: req_param(&params, "Label")?,
        }),
        "TagQueue" => SqsRpcRequest::TagQueue(TagQueueReq {
            queue_url: infer_queue_url(&params, path)?,
            tags: indexed_pairs(&params, "Tag", "Key", "Value"),
        }),
        "UntagQueue" => SqsRpcRequest::UntagQueue(UntagQueueReq {
            queue_url: infer_queue_url(&params, path)?,
            tag_keys: indexed_strings(&params, "TagKey"),
        }),
        "ListQueueTags" => SqsRpcRequest::ListQueueTags(ListQueueTagsReq {
            queue_url: infer_queue_url(&params, path)?,
        }),
        "ListDeadLetterSourceQueues" => {
            SqsRpcRequest::ListDeadLetterSourceQueues(ListDeadLetterSourceQueuesReq {
                queue_url: infer_queue_url(&params, path)?,
                next_token: params.get("NextToken").cloned(),
                max_results: opt_u32(&params, "MaxResults")?,
            })
        }
        "StartMessageMoveTask" => SqsRpcRequest::StartMessageMoveTask(StartMessageMoveTaskReq {
            source_arn: req_param(&params, "SourceArn")?,
            destination_arn: params.get("DestinationArn").cloned(),
            max_number_of_messages_per_second: opt_u32(&params, "MaxNumberOfMessagesPerSecond")?,
        }),
        "CancelMessageMoveTask" => SqsRpcRequest::CancelMessageMoveTask(CancelMessageMoveTaskReq {
            task_handle: req_param(&params, "TaskHandle")?,
        }),
        "ListMessageMoveTasks" => SqsRpcRequest::ListMessageMoveTasks(ListMessageMoveTasksReq {
            source_arn: req_param(&params, "SourceArn")?,
            max_results: opt_u32(&params, "MaxResults")?,
        }),
        _ => {
            return Err(SqsError::new(
                SqsErrorCode::InvalidAction,
                format!("Unsupported SQS Query Action: {action}"),
            ));
        }
    };
    Ok((action, req))
}
