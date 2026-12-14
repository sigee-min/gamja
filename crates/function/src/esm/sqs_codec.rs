//! SQS wire message decoding, official AWS `aws:sqs` event payload formatting, and
//! `ReportBatchItemFailures` settlement (including FIFO `MessageGroupId` ordering).

use bytes::Bytes;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, HashSet};

/// One SQS message decoded from `gw-sqs` `awsJson1_0` `ReceiveMessage`.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct SqsWireMessage {
    pub message_id: String,
    pub receipt_handle: String,
    #[serde(default)]
    pub body: String,
    #[serde(default, rename = "MD5OfBody")]
    pub md5_of_body: String,
    #[serde(default, rename = "MD5OfMessageAttributes")]
    pub md5_of_message_attributes: Option<String>,
    #[serde(default)]
    pub attributes: BTreeMap<String, String>,
    #[serde(default)]
    pub message_attributes: BTreeMap<String, SqsWireMessageAttribute>,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct SqsWireMessageAttribute {
    pub data_type: String,
    #[serde(default)]
    pub string_value: Option<String>,
    #[serde(default)]
    pub binary_value: Option<String>,
    #[serde(default)]
    pub string_list_values: Vec<String>,
    #[serde(default)]
    pub binary_list_values: Vec<String>,
}

/// Format the official AWS Lambda `aws:sqs` event payload JSON.
pub fn build_sqs_event_payload(
    messages: &[SqsWireMessage],
    event_source_arn: &str,
    aws_region: &str,
) -> Bytes {
    let records: Vec<Value> = messages
        .iter()
        .map(|msg| {
            let mut msg_attrs = Map::new();
            for (name, attr) in &msg.message_attributes {
                let mut entry = Map::new();
                if let Some(sv) = &attr.string_value {
                    entry.insert("stringValue".into(), Value::String(sv.clone()));
                }
                if let Some(bv) = &attr.binary_value {
                    entry.insert("binaryValue".into(), Value::String(bv.clone()));
                }
                entry.insert(
                    "stringListValues".into(),
                    Value::Array(
                        attr.string_list_values
                            .iter()
                            .cloned()
                            .map(Value::String)
                            .collect(),
                    ),
                );
                entry.insert(
                    "binaryListValues".into(),
                    Value::Array(
                        attr.binary_list_values
                            .iter()
                            .cloned()
                            .map(Value::String)
                            .collect(),
                    ),
                );
                entry.insert("dataType".into(), Value::String(attr.data_type.clone()));
                msg_attrs.insert(name.clone(), Value::Object(entry));
            }
            let mut rec = json!({
                "messageId": msg.message_id,
                "receiptHandle": msg.receipt_handle,
                "body": msg.body,
                "attributes": msg.attributes,
                "messageAttributes": msg_attrs,
                "md5OfBody": msg.md5_of_body,
                "eventSource": "aws:sqs",
                "eventSourceARN": event_source_arn,
                "awsRegion": aws_region,
            });
            if let Some(md5_attrs) = &msg.md5_of_message_attributes
                && let Some(obj) = rec.as_object_mut()
            {
                obj.insert(
                    "md5OfMessageAttributes".into(),
                    Value::String(md5_attrs.clone()),
                );
            }
            rec
        })
        .collect();
    Bytes::from(serde_json::to_vec(&json!({ "Records": records })).unwrap_or_default())
}

/// Compute which messages in `messages` may be deleted after a successful function invocation.
///
/// When `report_batch_item_failures` is enabled:
/// - Empty / `null` / `{}` / `{"batchItemFailures": [] | null}` deletes all messages.
/// - Valid `{"batchItemFailures": [{"itemIdentifier": "..."}]}` deletes all messages NOT listed,
///   and for `.fifo` queues also withholds any subsequent message sharing a `MessageGroupId` with
///   a failed message.
/// - Invalid JSON or malformed `batchItemFailures` treats the ENTIRE batch as failed (`Err`).
pub fn compute_deletable_messages<'a>(
    messages: &'a [SqsWireMessage],
    response_payload: &[u8],
    report_batch_item_failures: bool,
    is_fifo: bool,
) -> Result<Vec<&'a SqsWireMessage>, String> {
    if !report_batch_item_failures {
        return Ok(messages.iter().collect());
    }
    let failed_ids = super::pull::batch_failures(
        response_payload,
        messages.iter().map(|m| m.message_id.as_str()),
    )?;
    let mut deletable = Vec::with_capacity(messages.len());
    let mut failed_groups: HashSet<&str> = HashSet::new();
    for msg in messages {
        let group_id = msg.attributes.get("MessageGroupId").map(String::as_str);
        if failed_ids.contains(msg.message_id.as_str()) {
            if is_fifo && let Some(g) = group_id {
                failed_groups.insert(g);
            }
            continue;
        }
        if is_fifo && group_id.is_some_and(|g| failed_groups.contains(g)) {
            continue;
        }
        deletable.push(msg);
    }
    Ok(deletable)
}
