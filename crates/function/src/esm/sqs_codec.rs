//! SQS wire message decoding, official AWS `aws:sqs` event payload formatting, and
//! `ReportBatchItemFailures` settlement (including FIFO `MessageGroupId` ordering).

use bytes::Bytes;
use serde::{Deserialize, Serialize, Serializer, ser::SerializeStruct};
use std::collections::{BTreeMap, HashSet};

/// One SQS message decoded from `gw-sqs` `awsJson1_0` `ReceiveMessage`.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub(super) struct SqsWireMessage {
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

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all(serialize = "camelCase", deserialize = "PascalCase"))]
pub(super) struct SqsWireMessageAttribute {
    #[serde(default)]
    pub binary_list_values: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binary_value: Option<String>,
    pub data_type: String,
    #[serde(default)]
    pub string_list_values: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub string_value: Option<String>,
}

struct EventRecord<'a> {
    msg: &'a SqsWireMessage,
    event_source_arn: &'a str,
    aws_region: &'a str,
}

impl Serialize for EventRecord<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let msg = self.msg;
        let len = 9 + usize::from(msg.md5_of_message_attributes.is_some());
        let mut rec = serializer.serialize_struct("EventRecord", len)?;
        // Alphabetical field order matches the canonical event JSON byte layout.
        rec.serialize_field("attributes", &msg.attributes)?;
        rec.serialize_field("awsRegion", self.aws_region)?;
        rec.serialize_field("body", &msg.body)?;
        rec.serialize_field("eventSource", "aws:sqs")?;
        rec.serialize_field("eventSourceARN", self.event_source_arn)?;
        rec.serialize_field("md5OfBody", &msg.md5_of_body)?;
        if let Some(md5_attrs) = &msg.md5_of_message_attributes {
            rec.serialize_field("md5OfMessageAttributes", md5_attrs)?;
        }
        rec.serialize_field("messageAttributes", &msg.message_attributes)?;
        rec.serialize_field("messageId", &msg.message_id)?;
        rec.serialize_field("receiptHandle", &msg.receipt_handle)?;
        rec.end()
    }
}

/// Format the official AWS Lambda `aws:sqs` event payload JSON.
pub(super) fn build_sqs_event_payload(
    messages: &[SqsWireMessage],
    event_source_arn: &str,
    aws_region: &str,
) -> Bytes {
    let fixed = 180 + event_source_arn.len() + aws_region.len();
    let cap = 14
        + messages
            .iter()
            .map(|m| {
                fixed
                    + m.body.len()
                    + m.message_id.len()
                    + m.receipt_handle.len()
                    + m.md5_of_body.len()
                    + m.attributes.values().map(String::len).sum::<usize>()
                    + m.message_attributes.len() * 128
            })
            .sum::<usize>();
    let mut out = Vec::with_capacity(cap);
    out.extend_from_slice(br#"{"Records":"#);
    let mut ser = serde_json::Serializer::new(&mut out);
    if ser
        .collect_seq(messages.iter().map(|msg| EventRecord {
            msg,
            event_source_arn,
            aws_region,
        }))
        .is_err()
    {
        return Bytes::new();
    }
    out.push(b'}');
    Bytes::from(out)
}

/// Compute which messages in `messages` may be deleted after a successful function invocation.
///
/// When `report_batch_item_failures` is enabled:
/// - Empty / `null` / `{}` / `{"batchItemFailures": [] | null}` deletes all messages.
/// - Valid `{"batchItemFailures": [{"itemIdentifier": "..."}]}` deletes all messages NOT listed,
///   and for `.fifo` queues also withholds any subsequent message sharing a `MessageGroupId` with
///   a failed message.
/// - Invalid JSON or malformed `batchItemFailures` treats the ENTIRE batch as failed (`Err`).
pub(super) fn compute_deletable_messages<'a>(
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn event_payload_matches_canonical_wire_bytes() {
        let arn = "arn:aws:sqs:us-east-1:acme:orders.fifo";
        assert_eq!(
            build_sqs_event_payload(&[], arn, "us-east-1").as_ref(),
            br#"{"Records":[]}"#
        );

        let raw = r#"[
            {
                "MessageId": "m-1",
                "ReceiptHandle": "rh-1",
                "Body": "hi \"x\" \\ \n\t 한글 🚀 \u2028\u2029 \u0007",
                "MD5OfBody": "md5b",
                "MD5OfMessageAttributes": "md5a",
                "Attributes": {"SentTimestamp": "1", "MessageGroupId": "g-1"},
                "MessageAttributes": {
                    "b": {"DataType": "Binary", "BinaryValue": "AAEC"},
                    "s": {
                        "DataType": "String",
                        "StringValue": "v",
                        "StringListValues": ["a", "b"],
                        "BinaryListValues": ["AA==", "AQ=="]
                    }
                },
                "Execution": {"ordinal": 1}
            },
            {"MessageId": "m-2", "ReceiptHandle": "rh-2"}
        ]"#;
        let msgs: Vec<SqsWireMessage> = serde_json::from_str(raw).unwrap();
        let got = build_sqs_event_payload(&msgs, arn, "us-east-1");
        let expected = concat!(
            r#"{"Records":["#,
            r#"{"attributes":{"MessageGroupId":"g-1","SentTimestamp":"1"},"awsRegion":"us-east-1","#,
            r#""body":"hi \"x\" \\ \n\t 한글 🚀 "#,
            "\u{2028}\u{2029}",
            r#" \u0007","eventSource":"aws:sqs","eventSourceARN":"arn:aws:sqs:us-east-1:acme:orders.fifo","#,
            r#""md5OfBody":"md5b","md5OfMessageAttributes":"md5a","#,
            r#""messageAttributes":{"b":{"binaryListValues":[],"binaryValue":"AAEC","dataType":"Binary","stringListValues":[]},"#,
            r#""s":{"binaryListValues":["AA==","AQ=="],"dataType":"String","stringListValues":["a","b"],"stringValue":"v"}},"#,
            r#""messageId":"m-1","receiptHandle":"rh-1"},"#,
            r#"{"attributes":{},"awsRegion":"us-east-1","body":"","eventSource":"aws:sqs","#,
            r#""eventSourceARN":"arn:aws:sqs:us-east-1:acme:orders.fifo","md5OfBody":"","messageAttributes":{},"#,
            r#""messageId":"m-2","receiptHandle":"rh-2"}"#,
            r#"]}"#,
        );
        assert_eq!(std::str::from_utf8(&got).unwrap(), expected);
    }
}
