//! Wire response encoding and ReceiveMessage buffer accounting.

use crate::{error::SqsWireFormat, wire_json::encode_json_response, wire_xml::encode_xml_response};
use bytes::Bytes;
use contracts::sqs::{
    SqsError, SqsResult, SqsRpcResponse, estimate_receive_response_decoded_bytes,
};
use gateway_kit::http::{BodyBudgetGuard, BodyByteBudget};
use std::io::{self, Write};

pub(super) fn response_budget_exhausted() -> SqsError {
    SqsError::over_limit("Gateway in-flight ReceiveMessage response memory budget exhausted")
}

pub(super) fn encode_response(
    response: SqsRpcResponse,
    fmt: SqsWireFormat,
    op: &str,
    req_id: &str,
    budget: &BodyByteBudget,
    lease: Option<BodyBudgetGuard>,
) -> SqsResult<Bytes> {
    let Some(mut lease) = lease else {
        let mut bytes = Vec::new();
        write_response(&mut bytes, &response, fmt, op, req_id).map_err(encoding_error)?;
        return Ok(Bytes::from(bytes));
    };
    // Declare the payload after its lease so errors also drop the payload first.
    let payload = response;

    // Count with the same encoder so XML entities, JSON escapes and base64 are all charged.
    // The upfront lease already reserves decoded + encoded worst-case bytes so real RPC replies
    // never compete with `budget.available()` after `receive_count` has been committed.
    let payload_bytes = estimated_decoded_response_bytes(&payload);
    let reserved_output_headroom = lease.reserved().saturating_sub(payload_bytes);
    let mut size = ResponseSize {
        len: 0,
        limit: reserved_output_headroom.saturating_add(budget.available()),
    };
    write_response(&mut size, &payload, fmt, op, req_id).map_err(encoding_error)?;
    let extra_for_len = size.len.saturating_sub(reserved_output_headroom);
    if extra_for_len > 0 && !lease.try_grow(extra_for_len) {
        return Err(response_budget_exhausted());
    }
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(size.len)
        .map_err(|_| response_budget_exhausted())?;
    let extra_for_cap = bytes.capacity().saturating_sub(reserved_output_headroom);
    if extra_for_cap > extra_for_len && !lease.try_grow(extra_for_cap - extra_for_len) {
        return Err(response_budget_exhausted());
    }
    write_response(&mut ReservedOutput(&mut bytes), &payload, fmt, op, req_id)
        .map_err(encoding_error)?;
    debug_assert_eq!(bytes.len(), size.len);

    drop(payload);
    lease.shrink_to(bytes.capacity());
    // Hyper can keep the bytes after the handler and Full body have been dropped.
    Ok(Bytes::from_owner(LeasedResponse {
        bytes,
        _lease: lease,
    }))
}

fn estimated_decoded_response_bytes(response: &SqsRpcResponse) -> usize {
    match response {
        SqsRpcResponse::ReceiveMessage(resp) => estimate_receive_response_decoded_bytes(resp),
        _ => 0,
    }
}

fn write_response(
    out: &mut impl Write,
    response: &SqsRpcResponse,
    fmt: SqsWireFormat,
    op: &str,
    req_id: &str,
) -> io::Result<()> {
    match fmt {
        SqsWireFormat::Json10 => encode_json_response(out, response),
        SqsWireFormat::QueryXml => encode_xml_response(out, op, response, req_id),
    }
}

fn encoding_error(error: io::Error) -> SqsError {
    if error.kind() == io::ErrorKind::FileTooLarge {
        response_budget_exhausted()
    } else {
        SqsError::internal("Could not encode SQS response")
    }
}

struct LeasedResponse {
    bytes: Vec<u8>,
    _lease: BodyBudgetGuard,
}

impl AsRef<[u8]> for LeasedResponse {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

struct ResponseSize {
    len: usize,
    limit: usize,
}

impl Write for ResponseSize {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.len = self
            .len
            .checked_add(data.len())
            .filter(|&len| len <= self.limit)
            .ok_or(io::ErrorKind::FileTooLarge)?;
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct ReservedOutput<'a>(&'a mut Vec<u8>);

impl Write for ReservedOutput<'_> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if data.len() > self.0.capacity() - self.0.len() {
            return Err(io::ErrorKind::WriteZero.into());
        }
        self.0.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::sqs::{
        EXTENDED_MAX_MESSAGE_SIZE, ReceiveMessageResp, SqsMessage, SqsMessageAttributeValue,
    };
    use std::sync::Arc;

    mod scale {
        use super::*;
        #[test]
        fn both_formats_encode_ten_messages() {
            encode_ten(4096);
        }
        #[test]
        #[ignore = "heavy: ten maximum-size messages"]
        fn both_formats_encode_ten_maximum_size_messages() {
            encode_ten(EXTENDED_MAX_MESSAGE_SIZE);
        }
    }
    fn encode_ten(size: usize) {
        let suffix = "é<>&\"'";
        let plain_len = size - suffix.len();
        for (fmt, delimiter, encoded_suffix) in [
            (SqsWireFormat::Json10, "\"Body\":\"", "é<>&\\\"'\""),
            (
                SqsWireFormat::QueryXml,
                "<Body>",
                "é&lt;&gt;&amp;&quot;&apos;</Body>",
            ),
        ] {
            let response = SqsRpcResponse::ReceiveMessage(ReceiveMessageResp {
                messages: (0..10)
                    .map(|id| {
                        let mut body = vec![b'x'; size];
                        body[plain_len..].copy_from_slice(suffix.as_bytes());
                        SqsMessage {
                            body: String::from_utf8(body).unwrap(),
                            message_id: id.to_string(),
                            ..Default::default()
                        }
                    })
                    .collect(),
            });
            let source_bytes = 10 * size;
            let budget = Arc::new(BodyByteBudget::new(2 * source_bytes + 4096));
            let lease = budget.try_reserve(source_bytes).unwrap();
            let bytes = encode_response(
                response,
                fmt,
                "ReceiveMessage",
                "maximum",
                &budget,
                Some(lease),
            )
            .unwrap();

            let text = std::str::from_utf8(&bytes).unwrap();
            let bodies: Vec<_> = text.split(delimiter).skip(1).collect();
            assert_eq!(bodies.len(), 10);
            for body in bodies {
                assert!(body[..plain_len].bytes().all(|b| b == b'x'));
                assert!(body[plain_len..].starts_with(encoded_suffix));
            }
            assert_eq!(budget.in_use(), bytes.len());
            let sent_chunk = bytes.slice(..1);
            drop(bytes);
            assert!(budget.in_use() > source_bytes);
            drop(sent_chunk);
            assert_eq!(budget.in_use(), 0);
        }
    }

    #[test]
    fn receive_preserves_wire_attributes() {
        let response = SqsRpcResponse::ReceiveMessage(ReceiveMessageResp {
            messages: vec![SqsMessage {
                message_id: "id".into(),
                receipt_handle: "receipt".into(),
                md5_of_body: "digest".into(),
                attributes: [("SentTimestamp".into(), "123".into())].into(),
                md5_of_message_attributes: Some("attr-digest".into()),
                message_attributes: [(
                    "a&b".into(),
                    SqsMessageAttributeValue {
                        data_type: "Binary.custom".into(),
                        binary_value: Some(vec![1, 2, 3]),
                        binary_list_values: vec![vec![255]],
                        string_list_values: vec!["text".into()],
                        ..Default::default()
                    },
                )]
                .into(),
                ..Default::default()
            }],
        });

        let mut json = Vec::new();
        encode_json_response(&mut json, &response).unwrap();
        let value: serde_json::Value = serde_json::from_slice(&json).unwrap();
        assert_eq!(
            value,
            serde_json::json!({"Messages": [{
                "MessageId": "id",
                "ReceiptHandle": "receipt",
                "MD5OfBody": "digest",
                "Body": "",
                "Attributes": {"SentTimestamp": "123"},
                "MD5OfMessageAttributes": "attr-digest",
                "MessageAttributes": {"a&b": {
                    "DataType": "Binary.custom",
                    "BinaryValue": "AQID",
                    "BinaryListValues": ["/w=="],
                    "StringListValues": ["text"]
                }}
            }]})
        );

        let mut xml = Vec::new();
        encode_xml_response(&mut xml, "ReceiveMessage", &response, "request").unwrap();
        let xml = std::str::from_utf8(&xml).unwrap();
        assert!(
            xml.contains("<Attribute><Name>SentTimestamp</Name><Value>123</Value></Attribute>")
        );
        assert!(xml.contains("<MD5OfMessageAttributes>attr-digest</MD5OfMessageAttributes>"));
        assert!(xml.contains(
            "<MessageAttribute><Name>a&amp;b</Name><Value><DataType>Binary.custom</DataType><BinaryValue>AQID</BinaryValue></Value></MessageAttribute>"
        ));
    }
}
