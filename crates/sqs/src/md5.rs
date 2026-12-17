//! Exact RFC 1321 MD5 digests matching official AWS SQS SDK client-side checksum validation.

use contracts::sqs::SqsMessageAttributeValue;
use md5::{Digest, Md5};
use std::collections::BTreeMap;

const TRANSPORT_STRING: u8 = 1;
const TRANSPORT_BINARY: u8 = 2;

/// Compute lowercase hex `MD5OfMessageBody` over raw UTF-8 body bytes.
pub fn md5_of_body(body: &str) -> String {
    let digest = Md5::digest(body.as_bytes());
    model::hex::encode(digest.as_slice())
}

/// Compute lowercase hex `MD5OfMessageAttributes` / `MD5OfMessageSystemAttributes`
/// using the official AWS SQS canonical binary length-prefixed encoding.
pub fn md5_of_attributes(attrs: &BTreeMap<String, SqsMessageAttributeValue>) -> Option<String> {
    if attrs.is_empty() {
        return None;
    }
    let mut buf = Vec::with_capacity(256);
    for (name, val) in attrs {
        write_len_prefixed(&mut buf, name.as_bytes());
        write_len_prefixed(&mut buf, val.data_type.as_bytes());
        if let Some(ref s) = val.string_value {
            buf.push(TRANSPORT_STRING);
            write_len_prefixed(&mut buf, s.as_bytes());
        } else if let Some(ref b) = val.binary_value {
            buf.push(TRANSPORT_BINARY);
            write_len_prefixed(&mut buf, b);
        } else if !val.string_list_values.is_empty() {
            buf.push(TRANSPORT_STRING);
            let joined = val.string_list_values.join(",");
            write_len_prefixed(&mut buf, joined.as_bytes());
        } else if !val.binary_list_values.is_empty() {
            buf.push(TRANSPORT_BINARY);
            let total: usize = val.binary_list_values.iter().map(Vec::len).sum();
            let mut merged = Vec::with_capacity(total);
            for item in &val.binary_list_values {
                merged.extend_from_slice(item);
            }
            write_len_prefixed(&mut buf, &merged);
        } else {
            buf.push(TRANSPORT_STRING);
            write_len_prefixed(&mut buf, &[]);
        }
    }
    let digest = Md5::digest(&buf);
    Some(model::hex::encode(digest.as_slice()))
}

fn write_len_prefixed(out: &mut Vec<u8>, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
}

