//! Sealed binary wire codec (`GJSQ01`) for internal `:7000` `/v1/sqs/*` RPC frames.

use super::{
    SendMessageByIdReq, SendRedrivenMessageReq,
    budget_de::from_json_slice_budgeted,
    error::SqsError,
    types::{
        AddPermissionReq, CancelMessageMoveTaskReq, CancelMessageMoveTaskResp,
        ChangeMessageVisibilityBatchReq, ChangeMessageVisibilityBatchResp,
        ChangeMessageVisibilityReq, ClaimMessageByCursorReq, ClaimMessageByCursorResp,
        CreateQueueReq, CreateQueueResp, DeleteMessageBatchReq, DeleteMessageBatchResp,
        DeleteMessageReq, DeleteQueueReq, GetQueueAttributesReq, GetQueueAttributesResp,
        GetQueueUrlReq, GetQueueUrlResp, ListDeadLetterSourceQueuesReq,
        ListDeadLetterSourceQueuesResp, ListMessageMoveTasksReq, ListMessageMoveTasksResp,
        ListQueueTagsReq, ListQueueTagsResp, ListQueuesReq, ListQueuesResp, PeekMessagesReq,
        PeekMessagesResp, PurgeQueueReq, QueueAuthzInfo, ReceiveMessageReq, ReceiveMessageResp,
        RemovePermissionReq, SendMessageBatchReq, SendMessageBatchResp, SendMessageReq,
        SendMessageResp, SetQueueAttributesReq, SqsMessage, SqsMessageAttributeValue,
        StartMessageMoveTaskReq, StartMessageMoveTaskResp, TagQueueReq, UntagQueueReq,
    },
};
use model::{
    Error, Result,
    binary::{Endian, Magic, open_sealed_frame, seal_versioned_frame},
};
use serde::{Deserialize, Serialize};
use std::{io, mem::size_of};

/// 6-byte magic header prefixing every internal SQS binary wire frame (`GJSQ01`).
pub const SQS_WIRE_MAGIC: &[u8; 6] = &Magic::SqsWire.as_6();

/// Wire format version for `GJSQ01` frames.
const SQS_WIRE_VERSION: u16 = 1;

/// Maximum encoded SQS RPC frame size (`24 MiB`, accommodating extended payloads).
pub const MAX_SQS_WIRE_FRAME_BYTES: usize = 24 * 1024 * 1024;

/// Maximum decoded owned-heap representation allowed for a single `GJSQ01` RPC frame (`72 MiB`).
///
/// Enforced during deserialization so attribute-heavy JSON collections (`Vec<String>`,
/// `Vec<Vec<u8>>`, `BTreeMap`) cannot amplify a 24 MiB wire frame into unbounded heap usage.
pub const MAX_SQS_DECODED_BYTES: usize = 3 * MAX_SQS_WIRE_FRAME_BYTES;

/// Fixed `GJSQ01` binary framing overhead around the JSON payload:
/// `6 (magic) + 2 (version) + 1 (kind) + 4 (payload_len) + 32 (BLAKE3 MAC) = 45` bytes.
pub const SQS_WIRE_FRAME_OVERHEAD_BYTES: usize = 6 + 2 + 1 + 4 + 32;

/// JSON wrapper overhead for `{"ReceiveMessage":{"messages":[...]}}` (34 bytes).
const RECEIVE_RESP_JSON_ENVELOPE_BYTES: usize = r#"{"ReceiveMessage":{"messages":[]}}"#.len();

/// Exact peak byte charge incurred by `budget_de::BudgetedSeqAccess` for a `Vec` of `len`
/// elements with `slot_size` bytes per slot (including the transient doubling precharge
/// when `len` is a power of two >= `init_cap`).
fn seq_peak_bytes(len: usize, slot_size: usize) -> usize {
    if len == 0 {
        return 0;
    }
    let slot = slot_size.max(1);
    let init_cap = if slot == 1 { 8 } else { 4 };
    let peak_cap = len.saturating_add(1).next_power_of_two().max(init_cap);
    peak_cap.saturating_mul(slot)
}

/// Exact upper bound on the peak decoded owned-heap bytes charged by [`decode_rpc_response`]
/// (`budget_de`) for a single [`SqsMessage`].
pub fn estimate_sqs_message_decoded_bytes(msg: &SqsMessage) -> usize {
    let mut total = msg
        .message_id
        .len()
        .saturating_add(msg.receipt_handle.len())
        .saturating_add(msg.md5_of_body.len())
        .saturating_add(msg.body.len())
        .saturating_add(
            msg.md5_of_message_attributes
                .as_ref()
                .map_or(0, String::len),
        );
    let str_map_entry = size_of::<String>()
        .saturating_add(size_of::<String>())
        .saturating_add(32)
        .saturating_mul(2);
    for (k, v) in &msg.attributes {
        total = total
            .saturating_add(k.len())
            .saturating_add(v.len())
            .saturating_add(str_map_entry);
    }
    let attr_map_entry = size_of::<String>()
        .saturating_add(size_of::<SqsMessageAttributeValue>())
        .saturating_add(32)
        .saturating_mul(2);
    for (k, v) in &msg.message_attributes {
        total = total
            .saturating_add(k.len())
            .saturating_add(attr_map_entry)
            .saturating_add(v.data_type.len())
            .saturating_add(v.string_value.as_ref().map_or(0, String::len))
            .saturating_add(
                v.binary_value
                    .as_ref()
                    .map_or(0, |b| seq_peak_bytes(b.len(), 1)),
            )
            .saturating_add(seq_peak_bytes(
                v.string_list_values.len(),
                size_of::<String>(),
            ))
            .saturating_add(seq_peak_bytes(
                v.binary_list_values.len(),
                size_of::<Vec<u8>>(),
            ));
        for s in &v.string_list_values {
            total = total.saturating_add(s.len());
        }
        for b in &v.binary_list_values {
            total = total.saturating_add(seq_peak_bytes(b.len(), 1));
        }
    }
    total
}

/// Canonical SSOT upper bound on the peak decoded owned-heap bytes charged by
/// [`decode_rpc_response`] (`budget_de`) for a [`ReceiveMessageResp`].
pub fn estimate_receive_response_decoded_bytes(resp: &ReceiveMessageResp) -> usize {
    let mut total = seq_peak_bytes(resp.messages.len(), size_of::<SqsMessage>());
    for msg in &resp.messages {
        total = total.saturating_add(estimate_sqs_message_decoded_bytes(msg));
    }
    total
}

struct BoundedJsonCounter {
    written: usize,
    limit: usize,
    exceeded: bool,
}

impl io::Write for BoundedJsonCounter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let next = self.written.saturating_add(buf.len());
        if next > self.limit {
            self.exceeded = true;
            return Err(io::Error::new(
                io::ErrorKind::FileTooLarge,
                "json payload exceeds wire frame limit",
            ));
        }
        self.written = next;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn measure_json_bytes_bounded<T: Serialize>(value: &T, limit: usize) -> Result<Option<usize>> {
    let mut counter = BoundedJsonCounter {
        written: 0,
        limit,
        exceeded: false,
    };
    match serde_json::to_writer(&mut counter, value) {
        Ok(()) => Ok(Some(counter.written)),
        Err(_) if counter.exceeded => Ok(None),
        Err(e) => Err(Error::InvalidArgument(
            format!("sqs encode error: {e}").into(),
        )),
    }
}

/// Incremental SSOT admissibility tracker for assembling a [`ReceiveMessageResp`] batch
/// that is guaranteed to pass both [`encode_rpc_response`] (`MAX_SQS_WIRE_FRAME_BYTES`)
/// and [`decode_rpc_response`] (`MAX_SQS_DECODED_BYTES`).
#[derive(Clone, Debug)]
pub struct ReceiveResponseBudget {
    max_wire_frame_bytes: usize,
    max_decoded_bytes: usize,
    message_count: usize,
    messages_wire_bytes: usize,
    messages_decoded_bytes: usize,
}

impl Default for ReceiveResponseBudget {
    fn default() -> Self {
        Self::new(MAX_SQS_WIRE_FRAME_BYTES, MAX_SQS_DECODED_BYTES)
    }
}

impl ReceiveResponseBudget {
    pub const fn new(max_wire_frame_bytes: usize, max_decoded_bytes: usize) -> Self {
        Self {
            max_wire_frame_bytes,
            max_decoded_bytes,
            message_count: 0,
            messages_wire_bytes: 0,
            messages_decoded_bytes: 0,
        }
    }

    /// Try to admit `msg` into the current `ReceiveMessageResp` batch.
    ///
    /// Returns `Ok(true)` and updates the running totals when `msg` fits within both
    /// the wire-frame and decoded-memory bounds. Returns `Ok(false)` without modifying
    /// state when admitting `msg` would exceed either bound.
    pub fn try_admit(&mut self, msg: &SqsMessage) -> Result<bool> {
        let next_count = self.message_count.saturating_add(1);
        let msg_decoded = estimate_sqs_message_decoded_bytes(msg);
        let next_messages_decoded = self.messages_decoded_bytes.saturating_add(msg_decoded);
        let next_total_decoded = next_messages_decoded
            .saturating_add(seq_peak_bytes(next_count, size_of::<SqsMessage>()));
        if next_total_decoded > self.max_decoded_bytes {
            return Ok(false);
        }

        let comma = usize::from(self.message_count > 0);
        let base_wire = SQS_WIRE_FRAME_OVERHEAD_BYTES
            .saturating_add(RECEIVE_RESP_JSON_ENVELOPE_BYTES)
            .saturating_add(self.messages_wire_bytes)
            .saturating_add(comma);
        if base_wire > self.max_wire_frame_bytes {
            return Ok(false);
        }
        let remaining_wire = self.max_wire_frame_bytes - base_wire;
        let Some(msg_wire) = measure_json_bytes_bounded(msg, remaining_wire)? else {
            return Ok(false);
        };

        self.message_count = next_count;
        self.messages_decoded_bytes = next_messages_decoded;
        self.messages_wire_bytes = self
            .messages_wire_bytes
            .saturating_add(comma)
            .saturating_add(msg_wire);
        Ok(true)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SqsRpcRequest {
    CreateQueue(CreateQueueReq),
    DeleteQueue(DeleteQueueReq),
    GetQueueUrl(GetQueueUrlReq),
    GetQueueAttributes(GetQueueAttributesReq),
    SetQueueAttributes(SetQueueAttributesReq),
    ListQueues(ListQueuesReq),
    PurgeQueue(PurgeQueueReq),
    SendMessage(SendMessageReq),
    SendMessageBatch(SendMessageBatchReq),
    ReceiveMessage(ReceiveMessageReq),
    DeleteMessage(DeleteMessageReq),
    DeleteMessageBatch(DeleteMessageBatchReq),
    ChangeMessageVisibility(ChangeMessageVisibilityReq),
    ChangeMessageVisibilityBatch(ChangeMessageVisibilityBatchReq),
    AddPermission(AddPermissionReq),
    RemovePermission(RemovePermissionReq),
    TagQueue(TagQueueReq),
    UntagQueue(UntagQueueReq),
    ListQueueTags(ListQueueTagsReq),
    ListDeadLetterSourceQueues(ListDeadLetterSourceQueuesReq),
    StartMessageMoveTask(StartMessageMoveTaskReq),
    CancelMessageMoveTask(CancelMessageMoveTaskReq),
    ListMessageMoveTasks(ListMessageMoveTasksReq),
    PeekMessages(PeekMessagesReq),
    ClaimMessageByCursor(ClaimMessageByCursorReq),
    SendRedrivenMessage(SendRedrivenMessageReq),
    SendMessageById(SendMessageByIdReq),
    GetQueueAuthzInfo { queue_url: String },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SqsRpcResponse {
    Ack,
    CreateQueue(CreateQueueResp),
    GetQueueUrl(GetQueueUrlResp),
    GetQueueAttributes(GetQueueAttributesResp),
    ListQueues(ListQueuesResp),
    SendMessage(SendMessageResp),
    SendMessageBatch(SendMessageBatchResp),
    ReceiveMessage(ReceiveMessageResp),
    DeleteMessageBatch(DeleteMessageBatchResp),
    ChangeMessageVisibilityBatch(ChangeMessageVisibilityBatchResp),
    ListQueueTags(ListQueueTagsResp),
    ListDeadLetterSourceQueues(ListDeadLetterSourceQueuesResp),
    StartMessageMoveTask(StartMessageMoveTaskResp),
    CancelMessageMoveTask(CancelMessageMoveTaskResp),
    ListMessageMoveTasks(ListMessageMoveTasksResp),
    PeekMessages(PeekMessagesResp),
    ClaimMessageByCursor(ClaimMessageByCursorResp),
    GetQueueAuthzInfo(QueueAuthzInfo),
    ExecutionAdmitted(super::ExecutionAdmission),
    SqsErr(SqsError),
}

fn encode_sealed<T: Serialize>(kind: u8, value: &T) -> Result<Vec<u8>> {
    let payload = serde_json::to_vec(value)
        .map_err(|e| Error::InvalidArgument(format!("sqs encode error: {e}").into()))?;
    if payload.len() > MAX_SQS_WIRE_FRAME_BYTES {
        return Err(Error::InvalidArgument(
            "sqs RPC frame exceeds 24 MiB limit".into(),
        ));
    }
    let frame = seal_versioned_frame(
        SQS_WIRE_MAGIC,
        SQS_WIRE_VERSION,
        Endian::Big,
        1usize.saturating_add(4).saturating_add(payload.len()),
        |w| {
            w.write_u8(kind);
            w.write_bytes_u32(&payload, MAX_SQS_WIRE_FRAME_BYTES, "sqs_rpc", Endian::Big)
        },
    )?;
    if frame.len() > MAX_SQS_WIRE_FRAME_BYTES {
        return Err(Error::InvalidArgument(
            "sqs RPC frame exceeds 24 MiB limit".into(),
        ));
    }
    Ok(frame)
}

fn decode_sealed_with_limit<T: for<'de> Deserialize<'de>>(
    bytes: &[u8],
    expected_kind: u8,
    max_decoded_bytes: usize,
) -> Result<T> {
    if bytes.len() > MAX_SQS_WIRE_FRAME_BYTES {
        return Err(Error::corruption("sqs RPC frame exceeds 24 MiB limit"));
    }
    let mut r = open_sealed_frame(
        bytes,
        SQS_WIRE_MAGIC,
        SQS_WIRE_VERSION,
        Endian::Big,
        "sqs_rpc",
    )?;
    let kind = r.read_u8()?;
    if kind != expected_kind {
        return Err(Error::corruption("unexpected sqs RPC frame kind"));
    }
    let payload = r.read_bytes_u32(MAX_SQS_WIRE_FRAME_BYTES, "sqs_rpc", Endian::Big)?;
    r.finish()?;
    let (decoded, _used) = from_json_slice_budgeted(payload, max_decoded_bytes)
        .map_err(|e| Error::Corruption(format!("corrupt sqs RPC payload: {e}").into()))?;
    Ok(decoded)
}

/// Encode an [`SqsRpcRequest`] into a BLAKE3-sealed `GJSQ01` binary wire frame.
pub fn encode_rpc_request(req: &SqsRpcRequest) -> Result<Vec<u8>> {
    encode_sealed(1, req)
}

/// Decode and BLAKE3-verify a `GJSQ01`-framed [`SqsRpcRequest`].
pub fn decode_rpc_request(bytes: &[u8]) -> Result<SqsRpcRequest> {
    decode_sealed_with_limit(bytes, 1, MAX_SQS_DECODED_BYTES)
}

/// Encode an [`SqsRpcResponse`] into a BLAKE3-sealed `GJSQ01` binary wire frame.
pub fn encode_rpc_response(resp: &SqsRpcResponse) -> Result<Vec<u8>> {
    if let SqsRpcResponse::ReceiveMessage(recv) = resp {
        let decoded = estimate_receive_response_decoded_bytes(recv);
        if decoded > MAX_SQS_DECODED_BYTES {
            return Err(Error::InvalidArgument(
                format!(
                    "sqs ReceiveMessage response decoded size {decoded} exceeds {} byte budget",
                    MAX_SQS_DECODED_BYTES
                )
                .into(),
            ));
        }
    }
    encode_sealed(2, resp)
}

/// Decode and BLAKE3-verify a `GJSQ01`-framed [`SqsRpcResponse`].
pub fn decode_rpc_response(bytes: &[u8]) -> Result<SqsRpcResponse> {
    decode_sealed_with_limit(bytes, 2, MAX_SQS_DECODED_BYTES)
}

/// Decode and BLAKE3-verify a `GJSQ01`-framed [`SqsRpcResponse`] with an explicit decoded-byte cap.
pub fn decode_rpc_response_with_limit(
    bytes: &[u8],
    max_decoded_bytes: usize,
) -> Result<SqsRpcResponse> {
    decode_sealed_with_limit(bytes, 2, max_decoded_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sqs::types::{CreateQueueReq, SendMessageReq};
    use model::binary::contract::{assert_rejects_legacy_json, assert_sealed_codec_contract};
    use std::collections::BTreeMap;

    #[test]
    fn sqs_wire_codec_satisfies_sealed_contract_and_rejects_json() {
        let req = SqsRpcRequest::SendMessage(SendMessageReq {
            queue_url: "https://sqs.us-east-1.gamja.local/root/orders.fifo".into(),
            message_body: "hello-world".into(),
            delay_seconds: Some(5),
            message_attributes: BTreeMap::new(),
            message_system_attributes: BTreeMap::new(),
            message_deduplication_id: Some("dedup-1".into()),
            message_group_id: Some("group-1".into()),
        });
        assert_sealed_codec_contract(&req, Magic::SqsWire, encode_rpc_request, decode_rpc_request);
        assert_rejects_legacy_json(decode_rpc_request);

        let req_create = SqsRpcRequest::CreateQueue(CreateQueueReq {
            namespace: "root".into(),
            queue_name: "orders".into(),
            attributes: BTreeMap::from([("VisibilityTimeout".into(), "45".into())]),
            tags: BTreeMap::from([("env".into(), "prod".into())]),
        });
        assert_sealed_codec_contract(
            &req_create,
            Magic::SqsWire,
            encode_rpc_request,
            decode_rpc_request,
        );

        let resp = SqsRpcResponse::SqsErr(SqsError::non_existent_queue());
        assert_sealed_codec_contract(
            &resp,
            Magic::SqsWire,
            encode_rpc_response,
            decode_rpc_response,
        );
        assert_rejects_legacy_json(decode_rpc_response);
    }

    #[test]
    fn decode_rpc_response_enforces_budget_on_attribute_heavy_collections() {
        use crate::sqs::types::{SqsMessage, SqsMessageAttributeValue};
        use std::mem::size_of;

        // 10 messages carrying short Vec<String> and Vec<Vec<u8>> entries whose wire form is
        // ~3 bytes per entry ("", or [],) while decoded Rust Vec slots take 24 bytes each.
        let list_len = 2_000usize;
        let resp = SqsRpcResponse::ReceiveMessage(ReceiveMessageResp {
            messages: (0..10)
                .map(|i| SqsMessage {
                    message_id: format!("m-{i}"),
                    receipt_handle: format!("rh-{i}"),
                    md5_of_body: "d41d8cd98f00b204e9800998ecf8427e".into(),
                    body: "x".repeat(256),
                    message_attributes: BTreeMap::from([(
                        "heavy".into(),
                        SqsMessageAttributeValue {
                            data_type: "String.List".into(),
                            string_list_values: vec![String::new(); list_len],
                            binary_list_values: vec![Vec::new(); list_len],
                            ..Default::default()
                        },
                    )]),
                    ..Default::default()
                })
                .collect(),
        });
        let frame = encode_rpc_response(&resp).expect("encode attribute-heavy reply");
        // Wire frame is tiny (~120 KiB), but decoded Vec<String>/Vec<Vec<u8>> slots alone exceed
        // 10 * 2 * 2048 * size_of::<String>() (~960 KiB on 64-bit).
        let min_slot_bytes = 10 * 2 * list_len.next_power_of_two() * size_of::<String>();
        assert!(
            frame.len() * 4 < min_slot_bytes,
            "wire frame {} should be much smaller than decoded slots {}",
            frame.len(),
            min_slot_bytes
        );

        let err = decode_rpc_response_with_limit(&frame, min_slot_bytes / 2)
            .expect_err("decoder must reject attribute-heavy reply exceeding decoded budget");
        assert!(
            err.to_string().contains("memory budget"),
            "unexpected error: {err}"
        );

        let decoded = decode_rpc_response(&frame).expect("fits within default 72 MiB cap");
        assert_eq!(decoded, resp);
    }

    #[test]
    fn decode_rpc_response_does_not_overcharge_binary_u8_payloads() {
        use crate::sqs::types::{SqsMessage, SqsMessageAttributeValue};

        let bin = vec![7u8; 64 * 1024];
        let resp = SqsRpcResponse::ReceiveMessage(ReceiveMessageResp {
            messages: vec![SqsMessage {
                message_id: "b-1".into(),
                message_attributes: BTreeMap::from([(
                    "blob".into(),
                    SqsMessageAttributeValue {
                        data_type: "Binary".into(),
                        binary_value: Some(bin),
                        ..Default::default()
                    },
                )]),
                ..Default::default()
            }],
        });
        let frame = encode_rpc_response(&resp).expect("encode binary reply");
        // A 64 KiB Vec<u8> should easily fit in a 160 KiB decoded budget (would fail if charged 24x).
        let decoded = decode_rpc_response_with_limit(&frame, 160 * 1024)
            .expect("Vec<u8> must be charged ~1 byte/elem, not 24 bytes/elem");
        assert_eq!(decoded, resp);
    }

    #[test]
    fn receive_response_admissibility_ssot_matches_encoder_and_decoder() {
        let empty = SqsRpcResponse::ReceiveMessage(ReceiveMessageResp { messages: vec![] });
        let empty_frame = encode_rpc_response(&empty).expect("encode empty receive");
        assert_eq!(
            empty_frame.len(),
            SQS_WIRE_FRAME_OVERHEAD_BYTES + RECEIVE_RESP_JSON_ENVELOPE_BYTES
        );

        // Power-of-two collection lengths (4, 8, 1024) exercise transient Vec doubling precharges.
        let sample = ReceiveMessageResp {
            messages: (0..4)
                .map(|i| SqsMessage {
                    execution: None,
                    message_id: format!("m-{i}"),
                    receipt_handle: format!("rh-{i}"),
                    md5_of_body: "d41d8cd98f00b204e9800998ecf8427e".into(),
                    body: format!("hello \"quoted\" \\ {i}"),
                    attributes: BTreeMap::from([("ApproximateReceiveCount".into(), "1".into())]),
                    md5_of_message_attributes: Some("abcd".into()),
                    message_attributes: BTreeMap::from([(
                        "heavy".into(),
                        SqsMessageAttributeValue {
                            data_type: "String.List".into(),
                            string_value: Some("sv".into()),
                            binary_value: Some(vec![1u8; 8]),
                            string_list_values: vec!["a".into(); 1024],
                            binary_list_values: vec![vec![2u8; 8]; 16],
                        },
                    )]),
                })
                .collect(),
        };
        let estimated = estimate_receive_response_decoded_bytes(&sample);
        let frame = encode_rpc_response(&SqsRpcResponse::ReceiveMessage(sample.clone()))
            .expect("encode sample");
        // Decoder MUST succeed with the exact SSOT estimated budget.
        let decoded = decode_rpc_response_with_limit(&frame, estimated)
            .expect("SSOT estimate must strictly cover decode_rpc_response peak budget");
        assert_eq!(decoded, SqsRpcResponse::ReceiveMessage(sample.clone()));

        // Incremental ReceiveResponseBudget admits the exact prefix that fits under both caps.
        let single_est = estimate_sqs_message_decoded_bytes(&sample.messages[0]);
        let two_msg_limit =
            seq_peak_bytes(2, size_of::<SqsMessage>()) + single_est.saturating_mul(2);
        let mut budget = ReceiveResponseBudget::new(MAX_SQS_WIRE_FRAME_BYTES, two_msg_limit);
        let mut admitted = Vec::new();
        for msg in &sample.messages {
            if budget.try_admit(msg).unwrap() {
                admitted.push(msg.clone());
            } else {
                break;
            }
        }
        assert_eq!(admitted.len(), 2);
        let admitted_frame =
            encode_rpc_response(&SqsRpcResponse::ReceiveMessage(ReceiveMessageResp {
                messages: admitted.clone(),
            }))
            .expect("encode admitted prefix");
        let admitted_decoded = decode_rpc_response_with_limit(&admitted_frame, two_msg_limit)
            .expect("admitted prefix must decode under the exact budget");
        assert_eq!(
            admitted_decoded,
            SqsRpcResponse::ReceiveMessage(ReceiveMessageResp { messages: admitted })
        );

        // Encoder itself rejects an attribute-heavy reply exceeding MAX_SQS_DECODED_BYTES even
        // when its wire JSON is far under MAX_SQS_WIRE_FRAME_BYTES.
        let oversized = SqsRpcResponse::ReceiveMessage(ReceiveMessageResp {
            messages: (0..10)
                .map(|i| SqsMessage {
                    message_id: format!("o-{i}"),
                    message_attributes: BTreeMap::from([(
                        "heavy".into(),
                        SqsMessageAttributeValue {
                            data_type: "String.List".into(),
                            string_list_values: vec![String::new(); 150_000],
                            binary_list_values: vec![Vec::new(); 150_000],
                            ..Default::default()
                        },
                    )]),
                    ..Default::default()
                })
                .collect(),
        });
        let err = encode_rpc_response(&oversized)
            .expect_err("encoder must reject ReceiveMessage exceeding MAX_SQS_DECODED_BYTES");
        assert!(
            err.to_string().contains("budget"),
            "unexpected error: {err}"
        );
    }
}
