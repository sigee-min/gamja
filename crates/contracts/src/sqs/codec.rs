//! Sealed binary wire codec (`GJSQ01`) for internal `:7000` `/v1/sqs/*` RPC frames.

use super::{SqsOperation, budget_de::from_json_slice_budgeted, error::SqsError, types::*};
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
    let add = usize::saturating_add;
    let str_entry = (size_of::<String>() * 2 + 32) * 2;
    let attr_entry = (size_of::<String>() + size_of::<SqsMessageAttributeValue>() + 32) * 2;
    let opt = |s: &Option<String>| s.as_ref().map_or(0, String::len);
    let mut t = add(
        add(msg.message_id.len(), msg.receipt_handle.len()),
        add(
            add(msg.md5_of_body.len(), msg.body.len()),
            opt(&msg.md5_of_message_attributes),
        ),
    );
    for (k, v) in &msg.attributes {
        t = add(t, add(add(k.len(), v.len()), str_entry));
    }
    for (k, v) in &msg.message_attributes {
        let bin = v
            .binary_value
            .as_ref()
            .map_or(0, |b| seq_peak_bytes(b.len(), 1));
        t = add(
            t,
            add(
                add(k.len(), attr_entry),
                add(v.data_type.len(), opt(&v.string_value)),
            ),
        );
        t = add(
            t,
            add(
                bin,
                add(
                    seq_peak_bytes(v.string_list_values.len(), size_of::<String>()),
                    seq_peak_bytes(v.binary_list_values.len(), size_of::<Vec<u8>>()),
                ),
            ),
        );
        t = v.string_list_values.iter().fold(t, |a, s| add(a, s.len()));
        t = v
            .binary_list_values
            .iter()
            .fold(t, |a, b| add(a, seq_peak_bytes(b.len(), 1)));
    }
    t
}

/// Canonical SSOT upper bound on the peak decoded owned-heap bytes charged by
/// [`decode_rpc_response`] (`budget_de`) for a [`ReceiveMessageResp`].
pub fn estimate_receive_response_decoded_bytes(resp: &ReceiveMessageResp) -> usize {
    resp.messages.iter().fold(
        seq_peak_bytes(resp.messages.len(), size_of::<SqsMessage>()),
        |acc, m| acc.saturating_add(estimate_sqs_message_decoded_bytes(m)),
    )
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
/// that fits both [`encode_rpc_response`] and [`decode_rpc_response`] budgets.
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

    pub fn try_admit(&mut self, msg: &SqsMessage) -> Result<bool> {
        let next_count = self.message_count.saturating_add(1);
        let next_decoded = self
            .messages_decoded_bytes
            .saturating_add(estimate_sqs_message_decoded_bytes(msg));
        if next_decoded.saturating_add(seq_peak_bytes(next_count, size_of::<SqsMessage>()))
            > self.max_decoded_bytes
        {
            return Ok(false);
        }
        let comma = usize::from(self.message_count > 0);
        let base_wire = SQS_WIRE_FRAME_OVERHEAD_BYTES
            .saturating_add(RECEIVE_RESP_JSON_ENVELOPE_BYTES)
            .saturating_add(self.messages_wire_bytes)
            .saturating_add(comma);
        let Some(remaining) = self.max_wire_frame_bytes.checked_sub(base_wire) else {
            return Ok(false);
        };
        let Some(msg_wire) = measure_json_bytes_bounded(msg, remaining)? else {
            return Ok(false);
        };
        self.message_count = next_count;
        self.messages_decoded_bytes = next_decoded;
        self.messages_wire_bytes = self
            .messages_wire_bytes
            .saturating_add(comma)
            .saturating_add(msg_wire);
        Ok(true)
    }
}

macro_rules! define_sqs_rpc_enums {
    (@url url, $r:ident) => { Some($r.queue_url.as_str()) };
    (@url msg_url, $r:ident) => { Some($r.message.queue_url.as_str()) };
    (@url $other:ident, $r:ident) => {{ let _ = $r; None }};
    (@resp @acc [$($out:tt)*] ($v:ident, ()) $($rest:tt)*) => { define_sqs_rpc_enums!(@resp @acc [$($out)*] $($rest)*); };
    (@resp @acc [$($out:tt)*] ($v:ident, $resp:ty) $($rest:tt)*) => { define_sqs_rpc_enums!(@resp @acc [$($out)* $v($resp),] $($rest)*); };
    (@resp @acc [$($out:tt)*]) => {
        #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
        pub enum SqsRpcResponse {
            Ack,
            $($out)*
            GetQueueAuthzInfo(QueueAuthzInfo),
            ExecutionAdmitted(super::ExecutionAdmission),
            SqsErr(SqsError),
        }
    };
    ($(($v:ident, $m:ident, $req:ty, $resp:tt, $path:literal, $owns:literal, $vis:ident, $iam:ident, $write:literal, $cp:literal, $rk:ident, $cm:ident),)+) => {
        #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
        pub enum SqsRpcRequest { $($v($req),)+ GetQueueAuthzInfo { queue_url: String } }

        /// Borrowed outbound SQS RPC request sharing the exact `GJSQ01` JSON shape of [`SqsRpcRequest`].
        #[derive(Clone, Copy, Debug, Serialize)]
        pub enum SqsRpcRequestRef<'a> { $($v(&'a $req),)+ GetQueueAuthzInfo { queue_url: &'a str } }

        impl SqsRpcRequest {
            #[must_use]
            pub const fn op(&self) -> SqsOperation {
                match self { $(Self::$v(_) => SqsOperation::$v,)+ Self::GetQueueAuthzInfo { .. } => SqsOperation::GetQueueAuthzInfo }
            }
            #[must_use]
            pub fn queue_url(&self) -> Option<&str> {
                match self { $(Self::$v(r) => define_sqs_rpc_enums!(@url $rk, r),)+ Self::GetQueueAuthzInfo { queue_url } => Some(queue_url.as_str()) }
            }
        }

        impl SqsRpcRequestRef<'_> {
            #[must_use]
            pub const fn op(&self) -> SqsOperation {
                match self { $(Self::$v(_) => SqsOperation::$v,)+ Self::GetQueueAuthzInfo { .. } => SqsOperation::GetQueueAuthzInfo }
            }
            #[must_use]
            pub const fn rpc_path(&self) -> &'static str { self.op().rpc_path() }
        }

        define_sqs_rpc_enums!(@resp @acc [] $(($v, $resp))+);
    };
}

crate::for_each_sqs_op!(define_sqs_rpc_enums);

fn encode_sealed<T: Serialize>(kind: u8, value: &T) -> Result<Vec<u8>> {
    let payload = serde_json::to_vec(value)
        .map_err(|e| Error::InvalidArgument(format!("sqs encode error: {e}").into()))?;
    if payload.len() > MAX_SQS_WIRE_FRAME_BYTES - SQS_WIRE_FRAME_OVERHEAD_BYTES {
        return Err(Error::InvalidArgument(
            "sqs RPC frame exceeds 24 MiB limit".into(),
        ));
    }
    seal_versioned_frame(
        SQS_WIRE_MAGIC,
        SQS_WIRE_VERSION,
        Endian::Big,
        1 + 4 + payload.len(),
        |w| {
            w.write_u8(kind);
            w.write_bytes_u32(&payload, MAX_SQS_WIRE_FRAME_BYTES, "sqs_rpc", Endian::Big)
        },
    )
}

fn decode_sealed<T: for<'de> Deserialize<'de>>(bytes: &[u8], expected_kind: u8) -> Result<T> {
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
    if r.read_u8()? != expected_kind {
        return Err(Error::corruption("unexpected sqs RPC frame kind"));
    }
    let payload = r.read_bytes_u32(MAX_SQS_WIRE_FRAME_BYTES, "sqs_rpc", Endian::Big)?;
    r.finish()?;
    from_json_slice_budgeted(payload, MAX_SQS_DECODED_BYTES)
        .map(|(decoded, _)| decoded)
        .map_err(|e| Error::Corruption(format!("corrupt sqs RPC payload: {e}").into()))
}

/// Encode a borrowed [`SqsRpcRequestRef`] into a BLAKE3-sealed `GJSQ01` frame without cloning.
pub fn encode_rpc_request_ref(req: SqsRpcRequestRef<'_>) -> Result<Vec<u8>> {
    encode_sealed(1, &req)
}

/// Decode and BLAKE3-verify a `GJSQ01`-framed [`SqsRpcRequest`].
pub fn decode_rpc_request(bytes: &[u8]) -> Result<SqsRpcRequest> {
    decode_sealed(bytes, 1)
}

/// Encode an [`SqsRpcResponse`] into a BLAKE3-sealed `GJSQ01` frame.
pub fn encode_rpc_response(resp: &SqsRpcResponse) -> Result<Vec<u8>> {
    if let SqsRpcResponse::ReceiveMessage(recv) = resp {
        let decoded = estimate_receive_response_decoded_bytes(recv);
        if decoded > MAX_SQS_DECODED_BYTES {
            return Err(Error::InvalidArgument(
                format!("sqs ReceiveMessage response decoded size {decoded} exceeds {MAX_SQS_DECODED_BYTES} byte budget").into(),
            ));
        }
    }
    encode_sealed(2, resp)
}

/// Decode and BLAKE3-verify a `GJSQ01`-framed [`SqsRpcResponse`].
pub fn decode_rpc_response(bytes: &[u8]) -> Result<SqsRpcResponse> {
    decode_sealed(bytes, 2)
}
