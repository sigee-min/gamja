//! BLAKE3-sealed binary wire codec (`GJRDB1`) for internal `:7000` `/v1/rdb/*` RPC frames.

use super::types::{
    RdbColumnMeta, RdbCommandTag, RdbQueryResult, RdbRequest, RdbRequestRef, RdbResponse,
    RdbResultCap, RdbRow, RdbTxId, RdbValue,
};
use super::{RdbError, RdbResult};
use model::{
    Error, Result,
    binary::{Endian, Magic, open_sealed_frame, seal_versioned_frame},
};
use serde::{Deserialize, Serialize};
use std::io::{self, Write};

/// 6-byte magic header prefixing every internal RDB binary wire frame (`GJRDB1`).
pub const RDB_WIRE_MAGIC: &[u8; 6] = &Magic::RdbRpcV1.as_6();

const RDB_WIRE_VERSION: u16 = 1;
const RDB_WIRE_FRAME_OVERHEAD_BYTES: usize = 6 + 2 + 1 + 4 + 32;
const SMALL_FRAME_BODY_HINT: usize = 512;
const OVERSIZE_MSG: &str = "rdb RPC frame exceeds 24 MiB limit";

/// Maximum encoded RDB RPC frame size (`24 MiB`, accommodating COPY and large TOAST rows).
pub const MAX_RDB_WIRE_FRAME_BYTES: usize = 24 * 1024 * 1024;
const MAX_RDB_PAYLOAD_BYTES: usize = MAX_RDB_WIRE_FRAME_BYTES - RDB_WIRE_FRAME_OVERHEAD_BYTES;

const U8_JSON: [([u8; 4], usize); 256] = {
    let (mut t, mut i) = ([([0u8; 4], 0); 256], 0);
    while i < 256 {
        let (a, b, c) = (
            b'0' + (i / 100) as u8,
            b'0' + ((i / 10) % 10) as u8,
            b'0' + (i % 10) as u8,
        );
        t[i] = if i >= 100 {
            ([a, b, c, b','], 4)
        } else if i >= 10 {
            ([b, c, b',', 0], 3)
        } else {
            ([c, b',', 0, 0], 2)
        };
        i += 1;
    }
    t
};

fn reserve_capped(buf: &mut Vec<u8>, len: usize) {
    let need = buf.len() + len;
    if need > buf.capacity() {
        let cap = need
            .max(buf.capacity().saturating_mul(2))
            .min(MAX_RDB_WIRE_FRAME_BYTES);
        buf.reserve_exact(cap - buf.len());
    }
}

struct FrameJsonWriter<'a>(Option<&'a mut Vec<u8>>, usize);

impl FrameJsonWriter<'_> {
    #[cold]
    fn grow_or_err(buf: &mut Vec<u8>, rem: usize, len: usize) -> io::Result<()> {
        if len > rem {
            return Err(io::Error::new(io::ErrorKind::FileTooLarge, OVERSIZE_MSG));
        }
        reserve_capped(buf, len);
        Ok(())
    }

    #[inline(always)]
    fn push(&mut self, bytes: &[u8]) -> io::Result<()> {
        let Some(buf) = self.0.as_deref_mut() else {
            self.1 = self.1.saturating_add(bytes.len());
            return Ok(());
        };
        if bytes.len() > self.1 || bytes.len() > buf.capacity() - buf.len() {
            Self::grow_or_err(buf, self.1, bytes.len())?;
        }
        buf.extend_from_slice(bytes);
        self.1 -= bytes.len();
        Ok(())
    }

    fn write_json<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<()> {
        serde_json::to_writer(self, value).map_err(|e| {
            Error::InvalidArgument(if e.io_error_kind() == Some(io::ErrorKind::FileTooLarge) {
                OVERSIZE_MSG.into()
            } else {
                format!("rdb encode error: {e}").into()
            })
        })
    }

    fn write_raw(&mut self, bytes: &[u8]) -> Result<()> {
        self.push(bytes)
            .map_err(|_| Error::InvalidArgument(OVERSIZE_MSG.into()))
    }

    fn write_u8_slice_json(&mut self, bytes: &[u8]) -> Result<()> {
        if bytes.len() > self.1 / 2 {
            return Err(Error::InvalidArgument(OVERSIZE_MSG.into()));
        }
        let mut exact = 0usize;
        for &b in bytes {
            exact += U8_JSON[b as usize].1;
        }
        exact = exact.saturating_sub(usize::from(!bytes.is_empty()));
        let total = exact + 2;
        if total > self.1 {
            return Err(Error::InvalidArgument(OVERSIZE_MSG.into()));
        }
        let Some(buf) = self.0.as_deref_mut() else {
            self.1 = self.1.saturating_add(total);
            return Ok(());
        };
        // Reserve room for `payload`, closing `}}`, and the 32-byte BLAKE3 trailer in one alloc.
        buf.reserve_exact(
            total
                .saturating_add(34)
                .min(MAX_RDB_WIRE_FRAME_BYTES - buf.len()),
        );
        buf.push(b'[');
        if let Some((&last, head)) = bytes.split_last() {
            for &b in head {
                let (digits, l) = U8_JSON[b as usize];
                buf.extend_from_slice(&digits[..l]);
            }
            let (digits, l) = U8_JSON[last as usize];
            buf.extend_from_slice(&digits[..l - 1]);
        }
        buf.push(b']');
        self.1 -= total;
        Ok(())
    }
}

impl Write for FrameJsonWriter<'_> {
    #[inline(always)]
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.push(bytes)?;
        Ok(bytes.len())
    }
    #[inline(always)]
    fn write_all(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.push(bytes)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn encode_sealed_with(
    kind: u8,
    f: impl FnOnce(&mut FrameJsonWriter<'_>) -> Result<()>,
) -> Result<Vec<u8>> {
    seal_versioned_frame(
        RDB_WIRE_MAGIC,
        RDB_WIRE_VERSION,
        Endian::Big,
        SMALL_FRAME_BODY_HINT,
        |w| {
            w.write_u8(kind);
            let len_pos = w.len();
            w.write_u32_be(0);
            let mut out = FrameJsonWriter(Some(w.as_mut_vec()), MAX_RDB_PAYLOAD_BYTES);
            f(&mut out)?;
            let len = (MAX_RDB_PAYLOAD_BYTES - out.1) as u32;
            w.as_mut_vec()[len_pos..len_pos + 4].copy_from_slice(&len.to_be_bytes());
            Ok(())
        },
    )
}

fn encode_sealed<T: Serialize>(kind: u8, value: &T) -> Result<Vec<u8>> {
    encode_sealed_with(kind, |out| out.write_json(value))
}

fn encode_sealed_bounded<T: Serialize>(kind: u8, value: &T, upper_bound: usize) -> Result<Vec<u8>> {
    if upper_bound > MAX_RDB_PAYLOAD_BYTES / 2 {
        return encode_sealed(kind, value);
    }
    seal_versioned_frame(
        RDB_WIRE_MAGIC,
        RDB_WIRE_VERSION,
        Endian::Big,
        SMALL_FRAME_BODY_HINT,
        |w| {
            w.write_u8(kind);
            let len_pos = w.len();
            w.write_u32_be(0);
            let before = w.len();
            serde_json::to_writer(w.as_mut_vec(), value)
                .map_err(|e| Error::InvalidArgument(format!("rdb encode error: {e}").into()))?;
            let len = (w.len() - before) as u32;
            w.as_mut_vec()[len_pos..len_pos + 4].copy_from_slice(&len.to_be_bytes());
            Ok(())
        },
    )
}

fn value_json_upper_bound(v: &RdbValue) -> usize {
    match v {
        RdbValue::Text(s) | RdbValue::Jsonb(s) | RdbValue::Numeric(s) => {
            s.len().saturating_mul(6).saturating_add(24)
        }
        RdbValue::Bytea(b) => b.len().saturating_mul(4).saturating_add(20),
        RdbValue::Vector(f) => f.len().saturating_mul(24).saturating_add(20),
        RdbValue::Array(items) => items.iter().fold(24usize, |a, x| {
            a.saturating_add(value_json_upper_bound(x))
                .saturating_add(1)
        }),
        RdbValue::Uuid(_) => 80,
        _ => 48,
    }
}

fn query_json_upper_bound(q: &RdbQueryResult) -> usize {
    let cols = q.columns.iter().fold(0usize, |a, c| {
        a.saturating_add(c.name.len().saturating_mul(6))
            .saturating_add(128)
    });
    let rows = q.rows.iter().fold(0usize, |a, r| {
        let rb = r.values.iter().fold(16usize, |ra, v| {
            ra.saturating_add(value_json_upper_bound(v))
                .saturating_add(1)
        });
        a.saturating_add(rb).saturating_add(1)
    });
    let tag = match &q.command_tag {
        RdbCommandTag::Set { name, values, .. } => {
            values
                .iter()
                .fold(name.len().saturating_mul(6).saturating_add(64), |a, v| {
                    a.saturating_add(v.len().saturating_mul(6))
                        .saturating_add(4)
                })
        }
        RdbCommandTag::CommitWithSettings(map) => map.iter().fold(64usize, |a, (k, vs)| {
            vs.iter().fold(
                a.saturating_add(k.len().saturating_mul(6))
                    .saturating_add(8),
                |va, v| {
                    va.saturating_add(v.len().saturating_mul(6))
                        .saturating_add(4)
                },
            )
        }),
        _ => 64,
    };
    cols.saturating_add(rows)
        .saturating_add(tag)
        .saturating_add(128)
}

fn decode_sealed<T: for<'de> Deserialize<'de>>(bytes: &[u8], expected_kind: u8) -> Result<T> {
    if bytes.len() > MAX_RDB_WIRE_FRAME_BYTES {
        return Err(Error::corruption(OVERSIZE_MSG));
    }
    let mut r = open_sealed_frame(
        bytes,
        RDB_WIRE_MAGIC,
        RDB_WIRE_VERSION,
        Endian::Big,
        "rdb_rpc",
    )?;
    if r.read_u8()? != expected_kind {
        return Err(Error::corruption("unexpected rdb RPC frame kind"));
    }
    let payload = r.read_bytes_u32(MAX_RDB_WIRE_FRAME_BYTES, "rdb_rpc", Endian::Big)?;
    r.finish()?;
    serde_json::from_slice(payload)
        .map_err(|e| Error::Corruption(format!("corrupt rdb RPC payload: {e}").into()))
}

macro_rules! encode_rdb_req_dispatch {
    ($(
        $var:ident, $method:ident, $path:path, $qos:ident, $class:ident, $shard:ident, $tx:ident,
        $resp_var:ident($resp_ty:ty)
        { $( $(#[$fmeta:meta])* $field:ident : $fty:ty = $mode:ident($($aty:tt)+), )+ };
    )+) => {
        /// Encode a borrowed [`RdbRequestRef`] into a BLAKE3-sealed `GJRDB1` frame in one bounded buffer.
        pub fn encode_rdb_request_ref(req: RdbRequestRef<'_>) -> Result<Vec<u8>> {
            match req {
                $(
                    RdbRequestRef::$var { $($field,)+ } => encode_rdb_req_dispatch!(
                        @op $var, { $($field : [$($aty)+]),+ }
                    ),
                )+
            }
        }
    };
    (@op CopyIn, { $($field:ident : [$($aty:tt)+]),+ }) => {
        encode_sealed_with(1, |out| {
            out.write_raw(concat!("{\"", stringify!(CopyIn), "\":{").as_bytes())?;
            let mut first = true;
            $(
                if !first {
                    out.write_raw(b",")?;
                }
                first = false;
                out.write_raw(concat!("\"", stringify!($field), "\":").as_bytes())?;
                encode_rdb_req_dispatch!(@field out, $field, $($aty)+)?;
            )+
            out.write_raw(b"}}")
        })
    };
    (@op $var:ident, { $($field:ident : [$($aty:tt)+]),+ }) => {
        encode_sealed(1, &RdbRequestRef::$var { $($field,)+ })
    };
    (@field $out:ident, $field:ident, & $lt:lifetime [u8]) => {
        $out.write_u8_slice_json($field)
    };
    (@field $out:ident, $field:ident, $($aty:tt)+) => {
        $out.write_json(&$field)
    };
}
crate::for_each_rdb_op!(encode_rdb_req_dispatch);

/// Decode and BLAKE3-verify a `GJRDB1`-framed [`RdbRequest`].
pub fn decode_rdb_request(bytes: &[u8]) -> Result<RdbRequest> {
    decode_sealed(bytes, 1)
}

/// Encode an [`RdbResponse`] into a BLAKE3-sealed `GJRDB1` frame in one bounded buffer.
pub fn encode_rdb_response(resp: &RdbResponse) -> Result<Vec<u8>> {
    match resp {
        RdbResponse::Query(q) => encode_sealed_bounded(2, resp, query_json_upper_bound(q)),
        other => encode_sealed(2, other),
    }
}

/// Decode and BLAKE3-verify a `GJRDB1`-framed [`RdbResponse`].
pub fn decode_rdb_response(bytes: &[u8]) -> Result<RdbResponse> {
    decode_sealed(bytes, 2)
}

fn json_encoded_len<T: Serialize>(value: &T) -> usize {
    let mut counter = FrameJsonWriter(None, 0);
    if serde_json::to_writer(&mut counter, value).is_err() {
        return usize::MAX;
    }
    counter.1
}

#[derive(Serialize)]
struct BorrowedQuery<'a> {
    columns: &'a [RdbColumnMeta],
    rows: &'a [RdbRow],
    command_tag: &'a RdbCommandTag,
    rows_affected: u64,
    tx_id: Option<RdbTxId>,
    truncated: bool,
}

#[derive(Serialize)]
struct BorrowedQueryResponse<'a> {
    #[serde(rename = "Query")]
    query: BorrowedQuery<'a>,
}

#[derive(Serialize)]
struct BorrowedRow<'a, T: Serialize> {
    values: &'a [T],
}

/// Exact encoded `GJRDB1` RPC frame byte length of `RdbResponse::Query(res)` without allocating.
pub fn rdb_query_result_frame_bytes(res: &RdbQueryResult) -> usize {
    let q = BorrowedQuery {
        columns: &res.columns,
        rows: &res.rows,
        command_tag: &res.command_tag,
        rows_affected: res.rows_affected,
        tx_id: res.tx_id,
        truncated: res.truncated,
    };
    json_encoded_len(&BorrowedQueryResponse { query: q })
        .saturating_add(RDB_WIRE_FRAME_OVERHEAD_BYTES)
}

fn query_envelope_bytes(
    columns: &[RdbColumnMeta],
    command_tag: &RdbCommandTag,
    tx_id: Option<RdbTxId>,
    truncated: bool,
) -> usize {
    let tag0 = RdbCommandTag::Select(0);
    let command_tag = if matches!(command_tag, RdbCommandTag::Select(_)) {
        &tag0
    } else {
        command_tag
    };
    let q = BorrowedQuery {
        columns,
        rows: &[],
        command_tag,
        rows_affected: 0,
        tx_id,
        truncated,
    };
    json_encoded_len(&BorrowedQueryResponse { query: q })
        .saturating_add(RDB_WIRE_FRAME_OVERHEAD_BYTES)
}

/// Exact encoded `GJRDB1` RPC frame byte length of an empty-rows `RdbResponse::Query` envelope
/// with `truncated: false` (1 byte larger than `true`) and `0` rows/affected.
pub fn rdb_query_result_envelope_bytes(
    columns: &[RdbColumnMeta],
    command_tag: &RdbCommandTag,
    tx_id: Option<RdbTxId>,
) -> usize {
    query_envelope_bytes(columns, command_tag, tx_id, false)
}

/// Exact encoded JSON byte length of one [`RdbRow`] inside `rows: [...]`.
pub fn rdb_row_encoded_bytes(values: &[RdbValue]) -> usize {
    json_encoded_len(&BorrowedRow { values })
}

/// Exact encoded JSON byte length of one projected row given value references without cloning values.
pub fn rdb_row_values_iter_encoded_bytes(values: &[&RdbValue]) -> usize {
    json_encoded_len(&BorrowedRow { values })
}

/// RPC frame size for a read prefix given its empty frame and encoded rows (including commas).
pub fn rdb_query_result_prefix_frame_bytes(
    empty_frame_bytes: usize,
    rows_bytes: usize,
    row_count: u64,
    command_tag: &RdbCommandTag,
) -> usize {
    let count_fields = if matches!(command_tag, RdbCommandTag::Select(_)) {
        2
    } else {
        1
    };
    let count_bytes = row_count.checked_ilog10().unwrap_or(0) as usize * count_fields;
    empty_frame_bytes
        .saturating_add(rows_bytes)
        .saturating_add(count_bytes)
}

fn truncate_read(res: &mut RdbQueryResult, n: usize) {
    res.rows.truncate(n);
    res.truncated = true;
    let count = n as u64;
    if matches!(res.command_tag, RdbCommandTag::Select(_)) {
        res.command_tag = RdbCommandTag::Select(count);
    }
    res.rows_affected = count;
}

/// Apply `cap` to a cappable read result (`SELECT`, `SHOW`, `EXPLAIN`) before RPC framing.
pub fn apply_rdb_result_cap(res: &mut RdbQueryResult, cap: RdbResultCap) -> RdbResult<()> {
    if !res.command_tag.is_cappable_read() || cap.is_empty() {
        return Ok(());
    }
    if let Some(max_rows) = cap.max_rows
        && res.rows.len() > max_rows
    {
        truncate_read(res, max_rows);
    }
    let max_frame_bytes = cap
        .max_bytes
        .unwrap_or(MAX_RDB_WIRE_FRAME_BYTES)
        .min(MAX_RDB_WIRE_FRAME_BYTES);
    if rdb_query_result_frame_bytes(res) <= max_frame_bytes {
        return Ok(());
    }
    let env_err = || {
        RdbError::out_of_memory(format!(
            "result byte cap of {max_frame_bytes} bytes is smaller than the RPC response envelope"
        ))
    };
    if res.rows.is_empty() {
        return Err(env_err());
    }
    let base_empty = query_envelope_bytes(&res.columns, &res.command_tag, res.tx_id, true);
    if base_empty > max_frame_bytes {
        return Err(env_err());
    }
    let (mut rows_bytes, mut keep) = (0usize, 0usize);
    for (idx, row) in res.rows.iter().enumerate() {
        let next = rows_bytes
            .saturating_add(usize::from(idx > 0))
            .saturating_add(rdb_row_encoded_bytes(&row.values));
        if rdb_query_result_prefix_frame_bytes(base_empty, next, (idx + 1) as u64, &res.command_tag)
            > max_frame_bytes
        {
            break;
        }
        rows_bytes = next;
        keep = idx + 1;
    }
    if keep < res.rows.len() {
        truncate_read(res, keep);
    }
    Ok(())
}
