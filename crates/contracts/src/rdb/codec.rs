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
const JSON_CHUNK_BYTES: usize = 8 * 1024;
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

#[inline]
fn oversize_err() -> Error {
    Error::InvalidArgument(OVERSIZE_MSG.into())
}

#[inline]
fn push_capped(buf: &mut Vec<u8>, rem: &mut usize, bytes: &[u8]) -> io::Result<()> {
    if bytes.len() > *rem {
        return Err(io::Error::new(io::ErrorKind::FileTooLarge, OVERSIZE_MSG));
    }
    let need = buf.len() + bytes.len();
    if need > buf.capacity() {
        let cap = need
            .max(buf.capacity().saturating_mul(2))
            .min(MAX_RDB_WIRE_FRAME_BYTES);
        buf.reserve_exact(cap - buf.len());
    }
    buf.extend_from_slice(bytes);
    *rem -= bytes.len();
    Ok(())
}

struct FrameJsonWriter<'a> {
    buf: &'a mut Vec<u8>,
    rem: usize,
    chunk: [u8; JSON_CHUNK_BYTES],
    pos: usize,
}

impl FrameJsonWriter<'_> {
    #[inline(always)]
    fn flush_chunk(&mut self) -> io::Result<()> {
        if self.pos == 0 {
            return Ok(());
        }
        let n = self.pos;
        push_capped(self.buf, &mut self.rem, &self.chunk[..n])?;
        self.pos = 0;
        Ok(())
    }

    #[cold]
    fn push_slow(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.flush_chunk()?;
        if bytes.len() < JSON_CHUNK_BYTES {
            self.chunk[..bytes.len()].copy_from_slice(bytes);
            self.pos = bytes.len();
            return Ok(());
        }
        push_capped(self.buf, &mut self.rem, bytes)
    }

    #[inline(always)]
    fn push(&mut self, bytes: &[u8]) -> io::Result<()> {
        if bytes.len() <= JSON_CHUNK_BYTES - self.pos {
            let end = self.pos + bytes.len();
            self.chunk[self.pos..end].copy_from_slice(bytes);
            self.pos = end;
            return Ok(());
        }
        self.push_slow(bytes)
    }

    fn write_json<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<()> {
        serde_json::to_writer(self, value).map_err(|e| {
            if e.io_error_kind() == Some(io::ErrorKind::FileTooLarge) {
                oversize_err()
            } else {
                Error::InvalidArgument(format!("rdb encode error: {e}").into())
            }
        })
    }

    fn write_raw(&mut self, bytes: &[u8]) -> Result<()> {
        self.push(bytes).map_err(|_| oversize_err())
    }

    fn write_u8_slice_json(&mut self, bytes: &[u8]) -> Result<()> {
        self.flush_chunk().map_err(|_| oversize_err())?;
        if bytes.len() > self.rem / 2 {
            return Err(oversize_err());
        }
        let mut exact = 0usize;
        for &b in bytes {
            exact += U8_JSON[b as usize].1;
        }
        let total = exact.saturating_sub(usize::from(!bytes.is_empty())) + 2;
        if total > self.rem {
            return Err(oversize_err());
        }
        // Reserve room for `payload`, closing `}}`, and the 32-byte BLAKE3 trailer in one alloc.
        self.buf.reserve_exact(
            total
                .saturating_add(34)
                .min(MAX_RDB_WIRE_FRAME_BYTES - self.buf.len()),
        );
        self.buf.push(b'[');
        if let Some((&last, head)) = bytes.split_last() {
            for &b in head {
                let (digits, l) = U8_JSON[b as usize];
                self.buf.extend_from_slice(&digits[..l]);
            }
            let (digits, l) = U8_JSON[last as usize];
            self.buf.extend_from_slice(&digits[..l - 1]);
        }
        self.buf.push(b']');
        self.rem -= total;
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
        self.flush_chunk()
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
            let mut out = FrameJsonWriter {
                buf: w.as_mut_vec(),
                rem: MAX_RDB_PAYLOAD_BYTES,
                chunk: [0; JSON_CHUNK_BYTES],
                pos: 0,
            };
            f(&mut out)?;
            out.flush_chunk().map_err(|_| oversize_err())?;
            let len = (MAX_RDB_PAYLOAD_BYTES - out.rem) as u32;
            w.as_mut_vec()[len_pos..len_pos + 4].copy_from_slice(&len.to_be_bytes());
            Ok(())
        },
    )
}

fn encode_sealed<T: Serialize>(kind: u8, value: &T) -> Result<Vec<u8>> {
    encode_sealed_with(kind, |out| out.write_json(value))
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
    encode_sealed(2, resp)
}

/// Decode and BLAKE3-verify a `GJRDB1`-framed [`RdbResponse`].
pub fn decode_rdb_response(bytes: &[u8]) -> Result<RdbResponse> {
    decode_sealed(bytes, 2)
}

struct CountingWriter(usize);

impl Write for CountingWriter {
    #[inline]
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0 = self.0.saturating_add(bytes.len());
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn json_encoded_len<T: Serialize>(value: &T) -> usize {
    let mut counter = CountingWriter(0);
    if serde_json::to_writer(&mut counter, value).is_err() {
        return usize::MAX;
    }
    counter.0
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
