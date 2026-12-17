//! BLAKE3-sealed binary wire codec (`GJRDB1`) for internal `:7000` `/v1/rdb/*` RPC frames.

use super::types::{
    RdbColumnMeta, RdbCommandTag, RdbQueryResult, RdbRequest, RdbResponse, RdbResultCap, RdbTxId,
    RdbValue,
};
use super::{RdbError, RdbResult};
use model::{
    Error, Result,
    binary::{Endian, Magic, open_sealed_frame, seal_versioned_frame},
};
use serde::{Deserialize, Serialize, ser::SerializeSeq};
use std::io::Write;

/// 6-byte magic header prefixing every internal RDB binary wire frame (`GJRDB1`).
pub const RDB_WIRE_MAGIC: &[u8; 6] = &Magic::RdbRpcV1.as_6();

const RDB_WIRE_VERSION: u16 = 1;

/// Fixed non-payload framing bytes: 6-byte magic + 2-byte version + 1-byte kind + 4-byte length + 32-byte BLAKE3 MAC.
const RDB_WIRE_FRAME_OVERHEAD_BYTES: usize = 6 + 2 + 1 + 4 + 32;

/// Maximum encoded RDB RPC frame size (`24 MiB`, accommodating COPY and large TOAST rows).
pub const MAX_RDB_WIRE_FRAME_BYTES: usize = 24 * 1024 * 1024;

fn encode_sealed<T: Serialize>(kind: u8, value: &T) -> Result<Vec<u8>> {
    let payload = serde_json::to_vec(value)
        .map_err(|e| Error::InvalidArgument(format!("rdb encode error: {e}").into()))?;
    if payload.len().saturating_add(RDB_WIRE_FRAME_OVERHEAD_BYTES) > MAX_RDB_WIRE_FRAME_BYTES {
        return Err(Error::InvalidArgument(
            "rdb RPC frame exceeds 24 MiB limit".into(),
        ));
    }
    seal_versioned_frame(
        RDB_WIRE_MAGIC,
        RDB_WIRE_VERSION,
        Endian::Big,
        1usize.saturating_add(4).saturating_add(payload.len()),
        |w| {
            w.write_u8(kind);
            w.write_bytes_u32(&payload, MAX_RDB_WIRE_FRAME_BYTES, "rdb_rpc", Endian::Big)
        },
    )
}

fn decode_sealed<T: for<'de> Deserialize<'de>>(bytes: &[u8], expected_kind: u8) -> Result<T> {
    if bytes.len() > MAX_RDB_WIRE_FRAME_BYTES {
        return Err(Error::corruption("rdb RPC frame exceeds 24 MiB limit"));
    }
    let mut r = open_sealed_frame(
        bytes,
        RDB_WIRE_MAGIC,
        RDB_WIRE_VERSION,
        Endian::Big,
        "rdb_rpc",
    )?;
    let kind = r.read_u8()?;
    if kind != expected_kind {
        return Err(Error::corruption("unexpected rdb RPC frame kind"));
    }
    let payload = r.read_bytes_u32(MAX_RDB_WIRE_FRAME_BYTES, "rdb_rpc", Endian::Big)?;
    r.finish()?;
    serde_json::from_slice(payload)
        .map_err(|e| Error::Corruption(format!("corrupt rdb RPC payload: {e}").into()))
}

/// Encode an [`RdbRequest`] into a BLAKE3-sealed `GJRDB1` binary wire frame.
pub fn encode_rdb_request(req: &RdbRequest) -> Result<Vec<u8>> {
    encode_sealed(1, req)
}

/// Decode and BLAKE3-verify a `GJRDB1`-framed [`RdbRequest`].
pub fn decode_rdb_request(bytes: &[u8]) -> Result<RdbRequest> {
    decode_sealed(bytes, 1)
}

/// Encode an [`RdbResponse`] into a BLAKE3-sealed `GJRDB1` binary wire frame.
pub fn encode_rdb_response(resp: &RdbResponse) -> Result<Vec<u8>> {
    encode_sealed(2, resp)
}

/// Decode and BLAKE3-verify a `GJRDB1`-framed [`RdbResponse`].
pub fn decode_rdb_response(bytes: &[u8]) -> Result<RdbResponse> {
    decode_sealed(bytes, 2)
}

struct CountingWriter(usize);

impl Write for CountingWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0 = self.0.saturating_add(buf.len());
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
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
struct BorrowedQueryResponse<'a> {
    #[serde(rename = "Query")]
    query: &'a RdbQueryResult,
}

#[derive(Serialize)]
struct BorrowedRow<'a> {
    values: &'a [RdbValue],
}

struct ValuesSeq<'a>(&'a [&'a RdbValue]);

impl Serialize for ValuesSeq<'_> {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        let mut seq = serializer.serialize_seq(Some(self.0.len()))?;
        for v in self.0 {
            seq.serialize_element(v)?;
        }
        seq.end()
    }
}

#[derive(Serialize)]
struct BorrowedRowRefs<'a> {
    values: ValuesSeq<'a>,
}

/// Exact encoded `GJRDB1` RPC frame byte length of `RdbResponse::Query(res)` without allocating.
pub fn rdb_query_result_frame_bytes(res: &RdbQueryResult) -> usize {
    json_encoded_len(&BorrowedQueryResponse { query: res })
        .saturating_add(RDB_WIRE_FRAME_OVERHEAD_BYTES)
}

/// Exact encoded `GJRDB1` RPC frame byte length of an empty-rows `RdbResponse::Query` envelope
/// with `truncated: false` (1 byte larger than `true`) and `0` rows/affected.
pub fn rdb_query_result_envelope_bytes(
    columns: &[RdbColumnMeta],
    command_tag: &RdbCommandTag,
    tx_id: Option<RdbTxId>,
) -> usize {
    let base_tag = match command_tag {
        RdbCommandTag::Select(_) => RdbCommandTag::Select(0),
        other => other.clone(),
    };
    let empty = RdbQueryResult {
        columns: columns.to_vec(),
        rows: Vec::new(),
        command_tag: base_tag,
        rows_affected: 0,
        tx_id,
        truncated: false,
    };
    rdb_query_result_frame_bytes(&empty)
}

/// Exact encoded JSON byte length of one [`RdbRow`](super::types::RdbRow) inside `rows: [...]`.
pub fn rdb_row_encoded_bytes(values: &[RdbValue]) -> usize {
    json_encoded_len(&BorrowedRow { values })
}

/// Exact encoded JSON byte length of one projected row given value references without cloning values.
pub fn rdb_row_values_iter_encoded_bytes(values: &[&RdbValue]) -> usize {
    json_encoded_len(&BorrowedRowRefs {
        values: ValuesSeq(values),
    })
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

fn sync_read_row_count(res: &mut RdbQueryResult) {
    let n = res.rows.len() as u64;
    if matches!(res.command_tag, RdbCommandTag::Select(_)) {
        res.command_tag = RdbCommandTag::Select(n);
    }
    res.rows_affected = n;
}

/// Apply `cap` to a cappable read result (`SELECT`, `SHOW`, `EXPLAIN`) before RPC framing.
///
/// Guarantees:
/// - Write/DDL results (`!res.command_tag.is_cappable_read()`) are returned untouched.
/// - `rows.len() <= cap.max_rows` (when set).
/// - The sealed frame fits the byte budget. If the envelope alone exceeds it, returns an error.
/// - Sets `res.truncated = true` when any row is dropped while preserving an existing `true` flag.
pub fn apply_rdb_result_cap(res: &mut RdbQueryResult, cap: RdbResultCap) -> RdbResult<()> {
    if !res.command_tag.is_cappable_read() || cap.is_empty() {
        return Ok(());
    }
    if let Some(max_rows) = cap.max_rows
        && res.rows.len() > max_rows
    {
        res.rows.truncate(max_rows);
        res.truncated = true;
        sync_read_row_count(res);
    }
    let max_frame_bytes = cap
        .max_bytes
        .unwrap_or(MAX_RDB_WIRE_FRAME_BYTES)
        .min(MAX_RDB_WIRE_FRAME_BYTES);
    if rdb_query_result_frame_bytes(res) <= max_frame_bytes {
        return Ok(());
    }
    let envelope_error = || {
        RdbError::out_of_memory(format!(
            "result byte cap of {max_frame_bytes} bytes is smaller than the RPC response envelope"
        ))
    };
    if res.rows.is_empty() {
        return Err(envelope_error());
    }
    let is_select = matches!(res.command_tag, RdbCommandTag::Select(_));
    // Measure empty frame with `truncated: true`, `rows_affected: 0`, and `Select(0)` (when Select).
    let base_empty = {
        let probe = RdbQueryResult {
            columns: res.columns.clone(),
            rows: Vec::new(),
            command_tag: if is_select {
                RdbCommandTag::Select(0)
            } else {
                res.command_tag.clone()
            },
            rows_affected: 0,
            tx_id: res.tx_id,
            truncated: true,
        };
        rdb_query_result_frame_bytes(&probe)
    };
    if base_empty > max_frame_bytes {
        return Err(envelope_error());
    }
    let mut used_rows_bytes = 0usize;
    let mut keep = 0usize;
    for (idx, row) in res.rows.iter().enumerate() {
        let sep = usize::from(idx > 0);
        let row_len = rdb_row_encoded_bytes(&row.values);
        let next_rows_bytes = used_rows_bytes.saturating_add(sep).saturating_add(row_len);
        let total = rdb_query_result_prefix_frame_bytes(
            base_empty,
            next_rows_bytes,
            (idx + 1) as u64,
            &res.command_tag,
        );
        if total > max_frame_bytes {
            break;
        }
        used_rows_bytes = next_rows_bytes;
        keep = idx + 1;
    }
    if keep < res.rows.len() {
        res.rows.truncate(keep);
        res.truncated = true;
        sync_read_row_count(res);
    }
    Ok(())
}

