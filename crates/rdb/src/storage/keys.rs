//! Order-preserving binary KV key encodings for SQL rows, secondary indexes, and sequences.

use contracts::{
    rdb::{RdbValue, decimal_text::encode_decimal_order_key},
    table::{encode_escaped_bytes, ordered_f64, ordered_i64},
};

/// Reserved RDB storage namespace prefix (distinct from `\x82branch*` and table keys).
pub const RDB_NS_PREFIX: &[u8] = b"\x83rdb/";

/// Returns `true` when `key` is a primary RDB row key (`\x83rdb/r...`).
#[inline]
pub fn is_rdb_row_key(key: &[u8]) -> bool {
    key.starts_with(RDB_NS_PREFIX) && key.get(RDB_NS_PREFIX.len()) == Some(&b'r')
}

/// Extract `(root_db_id, table_oid)` from a primary RDB row key (`\x83rdb/r<db><oid>...`).
#[inline]
pub fn parse_row_key_table(key: &[u8]) -> Option<(u32, u32)> {
    let base = RDB_NS_PREFIX.len() + 1;
    if !is_rdb_row_key(key) || key.len() < base + 8 {
        return None;
    }
    let db = u32::from_be_bytes(key[base..base + 4].try_into().ok()?);
    let oid = u32::from_be_bytes(key[base + 4..base + 8].try_into().ok()?);
    Some((db, oid))
}

fn key_prefix(tag: u8, root_db_id: u32, table_oid: Option<u32>, extra: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        RDB_NS_PREFIX.len() + 1 + 4 + if table_oid.is_some() { 4 } else { 0 } + extra,
    );
    out.extend_from_slice(RDB_NS_PREFIX);
    out.push(tag);
    out.extend_from_slice(&root_db_id.to_be_bytes());
    if let Some(oid) = table_oid {
        out.extend_from_slice(&oid.to_be_bytes());
    }
    out
}

/// Prefix covering all primary rows across every table of `root_db_id`.
pub fn db_row_prefix(root_db_id: u32) -> Vec<u8> {
    key_prefix(b'r', root_db_id, None, 0)
}

/// Encode the prefix covering all primary rows of `(root_db_id, table_oid)`.
pub fn table_row_prefix(root_db_id: u32, table_oid: u32) -> Vec<u8> {
    key_prefix(b'r', root_db_id, Some(table_oid), 0)
}

/// Encode a full primary row key for `(root_db_id, table_oid, encoded_pk)`.
pub fn table_row_key(root_db_id: u32, table_oid: u32, encoded_pk: &[u8]) -> Vec<u8> {
    let mut out = key_prefix(b'r', root_db_id, Some(table_oid), encoded_pk.len());
    out.extend_from_slice(encoded_pk);
    out
}

/// Prefix covering all secondary index entries across every table of `root_db_id`.
pub fn db_index_prefix(root_db_id: u32) -> Vec<u8> {
    key_prefix(b'i', root_db_id, None, 0)
}

/// Prefix covering all secondary index entries belonging to `(root_db_id, table_oid)`.
pub fn table_all_indexes_prefix(root_db_id: u32, table_oid: u32) -> Vec<u8> {
    key_prefix(b'i', root_db_id, Some(table_oid), 0)
}

/// Encode the prefix covering all entries of secondary index `(root_db_id, table_oid, index_oid)`.
pub fn index_prefix(root_db_id: u32, table_oid: u32, index_oid: u32) -> Vec<u8> {
    let mut out = key_prefix(b'i', root_db_id, Some(table_oid), 4);
    out.extend_from_slice(&index_oid.to_be_bytes());
    out
}

/// Encode a secondary index entry key.
///
/// For `UNIQUE` indexes, the key contains only `encoded_idx_vals` (so collisions map to one KV key);
/// for non-unique indexes, the row's `encoded_pk` is appended for uniqueness and ordered scans.
pub fn index_entry_key(
    root_db_id: u32,
    table_oid: u32,
    index_oid: u32,
    encoded_idx_vals: &[u8],
    encoded_pk: Option<&[u8]>,
) -> Vec<u8> {
    let extra = 4 + encoded_idx_vals.len() + encoded_pk.map_or(0, |pk| 1 + pk.len());
    let mut out = key_prefix(b'i', root_db_id, Some(table_oid), extra);
    out.extend_from_slice(&index_oid.to_be_bytes());
    out.extend_from_slice(encoded_idx_vals);
    if let Some(pk) = encoded_pk {
        out.push(0x00);
        out.extend_from_slice(pk);
    }
    out
}

/// Prefix covering all sequence keys across every table of `root_db_id`.
pub fn db_sequence_prefix(root_db_id: u32) -> Vec<u8> {
    key_prefix(b'q', root_db_id, None, 0)
}

/// Prefix covering all sequence keys for `(root_db_id, table_oid)`.
pub fn table_sequence_prefix(root_db_id: u32, table_oid: u32) -> Vec<u8> {
    key_prefix(b'q', root_db_id, Some(table_oid), 0)
}

/// Byte width of the suffix after the `q` tag in a sequence counter key (`db: u32`, `oid: u32`, `col_idx: u16`).
pub const SEQUENCE_KEY_TAIL_LEN: usize = 4 + 4 + 2;

/// Byte width of an encoded live sequence counter value (`i64` in big-endian order).
pub const SEQUENCE_VALUE_LEN: usize = 8;

/// Encode the sequence counter key for `(root_db_id, table_oid, col_idx)` (`SERIAL`/`IDENTITY` or synthetic rowid).
pub fn sequence_key(root_db_id: u32, table_oid: u32, col_idx: u16) -> Vec<u8> {
    let mut out = key_prefix(b'q', root_db_id, Some(table_oid), 2);
    out.extend_from_slice(&col_idx.to_be_bytes());
    out
}

/// Parse the exact 10-byte tail (`root_db_id`, `table_oid`, `col_idx`) after `\x83rdb/q`.
#[inline]
pub fn parse_sequence_key_tail(tail: &[u8]) -> Option<(u32, u32, u16)> {
    let bytes: &[u8; SEQUENCE_KEY_TAIL_LEN] = tail.try_into().ok()?;
    let root_db_id = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let table_oid = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    let col_idx = u16::from_be_bytes([bytes[8], bytes[9]]);
    Some((root_db_id, table_oid, col_idx))
}

/// Decode a live sequence counter value (exactly 8 big-endian bytes).
#[inline]
pub fn decode_sequence_value(bytes: &[u8]) -> Option<i64> {
    let raw: [u8; SEQUENCE_VALUE_LEN] = bytes.try_into().ok()?;
    Some(i64::from_be_bytes(raw))
}

pub(crate) fn order_value_min_len(val: &RdbValue) -> usize {
    match val {
        RdbValue::Null => 1,
        RdbValue::Bool(_) => 2,
        RdbValue::Int2(_)
        | RdbValue::Int4(_)
        | RdbValue::Int8(_)
        | RdbValue::Float4(_)
        | RdbValue::Float8(_)
        | RdbValue::Timestamp(_)
        | RdbValue::Timestamptz(_) => 9,
        RdbValue::Numeric(s) => s.len() + 6,
        RdbValue::Text(s) | RdbValue::Jsonb(s) => s.len() + 3,
        RdbValue::Bytea(b) => b.len() + 3,
        RdbValue::Uuid(_) => 17,
        RdbValue::Vector(v) => 5 + v.len() * 8,
        RdbValue::Array(elems) => 5 + elems.iter().map(order_value_min_len).sum::<usize>(),
    }
}

/// Legacy vector component encoder retained solely for offline source-key derivation
/// in `vector_key_rebuild/inspect/{index,provenance}.rs`.
#[inline]
fn legacy_vector_f32(x: f32) -> u64 {
    ordered_f64(x as f64)
}

/// Map an `f32` vector component to a big-endian-orderable `u64` that preserves `-0.0`
/// (`0x8000_0000`) distinct from `+0.0`, delegating all other values to [`ordered_f64`].
///
/// Single shared encoding authority for both the offline vector-key rebuild (#3642) and
/// the gated runtime writer cutover (#3635 / #3641).
#[inline]
pub fn ordered_vector_f32(x: f32) -> u64 {
    if x.to_bits() == (-0.0f32).to_bits() {
        0x7fff_ffff_ffff_ffffu64
    } else {
        ordered_f64(x as f64)
    }
}

/// Append borrowed SQL values into `out` using the canonical order-preserving key encoding.
pub(crate) fn encode_order_key_into<'a>(
    out: &mut Vec<u8>,
    values: impl Iterator<Item = &'a RdbValue> + Clone,
) {
    encode_order_key_into_with(out, values, ordered_vector_f32);
}

fn encode_order_key_into_with<'a>(
    out: &mut Vec<u8>,
    values: impl Iterator<Item = &'a RdbValue> + Clone,
    vec_f32: fn(f32) -> u64,
) {
    out.reserve(values.clone().map(order_value_min_len).sum());
    for val in values {
        encode_order_value_with(out, val, vec_f32);
    }
}

/// Build a row key (`b'r'`), unique index key (`b'i'`), non-unique index prefix (`b'i'`,
/// `suffix = Some(&[])`), or full non-unique index entry (`b'i'`, `suffix = Some(pk_bytes)`)
/// directly from borrowed values in a single allocation when values are exact-width.
pub(crate) fn encode_key_with_values<'a>(
    tag: u8,
    root_db_id: u32,
    table_oid: u32,
    index_oid: Option<u32>,
    values: impl Iterator<Item = &'a RdbValue> + Clone,
    suffix: Option<&[u8]>,
) -> Vec<u8> {
    encode_key_with_values_using(
        tag,
        root_db_id,
        table_oid,
        index_oid,
        values,
        suffix,
        ordered_vector_f32,
    )
}

/// Offline source-key derivation only (`vector_key_rebuild/inspect`): same as
/// [`encode_key_with_values`], using [`legacy_vector_f32`] for vector components.
pub(crate) fn encode_legacy_key_with_values<'a>(
    tag: u8,
    root_db_id: u32,
    table_oid: u32,
    index_oid: Option<u32>,
    values: impl Iterator<Item = &'a RdbValue> + Clone,
    suffix: Option<&[u8]>,
) -> Vec<u8> {
    encode_key_with_values_using(
        tag,
        root_db_id,
        table_oid,
        index_oid,
        values,
        suffix,
        legacy_vector_f32,
    )
}

fn encode_key_with_values_using<'a>(
    tag: u8,
    root_db_id: u32,
    table_oid: u32,
    index_oid: Option<u32>,
    values: impl Iterator<Item = &'a RdbValue> + Clone,
    suffix: Option<&[u8]>,
    vec_f32: fn(f32) -> u64,
) -> Vec<u8> {
    let extra = usize::from(index_oid.is_some()) * 4
        + suffix.map_or(0, |pk| 1 + pk.len())
        + values.clone().map(order_value_min_len).sum::<usize>();
    let mut out = key_prefix(tag, root_db_id, Some(table_oid), extra);
    if let Some(oid) = index_oid {
        out.extend_from_slice(&oid.to_be_bytes());
    }
    for val in values {
        encode_order_value_with(&mut out, val, vec_f32);
    }
    if let Some(pk) = suffix {
        out.push(0x00);
        out.extend_from_slice(pk);
    }
    out
}

/// Encode a composite tuple of SQL values into lexicographically order-preserving bytes.
pub fn encode_order_key(values: &[RdbValue]) -> Vec<u8> {
    let mut out = Vec::new();
    encode_order_key_into(&mut out, values.iter());
    out
}

/// Direct binding to [`encode_order_key`] for the canonical signed-zero vector key encoding.
pub use self::encode_order_key as encode_target_order_key;

/// Offline source-key derivation only (`vector_key_rebuild/inspect`): encode a composite tuple
/// of SQL values using [`legacy_vector_f32`] for vector components.
pub fn encode_legacy_order_key(values: &[RdbValue]) -> Vec<u8> {
    let mut out = Vec::new();
    encode_order_key_into_with(&mut out, values.iter(), legacy_vector_f32);
    out
}

fn encode_order_value_with(out: &mut Vec<u8>, val: &RdbValue, vec_f32: fn(f32) -> u64) {
    match val {
        RdbValue::Null => out.push(0x00),
        RdbValue::Bool(b) => {
            out.push(0x01);
            out.push(u8::from(*b));
        }
        RdbValue::Int2(v) => {
            out.push(0x02);
            out.extend_from_slice(&ordered_i64(i64::from(*v)).to_be_bytes());
        }
        RdbValue::Int4(v) => {
            out.push(0x02);
            out.extend_from_slice(&ordered_i64(i64::from(*v)).to_be_bytes());
        }
        RdbValue::Int8(v) => {
            out.push(0x02);
            out.extend_from_slice(&ordered_i64(*v).to_be_bytes());
        }
        RdbValue::Float4(v) => {
            out.push(0x03);
            out.extend_from_slice(&ordered_f64(*v as f64).to_be_bytes());
        }
        RdbValue::Float8(v) => {
            out.push(0x03);
            out.extend_from_slice(&ordered_f64(*v).to_be_bytes());
        }
        RdbValue::Numeric(s) => {
            out.push(0x04);
            encode_decimal_order_key(s, out);
        }
        RdbValue::Text(s) | RdbValue::Jsonb(s) => {
            out.push(0x05);
            encode_escaped_bytes(s.as_bytes(), out);
        }
        RdbValue::Bytea(b) => {
            out.push(0x06);
            encode_escaped_bytes(b, out);
        }
        RdbValue::Uuid(u) => {
            out.push(0x07);
            out.extend_from_slice(u);
        }
        RdbValue::Timestamp(us) | RdbValue::Timestamptz(us) => {
            out.push(0x08);
            out.extend_from_slice(&ordered_i64(*us).to_be_bytes());
        }
        RdbValue::Vector(v) => {
            out.push(0x09);
            out.extend_from_slice(&(v.len() as u32).to_be_bytes());
            for &x in v {
                out.extend_from_slice(&vec_f32(x).to_be_bytes());
            }
        }
        RdbValue::Array(elems) => {
            out.push(0x0A);
            out.extend_from_slice(&(elems.len() as u32).to_be_bytes());
            for elem in elems {
                encode_order_value_with(out, elem, vec_f32);
            }
        }
    }
}
