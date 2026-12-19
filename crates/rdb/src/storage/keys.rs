//! Order-preserving binary KV key encodings for SQL rows, secondary indexes, and sequences.

use contracts::{
    rdb::RdbValue,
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

/// Prefix covering all primary rows across every table of `root_db_id`.
pub fn db_row_prefix(root_db_id: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(RDB_NS_PREFIX.len() + 1 + 4);
    out.extend_from_slice(RDB_NS_PREFIX);
    out.push(b'r');
    out.extend_from_slice(&root_db_id.to_be_bytes());
    out
}

/// Encode the prefix covering all primary rows of `(root_db_id, table_oid)`.
pub fn table_row_prefix(root_db_id: u32, table_oid: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(RDB_NS_PREFIX.len() + 1 + 8);
    out.extend_from_slice(RDB_NS_PREFIX);
    out.push(b'r');
    out.extend_from_slice(&root_db_id.to_be_bytes());
    out.extend_from_slice(&table_oid.to_be_bytes());
    out
}

/// Encode a full primary row key for `(root_db_id, table_oid, encoded_pk)`.
pub fn table_row_key(root_db_id: u32, table_oid: u32, encoded_pk: &[u8]) -> Vec<u8> {
    let mut out = table_row_prefix(root_db_id, table_oid);
    out.extend_from_slice(encoded_pk);
    out
}

/// Prefix covering all secondary index entries across every table of `root_db_id`.
pub fn db_index_prefix(root_db_id: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(RDB_NS_PREFIX.len() + 1 + 4);
    out.extend_from_slice(RDB_NS_PREFIX);
    out.push(b'i');
    out.extend_from_slice(&root_db_id.to_be_bytes());
    out
}

/// Prefix covering all secondary index entries belonging to `(root_db_id, table_oid)`.
pub fn table_all_indexes_prefix(root_db_id: u32, table_oid: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(RDB_NS_PREFIX.len() + 1 + 8);
    out.extend_from_slice(RDB_NS_PREFIX);
    out.push(b'i');
    out.extend_from_slice(&root_db_id.to_be_bytes());
    out.extend_from_slice(&table_oid.to_be_bytes());
    out
}

/// Encode the prefix covering all entries of secondary index `(root_db_id, table_oid, index_oid)`.
pub fn index_prefix(root_db_id: u32, table_oid: u32, index_oid: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(RDB_NS_PREFIX.len() + 1 + 12);
    out.extend_from_slice(RDB_NS_PREFIX);
    out.push(b'i');
    out.extend_from_slice(&root_db_id.to_be_bytes());
    out.extend_from_slice(&table_oid.to_be_bytes());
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
    let mut out = index_prefix(root_db_id, table_oid, index_oid);
    out.extend_from_slice(encoded_idx_vals);
    if let Some(pk) = encoded_pk {
        out.push(0x00);
        out.extend_from_slice(pk);
    }
    out
}

/// Prefix covering all sequence keys across every table of `root_db_id`.
pub fn db_sequence_prefix(root_db_id: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(RDB_NS_PREFIX.len() + 1 + 4);
    out.extend_from_slice(RDB_NS_PREFIX);
    out.push(b'q');
    out.extend_from_slice(&root_db_id.to_be_bytes());
    out
}

/// Prefix covering all sequence keys for `(root_db_id, table_oid)`.
pub fn table_sequence_prefix(root_db_id: u32, table_oid: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(RDB_NS_PREFIX.len() + 1 + 8);
    out.extend_from_slice(RDB_NS_PREFIX);
    out.push(b'q');
    out.extend_from_slice(&root_db_id.to_be_bytes());
    out.extend_from_slice(&table_oid.to_be_bytes());
    out
}

/// Encode the sequence counter key for `(root_db_id, table_oid, col_idx)` (`SERIAL`/`IDENTITY` or synthetic rowid).
pub fn sequence_key(root_db_id: u32, table_oid: u32, col_idx: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(RDB_NS_PREFIX.len() + 1 + 10);
    out.extend_from_slice(RDB_NS_PREFIX);
    out.push(b'q');
    out.extend_from_slice(&root_db_id.to_be_bytes());
    out.extend_from_slice(&table_oid.to_be_bytes());
    out.extend_from_slice(&col_idx.to_be_bytes());
    out
}

/// Encode a composite tuple of SQL values into lexicographically order-preserving bytes.
pub fn encode_order_key(values: &[RdbValue]) -> Vec<u8> {
    let mut out = Vec::with_capacity(values.len() * 12);
    for val in values {
        encode_order_value(&mut out, val);
    }
    out
}

fn encode_order_value(out: &mut Vec<u8>, val: &RdbValue) {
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
            encode_escaped_bytes(s.as_bytes(), out);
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
                out.extend_from_slice(&ordered_f64(x as f64).to_be_bytes());
            }
        }
        RdbValue::Array(elems) => {
            out.push(0x0A);
            out.extend_from_slice(&(elems.len() as u32).to_be_bytes());
            for elem in elems {
                encode_order_value(out, elem);
            }
        }
    }
}
