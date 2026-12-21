//! PostgreSQL v3 text/binary value encoding & decoding backed by canonical `RdbColumnType` metadata.

mod array;
mod numeric;

use contracts::rdb::{
    RdbColumnMeta, RdbColumnType, RdbError, RdbResult, RdbValue, parse_float4_text,
    parse_float8_text, parse_int2_text, parse_int4_text, parse_int8_text, parse_jsonb_binary,
    parse_numeric_text, parse_timestamp_text, parse_uuid, parse_vector_text, validate_jsonb,
};
use model::hex;

/// Microseconds between Unix epoch (`1970-01-01`) and PostgreSQL epoch (`2000-01-01`).
const PG_EPOCH_OFFSET_US: i64 = 946_684_800_000_000;

/// Canonical PostgreSQL `pg_type.typlen` for `RowDescription`.
pub fn pg_type_size(oid: u32) -> i16 {
    RdbColumnType::pg_type_size(oid)
}

/// Encode an [`RdbValue`] into a PostgreSQL `DataRow` cell in text (`format == 0`) or binary (`format == 1`).
pub fn encode_pg_value(
    val: &RdbValue,
    col: &RdbColumnMeta,
    format: i16,
) -> RdbResult<Option<Vec<u8>>> {
    if matches!(val, RdbValue::Null) {
        return Ok(None);
    }
    if let RdbValue::Array(elems) = val {
        return array::encode_array(elems, col, format).map(Some);
    }
    if matches!(col.col_type, RdbColumnType::Array(_)) {
        return Err(RdbError::internal(
            "non-array value does not match declared array column type",
        ));
    }
    if format == 0 {
        return Ok(Some(encode_scalar_text(val)?.into_bytes()));
    }
    encode_scalar_binary(val).map(Some)
}

fn encode_scalar_text(val: &RdbValue) -> RdbResult<String> {
    if matches!(val, RdbValue::Null | RdbValue::Array(_)) {
        return Err(RdbError::internal("expected scalar pgwire value"));
    }
    val.to_pg_text()
        .ok_or_else(|| RdbError::internal("missing scalar pgwire text representation"))
}

pub(super) fn scalar_binary_len(val: &RdbValue) -> Option<usize> {
    Some(match val {
        RdbValue::Null | RdbValue::Array(_) | RdbValue::Numeric(_) => return None,
        RdbValue::Bool(_) => 1,
        RdbValue::Int2(_) => 2,
        RdbValue::Int4(_) | RdbValue::Float4(_) => 4,
        RdbValue::Int8(_)
        | RdbValue::Float8(_)
        | RdbValue::Timestamp(_)
        | RdbValue::Timestamptz(_) => 8,
        RdbValue::Uuid(_) => 16,
        RdbValue::Bytea(b) => b.len(),
        RdbValue::Text(s) => s.len(),
        RdbValue::Jsonb(s) => s.len().checked_add(1)?,
        RdbValue::Vector(vec) => vec.len().checked_mul(4)?.checked_add(4)?,
    })
}

fn encode_scalar_binary(val: &RdbValue) -> RdbResult<Vec<u8>> {
    let mut out = Vec::with_capacity(scalar_binary_len(val).unwrap_or(0));
    encode_scalar_binary_into(val, &mut out)?;
    Ok(out)
}

pub(super) fn encode_scalar_binary_into(val: &RdbValue, out: &mut Vec<u8>) -> RdbResult<()> {
    match val {
        RdbValue::Null | RdbValue::Array(_) => {
            return Err(RdbError::internal("expected scalar pgwire value"));
        }
        RdbValue::Bool(b) => out.push(u8::from(*b)),
        RdbValue::Int2(v) => out.extend_from_slice(&v.to_be_bytes()),
        RdbValue::Int4(v) => out.extend_from_slice(&v.to_be_bytes()),
        RdbValue::Int8(v) => out.extend_from_slice(&v.to_be_bytes()),
        RdbValue::Float4(v) => out.extend_from_slice(&v.to_bits().to_be_bytes()),
        RdbValue::Float8(v) => out.extend_from_slice(&v.to_bits().to_be_bytes()),
        RdbValue::Bytea(b) => out.extend_from_slice(b),
        RdbValue::Uuid(u) => out.extend_from_slice(u),
        RdbValue::Jsonb(s) => {
            out.reserve(1 + s.len());
            out.push(1); // PostgreSQL JSONB binary wire version 1
            out.extend_from_slice(s.as_bytes());
        }
        RdbValue::Timestamp(us) | RdbValue::Timestamptz(us) => {
            out.extend_from_slice(&us.saturating_sub(PG_EPOCH_OFFSET_US).to_be_bytes());
        }
        RdbValue::Vector(vec) => {
            out.reserve(4 + vec.len() * 4);
            out.extend_from_slice(&(vec.len() as u16).to_be_bytes());
            out.extend_from_slice(&0u16.to_be_bytes());
            for &f in vec {
                out.extend_from_slice(&f.to_bits().to_be_bytes());
            }
        }
        RdbValue::Numeric(s) => {
            let bytes = numeric::encode_binary_numeric(s)?;
            if out.is_empty() {
                *out = bytes;
            } else {
                out.extend_from_slice(&bytes);
            }
        }
        RdbValue::Text(s) => out.extend_from_slice(s.as_bytes()),
    }
    Ok(())
}

/// Decode an incoming PostgreSQL Bind parameter into [`RdbValue`].
pub fn decode_pg_param(raw: Option<&[u8]>, oid: u32, format: i16) -> RdbResult<RdbValue> {
    let Some(bytes) = raw else {
        return Ok(RdbValue::Null);
    };
    if format == 1 {
        return decode_binary_param(bytes, oid);
    }
    let text = std::str::from_utf8(bytes)
        .map_err(|_| RdbError::invalid_text_rep("non-UTF-8 text parameter"))?;
    decode_text_param(text, oid)
}

fn decode_text_param(text: &str, oid: u32) -> RdbResult<RdbValue> {
    match oid {
        16 => match text.to_ascii_lowercase().as_str() {
            "t" | "true" | "1" | "yes" | "on" => Ok(RdbValue::Bool(true)),
            "f" | "false" | "0" | "no" | "off" => Ok(RdbValue::Bool(false)),
            _ => Err(RdbError::invalid_text_rep(format!(
                "invalid bool parameter: {text}"
            ))),
        },
        21 => parse_int2_text(text).map(RdbValue::Int2),
        23 => parse_int4_text(text).map(RdbValue::Int4),
        20 => parse_int8_text(text).map(RdbValue::Int8),
        700 => parse_float4_text(text, true).map(RdbValue::Float4),
        701 => parse_float8_text(text, true).map(RdbValue::Float8),
        1700 => parse_numeric_text(text).map(RdbValue::Numeric),
        17 => {
            if let Some(hex_part) = text.strip_prefix("\\x") {
                hex::decode_vec(hex_part)
                    .map(RdbValue::Bytea)
                    .map_err(|_| RdbError::invalid_text_rep("invalid hex bytea parameter"))
            } else {
                Ok(RdbValue::Bytea(text.as_bytes().to_vec()))
            }
        }
        3802 => validate_jsonb(text).map(RdbValue::Jsonb),
        2950 => parse_uuid(text)
            .map(RdbValue::Uuid)
            .map_err(|_| RdbError::invalid_text_rep(format!("invalid uuid: {text}"))),
        1114 => parse_timestamp_text(text).map(RdbValue::Timestamp),
        1184 => parse_timestamp_text(text).map(RdbValue::Timestamptz),
        16385 => parse_vector_text(text).map(RdbValue::Vector),
        25 | 1043 | 0 => Ok(RdbValue::Text(text.to_owned())),
        _ => Ok(RdbValue::Text(text.to_owned())),
    }
}

fn decode_binary_param(bytes: &[u8], oid: u32) -> RdbResult<RdbValue> {
    if let Some(res) = array::decode_binary_array_param(bytes, oid) {
        return res;
    }
    decode_scalar_binary(bytes, oid)
}

fn decode_scalar_binary(bytes: &[u8], oid: u32) -> RdbResult<RdbValue> {
    match oid {
        16 => {
            if bytes.len() != 1 {
                return Err(RdbError::invalid_text_rep("invalid binary bool length"));
            }
            Ok(RdbValue::Bool(bytes[0] != 0))
        }
        21 => bytes
            .try_into()
            .map(|b| RdbValue::Int2(i16::from_be_bytes(b)))
            .map_err(|_| RdbError::invalid_text_rep("invalid binary int2 length")),
        23 => bytes
            .try_into()
            .map(|b| RdbValue::Int4(i32::from_be_bytes(b)))
            .map_err(|_| RdbError::invalid_text_rep("invalid binary int4 length")),
        20 => bytes
            .try_into()
            .map(|b| RdbValue::Int8(i64::from_be_bytes(b)))
            .map_err(|_| RdbError::invalid_text_rep("invalid binary int8 length")),
        700 => bytes
            .try_into()
            .map(|b| RdbValue::Float4(f32::from_bits(u32::from_be_bytes(b))))
            .map_err(|_| RdbError::invalid_text_rep("invalid binary float4 length")),
        701 => bytes
            .try_into()
            .map(|b| RdbValue::Float8(f64::from_bits(u64::from_be_bytes(b))))
            .map_err(|_| RdbError::invalid_text_rep("invalid binary float8 length")),
        1700 => numeric::decode_binary_numeric(bytes).map(RdbValue::Numeric),
        17 => Ok(RdbValue::Bytea(bytes.to_vec())),
        2950 => bytes
            .try_into()
            .map(RdbValue::Uuid)
            .map_err(|_| RdbError::invalid_text_rep("invalid binary uuid length")),
        3802 => parse_jsonb_binary(bytes).map(RdbValue::Jsonb),
        1114 => decode_binary_timestamp(bytes, "timestamp").map(RdbValue::Timestamp),
        1184 => decode_binary_timestamp(bytes, "timestamptz").map(RdbValue::Timestamptz),
        16385 => {
            if bytes.len() < 4 {
                return Err(RdbError::invalid_text_rep("truncated binary vector"));
            }
            if bytes[2] != 0 || bytes[3] != 0 {
                return Err(RdbError::invalid_text_rep(
                    "invalid binary vector reserved bytes",
                ));
            }
            let dim = u16::from_be_bytes([bytes[0], bytes[1]]) as usize;
            if bytes.len() != 4 + dim * 4 {
                return Err(RdbError::invalid_text_rep("invalid binary vector length"));
            }
            if dim == 0 {
                return Err(RdbError::invalid_text_rep(
                    "vector must have at least 1 dimension",
                ));
            }
            let mut out = Vec::with_capacity(dim);
            for chunk in bytes[4..].as_chunks::<4>().0 {
                let bits = u32::from_be_bytes(*chunk);
                let f = f32::from_bits(bits);
                if !f.is_finite() {
                    return Err(RdbError::invalid_text_rep(
                        "vector components must be finite",
                    ));
                }
                out.push(f);
            }
            Ok(RdbValue::Vector(out))
        }
        _ => {
            let s = std::str::from_utf8(bytes)
                .map_err(|_| RdbError::invalid_text_rep("invalid binary text parameter"))?;
            Ok(RdbValue::Text(s.to_owned()))
        }
    }
}

fn decode_binary_timestamp(bytes: &[u8], kind: &str) -> RdbResult<i64> {
    let arr: [u8; 8] = bytes
        .try_into()
        .map_err(|_| RdbError::invalid_text_rep(format!("invalid binary {kind} length")))?;
    i64::from_be_bytes(arr)
        .checked_add(PG_EPOCH_OFFSET_US)
        .ok_or_else(|| RdbError::invalid_text_rep(format!("{kind} out of range")))
}
