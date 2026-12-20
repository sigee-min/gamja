//! PostgreSQL v3 text/binary value encoding & decoding backed by canonical `RdbColumnType` metadata.

use contracts::rdb::{
    RdbColumnType, RdbError, RdbResult, RdbValue, parse_timestamp_text, parse_vector_text,
};
use model::hex;

/// Microseconds between Unix epoch (`1970-01-01`) and PostgreSQL epoch (`2000-01-01`).
const PG_EPOCH_OFFSET_US: i64 = 946_684_800_000_000;

/// Canonical PostgreSQL `pg_type.typlen` for `RowDescription`.
pub fn pg_type_size(oid: u32) -> i16 {
    RdbColumnType::pg_type_size(oid)
}

/// Encode an [`RdbValue`] into a PostgreSQL `DataRow` cell in text (`format == 0`) or binary (`format == 1`).
pub fn encode_pg_value(val: &RdbValue, format: i16) -> Option<Vec<u8>> {
    if matches!(val, RdbValue::Null) {
        return None;
    }
    if format == 0 {
        return val.to_pg_text().map(String::into_bytes);
    }
    Some(match val {
        RdbValue::Null => unreachable!(),
        RdbValue::Bool(b) => vec![u8::from(*b)],
        RdbValue::Int2(v) => v.to_be_bytes().to_vec(),
        RdbValue::Int4(v) => v.to_be_bytes().to_vec(),
        RdbValue::Int8(v) => v.to_be_bytes().to_vec(),
        RdbValue::Float4(v) => v.to_bits().to_be_bytes().to_vec(),
        RdbValue::Float8(v) => v.to_bits().to_be_bytes().to_vec(),
        RdbValue::Bytea(b) => b.clone(),
        RdbValue::Uuid(u) => u.to_vec(),
        RdbValue::Jsonb(s) => {
            let mut out = Vec::with_capacity(1 + s.len());
            out.push(1); // PostgreSQL JSONB binary wire version 1
            out.extend_from_slice(s.as_bytes());
            out
        }
        RdbValue::Timestamp(us) | RdbValue::Timestamptz(us) => {
            us.saturating_sub(PG_EPOCH_OFFSET_US).to_be_bytes().to_vec()
        }
        RdbValue::Vector(vec) => {
            let mut out = Vec::with_capacity(4 + vec.len() * 4);
            out.extend_from_slice(&(vec.len() as u16).to_be_bytes());
            out.extend_from_slice(&0u16.to_be_bytes());
            for &f in vec {
                out.extend_from_slice(&f.to_bits().to_be_bytes());
            }
            out
        }
        RdbValue::Text(s) | RdbValue::Numeric(s) => s.as_bytes().to_vec(),
        RdbValue::Array(_) => val.to_pg_text().unwrap_or_default().into_bytes(),
    })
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
        21 => text
            .parse::<i16>()
            .map(RdbValue::Int2)
            .map_err(|_| RdbError::invalid_text_rep(format!("invalid int2: {text}"))),
        23 => text
            .parse::<i32>()
            .map(RdbValue::Int4)
            .map_err(|_| RdbError::invalid_text_rep(format!("invalid int4: {text}"))),
        20 => text
            .parse::<i64>()
            .map(RdbValue::Int8)
            .map_err(|_| RdbError::invalid_text_rep(format!("invalid int8: {text}"))),
        700 => text
            .parse::<f32>()
            .map(RdbValue::Float4)
            .map_err(|_| RdbError::invalid_text_rep(format!("invalid float4: {text}"))),
        701 => text
            .parse::<f64>()
            .map(RdbValue::Float8)
            .map_err(|_| RdbError::invalid_text_rep(format!("invalid float8: {text}"))),
        1700 => Ok(RdbValue::Numeric(text.to_owned())),
        17 => {
            if let Some(hex_part) = text.strip_prefix("\\x") {
                hex::decode_vec(hex_part)
                    .map(RdbValue::Bytea)
                    .map_err(|_| RdbError::invalid_text_rep("invalid hex bytea parameter"))
            } else {
                Ok(RdbValue::Bytea(text.as_bytes().to_vec()))
            }
        }
        3802 => Ok(RdbValue::Jsonb(text.to_owned())),
        2950 => parse_uuid_str(text).map(RdbValue::Uuid),
        1114 => parse_timestamp_text(text).map(RdbValue::Timestamp),
        1184 => parse_timestamp_text(text).map(RdbValue::Timestamptz),
        16385 => parse_vector_text(text).map(RdbValue::Vector),
        25 | 1043 | 0 => Ok(RdbValue::Text(text.to_owned())),
        _ => Ok(RdbValue::Text(text.to_owned())),
    }
}

fn decode_binary_param(bytes: &[u8], oid: u32) -> RdbResult<RdbValue> {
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
        17 => Ok(RdbValue::Bytea(bytes.to_vec())),
        2950 => bytes
            .try_into()
            .map(RdbValue::Uuid)
            .map_err(|_| RdbError::invalid_text_rep("invalid binary uuid length")),
        3802 => {
            if bytes.first() != Some(&1) {
                return Err(RdbError::invalid_text_rep(
                    "unsupported binary jsonb version",
                ));
            }
            let s = std::str::from_utf8(&bytes[1..])
                .map_err(|_| RdbError::invalid_text_rep("invalid binary jsonb UTF-8"))?;
            Ok(RdbValue::Jsonb(s.to_owned()))
        }
        1114 => decode_binary_timestamp(bytes, "timestamp").map(RdbValue::Timestamp),
        1184 => decode_binary_timestamp(bytes, "timestamptz").map(RdbValue::Timestamptz),
        16385 => {
            if bytes.len() < 4 {
                return Err(RdbError::invalid_text_rep("truncated binary vector"));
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

fn parse_uuid_str(raw: &str) -> RdbResult<[u8; 16]> {
    let compact: String = raw.chars().filter(|&c| c != '-').collect();
    hex::decode_array_exact::<16>(&compact, "invalid uuid")
        .map_err(|_| RdbError::invalid_text_rep(format!("invalid uuid: {raw}")))
}

fn decode_binary_timestamp(bytes: &[u8], kind: &str) -> RdbResult<i64> {
    let arr: [u8; 8] = bytes
        .try_into()
        .map_err(|_| RdbError::invalid_text_rep(format!("invalid binary {kind} length")))?;
    i64::from_be_bytes(arr)
        .checked_add(PG_EPOCH_OFFSET_US)
        .ok_or_else(|| RdbError::invalid_text_rep(format!("{kind} out of range")))
}
