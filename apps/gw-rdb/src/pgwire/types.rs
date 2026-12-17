//! PostgreSQL v3 OID type size table and text/binary value encoding & decoding.

use contracts::rdb::{RdbError, RdbResult, RdbValue, parse_timestamp_text, parse_vector_text};
use model::hex;

/// Microseconds between Unix epoch (`1970-01-01`) and PostgreSQL epoch (`2000-01-01`).
const PG_EPOCH_OFFSET_US: i64 = 946_684_800_000_000;

pub const OID_BOOL: u32 = 16;
pub const OID_BYTEA: u32 = 17;
pub const OID_INT8: u32 = 20;
pub const OID_INT2: u32 = 21;
pub const OID_INT4: u32 = 23;
pub const OID_TEXT: u32 = 25;
pub const OID_FLOAT4: u32 = 700;
pub const OID_FLOAT8: u32 = 701;
pub const OID_VARCHAR: u32 = 1043;
pub const OID_TIMESTAMP: u32 = 1114;
pub const OID_TIMESTAMPTZ: u32 = 1184;
pub const OID_NUMERIC: u32 = 1700;
pub const OID_UUID: u32 = 2950;
pub const OID_JSONB: u32 = 3802;
pub const OID_VECTOR: u32 = 16385;

/// Canonical PostgreSQL `pg_type.typlen` for `RowDescription`.
pub fn pg_type_size(oid: u32) -> i16 {
    match oid {
        OID_BOOL => 1,
        OID_INT2 => 2,
        OID_INT4 | OID_FLOAT4 => 4,
        OID_INT8 | OID_FLOAT8 | OID_TIMESTAMP | OID_TIMESTAMPTZ => 8,
        OID_UUID => 16,
        _ => -1,
    }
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
        OID_BOOL => match text.to_ascii_lowercase().as_str() {
            "t" | "true" | "1" | "yes" | "on" => Ok(RdbValue::Bool(true)),
            "f" | "false" | "0" | "no" | "off" => Ok(RdbValue::Bool(false)),
            _ => Err(RdbError::invalid_text_rep(format!(
                "invalid bool parameter: {text}"
            ))),
        },
        OID_INT2 => text
            .parse::<i16>()
            .map(RdbValue::Int2)
            .map_err(|_| RdbError::invalid_text_rep(format!("invalid int2: {text}"))),
        OID_INT4 => text
            .parse::<i32>()
            .map(RdbValue::Int4)
            .map_err(|_| RdbError::invalid_text_rep(format!("invalid int4: {text}"))),
        OID_INT8 => text
            .parse::<i64>()
            .map(RdbValue::Int8)
            .map_err(|_| RdbError::invalid_text_rep(format!("invalid int8: {text}"))),
        OID_FLOAT4 => text
            .parse::<f32>()
            .map(RdbValue::Float4)
            .map_err(|_| RdbError::invalid_text_rep(format!("invalid float4: {text}"))),
        OID_FLOAT8 => text
            .parse::<f64>()
            .map(RdbValue::Float8)
            .map_err(|_| RdbError::invalid_text_rep(format!("invalid float8: {text}"))),
        OID_NUMERIC => Ok(RdbValue::Numeric(text.to_owned())),
        OID_BYTEA => {
            if let Some(hex_part) = text.strip_prefix("\\x") {
                hex::decode_vec(hex_part)
                    .map(RdbValue::Bytea)
                    .map_err(|_| RdbError::invalid_text_rep("invalid hex bytea parameter"))
            } else {
                Ok(RdbValue::Bytea(text.as_bytes().to_vec()))
            }
        }
        OID_JSONB => Ok(RdbValue::Jsonb(text.to_owned())),
        OID_UUID => parse_uuid_str(text).map(RdbValue::Uuid),
        OID_TIMESTAMP => parse_timestamp_text(text).map(RdbValue::Timestamp),
        OID_TIMESTAMPTZ => parse_timestamp_text(text).map(RdbValue::Timestamptz),
        OID_VECTOR => parse_vector_text(text).map(RdbValue::Vector),
        OID_TEXT | OID_VARCHAR | 0 => Ok(RdbValue::Text(text.to_owned())),
        _ => Ok(RdbValue::Text(text.to_owned())),
    }
}

fn decode_binary_param(bytes: &[u8], oid: u32) -> RdbResult<RdbValue> {
    match oid {
        OID_BOOL => {
            if bytes.len() != 1 {
                return Err(RdbError::invalid_text_rep("invalid binary bool length"));
            }
            Ok(RdbValue::Bool(bytes[0] != 0))
        }
        OID_INT2 => bytes
            .try_into()
            .map(|b| RdbValue::Int2(i16::from_be_bytes(b)))
            .map_err(|_| RdbError::invalid_text_rep("invalid binary int2 length")),
        OID_INT4 => bytes
            .try_into()
            .map(|b| RdbValue::Int4(i32::from_be_bytes(b)))
            .map_err(|_| RdbError::invalid_text_rep("invalid binary int4 length")),
        OID_INT8 => bytes
            .try_into()
            .map(|b| RdbValue::Int8(i64::from_be_bytes(b)))
            .map_err(|_| RdbError::invalid_text_rep("invalid binary int8 length")),
        OID_FLOAT4 => bytes
            .try_into()
            .map(|b| RdbValue::Float4(f32::from_bits(u32::from_be_bytes(b))))
            .map_err(|_| RdbError::invalid_text_rep("invalid binary float4 length")),
        OID_FLOAT8 => bytes
            .try_into()
            .map(|b| RdbValue::Float8(f64::from_bits(u64::from_be_bytes(b))))
            .map_err(|_| RdbError::invalid_text_rep("invalid binary float8 length")),
        OID_BYTEA => Ok(RdbValue::Bytea(bytes.to_vec())),
        OID_UUID => bytes
            .try_into()
            .map(RdbValue::Uuid)
            .map_err(|_| RdbError::invalid_text_rep("invalid binary uuid length")),
        OID_JSONB => {
            if bytes.first() != Some(&1) {
                return Err(RdbError::invalid_text_rep(
                    "unsupported binary jsonb version",
                ));
            }
            let s = std::str::from_utf8(&bytes[1..])
                .map_err(|_| RdbError::invalid_text_rep("invalid binary jsonb UTF-8"))?;
            Ok(RdbValue::Jsonb(s.to_owned()))
        }
        OID_TIMESTAMP => decode_binary_timestamp(bytes, "timestamp").map(RdbValue::Timestamp),
        OID_TIMESTAMPTZ => decode_binary_timestamp(bytes, "timestamptz").map(RdbValue::Timestamptz),
        OID_VECTOR => {
            if bytes.len() < 4 {
                return Err(RdbError::invalid_text_rep("truncated binary vector"));
            }
            let dim = u16::from_be_bytes([bytes[0], bytes[1]]) as usize;
            if bytes.len() != 4 + dim * 4 {
                return Err(RdbError::invalid_text_rep("invalid binary vector length"));
            }
            let mut out = Vec::with_capacity(dim);
            for chunk in bytes[4..].as_chunks::<4>().0 {
                let bits = u32::from_be_bytes(*chunk);
                out.push(f32::from_bits(bits));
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::data_api::types::{AwsField, field_from_rdb, format_records_as_json};
    use contracts::rdb::{RdbColumnMeta, RdbColumnType, RdbRow};

    #[test]
    fn signed_microsecond_timestamps_roundtrip_across_pgwire_text_binary_and_data_api() {
        let cases = [
            (-1_i64, "1969-12-31T23:59:59.999999Z"),
            (0, "1970-01-01T00:00:00Z"),
            (1, "1970-01-01T00:00:00.000001Z"),
            (123_456, "1970-01-01T00:00:00.123456Z"),
        ];
        for (oid, col_type, ctor) in [
            (
                OID_TIMESTAMP,
                RdbColumnType::Timestamp,
                RdbValue::Timestamp as fn(i64) -> RdbValue,
            ),
            (
                OID_TIMESTAMPTZ,
                RdbColumnType::Timestamptz,
                RdbValue::Timestamptz,
            ),
        ] {
            for (us, expected_text) in cases {
                let val = ctor(us);
                let text_bytes = encode_pg_value(&val, 0).expect("pgwire text");
                assert_eq!(
                    String::from_utf8(text_bytes.clone()).unwrap(),
                    expected_text
                );
                assert_eq!(decode_pg_param(Some(&text_bytes), oid, 0).unwrap(), val);

                let bin_bytes = encode_pg_value(&val, 1).expect("pgwire binary");
                assert_eq!(decode_pg_param(Some(&bin_bytes), oid, 1).unwrap(), val);

                assert_eq!(field_from_rdb(&val), AwsField::String(expected_text.into()));
                let json_str = format_records_as_json(
                    &[RdbColumnMeta::simple("ts", col_type.clone(), false)],
                    &[RdbRow { values: vec![val] }],
                )
                .unwrap();
                let parsed: serde_json::Value = serde_json::from_str(&json_str).unwrap();
                assert_eq!(parsed[0]["ts"], expected_text);
            }

            // Out-of-range binary and text timestamps are explicitly rejected.
            assert!(decode_pg_param(Some(&i64::MAX.to_be_bytes()), oid, 1).is_err());
            assert!(decode_pg_param(Some(b"294247-01-10T04:00:54.775808Z"), oid, 0).is_err());
        }
    }
}
