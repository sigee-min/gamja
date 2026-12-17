//! SQL type casting, literal parsing (`vector`, `uuid`, `timestamp`, `bytea`),
//! value ordering, and `LIKE`/`ILIKE` pattern matching.

use super::jsonb::validate_jsonb;
pub use contracts::rdb::parse_vector_text;
use contracts::rdb::{RdbColumnType, RdbError, RdbResult, RdbValue};
use std::cmp::Ordering;

/// Cast or coerce `val` to `target` column type with PostgreSQL-compatible error codes (`22P02`).
pub fn cast_value(val: &RdbValue, target: &RdbColumnType) -> RdbResult<RdbValue> {
    if val.is_null() {
        return Ok(RdbValue::Null);
    }
    match target {
        RdbColumnType::Bool => match val {
            RdbValue::Bool(b) => Ok(RdbValue::Bool(*b)),
            RdbValue::Int2(v) => Ok(RdbValue::Bool(*v != 0)),
            RdbValue::Int4(v) => Ok(RdbValue::Bool(*v != 0)),
            RdbValue::Int8(v) => Ok(RdbValue::Bool(*v != 0)),
            RdbValue::Text(s) => match s.trim().to_ascii_lowercase().as_str() {
                "true" | "t" | "1" | "yes" | "y" | "on" => Ok(RdbValue::Bool(true)),
                "false" | "f" | "0" | "no" | "n" | "off" => Ok(RdbValue::Bool(false)),
                _ => Err(RdbError::invalid_text_rep(format!(
                    "invalid input syntax for type boolean: \"{s}\""
                ))),
            },
            _ => Err(RdbError::datatype_mismatch("cannot cast value to boolean")),
        },
        RdbColumnType::Int2 => {
            let v = to_i64(val)?;
            let n = i16::try_from(v)
                .map_err(|_| RdbError::invalid_text_rep("smallint out of range"))?;
            Ok(RdbValue::Int2(n))
        }
        RdbColumnType::Int4 => {
            let v = to_i64(val)?;
            let n =
                i32::try_from(v).map_err(|_| RdbError::invalid_text_rep("integer out of range"))?;
            Ok(RdbValue::Int4(n))
        }
        RdbColumnType::Int8 => Ok(RdbValue::Int8(to_i64(val)?)),
        RdbColumnType::Float4 => Ok(RdbValue::Float4(to_f64(val)? as f32)),
        RdbColumnType::Float8 => Ok(RdbValue::Float8(to_f64(val)?)),
        RdbColumnType::Numeric => match val {
            RdbValue::Numeric(s) => Ok(RdbValue::Numeric(s.clone())),
            RdbValue::Int2(v) => Ok(RdbValue::Numeric(v.to_string())),
            RdbValue::Int4(v) => Ok(RdbValue::Numeric(v.to_string())),
            RdbValue::Int8(v) => Ok(RdbValue::Numeric(v.to_string())),
            RdbValue::Float4(v) => Ok(RdbValue::Numeric(v.to_string())),
            RdbValue::Float8(v) => Ok(RdbValue::Numeric(v.to_string())),
            RdbValue::Text(s) => {
                let t = s.trim();
                t.parse::<f64>().map_err(|_| {
                    RdbError::invalid_text_rep(format!(
                        "invalid input syntax for type numeric: \"{s}\""
                    ))
                })?;
                Ok(RdbValue::Numeric(t.to_owned()))
            }
            _ => Err(RdbError::datatype_mismatch("cannot cast value to numeric")),
        },
        RdbColumnType::Text => Ok(RdbValue::Text(val.to_pg_text().unwrap_or_default())),
        RdbColumnType::Bytea => match val {
            RdbValue::Bytea(b) => Ok(RdbValue::Bytea(b.clone())),
            RdbValue::Text(s) => {
                if let Some(hex) = s.strip_prefix("\\x").or_else(|| s.strip_prefix("\\X")) {
                    let bytes = model::hex::decode_vec(hex)
                        .map_err(|_| RdbError::invalid_text_rep("invalid bytea hex literal"))?;
                    Ok(RdbValue::Bytea(bytes))
                } else {
                    Ok(RdbValue::Bytea(s.as_bytes().to_vec()))
                }
            }
            _ => Err(RdbError::datatype_mismatch("cannot cast value to bytea")),
        },
        RdbColumnType::Jsonb => match val {
            RdbValue::Jsonb(s) => Ok(RdbValue::Jsonb(validate_jsonb(s)?)),
            RdbValue::Text(s) => Ok(RdbValue::Jsonb(validate_jsonb(s)?)),
            _ => Err(RdbError::datatype_mismatch("cannot cast value to jsonb")),
        },
        RdbColumnType::Uuid => match val {
            RdbValue::Uuid(u) => Ok(RdbValue::Uuid(*u)),
            RdbValue::Text(s) => Ok(RdbValue::Uuid(parse_uuid(s)?)),
            _ => Err(RdbError::datatype_mismatch("cannot cast value to uuid")),
        },
        RdbColumnType::Timestamp => Ok(RdbValue::Timestamp(to_timestamp_us(val)?)),
        RdbColumnType::Timestamptz => Ok(RdbValue::Timestamptz(to_timestamp_us(val)?)),
        RdbColumnType::Vector(expected_dim) => {
            let vec = to_vector(val)?;
            if let Some(dim) = expected_dim
                && vec.len() != *dim as usize
            {
                return Err(RdbError::invalid_text_rep(format!(
                    "expected {dim} dimensions, not {}",
                    vec.len()
                )));
            }
            Ok(RdbValue::Vector(vec))
        }
        RdbColumnType::Array(inner) => match val {
            RdbValue::Array(elems) => {
                let mut out = Vec::with_capacity(elems.len());
                for e in elems {
                    out.push(cast_value(e, inner)?);
                }
                Ok(RdbValue::Array(out))
            }
            _ => Err(RdbError::datatype_mismatch("cannot cast value to array")),
        },
    }
}

pub fn to_i64(val: &RdbValue) -> RdbResult<i64> {
    match val {
        RdbValue::Int2(v) => Ok(*v as i64),
        RdbValue::Int4(v) => Ok(*v as i64),
        RdbValue::Int8(v) => Ok(*v),
        RdbValue::Float4(v) => Ok(*v as i64),
        RdbValue::Float8(v) => Ok(*v as i64),
        RdbValue::Numeric(s) | RdbValue::Text(s) => s.trim().parse::<i64>().map_err(|_| {
            RdbError::invalid_text_rep(format!("invalid input syntax for type integer: \"{s}\""))
        }),
        RdbValue::Bool(b) => Ok(i64::from(*b)),
        _ => Err(RdbError::datatype_mismatch("expected integer value")),
    }
}

pub fn to_f64(val: &RdbValue) -> RdbResult<f64> {
    match val {
        RdbValue::Int2(v) => Ok(*v as f64),
        RdbValue::Int4(v) => Ok(*v as f64),
        RdbValue::Int8(v) => Ok(*v as f64),
        RdbValue::Float4(v) => Ok(*v as f64),
        RdbValue::Float8(v) => Ok(*v),
        RdbValue::Numeric(s) | RdbValue::Text(s) => s.trim().parse::<f64>().map_err(|_| {
            RdbError::invalid_text_rep(format!(
                "invalid input syntax for type double precision: \"{s}\""
            ))
        }),
        _ => Err(RdbError::datatype_mismatch("expected numeric value")),
    }
}

pub fn to_vector(val: &RdbValue) -> RdbResult<Vec<f32>> {
    match val {
        RdbValue::Vector(v) => Ok(v.clone()),
        RdbValue::Text(s) => parse_vector_text(s),
        RdbValue::Array(elems) => elems.iter().map(|e| to_f64(e).map(|f| f as f32)).collect(),
        _ => Err(RdbError::datatype_mismatch("expected vector value")),
    }
}

pub fn parse_uuid(raw: &str) -> RdbResult<[u8; 16]> {
    let cleaned: String = raw.trim().chars().filter(|&c| c != '-').collect();
    if cleaned.len() != 32 {
        return Err(RdbError::invalid_text_rep(format!(
            "invalid input syntax for type uuid: \"{raw}\""
        )));
    }
    let bytes = model::hex::decode_vec(&cleaned)
        .map_err(|_| RdbError::invalid_text_rep(format!("invalid uuid: \"{raw}\"")))?;
    let mut arr = [0u8; 16];
    arr.copy_from_slice(&bytes);
    Ok(arr)
}

pub fn to_timestamp_us(val: &RdbValue) -> RdbResult<i64> {
    match val {
        RdbValue::Timestamp(us) | RdbValue::Timestamptz(us) => Ok(*us),
        RdbValue::Int8(n) => Ok(*n),
        RdbValue::Int4(n) => Ok(*n as i64),
        RdbValue::Text(s) => contracts::rdb::parse_timestamp_text(s),
        _ => Err(RdbError::datatype_mismatch("expected timestamp value")),
    }
}

/// Compare two SQL values (treating numeric types uniformly; NULL sorts last by default).
pub fn compare_values(a: &RdbValue, b: &RdbValue) -> Ordering {
    match (a, b) {
        (RdbValue::Null, RdbValue::Null) => Ordering::Equal,
        (RdbValue::Null, _) => Ordering::Greater,
        (_, RdbValue::Null) => Ordering::Less,
        (RdbValue::Bool(x), RdbValue::Bool(y)) => x.cmp(y),
        (
            RdbValue::Int2(_) | RdbValue::Int4(_) | RdbValue::Int8(_),
            RdbValue::Int2(_) | RdbValue::Int4(_) | RdbValue::Int8(_),
        ) => to_i64(a).unwrap_or(0).cmp(&to_i64(b).unwrap_or(0)),
        (
            RdbValue::Int2(_)
            | RdbValue::Int4(_)
            | RdbValue::Int8(_)
            | RdbValue::Float4(_)
            | RdbValue::Float8(_)
            | RdbValue::Numeric(_),
            RdbValue::Int2(_)
            | RdbValue::Int4(_)
            | RdbValue::Int8(_)
            | RdbValue::Float4(_)
            | RdbValue::Float8(_)
            | RdbValue::Numeric(_),
        ) => {
            let fa = to_f64(a).unwrap_or(0.0);
            let fb = to_f64(b).unwrap_or(0.0);
            fa.total_cmp(&fb)
        }
        (RdbValue::Text(x), RdbValue::Text(y)) | (RdbValue::Jsonb(x), RdbValue::Jsonb(y)) => {
            x.cmp(y)
        }
        (RdbValue::Bytea(x), RdbValue::Bytea(y)) => x.cmp(y),
        (RdbValue::Uuid(x), RdbValue::Uuid(y)) => x.cmp(y),
        (
            RdbValue::Timestamp(x) | RdbValue::Timestamptz(x),
            RdbValue::Timestamp(y) | RdbValue::Timestamptz(y),
        ) => x.cmp(y),
        _ => a
            .to_pg_text()
            .unwrap_or_default()
            .cmp(&b.to_pg_text().unwrap_or_default()),
    }
}

/// SQL `LIKE` / `ILIKE` matcher supporting `%` and `_` wildcards.
pub fn like_match(text: &str, pattern: &str, case_insensitive: bool) -> bool {
    let t: Vec<char> = if case_insensitive {
        text.to_lowercase().chars().collect()
    } else {
        text.chars().collect()
    };
    let p: Vec<char> = if case_insensitive {
        pattern.to_lowercase().chars().collect()
    } else {
        pattern.chars().collect()
    };
    let (mut ti, mut pi) = (0usize, 0usize);
    let (mut star_pi, mut star_ti) = (None, 0usize);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '_' || p[pi] == t[ti]) {
            ti += 1;
            pi += 1;
        } else if pi < p.len() && p[pi] == '%' {
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '%' {
        pi += 1;
    }
    pi == p.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sql_timestamp_casts_preserve_signed_microseconds_and_reject_out_of_range() {
        for (target, ctor) in [
            (
                RdbColumnType::Timestamp,
                RdbValue::Timestamp as fn(i64) -> RdbValue,
            ),
            (RdbColumnType::Timestamptz, RdbValue::Timestamptz),
        ] {
            for (text, expected_us) in [
                ("1969-12-31T23:59:59.999999Z", -1_i64),
                ("1970-01-01T00:00:00Z", 0),
                ("1970-01-01T00:00:00.123456Z", 123_456),
                ("-1", -1),
                ("123456", 123_456),
            ] {
                let casted = cast_value(&RdbValue::Text(text.into()), &target).unwrap();
                assert_eq!(casted, ctor(expected_us), "target={target:?} text={text}");
            }
            assert_eq!(
                cast_value(&ctor(-1), &RdbColumnType::Text).unwrap(),
                RdbValue::Text("1969-12-31T23:59:59.999999Z".into())
            );
            assert_eq!(
                cast_value(&ctor(123_456), &RdbColumnType::Text).unwrap(),
                RdbValue::Text("1970-01-01T00:00:00.123456Z".into())
            );
            assert!(
                cast_value(
                    &RdbValue::Text("294247-01-10T04:00:54.775808Z".into()),
                    &target,
                )
                .is_err()
            );
        }
    }
}
