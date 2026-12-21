//! SQL type casting dispatch, literal parsing, and stable re-exports.

mod compare;
mod like;
mod numeric;

use super::jsonb::validate_jsonb;
pub use compare::compare_values;
pub(crate) use compare::{hash_sql_key, sql_key_eq};
use contracts::rdb::{
    RdbColumnType, RdbError, RdbErrorCode, RdbResult, RdbValue, parse_numeric_text,
};
pub(super) use contracts::rdb::{invalid_numeric, parse_decimal};
pub use contracts::rdb::{parse_uuid, parse_vector_text};
pub use like::like_match;
use like::like_match_bytes;
pub(super) use numeric::to_f64_checked;
use numeric::{as_int_i64, cast_float, cast_int, is_num};
pub use numeric::{to_f64, to_i64};
use std::borrow::Cow;

/// Cast or coerce `val` to `target` column type with PostgreSQL-compatible error codes (`22P02`, `22003`).
pub fn cast_value(val: &RdbValue, target: &RdbColumnType) -> RdbResult<RdbValue> {
    if val.is_null() {
        return Ok(RdbValue::Null);
    }
    match target {
        RdbColumnType::Bool => match val {
            RdbValue::Bool(b) => Ok(RdbValue::Bool(*b)),
            RdbValue::Text(s) => {
                let t = s.trim();
                let b = match t.len() {
                    1 => match t.as_bytes()[0].to_ascii_lowercase() {
                        b't' | b'1' | b'y' => Some(true),
                        b'f' | b'0' | b'n' => Some(false),
                        _ => None,
                    },
                    2 if t.eq_ignore_ascii_case("on") => Some(true),
                    2 if t.eq_ignore_ascii_case("no") => Some(false),
                    3 if t.eq_ignore_ascii_case("yes") => Some(true),
                    3 if t.eq_ignore_ascii_case("off") => Some(false),
                    4 if t.eq_ignore_ascii_case("true") => Some(true),
                    5 if t.eq_ignore_ascii_case("false") => Some(false),
                    _ => None,
                };
                b.map(RdbValue::Bool).ok_or_else(|| {
                    RdbError::invalid_text_rep(format!(
                        "invalid input syntax for type boolean: \"{s}\""
                    ))
                })
            }
            v => as_int_i64(v)
                .map(|n| RdbValue::Bool(n != 0))
                .ok_or_else(|| RdbError::datatype_mismatch("cannot cast value to boolean")),
        },
        RdbColumnType::Int2 => {
            Ok(RdbValue::Int2(
                cast_int(val, "smallint", i16::MIN.into(), i16::MAX.into())? as i16,
            ))
        }
        RdbColumnType::Int4 => {
            Ok(RdbValue::Int4(
                cast_int(val, "integer", i32::MIN.into(), i32::MAX.into())? as i32,
            ))
        }
        RdbColumnType::Int8 => Ok(RdbValue::Int8(to_i64(val)?)),
        RdbColumnType::Float4 => cast_float(val, true, true),
        RdbColumnType::Float8 => cast_float(val, false, true),
        RdbColumnType::Numeric => {
            if !is_num(val) && !matches!(val, RdbValue::Text(_)) {
                return Err(RdbError::datatype_mismatch("cannot cast value to numeric"));
            }
            let s = val.to_pg_text_cow().unwrap_or_default();
            Ok(RdbValue::Numeric(parse_numeric_text(&s)?))
        }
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
            RdbValue::Jsonb(s) | RdbValue::Text(s) => Ok(RdbValue::Jsonb(validate_jsonb(s)?)),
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

pub fn to_vector(val: &RdbValue) -> RdbResult<Vec<f32>> {
    to_vector_cow(val).map(Cow::into_owned)
}

pub(super) fn to_vector_cow(val: &RdbValue) -> RdbResult<Cow<'_, [f32]>> {
    let nonfinite = || RdbError::invalid_text_rep("vector components must be finite");
    let out = match val {
        RdbValue::Vector(v) => {
            if !v.iter().all(|f| f.is_finite()) {
                return Err(nonfinite());
            }
            Cow::Borrowed(v.as_slice())
        }
        RdbValue::Text(s) => Cow::Owned(parse_vector_text(s)?),
        RdbValue::Array(elems) => Cow::Owned(
            elems
                .iter()
                .map(|e| match cast_float(e, true, false)? {
                    RdbValue::Float4(f) if f.is_finite() => Ok(f),
                    RdbValue::Float4(_) => Err(nonfinite()),
                    _ => unreachable!(),
                })
                .collect::<RdbResult<_>>()?,
        ),
        _ => return Err(RdbError::datatype_mismatch("expected vector value")),
    };
    (!out.is_empty())
        .then_some(out)
        .ok_or_else(|| RdbError::invalid_text_rep("vector must have at least 1 dimension"))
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

pub(super) fn like_match_values(
    left: &RdbValue,
    right: &RdbValue,
    case_insensitive: bool,
) -> RdbResult<bool> {
    if matches!(left, RdbValue::Bytea(_)) || matches!(right, RdbValue::Bytea(_)) {
        if case_insensitive {
            return Err(RdbError::new(
                RdbErrorCode::UndefinedFunction,
                "operator does not exist: bytea ~~* bytea",
            ));
        }
        fn as_bytes(v: &RdbValue) -> RdbResult<Cow<'_, [u8]>> {
            if let RdbValue::Bytea(b) = v {
                return Ok(Cow::Borrowed(b.as_slice()));
            }
            match cast_value(v, &RdbColumnType::Bytea)? {
                RdbValue::Bytea(b) => Ok(Cow::Owned(b)),
                _ => unreachable!(),
            }
        }
        return like_match_bytes(&as_bytes(left)?, &as_bytes(right)?);
    }
    like_match(
        &left.to_pg_text_cow().unwrap_or_default(),
        &right.to_pg_text_cow().unwrap_or_default(),
        case_insensitive,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cast_bool_text_and_diagnostics() {
        let cast = |s: &str| cast_value(&RdbValue::Text(s.into()), &RdbColumnType::Bool);
        for s in "true TrUe t T 1 yes YeS y Y on oN".split(' ') {
            assert_eq!(cast(s), Ok(RdbValue::Bool(true)), "{s:?}");
        }
        for s in "false fAlSe f F 0 no No n N off OFF".split(' ') {
            assert_eq!(cast(s), Ok(RdbValue::Bool(false)), "{s:?}");
        }
        assert_eq!(cast("\u{00A0}true\u{3000}"), Ok(RdbValue::Bool(true)));
        assert_eq!(cast("\tFalse\n"), Ok(RdbValue::Bool(false)));
        assert_eq!(cast(" 1\r\n"), Ok(RdbValue::Bool(true)));
        assert_eq!(cast("\u{2003}n\u{00A0}"), Ok(RdbValue::Bool(false)));
        for s in ["", "   ", "2", "  Yes!  ", "\u{00A0}TRÜE", "fal", "truee"] {
            let e = cast(s).unwrap_err();
            let want = format!("invalid input syntax for type boolean: \"{s}\"");
            assert_eq!((e.sqlstate(), e.message), ("22P02", want), "{s:?}");
        }
        for (v, w) in [
            (RdbValue::Null, RdbValue::Null),
            (RdbValue::Bool(false), RdbValue::Bool(false)),
            (RdbValue::Int4(0), RdbValue::Bool(false)),
            (RdbValue::Int8(-7), RdbValue::Bool(true)),
        ] {
            assert_eq!(cast_value(&v, &RdbColumnType::Bool), Ok(w));
        }
    }
}
