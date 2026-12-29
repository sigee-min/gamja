//! Numeric value classification and checked integer/floating-point conversions.

use contracts::rdb::{
    RdbError, RdbErrorCode, RdbResult, RdbValue, check_float_range, invalid_numeric, parse_decimal,
    parse_float4_text, parse_float8_text, parse_int2_text, parse_int4_text, parse_int8_text,
};

pub(super) fn as_int_i64(val: &RdbValue) -> Option<i64> {
    match val {
        RdbValue::Int2(v) => Some(i64::from(*v)),
        RdbValue::Int4(v) => Some(i64::from(*v)),
        RdbValue::Int8(v) => Some(*v),
        _ => None,
    }
}

pub(super) fn is_num(v: &RdbValue) -> bool {
    as_int_i64(v).is_some()
        || matches!(
            v,
            RdbValue::Float4(_) | RdbValue::Float8(_) | RdbValue::Numeric(_)
        )
}

pub(super) fn cast_int(val: &RdbValue, ty: &str, min: i64, max: i64) -> RdbResult<i64> {
    let n = match val {
        RdbValue::Bool(b) => Some(i64::from(*b)),
        RdbValue::Float4(_) | RdbValue::Float8(_) => {
            // `-2^63` and `+2^63` are both exact in IEEE 754 `f64`; `i64::MAX` is not.
            let (rounded, lo) = (to_f64(val)?.round_ties_even(), i64::MIN as f64);
            (lo..-lo).contains(&rounded).then_some(rounded as i64)
        }
        RdbValue::Numeric(s) => {
            let (neg, _, exp, mut digs) = parse_decimal(s).ok_or_else(|| invalid_numeric(s))?;
            let e = exp.unwrap_or(-1);
            (e < 20).then_some(()).and_then(|()| {
                let mut d = || digs.next().map_or(0, |b| u64::from(b - b'0'));
                let mag = (0..e).fold(0u64, |m, _| m * 10 + d()) + u64::from(e >= 0 && d() >= 5);
                let v = if neg { mag.wrapping_neg() } else { mag } as i64;
                (mag <= i64::MAX as u64 + u64::from(neg)).then_some(v)
            })
        }
        RdbValue::Text(s) => {
            return match ty {
                "smallint" => parse_int2_text(s).map(i64::from),
                "integer" => parse_int4_text(s).map(i64::from),
                _ => parse_int8_text(s),
            };
        }
        v => Some(
            as_int_i64(v).ok_or_else(|| RdbError::datatype_mismatch("expected integer value"))?,
        ),
    };
    n.filter(|v| (min..=max).contains(v)).ok_or_else(|| {
        RdbError::new(
            RdbErrorCode::NumericValueOutOfRange,
            format!("{ty} out of range"),
        )
    })
}

pub(super) fn cast_float(
    val: &RdbValue,
    f32_target: bool,
    check_underflow: bool,
) -> RdbResult<RdbValue> {
    if let Some(v) = as_int_i64(val) {
        return Ok(if f32_target {
            RdbValue::Float4(v as f32)
        } else {
            RdbValue::Float8(v as f64)
        });
    }
    match val {
        RdbValue::Float4(v) => Ok(if f32_target {
            RdbValue::Float4(*v)
        } else {
            RdbValue::Float8(*v as f64)
        }),
        RdbValue::Float8(v) if !f32_target => Ok(RdbValue::Float8(*v)),
        RdbValue::Float8(v) => {
            let out = *v as f32;
            check_float_range(
                "real",
                v.is_finite() && *v != 0.0,
                out.is_finite(),
                out == 0.0,
                check_underflow,
            )?;
            Ok(RdbValue::Float4(out))
        }
        RdbValue::Numeric(s) | RdbValue::Text(s) => {
            if f32_target {
                parse_float4_text(s, check_underflow).map(RdbValue::Float4)
            } else {
                parse_float8_text(s, check_underflow).map(RdbValue::Float8)
            }
        }
        _ => Err(RdbError::datatype_mismatch("expected numeric value")),
    }
}

pub fn to_i64(val: &RdbValue) -> RdbResult<i64> {
    cast_int(val, "bigint", i64::MIN, i64::MAX)
}

pub(crate) fn to_f64(val: &RdbValue) -> RdbResult<f64> {
    match val {
        RdbValue::Float4(v) => Ok(*v as f64),
        RdbValue::Float8(v) => Ok(*v),
        RdbValue::Numeric(s) | RdbValue::Text(s) => s.trim().parse::<f64>().map_err(|_| {
            RdbError::invalid_text_rep(format!(
                "invalid input syntax for type double precision: \"{s}\""
            ))
        }),
        v => as_int_i64(v)
            .map(|n| n as f64)
            .ok_or_else(|| RdbError::datatype_mismatch("expected numeric value")),
    }
}

/// Convert a numeric value to `f64` using the same checked range rules as explicit `FLOAT8` casts.
pub(in crate::expr) fn to_f64_checked(val: &RdbValue) -> RdbResult<f64> {
    match cast_float(val, false, true)? {
        RdbValue::Float8(v) => Ok(v),
        _ => unreachable!(),
    }
}
