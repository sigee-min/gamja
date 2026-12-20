//! Checked integer and floating-point text parsing shared across `rdb` and gateways.

use super::{RdbError, RdbErrorCode, RdbResult};

/// Reject finite nonzero inputs that overflow to infinity or (when `check_underflow` is set)
/// underflow to zero with SQLSTATE `22003`.
pub fn check_float_range(
    ty: &str,
    src_finite_nonzero: bool,
    out_finite: bool,
    out_zero: bool,
    check_underflow: bool,
) -> RdbResult<()> {
    if src_finite_nonzero && (!out_finite || (check_underflow && out_zero)) {
        let kind = if out_finite { "underflow" } else { "overflow" };
        Err(RdbError::new(
            RdbErrorCode::NumericValueOutOfRange,
            format!("{ty} out of range: {kind}"),
        ))
    } else {
        Ok(())
    }
}

fn parse_int_in_range(raw: &str, ty: &str, min: i64, max: i64) -> RdbResult<i64> {
    let t = raw.trim();
    let digits = t.strip_prefix(['+', '-']).unwrap_or(t);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(RdbError::invalid_text_rep(format!(
            "invalid input syntax for type {ty}: \"{raw}\""
        )));
    }
    t.parse::<i64>()
        .ok()
        .filter(|v| (min..=max).contains(v))
        .ok_or_else(|| {
            RdbError::new(
                RdbErrorCode::NumericValueOutOfRange,
                format!("{ty} out of range"),
            )
        })
}

/// Parse a `smallint` (`int2`) text literal with `22P02`/`22003` classification.
pub fn parse_int2_text(raw: &str) -> RdbResult<i16> {
    parse_int_in_range(raw, "smallint", i16::MIN.into(), i16::MAX.into()).map(|v| v as i16)
}

/// Parse an `integer` (`int4`) text literal with `22P02`/`22003` classification.
pub fn parse_int4_text(raw: &str) -> RdbResult<i32> {
    parse_int_in_range(raw, "integer", i32::MIN.into(), i32::MAX.into()).map(|v| v as i32)
}

/// Parse a `bigint` (`int8`) text literal with `22P02`/`22003` classification.
pub fn parse_int8_text(raw: &str) -> RdbResult<i64> {
    parse_int_in_range(raw, "bigint", i64::MIN, i64::MAX)
}

fn has_nonzero_mantissa_digit(trimmed: &str) -> bool {
    // After `parse` succeeds, `inf`/`infinity`/`nan` and zero literals have no digit `1..=9` before `e`/`E`.
    trimmed
        .split(['e', 'E'])
        .next()
        .is_some_and(|m| m.bytes().any(|b| matches!(b, b'1'..=b'9')))
}

/// Parse a `real` (`float4`) text literal, preserving special literals, signed zero, and subnormals.
pub fn parse_float4_text(raw: &str, check_underflow: bool) -> RdbResult<f32> {
    let t = raw.trim();
    let out = t.parse::<f32>().map_err(|_| {
        RdbError::invalid_text_rep(format!("invalid input syntax for type real: \"{raw}\""))
    })?;
    check_float_range(
        "real",
        has_nonzero_mantissa_digit(t),
        out.is_finite(),
        out == 0.0,
        check_underflow,
    )?;
    Ok(out)
}

/// Parse a `double precision` (`float8`) text literal, preserving special literals, signed zero, and subnormals.
pub fn parse_float8_text(raw: &str, check_underflow: bool) -> RdbResult<f64> {
    let t = raw.trim();
    let out = t.parse::<f64>().map_err(|_| {
        RdbError::invalid_text_rep(format!(
            "invalid input syntax for type double precision: \"{raw}\""
        ))
    })?;
    check_float_range(
        "double precision",
        has_nonzero_mantissa_digit(t),
        out.is_finite(),
        out == 0.0,
        check_underflow,
    )?;
    Ok(out)
}
