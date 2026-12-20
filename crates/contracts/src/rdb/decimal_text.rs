//! Exact base-10 decimal validation and parsing shared across `rdb` and gateways.

use super::{RdbError, RdbResult};

/// Build the canonical SQLSTATE `22P02` error for malformed `numeric` input.
pub fn invalid_numeric(raw: &str) -> RdbError {
    RdbError::invalid_text_rep(format!("invalid input syntax for type numeric: \"{raw}\""))
}

/// Parse a finite base-10 decimal into `(neg, mag, exp, sig_digits)`; `exp` is `None` for zero.
/// Preserves the trimmed magnitude slice without `CanonicalNumber`'s 128-byte/100k caps.
pub fn parse_decimal(
    raw: &str,
) -> Option<(bool, &str, Option<i128>, impl Iterator<Item = u8> + '_)> {
    let t = raw.trim();
    let (neg, mag) = match t.as_bytes().first()? {
        b'-' => (true, &t[1..]),
        b'+' => (false, &t[1..]),
        _ => (false, t),
    };
    let (mant, exp0) = match mag.split_once(['e', 'E']) {
        Some((m, e)) => (m, e.parse::<i128>().ok()?),
        None => (mag, 0),
    };
    let (int_p, frac_p) = mant.split_once('.').unwrap_or((mant, ""));
    let (ib, fb) = (int_p.as_bytes(), frac_p.as_bytes());
    if (ib.is_empty() && fb.is_empty()) || !ib.iter().chain(fb).all(u8::is_ascii_digit) {
        return None;
    }
    let digs = ib.iter().chain(fb).copied();
    let first = digs.clone().position(|b| b != b'0');
    let exp = match first {
        Some(f) => Some(exp0.checked_add(ib.len() as i128 - f as i128)?),
        None => None,
    };
    let skip = first.unwrap_or(ib.len() + fb.len());
    Some((neg, mag, exp, digs.skip(skip)))
}

/// Validate a finite base-10 decimal text representation and return the trimmed slice.
pub fn parse_numeric_text(raw: &str) -> RdbResult<String> {
    parse_decimal(raw)
        .map(|_| raw.trim().to_owned())
        .ok_or_else(|| invalid_numeric(raw))
}
