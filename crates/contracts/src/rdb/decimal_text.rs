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

/// Append a canonical, prefix-free, lexicographically order-preserving encoding of `raw`
/// using `0x00`-escaped framing terminated by `[0x00, 0x00]`.
///
/// Equal finite decimals share identical bytes regardless of spelling, leading/trailing zeros,
/// signed zero, or exponent notation; non-finite text uses a distinct trailing tag.
pub fn encode_decimal_order_key(raw: &str, out: &mut Vec<u8>) {
    let Some((neg, _, exp, digs)) = parse_decimal(raw) else {
        out.push(0x04);
        crate::table::encode_escaped_bytes(raw.as_bytes(), out);
        return;
    };
    let Some(e) = exp else {
        out.extend_from_slice(&[0x02, 0x00, 0x00]);
        return;
    };
    out.push(if neg { 0x01 } else { 0x03 });
    let push_esc = |b: u8, out: &mut Vec<u8>| {
        let b = if neg { !b } else { b };
        if b == 0x00 {
            out.extend_from_slice(&[0x00, 0xFF]);
        } else {
            out.push(b);
        }
    };
    if e == 0 {
        push_esc(0x80, out);
    } else {
        let mag = e.unsigned_abs();
        let bytes = mag.to_be_bytes();
        let start = mag.leading_zeros() as usize / 8;
        let len = (16 - start) as u8;
        push_esc(if e > 0 { 0x80 + len } else { 0x80 - len }, out);
        for &b in &bytes[start..] {
            push_esc(if e > 0 { b } else { !b }, out);
        }
    }
    let mut pending_zeros = 0usize;
    for d in digs {
        if d == b'0' {
            pending_zeros += 1;
        } else {
            out.reserve(pending_zeros + 1);
            for _ in 0..pending_zeros {
                out.push(if neg { 0xFE } else { b'0' });
            }
            pending_zeros = 0;
            out.push(if neg { 0xFE - (d - b'0') } else { d });
        }
    }
    if neg {
        out.push(0xFF);
    }
    out.extend_from_slice(&[0x00, 0x00]);
}
