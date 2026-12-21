//! PostgreSQL binary `NUMERIC` (`numeric_send` / `numeric_recv`) wire codec.

use contracts::rdb::{RdbError, RdbErrorCode, RdbResult, invalid_numeric, parse_decimal};

const BASE: u16 = 10_000;
const BASE_DIGITS: usize = 4;
const POW10: [u16; BASE_DIGITS] = [1, 10, 100, 1_000];
const HEADER_BYTES: usize = 8;
const NUMERIC_POS: u16 = 0x0000;
const NUMERIC_NEG: u16 = 0x4000;
const NUMERIC_DSCALE_MASK: u16 = 0x3FFF;
/// Matches `crates/rdb/src/expr/decimal/limbs.rs` (`MAX_DECIMAL_DIGITS = 16_384`).
const MAX_DECIMAL_DIGITS: usize = 16_384;
/// A value with at most `MAX_DECIMAL_DIGITS` digits can span one extra limb across the decimal point.
const MAX_BINARY_NDIGITS: usize = MAX_DECIMAL_DIGITS.div_ceil(BASE_DIGITS) + 1;

/// Decode a PostgreSQL binary `numeric` value into exact base-10 decimal text.
pub(super) fn decode_binary_numeric(bytes: &[u8]) -> RdbResult<String> {
    if bytes.len() < HEADER_BYTES {
        return Err(invalid_binary_numeric("truncated binary numeric"));
    }
    let ndigits = usize::try_from(i16::from_be_bytes([bytes[0], bytes[1]]))
        .ok()
        .filter(|&n| n <= MAX_BINARY_NDIGITS)
        .ok_or_else(|| invalid_binary_numeric("invalid binary numeric digit count"))?;
    let weight = i32::from(i16::from_be_bytes([bytes[2], bytes[3]]));
    let sign = u16::from_be_bytes([bytes[4], bytes[5]]);
    if sign != NUMERIC_POS && sign != NUMERIC_NEG {
        return Err(invalid_binary_numeric("invalid binary numeric sign"));
    }
    let dscale = u16::from_be_bytes([bytes[6], bytes[7]]);
    if dscale > NUMERIC_DSCALE_MASK {
        return Err(invalid_binary_numeric("invalid binary numeric scale"));
    }
    let expected_len = HEADER_BYTES
        .checked_add(ndigits * 2)
        .ok_or_else(|| invalid_binary_numeric("invalid binary numeric length"))?;
    if bytes.len() != expected_len {
        return Err(invalid_binary_numeric("invalid binary numeric length"));
    }

    let payload = &bytes[HEADER_BYTES..];
    let mut bounds: Option<(usize, usize)> = None;
    for (i, chunk) in payload.as_chunks::<2>().0.iter().enumerate() {
        let digit = u16::from_be_bytes(*chunk);
        if digit >= BASE {
            return Err(invalid_binary_numeric(
                "invalid binary numeric base-10000 digit",
            ));
        }
        if digit != 0 {
            bounds = Some(match bounds {
                Some((first, _)) => (first, i),
                None => (i, i),
            });
        }
    }

    let dscale_usize = usize::from(dscale);
    let Some((first_nz, last_nz)) = bounds else {
        return format_zero(dscale_usize);
    };
    let norm_weight = weight - first_nz as i32;
    let sig_len = last_nz - first_nz + 1;
    // Reject nonzero digits beyond dscale so decoding never silently rounds or drops precision.
    let lowest_exp = norm_weight - (sig_len as i32 - 1);
    if lowest_exp < 0 {
        let full_frac_below = (-lowest_exp - 1) as usize * BASE_DIGITS;
        if full_frac_below >= dscale_usize {
            return Err(invalid_binary_numeric(
                "binary numeric has nonzero digits beyond scale",
            ));
        }
        let keep = dscale_usize - full_frac_below;
        if keep < BASE_DIGITS
            && !digit_at(payload, last_nz).is_multiple_of(POW10[BASE_DIGITS - keep])
        {
            return Err(invalid_binary_numeric(
                "binary numeric has nonzero digits beyond scale",
            ));
        }
    }

    let int_digits = if norm_weight < 0 {
        1
    } else {
        let lead = digit_at(payload, first_nz).ilog10() as usize + 1;
        norm_weight as usize * BASE_DIGITS + lead
    };
    check_total_digits(int_digits, dscale_usize)?;

    let mut out = String::with_capacity(
        usize::from(sign == NUMERIC_NEG)
            + int_digits
            + usize::from(dscale_usize > 0)
            + dscale_usize,
    );
    if sign == NUMERIC_NEG {
        out.push('-');
    }
    let sig_digit = |le: i32| {
        let offset = norm_weight - le;
        if offset < 0 || offset as usize >= sig_len {
            0
        } else {
            digit_at(payload, first_nz + offset as usize)
        }
    };
    if norm_weight < 0 {
        out.push('0');
    } else {
        push_limb(&mut out, sig_digit(norm_weight), false);
        for le in (0..norm_weight).rev() {
            push_limb(&mut out, sig_digit(le), true);
        }
    }
    push_frac(&mut out, dscale_usize, sig_digit);
    Ok(out)
}

/// Encode finite base-10 decimal text into PostgreSQL binary `numeric` (`numeric_recv` layout).
pub(super) fn encode_binary_numeric(raw: &str) -> RdbResult<Vec<u8>> {
    let (neg, mag, opt_exp, sig_digits) = parse_decimal(raw).ok_or_else(|| invalid_numeric(raw))?;
    let (mant, exp0) = match mag.split_once(['e', 'E']) {
        Some((m, e)) => (m, e.parse::<i128>().map_err(|_| invalid_numeric(raw))?),
        None => (mag, 0),
    };
    let frac_len = mant.split_once('.').map_or(0, |(_, f)| f.len() as i128);
    let dscale_i = frac_len.checked_sub(exp0).ok_or_else(numeric_overflow)?;
    let dscale = if dscale_i <= 0 {
        0
    } else {
        u16::try_from(dscale_i)
            .ok()
            .filter(|&d| d <= NUMERIC_DSCALE_MASK)
            .ok_or_else(numeric_overflow)?
    };
    let dscale_usize = usize::from(dscale);
    let Some(e) = opt_exp else {
        check_total_digits(1, dscale_usize)?;
        return encode_frame(0, NUMERIC_POS, dscale, &[]);
    };

    let p = e.checked_sub(1).ok_or_else(numeric_overflow)?;
    let max_limb = p.div_euclid(BASE_DIGITS as i128);
    let weight = i16::try_from(max_limb).map_err(|_| numeric_overflow())?;
    let int_digits = if max_limb < 0 {
        1
    } else {
        let lead = p.rem_euclid(BASE_DIGITS as i128) as usize + 1;
        (max_limb as usize)
            .checked_mul(BASE_DIGITS)
            .and_then(|n| n.checked_add(lead))
            .ok_or_else(numeric_overflow)?
    };
    check_total_digits(int_digits, dscale_usize)?;

    let mut digits = Vec::new();
    for (i, b) in sig_digits.enumerate() {
        if b == b'0' {
            continue;
        }
        let pos = p.checked_sub(i as i128).ok_or_else(numeric_overflow)?;
        let le = pos.div_euclid(BASE_DIGITS as i128);
        let off = pos.rem_euclid(BASE_DIGITS as i128) as usize;
        let idx_i = max_limb.checked_sub(le).ok_or_else(numeric_overflow)?;
        if idx_i < 0 || idx_i >= MAX_BINARY_NDIGITS as i128 {
            return Err(numeric_overflow());
        }
        let idx = idx_i as usize;
        if idx >= digits.len() {
            digits.resize(idx + 1, 0);
        }
        digits[idx] += u16::from(b - b'0') * POW10[off];
    }
    let sign = if neg { NUMERIC_NEG } else { NUMERIC_POS };
    encode_frame(weight, sign, dscale, &digits)
}

fn encode_frame(weight: i16, sign: u16, dscale: u16, digits: &[u16]) -> RdbResult<Vec<u8>> {
    let ndigits = i16::try_from(digits.len()).map_err(|_| numeric_overflow())?;
    let mut out = Vec::with_capacity(HEADER_BYTES + digits.len() * 2);
    out.extend_from_slice(&ndigits.to_be_bytes());
    out.extend_from_slice(&weight.to_be_bytes());
    out.extend_from_slice(&sign.to_be_bytes());
    out.extend_from_slice(&dscale.to_be_bytes());
    for &digit in digits {
        out.extend_from_slice(&digit.to_be_bytes());
    }
    Ok(out)
}

fn format_zero(dscale: usize) -> RdbResult<String> {
    check_total_digits(1, dscale)?;
    let mut out = String::with_capacity(1 + usize::from(dscale > 0) + dscale);
    out.push('0');
    push_frac(&mut out, dscale, |_| 0);
    Ok(out)
}

fn push_frac(out: &mut String, dscale: usize, sig_digit: impl Fn(i32) -> u16) {
    if dscale == 0 {
        return;
    }
    out.push('.');
    let mut rem = dscale;
    let mut le = -1i32;
    while rem > 0 {
        let buf = fmt_limb4(sig_digit(le));
        let take = rem.min(BASE_DIGITS);
        for &b in &buf[..take] {
            out.push(b as char);
        }
        rem -= take;
        le -= 1;
    }
}

fn push_limb(out: &mut String, val: u16, pad: bool) {
    let buf = fmt_limb4(val);
    let skip = if pad {
        0
    } else {
        BASE_DIGITS - (val.ilog10() as usize + 1)
    };
    for &b in &buf[skip..] {
        out.push(b as char);
    }
}

fn fmt_limb4(val: u16) -> [u8; BASE_DIGITS] {
    [
        b'0' + ((val / 1000) % 10) as u8,
        b'0' + ((val / 100) % 10) as u8,
        b'0' + ((val / 10) % 10) as u8,
        b'0' + (val % 10) as u8,
    ]
}

fn digit_at(payload: &[u8], i: usize) -> u16 {
    u16::from_be_bytes([payload[i * 2], payload[i * 2 + 1]])
}

fn check_total_digits(int_digits: usize, dscale: usize) -> RdbResult<()> {
    if int_digits
        .checked_add(dscale)
        .is_none_or(|n| n > MAX_DECIMAL_DIGITS)
    {
        return Err(numeric_overflow());
    }
    Ok(())
}

fn invalid_binary_numeric(msg: &str) -> RdbError {
    RdbError::invalid_text_rep(msg)
}

fn numeric_overflow() -> RdbError {
    RdbError::new(
        RdbErrorCode::NumericValueOutOfRange,
        "numeric field overflow",
    )
}
