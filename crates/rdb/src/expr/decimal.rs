//! Exact checked base-10000 decimal arithmetic for SQL `NUMERIC` evaluation, `SUM`, and `AVG`.
//!
//! Reuses `contracts::rdb::{invalid_numeric, parse_decimal}` for validation and digit extraction,
//! bounds significant digits, exponent alignment, and formatted output before expansion, and
//! matches PostgreSQL 16 scale selection (`select_div_scale`) and half-away-from-zero rounding.

mod limbs;

use crate::sql::ast::BinaryOp;
use contracts::rdb::{RdbError, RdbErrorCode, RdbResult, RdbValue, invalid_numeric, parse_decimal};
use limbs::{
    BASE, BASE_DIGITS, MAX_DECIMAL_DIGITS, MAX_LIMBS, POW10, add_aligned, add_one_limb,
    cmp_rem_ge_half, div_rem_limbs, fmt_limb4, mul_limbs, mul_small, shift_left_checked,
    sub_aligned, trim_high,
};
use std::cmp::Ordering;

const NUMERIC_MIN_DISPLAY_SCALE: usize = 16;
const NUMERIC_MIN_SIG_DIGITS: i128 = 16;

/// Canonical arbitrary-precision finite decimal stored in little-endian base-10000 limbs.
///
/// Represents `(-1)^neg * sum(limbs[i] * 10000^(exp + i))` with display scale `dscale`.
#[derive(Clone, Debug)]
pub(crate) struct Decimal {
    neg: bool,
    limbs: Vec<u16>,
    exp: i128,
    dscale: usize,
}

impl Decimal {
    fn zero(dscale: usize) -> Self {
        Self {
            neg: false,
            limbs: Vec::new(),
            exp: 0,
            dscale,
        }
    }

    fn is_zero(&self) -> bool {
        self.limbs.is_empty()
    }

    fn top_exp(&self) -> i128 {
        self.exp + self.limbs.len() as i128 - 1
    }

    fn pg_weight_and_first(&self) -> (i128, u16) {
        match self.limbs.last() {
            Some(&first) => (self.top_exp(), first),
            None => (0, 0),
        }
    }

    fn canonicalize(mut self) -> Self {
        trim_high(&mut self.limbs);
        if self.limbs.is_empty() {
            self.neg = false;
            self.exp = 0;
            return self;
        }
        let low_zeros = self.limbs.iter().take_while(|&&l| l == 0).count();
        if low_zeros > 0 {
            self.limbs.drain(..low_zeros);
            self.exp += low_zeros as i128;
        }
        self
    }

    pub(crate) fn from_i128(n: i128) -> Self {
        let neg = n < 0;
        let base = u128::from(BASE);
        let mut mag = n.unsigned_abs();
        let mut limbs = Vec::new();
        while mag != 0 {
            limbs.push((mag % base) as u16);
            mag /= base;
        }
        Self {
            neg,
            limbs,
            exp: 0,
            dscale: 0,
        }
        .canonicalize()
    }

    pub(crate) fn from_u64(n: u64) -> Self {
        Self::from_i128(i128::from(n))
    }

    pub(crate) fn from_value(val: &RdbValue) -> RdbResult<Self> {
        match val {
            RdbValue::Int2(n) => Ok(Self::from_i128(i128::from(*n))),
            RdbValue::Int4(n) => Ok(Self::from_i128(i128::from(*n))),
            RdbValue::Int8(n) => Ok(Self::from_i128(i128::from(*n))),
            RdbValue::Numeric(s) => Self::from_numeric_str(s),
            _ => Err(RdbError::datatype_mismatch("expected numeric value")),
        }
    }

    fn from_numeric_str(raw: &str) -> RdbResult<Self> {
        let (neg, mag, opt_exp, sig_digits) =
            parse_decimal(raw).ok_or_else(|| invalid_numeric(raw))?;
        let (mant, exp0) = match mag.split_once(['e', 'E']) {
            Some((m, e)) => (m, e.parse::<i128>().map_err(|_| invalid_numeric(raw))?),
            None => (mag, 0),
        };
        let frac_len = mant.split_once('.').map_or(0, |(_, f)| f.len() as i128);
        let dscale_i = frac_len.checked_sub(exp0).ok_or_else(numeric_overflow)?;
        let dscale = if dscale_i <= 0 {
            0
        } else {
            usize::try_from(dscale_i)
                .ok()
                .filter(|&d| d <= MAX_DECIMAL_DIGITS)
                .ok_or_else(numeric_overflow)?
        };
        let Some(e) = opt_exp else {
            return Ok(Self::zero(dscale));
        };
        let p = e.checked_sub(1).ok_or_else(numeric_overflow)?;
        let max_limb = p.div_euclid(BASE_DIGITS as i128);
        let mut msb: Vec<u16> = Vec::new();
        for (i, b) in sig_digits.enumerate() {
            if b == b'0' {
                continue;
            }
            let pos = p.checked_sub(i as i128).ok_or_else(numeric_overflow)?;
            let le = pos.div_euclid(BASE_DIGITS as i128);
            let off = pos.rem_euclid(BASE_DIGITS as i128) as usize;
            let idx_i = max_limb.checked_sub(le).ok_or_else(numeric_overflow)?;
            if idx_i < 0 || idx_i >= MAX_LIMBS as i128 {
                return Err(numeric_overflow());
            }
            let idx = idx_i as usize;
            if idx >= msb.len() {
                msb.resize(idx + 1, 0);
            }
            msb[idx] += u16::from(b - b'0') * POW10[off] as u16;
        }
        let min_limb = max_limb
            .checked_sub(msb.len() as i128 - 1)
            .ok_or_else(numeric_overflow)?;
        msb.reverse();
        Ok(Self {
            neg,
            limbs: msb,
            exp: min_limb,
            dscale,
        }
        .canonicalize())
    }

    pub(crate) fn add(&self, rhs: &Self) -> RdbResult<Self> {
        self.add_signed(rhs, false)
    }

    pub(crate) fn sub(&self, rhs: &Self) -> RdbResult<Self> {
        self.add_signed(rhs, true)
    }

    fn add_signed(&self, rhs: &Self, flip_rhs: bool) -> RdbResult<Self> {
        let dscale = self.dscale.max(rhs.dscale);
        let rhs_neg = rhs.neg ^ flip_rhs;
        if self.is_zero() {
            return Ok(if rhs.is_zero() {
                Self::zero(dscale)
            } else {
                Self {
                    neg: rhs_neg,
                    dscale,
                    ..rhs.clone()
                }
            });
        }
        if rhs.is_zero() {
            return Ok(Self {
                dscale,
                ..self.clone()
            });
        }
        let min_exp = self.exp.min(rhs.exp);
        let max_exp = self.top_exp().max(rhs.top_exp());
        let span = max_exp
            .checked_sub(min_exp)
            .and_then(|d| d.checked_add(1))
            .filter(|&s| s <= MAX_LIMBS as i128)
            .ok_or_else(numeric_overflow)? as usize;
        let a_off = (self.exp - min_exp) as usize;
        let b_off = (rhs.exp - min_exp) as usize;
        let (neg, limbs) = if self.neg == rhs_neg {
            (
                self.neg,
                add_aligned(&self.limbs, a_off, &rhs.limbs, b_off, span),
            )
        } else {
            match self.cmp_mag(rhs) {
                Ordering::Equal => return Ok(Self::zero(dscale)),
                Ordering::Greater => (
                    self.neg,
                    sub_aligned(&self.limbs, a_off, &rhs.limbs, b_off, span),
                ),
                Ordering::Less => (
                    rhs_neg,
                    sub_aligned(&rhs.limbs, b_off, &self.limbs, a_off, span),
                ),
            }
        };
        Ok(Self {
            neg,
            limbs,
            exp: min_exp,
            dscale,
        }
        .canonicalize())
    }

    pub(crate) fn mul(&self, rhs: &Self) -> RdbResult<Self> {
        let dscale = self
            .dscale
            .checked_add(rhs.dscale)
            .filter(|&d| d <= MAX_DECIMAL_DIGITS)
            .ok_or_else(numeric_overflow)?;
        if self.is_zero() || rhs.is_zero() {
            return Ok(Self::zero(dscale));
        }
        let exp = self.exp.checked_add(rhs.exp).ok_or_else(numeric_overflow)?;
        let prod_len = self
            .limbs
            .len()
            .checked_add(rhs.limbs.len())
            .filter(|&n| n <= MAX_LIMBS + 2)
            .ok_or_else(numeric_overflow)?;
        Ok(Self {
            neg: self.neg ^ rhs.neg,
            limbs: mul_limbs(&self.limbs, &rhs.limbs, prod_len),
            exp,
            dscale,
        }
        .canonicalize())
    }

    pub(crate) fn div(&self, rhs: &Self) -> RdbResult<Self> {
        if rhs.is_zero() {
            return Err(division_by_zero());
        }
        let rscale = select_div_scale(self, rhs)?;
        if self.is_zero() {
            return Ok(Self::zero(rscale));
        }
        let extra_dec = rscale % BASE_DIGITS;
        let q_limb_scale = (rscale / BASE_DIGITS) as i128;
        let shift = self
            .exp
            .checked_sub(rhs.exp)
            .and_then(|d| d.checked_add(q_limb_scale))
            .ok_or_else(numeric_overflow)?;
        let mut num = mul_small(&self.limbs, POW10[extra_dec]);
        let mut den = rhs.limbs.clone();
        if shift >= 0 {
            shift_left_checked(&mut num, shift).ok_or_else(numeric_overflow)?;
        } else {
            shift_left_checked(&mut den, -shift).ok_or_else(numeric_overflow)?;
        }
        let (mut q, rem) = div_rem_limbs(&num, &den);
        if cmp_rem_ge_half(&rem, &den) {
            add_one_limb(&mut q);
        }
        let exp = if extra_dec == 0 {
            -q_limb_scale
        } else {
            q = mul_small(&q, POW10[BASE_DIGITS - extra_dec]);
            -(q_limb_scale + 1)
        };
        Ok(Self {
            neg: self.neg ^ rhs.neg,
            limbs: q,
            exp,
            dscale: rscale,
        }
        .canonicalize())
    }

    pub(crate) fn rem(&self, rhs: &Self) -> RdbResult<Self> {
        if rhs.is_zero() {
            return Err(division_by_zero());
        }
        let dscale = self.dscale.max(rhs.dscale);
        if self.is_zero() {
            return Ok(Self::zero(dscale));
        }
        if self.cmp_mag(rhs) == Ordering::Less {
            return Ok(Self {
                dscale,
                ..self.clone()
            });
        }
        let min_exp = self.exp.min(rhs.exp);
        let mut sa = self.limbs.clone();
        let mut sb = rhs.limbs.clone();
        shift_left_checked(
            &mut sa,
            self.exp.checked_sub(min_exp).ok_or_else(numeric_overflow)?,
        )
        .ok_or_else(numeric_overflow)?;
        shift_left_checked(
            &mut sb,
            rhs.exp.checked_sub(min_exp).ok_or_else(numeric_overflow)?,
        )
        .ok_or_else(numeric_overflow)?;
        let (_, r) = div_rem_limbs(&sa, &sb);
        Ok(Self {
            neg: self.neg,
            limbs: r,
            exp: min_exp,
            dscale,
        }
        .canonicalize())
    }

    fn cmp_mag(&self, rhs: &Self) -> Ordering {
        match (self.is_zero(), rhs.is_zero()) {
            (true, true) => return Ordering::Equal,
            (true, false) => return Ordering::Less,
            (false, true) => return Ordering::Greater,
            (false, false) => {}
        }
        self.top_exp().cmp(&rhs.top_exp()).then_with(|| {
            // Canonical decimals have no trailing zero low limbs, so a shorter prefix is smaller.
            self.limbs.iter().rev().cmp(rhs.limbs.iter().rev())
        })
    }

    pub(crate) fn format(&self) -> RdbResult<String> {
        if self.dscale > MAX_DECIMAL_DIGITS {
            return Err(numeric_overflow());
        }
        if self.is_zero() {
            let mut out = String::with_capacity(if self.dscale == 0 { 1 } else { 2 + self.dscale });
            out.push('0');
            if self.dscale > 0 {
                out.push('.');
                out.extend(std::iter::repeat_n('0', self.dscale));
            }
            return Ok(out);
        }
        let top_exp = self.top_exp();
        let top = *self.limbs.last().unwrap_or(&0);
        let int_digits = if top_exp < 0 {
            1i128
        } else {
            top_exp
                .checked_mul(BASE_DIGITS as i128)
                .and_then(|d| d.checked_add(i128::from(top.ilog10()) + 1))
                .ok_or_else(numeric_overflow)?
        };
        let total_digits = int_digits
            .checked_add(self.dscale as i128)
            .filter(|&d| d <= MAX_DECIMAL_DIGITS as i128)
            .ok_or_else(numeric_overflow)? as usize;
        let mut out = String::with_capacity(total_digits + 2);
        if self.neg {
            out.push('-');
        }
        let limb_at = |le: i128| -> u16 {
            let off = le - self.exp;
            if off >= 0 {
                self.limbs.get(off as usize).copied().unwrap_or(0)
            } else {
                0
            }
        };
        if top_exp < 0 {
            out.push('0');
        } else {
            let top_buf = fmt_limb4(top);
            let skip = BASE_DIGITS - (top.ilog10() as usize + 1);
            push_ascii(&mut out, &top_buf[skip..]);
            let mut le = top_exp - 1;
            while le >= 0 {
                push_ascii(&mut out, &fmt_limb4(limb_at(le)));
                le -= 1;
            }
        }
        if self.dscale > 0 {
            out.push('.');
            let mut rem = self.dscale;
            let mut le = -1i128;
            while rem > 0 {
                let buf = fmt_limb4(limb_at(le));
                let take = rem.min(BASE_DIGITS);
                push_ascii(&mut out, &buf[..take]);
                rem -= take;
                le -= 1;
            }
        }
        Ok(out)
    }

    pub(crate) fn to_rdb_value(&self) -> RdbResult<RdbValue> {
        Ok(RdbValue::Numeric(self.format()?))
    }

    /// Convert to `f64` solely for explicit floating-point promotion in mixed aggregates.
    pub(crate) fn to_f64(&self) -> RdbResult<f64> {
        self.format()?
            .parse::<f64>()
            .map_err(|_| numeric_overflow())
    }
}

/// Evaluate exact checked decimal arithmetic for `NUMERIC` with `NUMERIC` or integral operands.
pub(super) fn eval_decimal_binary(
    op: BinaryOp,
    lv: &RdbValue,
    rv: &RdbValue,
) -> RdbResult<RdbValue> {
    let a = Decimal::from_value(lv)?;
    let b = Decimal::from_value(rv)?;
    let out = match op {
        BinaryOp::Add => a.add(&b)?,
        BinaryOp::Sub => a.sub(&b)?,
        BinaryOp::Mul => a.mul(&b)?,
        BinaryOp::Div => a.div(&b)?,
        BinaryOp::Mod => a.rem(&b)?,
        _ => unreachable!(),
    };
    out.to_rdb_value()
}

pub(super) fn division_by_zero() -> RdbError {
    RdbError::new(RdbErrorCode::DivisionByZero, "division by zero")
}

fn numeric_overflow() -> RdbError {
    RdbError::new(
        RdbErrorCode::NumericValueOutOfRange,
        "numeric field overflow",
    )
}

/// Match PostgreSQL 16 `select_div_scale` in base 10000.
fn select_div_scale(a: &Decimal, b: &Decimal) -> RdbResult<usize> {
    let (w1, f1) = a.pg_weight_and_first();
    let (w2, f2) = b.pg_weight_and_first();
    let mut qweight = w1.checked_sub(w2).ok_or_else(numeric_overflow)?;
    if f1 < f2 {
        qweight = qweight.checked_sub(1).ok_or_else(numeric_overflow)?;
    }
    let sig_scale = qweight
        .checked_mul(BASE_DIGITS as i128)
        .and_then(|s| NUMERIC_MIN_SIG_DIGITS.checked_sub(s))
        .ok_or_else(numeric_overflow)?;
    let floor = a.dscale.max(b.dscale).max(NUMERIC_MIN_DISPLAY_SCALE);
    let rscale_i = sig_scale.max(floor as i128);
    usize::try_from(rscale_i)
        .ok()
        .filter(|&d| d <= MAX_DECIMAL_DIGITS)
        .ok_or_else(numeric_overflow)
}

fn push_ascii(out: &mut String, bytes: &[u8]) {
    for &b in bytes {
        out.push(b as char);
    }
}
