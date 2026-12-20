//! Exact checked base-10000 decimal arithmetic for SQL `NUMERIC` evaluation, `SUM`, and `AVG`.
//!
//! Reuses `contracts::rdb::{invalid_numeric, parse_decimal}` for validation and digit extraction,
//! bounds significant digits, exponent alignment, and formatted output before expansion, and
//! matches PostgreSQL 16 scale selection (`select_div_scale`) and half-away-from-zero rounding.

use crate::sql::ast::BinaryOp;
use contracts::rdb::{RdbError, RdbErrorCode, RdbResult, RdbValue, invalid_numeric, parse_decimal};
use std::cmp::Ordering;

const BASE: u32 = 10_000;
const BASE_U64: u64 = 10_000;
const BASE_U128: u128 = 10_000;
const BASE_DIGITS: usize = 4;
const POW10: [u32; BASE_DIGITS] = [1, 10, 100, 1_000];
const NUMERIC_MIN_DISPLAY_SCALE: usize = 16;
const NUMERIC_MIN_SIG_DIGITS: i128 = 16;
/// Hard bound on significant/aligned decimal digits and formatted output length before expansion.
const MAX_DECIMAL_DIGITS: usize = 16_384;
/// Equivalent bound in base-10000 limbs (rounding up).
const MAX_LIMBS: usize = MAX_DECIMAL_DIGITS.div_ceil(BASE_DIGITS);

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
        let mut mag = n.unsigned_abs();
        let mut limbs = Vec::new();
        while mag != 0 {
            limbs.push((mag % BASE_U128) as u16);
            mag /= BASE_U128;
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
            let mut out = Vec::with_capacity(span + 1);
            let mut carry = 0u32;
            for i in 0..span {
                let s =
                    limb_at_off(&self.limbs, i, a_off) + limb_at_off(&rhs.limbs, i, b_off) + carry;
                out.push((s % BASE) as u16);
                carry = s / BASE;
            }
            if carry != 0 {
                out.push(carry as u16);
            }
            (self.neg, out)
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
        let mut out = vec![0u16; prod_len];
        for (i, &ai) in self.limbs.iter().enumerate() {
            let mut carry = 0u64;
            let ai = u64::from(ai);
            for (j, &bj) in rhs.limbs.iter().enumerate() {
                let acc = u64::from(out[i + j]) + ai * u64::from(bj) + carry;
                out[i + j] = (acc % BASE_U64) as u16;
                carry = acc / BASE_U64;
            }
            out[i + rhs.limbs.len()] = carry as u16;
        }
        Ok(Self {
            neg: self.neg ^ rhs.neg,
            limbs: out,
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
            shift_left_checked(&mut num, shift)?;
        } else {
            shift_left_checked(&mut den, -shift)?;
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
        )?;
        shift_left_checked(
            &mut sb,
            rhs.exp.checked_sub(min_exp).ok_or_else(numeric_overflow)?,
        )?;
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
            let max_len = self.limbs.len().max(rhs.limbs.len());
            for k in 0..max_len {
                let a = self
                    .limbs
                    .len()
                    .checked_sub(1 + k)
                    .map_or(0, |i| self.limbs[i]);
                let b = rhs
                    .limbs
                    .len()
                    .checked_sub(1 + k)
                    .map_or(0, |i| rhs.limbs[i]);
                if a != b {
                    return a.cmp(&b);
                }
            }
            Ordering::Equal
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

fn limb_at_off(limbs: &[u16], i: usize, off: usize) -> u32 {
    i.checked_sub(off)
        .and_then(|idx| limbs.get(idx))
        .copied()
        .map_or(0, u32::from)
}

fn sub_aligned(hi: &[u16], hi_off: usize, lo: &[u16], lo_off: usize, span: usize) -> Vec<u16> {
    let mut out = Vec::with_capacity(span);
    let mut borrow = 0i32;
    for i in 0..span {
        let mut diff =
            limb_at_off(hi, i, hi_off) as i32 - limb_at_off(lo, i, lo_off) as i32 - borrow;
        if diff < 0 {
            diff += BASE as i32;
            borrow = 1;
        } else {
            borrow = 0;
        }
        out.push(diff as u16);
    }
    out
}

fn trim_high(limbs: &mut Vec<u16>) {
    while limbs.last() == Some(&0) {
        limbs.pop();
    }
}

fn shift_left_checked(limbs: &mut Vec<u16>, shift: i128) -> RdbResult<()> {
    let s = usize::try_from(shift)
        .ok()
        .filter(|&s| {
            limbs
                .len()
                .checked_add(s)
                .is_some_and(|n| n <= MAX_LIMBS + 2)
        })
        .ok_or_else(numeric_overflow)?;
    if s > 0 && !limbs.is_empty() {
        limbs.splice(0..0, std::iter::repeat_n(0u16, s));
    }
    Ok(())
}

fn mul_small(limbs: &[u16], k: u32) -> Vec<u16> {
    if k == 0 || limbs.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(limbs.len() + 1);
    let mut carry = 0u32;
    for &l in limbs {
        let v = u32::from(l) * k + carry;
        out.push((v % BASE) as u16);
        carry = v / BASE;
    }
    if carry != 0 {
        out.push(carry as u16);
    }
    out
}

fn add_one_limb(limbs: &mut Vec<u16>) {
    for limb in limbs.iter_mut() {
        let v = u32::from(*limb) + 1;
        if v < BASE {
            *limb = v as u16;
            return;
        }
        *limb = 0;
    }
    limbs.push(1);
}

fn cmp_limbs(a: &[u16], b: &[u16]) -> Ordering {
    let al = a.iter().rposition(|&x| x != 0).map_or(0, |i| i + 1);
    let bl = b.iter().rposition(|&x| x != 0).map_or(0, |i| i + 1);
    al.cmp(&bl).then_with(|| {
        for i in (0..al).rev() {
            if a[i] != b[i] {
                return a[i].cmp(&b[i]);
            }
        }
        Ordering::Equal
    })
}

fn mul_limb_le(den: &[u16], k: u32, rem: &[u16]) -> bool {
    let mut carry = 0u32;
    let mut ord = Ordering::Equal;
    for i in 0..den.len().max(rem.len()) {
        let p = u32::from(den.get(i).copied().unwrap_or(0)) * k + carry;
        let dl = (p % BASE) as u16;
        carry = p / BASE;
        let rl = rem.get(i).copied().unwrap_or(0);
        if dl != rl {
            ord = dl.cmp(&rl);
        }
    }
    carry == 0 && ord != Ordering::Greater
}

fn sub_scaled_in_place(rem: &mut Vec<u16>, den: &[u16], k: u32) {
    let mut mul_carry = 0u32;
    let mut borrow = 0i32;
    for (i, r) in rem.iter_mut().enumerate() {
        let prod = u32::from(den.get(i).copied().unwrap_or(0)) * k + mul_carry;
        mul_carry = prod / BASE;
        let mut cur = i32::from(*r) - (prod % BASE) as i32 - borrow;
        if cur < 0 {
            cur += BASE as i32;
            borrow = 1;
        } else {
            borrow = 0;
        }
        *r = cur as u16;
    }
    trim_high(rem);
}

fn div_rem_limbs(num: &[u16], den: &[u16]) -> (Vec<u16>, Vec<u16>) {
    if cmp_limbs(num, den) == Ordering::Less {
        return (Vec::new(), num.to_vec());
    }
    let mut q = vec![0u16; num.len()];
    let mut rem: Vec<u16> = Vec::with_capacity(den.len() + 1);
    for i in (0..num.len()).rev() {
        rem.insert(0, num[i]);
        trim_high(&mut rem);
        if cmp_limbs(&rem, den) == Ordering::Less {
            continue;
        }
        let (mut lo, mut hi) = (1u32, BASE - 1);
        while lo < hi {
            let mid = (lo + hi).div_ceil(2);
            if mul_limb_le(den, mid, &rem) {
                lo = mid;
            } else {
                hi = mid - 1;
            }
        }
        sub_scaled_in_place(&mut rem, den, lo);
        q[i] = lo as u16;
    }
    trim_high(&mut q);
    trim_high(&mut rem);
    (q, rem)
}

fn cmp_rem_ge_half(rem: &[u16], den: &[u16]) -> bool {
    if rem.is_empty() {
        return false;
    }
    let mut carry = 0u32;
    let mut double = Vec::with_capacity(rem.len() + 1);
    for &r in rem {
        let v = u32::from(r) * 2 + carry;
        double.push((v % BASE) as u16);
        carry = v / BASE;
    }
    if carry != 0 {
        double.push(carry as u16);
    }
    cmp_limbs(&double, den) != Ordering::Less
}

fn fmt_limb4(mut v: u16) -> [u8; BASE_DIGITS] {
    let mut buf = [b'0'; BASE_DIGITS];
    for slot in buf.iter_mut().rev() {
        *slot = b'0' + (v % 10) as u8;
        v /= 10;
    }
    buf
}

fn push_ascii(out: &mut String, bytes: &[u8]) {
    for &b in bytes {
        out.push(b as char);
    }
}
