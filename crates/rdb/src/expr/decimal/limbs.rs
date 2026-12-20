//! Pure little-endian base-10000 limb magnitude kernel for SQL `NUMERIC` arithmetic.
//!
//! Owns the radix constants, digit/limb bounds, carry/borrow loops, shifts, long division,
//! and half-tie remainder checks. Never references `Decimal`, SQL policy, or expression evaluation.

use std::cmp::Ordering;

pub(super) const BASE: u32 = 10_000;
pub(super) const BASE_DIGITS: usize = 4;
pub(super) const POW10: [u32; BASE_DIGITS] = [1, 10, 100, 1_000];
/// Hard bound on significant/aligned decimal digits and formatted output length before expansion.
pub(super) const MAX_DECIMAL_DIGITS: usize = 16_384;
/// Equivalent bound in base-10000 limbs (rounding up).
pub(super) const MAX_LIMBS: usize = MAX_DECIMAL_DIGITS.div_ceil(BASE_DIGITS);

fn limb_at_off(limbs: &[u16], i: usize, off: usize) -> u32 {
    i.checked_sub(off)
        .and_then(|idx| limbs.get(idx))
        .copied()
        .map_or(0, u32::from)
}

pub(super) fn add_aligned(
    a: &[u16],
    a_off: usize,
    b: &[u16],
    b_off: usize,
    span: usize,
) -> Vec<u16> {
    let mut out = Vec::with_capacity(span + 1);
    let mut carry = 0u32;
    for i in 0..span {
        let s = limb_at_off(a, i, a_off) + limb_at_off(b, i, b_off) + carry;
        out.push((s % BASE) as u16);
        carry = s / BASE;
    }
    if carry != 0 {
        out.push(carry as u16);
    }
    out
}

pub(super) fn sub_aligned(
    hi: &[u16],
    hi_off: usize,
    lo: &[u16],
    lo_off: usize,
    span: usize,
) -> Vec<u16> {
    let mut out = Vec::with_capacity(span);
    let mut borrow = 0i32;
    for i in 0..span {
        let diff = limb_at_off(hi, i, hi_off) as i32 - limb_at_off(lo, i, lo_off) as i32 - borrow;
        borrow = i32::from(diff < 0);
        out.push((diff + borrow * BASE as i32) as u16);
    }
    out
}

pub(super) fn mul_limbs(lhs: &[u16], rhs: &[u16], prod_len: usize) -> Vec<u16> {
    let base = u64::from(BASE);
    let mut out = vec![0u16; prod_len];
    for (i, &ai) in lhs.iter().enumerate() {
        let mut carry = 0u64;
        let ai = u64::from(ai);
        for (j, &bj) in rhs.iter().enumerate() {
            let acc = u64::from(out[i + j]) + ai * u64::from(bj) + carry;
            out[i + j] = (acc % base) as u16;
            carry = acc / base;
        }
        out[i + rhs.len()] = carry as u16;
    }
    out
}

pub(super) fn trim_high(limbs: &mut Vec<u16>) {
    while limbs.last() == Some(&0) {
        limbs.pop();
    }
}

pub(super) fn shift_left_checked(limbs: &mut Vec<u16>, shift: i128) -> Option<()> {
    let s = usize::try_from(shift).ok().filter(|&s| {
        limbs
            .len()
            .checked_add(s)
            .is_some_and(|n| n <= MAX_LIMBS + 2)
    })?;
    if s > 0 && !limbs.is_empty() {
        limbs.splice(0..0, std::iter::repeat_n(0u16, s));
    }
    Some(())
}

pub(super) fn mul_small(limbs: &[u16], k: u32) -> Vec<u16> {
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

pub(super) fn add_one_limb(limbs: &mut Vec<u16>) {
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
    al.cmp(&bl)
        .then_with(|| a[..al].iter().rev().cmp(b[..bl].iter().rev()))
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
        let cur = i32::from(*r) - (prod % BASE) as i32 - borrow;
        borrow = i32::from(cur < 0);
        *r = (cur + borrow * BASE as i32) as u16;
    }
    trim_high(rem);
}

pub(super) fn div_rem_limbs(num: &[u16], den: &[u16]) -> (Vec<u16>, Vec<u16>) {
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

pub(super) fn cmp_rem_ge_half(rem: &[u16], den: &[u16]) -> bool {
    !rem.is_empty() && cmp_limbs(&mul_small(rem, 2), den) != Ordering::Less
}

pub(super) fn fmt_limb4(mut v: u16) -> [u8; BASE_DIGITS] {
    let mut buf = [b'0'; BASE_DIGITS];
    for slot in buf.iter_mut().rev() {
        *slot = b'0' + (v % 10) as u8;
        v /= 10;
    }
    buf
}
