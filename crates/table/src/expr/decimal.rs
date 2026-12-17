//! Exact base-10 decimal arithmetic for DynamoDB `UpdateExpression` `+` / `-` operations.

use contracts::table::item::CanonicalNumber;
use model::{Error, Result};
use std::cmp::Ordering;

/// Bound alignment before either coefficient grows beyond 128 + 256 digits.
const MAX_SCALE_SPREAD: u32 = 256;

/// Exact base-10 decimal addition (`a + b` or `a - b`).
pub fn decimal_add(a_raw: &str, b_raw: &str, subtract: bool) -> Result<String> {
    let (a_neg, mut da, a_scale) = CanonicalNumber::parse(a_raw)?.into_scaled_digits();
    let (b_neg, mut db, b_scale) = CanonicalNumber::parse(b_raw)?.into_scaled_digits();
    let b_neg = b_neg ^ subtract;
    // Zero has no significant place to align. Both operands must still parse.
    if da.is_empty() {
        return CanonicalNumber::from_scaled_digits(b_neg, db, b_scale)?.render();
    }
    if db.is_empty() {
        return CanonicalNumber::from_scaled_digits(a_neg, da, a_scale)?.render();
    }
    if a_scale.abs_diff(b_scale) > MAX_SCALE_SPREAD {
        return Err(Error::InvalidArgument(
            format!("decimal arithmetic exponent spread exceeds {MAX_SCALE_SPREAD} digits").into(),
        ));
    }
    let min_scale = a_scale.min(b_scale);
    da.resize(da.len() + a_scale.abs_diff(min_scale) as usize, 0);
    db.resize(db.len() + b_scale.abs_diff(min_scale) as usize, 0);

    let (res_neg, res_digits) = if a_neg == b_neg {
        (a_neg, add_unsigned(&da, &db))
    } else {
        match cmp_unsigned(&da, &db) {
            Ordering::Equal => return Ok("0".to_owned()),
            Ordering::Greater => (a_neg, sub_unsigned(&da, &db)),
            Ordering::Less => (b_neg, sub_unsigned(&db, &da)),
        }
    };
    CanonicalNumber::from_scaled_digits(res_neg, res_digits, min_scale)?.render()
}

fn cmp_unsigned(a: &[u8], b: &[u8]) -> Ordering {
    a.len().cmp(&b.len()).then_with(|| a.cmp(b))
}

fn add_unsigned(a: &[u8], b: &[u8]) -> Vec<u8> {
    let max_len = a.len().max(b.len());
    let mut out = Vec::with_capacity(max_len + 1);
    let mut carry = 0u8;
    for i in 0..max_len {
        let da = if i < a.len() { a[a.len() - 1 - i] } else { 0 };
        let db = if i < b.len() { b[b.len() - 1 - i] } else { 0 };
        let sum = da + db + carry;
        out.push(sum % 10);
        carry = sum / 10;
    }
    if carry > 0 {
        out.push(carry);
    }
    out.reverse();
    out
}

fn sub_unsigned(a: &[u8], b: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(a.len());
    let mut borrow = 0i8;
    for i in 0..a.len() {
        let da = a[a.len() - 1 - i] as i8;
        let db = if i < b.len() {
            b[b.len() - 1 - i] as i8
        } else {
            0
        };
        let mut diff = da - db - borrow;
        if diff < 0 {
            diff += 10;
            borrow = 1;
        } else {
            borrow = 0;
        }
        out.push(diff as u8);
    }
    out.reverse();
    out
}

