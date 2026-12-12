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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        expr::CompiledUpdate,
        test_support::{simple_schema, tkey},
    };
    use contracts::table::{
        AttributeValue, ReturnValues, TableId, UpdateExpr, encode_canonical_number,
    };
    use std::collections::BTreeMap;

    #[test]
    fn equivalent_spellings_preserve_results_and_zero_identities() {
        for scale in [-100001, -300, -33, -1, 0, 16, 257, 99999] {
            for sign in ["", "-"] {
                let short = format!("{sign}3e{scale}");
                let padded = format!("{sign}0030.00E{}", scale - 1);
                for zero in ["0", "-0.00e-2147483648", "+.0E2147483647"] {
                    for subtract in [false, true] {
                        let result = decimal_add(&short, "0", subtract).unwrap();
                        assert_eq!(decimal_add(&padded, zero, subtract).unwrap(), result);
                        assert_eq!(
                            CanonicalNumber::parse(&result).unwrap(),
                            CanonicalNumber::parse(&short).unwrap()
                        );
                        assert_eq!(
                            decimal_add(zero, &padded, subtract).unwrap(),
                            decimal_add("0", &short, subtract).unwrap()
                        );
                    }
                }
                assert_eq!(decimal_add(&short, &padded, true).unwrap(), "0");
                for gap in [0, 1, 126, 127, 128, 256, 257] {
                    let rhs = format!("1e{}", scale + gap);
                    for subtract in [false, true] {
                        let evaluate =
                            |n| decimal_add(n, &rhs, subtract).map_err(|e| e.to_string());
                        assert_eq!(evaluate(&short), evaluate(&padded));
                    }
                }
            }
        }
    }

    #[test]
    fn rejects_invalid_operands_and_unrepresentable_results() {
        for bad in [
            "",
            ".",
            "1e",
            "0e2147483648",
            "1e100000",
            "1e-100002",
            "1e2147483647",
        ] {
            assert!(decimal_add("0", bad, false).is_err());
        }
        assert!(decimal_add("9e99999", "1e99999", false).is_err());
        assert!(decimal_add("1e128", "1", false).is_err());
        assert!(
            decimal_add("1e257", "1", false)
                .unwrap_err()
                .to_string()
                .contains("spread")
        );
        for value in [
            format!("{}e16", "3".repeat(125)),
            format!(".{}", "4".repeat(127)),
            "7".repeat(128),
        ] {
            assert_eq!(decimal_add(&value, "0", false).unwrap(), value);
        }
        assert!(CanonicalNumber::from_scaled_digits(false, vec![10], 0).is_err());
    }

    #[test]
    fn persisted_order_bytes_are_stable() {
        for (literal, bytes) in [
            ("-12.30", &[1, 127, 255, 255, 253, 206, 205, 204, 255][..]),
            ("-0e999", &[2]),
            ("+123e-1", &[3, 128, 0, 0, 2, 49, 50, 51, 0]),
        ] {
            let mut key = Vec::new();
            encode_canonical_number(literal, &mut key).unwrap();
            assert_eq!(key, bytes);
        }
    }

    #[test]
    fn custom_update_uses_the_same_decimal_contract() {
        let expr = UpdateExpr {
            expression: "SET #n = :z - :v".into(),
            expr_attr_names: BTreeMap::from([("#n".into(), "lunar_offset_73".into())]),
            expr_attr_values: BTreeMap::from([
                (":z".into(), AttributeValue::N("-0e999".into())),
                (":v".into(), AttributeValue::N("2500e-3".into())),
            ]),
        };
        let update = CompiledUpdate::compile(&expr).unwrap();
        let schema = simple_schema(TableId(1), "orbits", "pk", false);
        let (item, _) = update
            .apply(
                None,
                &tkey("io", None),
                &schema.key_schema,
                ReturnValues::None,
            )
            .unwrap();
        assert_eq!(item["lunar_offset_73"], AttributeValue::N("-2.5".into()));
    }
}
