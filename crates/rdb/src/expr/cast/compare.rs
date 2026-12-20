//! SQL value ordering, array comparison, and exact-numeric key hashing/equality.

use super::numeric::{as_int_i64, is_num, to_f64};
use contracts::rdb::{RdbValue, parse_decimal};
use std::cmp::Ordering;
use std::hash::{Hash, Hasher};

fn cmp_decimal(
    (an, ae, mut ad): (bool, Option<i128>, impl Iterator<Item = u8>),
    (bn, be, mut bd): (bool, Option<i128>, impl Iterator<Item = u8>),
) -> Ordering {
    let (Some(ae), Some(be)) = (ae, be) else {
        let s = |n, e: Option<i128>| e.map_or(0i8, |_| if n { -1 } else { 1 });
        return s(an, ae).cmp(&s(bn, be));
    };
    if an != bn {
        return bn.cmp(&an);
    }
    let mag = ae.cmp(&be).then_with(|| {
        std::iter::from_fn(|| {
            let (x, y) = (ad.next(), bd.next());
            (x.is_some() || y.is_some()).then(|| x.unwrap_or(b'0').cmp(&y.unwrap_or(b'0')))
        })
        .find(|&o| o != Ordering::Equal)
        .unwrap_or(Ordering::Equal)
    });
    if an { mag.reverse() } else { mag }
}

/// Hash `val` with exact SQL decimal normalization for `Numeric` (and nested `Array`s),
/// leaving non-`Numeric` variants identical to [`RdbValue`]'s derived key hashing.
pub(crate) fn hash_sql_key<H: Hasher>(val: &RdbValue, state: &mut H) {
    match val {
        RdbValue::Numeric(s) => {
            std::mem::discriminant(val).hash(state);
            let Some((neg, _, exp, digs)) = parse_decimal(s) else {
                1u8.hash(state);
                s.hash(state);
                return;
            };
            0u8.hash(state);
            let Some(e) = exp else {
                0u8.hash(state);
                return;
            };
            if neg { 1u8 } else { 2u8 }.hash(state);
            e.hash(state);
            let mut pending_zeros = 0usize;
            for d in digs {
                if d == b'0' {
                    pending_zeros += 1;
                } else {
                    if pending_zeros != 0 {
                        0u8.hash(state);
                        pending_zeros.hash(state);
                        pending_zeros = 0;
                    }
                    d.hash(state);
                }
            }
            0xFFu8.hash(state);
        }
        RdbValue::Array(elems) => {
            std::mem::discriminant(val).hash(state);
            elems.len().hash(state);
            for elem in elems {
                hash_sql_key(elem, state);
            }
        }
        other => other.hash(state),
    }
}

/// Key equality matching [`hash_sql_key`], comparing finite `Numeric` values with exact
/// decimal semantics and preserving existing equality for non-`Numeric` variants.
pub(crate) fn sql_key_eq(a: &RdbValue, b: &RdbValue) -> bool {
    match (a, b) {
        (RdbValue::Numeric(sa), RdbValue::Numeric(sb)) => {
            sa == sb || compare_exact_numeric(a, b) == Some(Ordering::Equal)
        }
        (RdbValue::Array(xa), RdbValue::Array(xb)) => {
            xa.len() == xb.len() && xa.iter().zip(xb).all(|(x, y)| sql_key_eq(x, y))
        }
        _ => a == b,
    }
}

fn compare_exact_numeric(a: &RdbValue, b: &RdbValue) -> Option<Ordering> {
    let cmp_num_int = |s: &str, v: &RdbValue| {
        let n = as_int_i64(v)?;
        let (neg, _, exp, digs) = parse_decimal(s)?;
        let mut rem = n.unsigned_abs();
        let log = rem.checked_ilog10();
        let mut p = log.map_or(0, |l| 10u64.pow(l));
        let idigs = std::iter::from_fn(move || {
            (rem != 0).then(|| {
                let d = b'0' + (rem / p) as u8;
                rem %= p;
                p /= 10;
                d
            })
        });
        let b = (n < 0, log.map(|l| i128::from(l) + 1), idigs);
        Some(cmp_decimal((neg, exp, digs), b))
    };
    match (a, b) {
        (RdbValue::Numeric(sa), RdbValue::Numeric(sb)) => {
            let (an, _, ae, ad) = parse_decimal(sa)?;
            let (bn, _, be, bd) = parse_decimal(sb)?;
            Some(cmp_decimal((an, ae, ad), (bn, be, bd)))
        }
        (RdbValue::Numeric(sa), other) => cmp_num_int(sa, other),
        (other, RdbValue::Numeric(sb)) => cmp_num_int(sb, other).map(Ordering::reverse),
        _ => None,
    }
}

fn next_array_leaf<'a>(
    cur: &mut std::slice::Iter<'a, RdbValue>,
    stack: &mut Vec<std::slice::Iter<'a, RdbValue>>,
) -> Option<&'a RdbValue> {
    loop {
        match cur.next() {
            Some(RdbValue::Array(inner)) => {
                stack.push(std::mem::replace(cur, inner.iter()));
            }
            Some(leaf) => return Some(leaf),
            None => *cur = stack.pop()?,
        }
    }
}

fn array_depth(root: &[RdbValue]) -> usize {
    let mut max_depth = 1;
    let mut stack = vec![(root, 1usize)];
    while let Some((elems, depth)) = stack.pop() {
        max_depth = max_depth.max(depth);
        for elem in elems {
            if let RdbValue::Array(inner) = elem {
                stack.push((inner, depth + 1));
            }
        }
    }
    max_depth
}

fn compare_array_shape(a: &[RdbValue], b: &[RdbValue]) -> Ordering {
    let mut stack = vec![(Some(a), Some(b))];
    while let Some((x, y)) = stack.pop() {
        match (x, y) {
            (Some(xs), Some(ys)) => {
                let ord = xs.len().cmp(&ys.len());
                if ord != Ordering::Equal {
                    return ord;
                }
                for (ex, ey) in xs.iter().zip(ys.iter()).rev() {
                    match (ex, ey) {
                        (RdbValue::Array(a), RdbValue::Array(b)) => stack.push((Some(a), Some(b))),
                        (RdbValue::Array(a), _) => stack.push((Some(a), None)),
                        (_, RdbValue::Array(b)) => stack.push((None, Some(b))),
                        _ => {}
                    }
                }
            }
            (Some(_), None) => return Ordering::Greater,
            (None, Some(_)) => return Ordering::Less,
            (None, None) => {}
        }
    }
    Ordering::Equal
}

fn compare_arrays(a: &[RdbValue], b: &[RdbValue]) -> Ordering {
    let (mut ca, mut cb) = (a.iter(), b.iter());
    let (mut sa, mut sb) = (Vec::new(), Vec::new());
    loop {
        match (
            next_array_leaf(&mut ca, &mut sa),
            next_array_leaf(&mut cb, &mut sb),
        ) {
            (Some(la), Some(lb)) => {
                let ord = compare_values(la, lb);
                if ord != Ordering::Equal {
                    return ord;
                }
            }
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (None, None) => break,
        }
    }
    if a.iter().chain(b).all(|v| !matches!(v, RdbValue::Array(_))) {
        return Ordering::Equal;
    }
    array_depth(a)
        .cmp(&array_depth(b))
        .then_with(|| compare_array_shape(a, b))
}

/// Compare two SQL values (treating numeric types uniformly; NULL sorts last by default).
pub fn compare_values(a: &RdbValue, b: &RdbValue) -> Ordering {
    if let (Some(x), Some(y)) = (as_int_i64(a), as_int_i64(b)) {
        return x.cmp(&y);
    }
    match (a, b) {
        (RdbValue::Null, RdbValue::Null) => Ordering::Equal,
        (RdbValue::Null, _) => Ordering::Greater,
        (_, RdbValue::Null) => Ordering::Less,
        (RdbValue::Bool(x), RdbValue::Bool(y)) => x.cmp(y),
        (a, b) if is_num(a) && is_num(b) => {
            if let Some(ord) = compare_exact_numeric(a, b) {
                return ord;
            }
            to_f64(a)
                .unwrap_or(0.0)
                .total_cmp(&to_f64(b).unwrap_or(0.0))
        }
        (RdbValue::Text(x), RdbValue::Text(y)) | (RdbValue::Jsonb(x), RdbValue::Jsonb(y)) => {
            x.cmp(y)
        }
        (RdbValue::Bytea(x), RdbValue::Bytea(y)) => x.cmp(y),
        (RdbValue::Uuid(x), RdbValue::Uuid(y)) => x.cmp(y),
        (
            RdbValue::Timestamp(x) | RdbValue::Timestamptz(x),
            RdbValue::Timestamp(y) | RdbValue::Timestamptz(y),
        ) => x.cmp(y),
        (RdbValue::Vector(x), RdbValue::Vector(y)) => x
            .iter()
            .zip(y)
            .map(|(a, b)| a.total_cmp(b))
            .find(|&o| o != Ordering::Equal)
            .unwrap_or_else(|| x.len().cmp(&y.len())),
        (RdbValue::Array(x), RdbValue::Array(y)) => compare_arrays(x, y),
        _ => a
            .to_pg_text()
            .unwrap_or_default()
            .cmp(&b.to_pg_text().unwrap_or_default()),
    }
}
