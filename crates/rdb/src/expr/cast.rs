//! SQL type casting, literal parsing (`vector`, `uuid`, `timestamp`, `bytea`),
//! value ordering, and `LIKE`/`ILIKE` pattern matching.

use super::jsonb::validate_jsonb;
pub use contracts::rdb::parse_vector_text;
use contracts::rdb::{
    RdbColumnType, RdbError, RdbErrorCode, RdbResult, RdbValue, check_float_range,
    parse_float4_text, parse_float8_text, parse_int2_text, parse_int4_text, parse_int8_text,
    parse_numeric_text,
};
pub(super) use contracts::rdb::{invalid_numeric, parse_decimal};
use std::borrow::Cow;
use std::cmp::Ordering;
use std::hash::{Hash, Hasher};

fn is_num(v: &RdbValue) -> bool {
    matches!(
        v,
        RdbValue::Int2(_)
            | RdbValue::Int4(_)
            | RdbValue::Int8(_)
            | RdbValue::Float4(_)
            | RdbValue::Float8(_)
            | RdbValue::Numeric(_)
    )
}

/// Cast or coerce `val` to `target` column type with PostgreSQL-compatible error codes (`22P02`, `22003`).
pub fn cast_value(val: &RdbValue, target: &RdbColumnType) -> RdbResult<RdbValue> {
    if val.is_null() {
        return Ok(RdbValue::Null);
    }
    match target {
        RdbColumnType::Bool => match val {
            RdbValue::Bool(b) => Ok(RdbValue::Bool(*b)),
            RdbValue::Int2(v) => Ok(RdbValue::Bool(*v != 0)),
            RdbValue::Int4(v) => Ok(RdbValue::Bool(*v != 0)),
            RdbValue::Int8(v) => Ok(RdbValue::Bool(*v != 0)),
            RdbValue::Text(s) => match s.trim().to_ascii_lowercase().as_str() {
                "true" | "t" | "1" | "yes" | "y" | "on" => Ok(RdbValue::Bool(true)),
                "false" | "f" | "0" | "no" | "n" | "off" => Ok(RdbValue::Bool(false)),
                _ => Err(RdbError::invalid_text_rep(format!(
                    "invalid input syntax for type boolean: \"{s}\""
                ))),
            },
            _ => Err(RdbError::datatype_mismatch("cannot cast value to boolean")),
        },
        RdbColumnType::Int2 => {
            Ok(RdbValue::Int2(
                cast_int(val, "smallint", i16::MIN.into(), i16::MAX.into())? as i16,
            ))
        }
        RdbColumnType::Int4 => {
            Ok(RdbValue::Int4(
                cast_int(val, "integer", i32::MIN.into(), i32::MAX.into())? as i32,
            ))
        }
        RdbColumnType::Int8 => Ok(RdbValue::Int8(to_i64(val)?)),
        RdbColumnType::Float4 => cast_float(val, true, true),
        RdbColumnType::Float8 => cast_float(val, false, true),
        RdbColumnType::Numeric => {
            if !is_num(val) && !matches!(val, RdbValue::Text(_)) {
                return Err(RdbError::datatype_mismatch("cannot cast value to numeric"));
            }
            let s = val.to_pg_text_cow().unwrap_or_default();
            Ok(RdbValue::Numeric(parse_numeric_text(&s)?))
        }
        RdbColumnType::Text => Ok(RdbValue::Text(val.to_pg_text().unwrap_or_default())),
        RdbColumnType::Bytea => match val {
            RdbValue::Bytea(b) => Ok(RdbValue::Bytea(b.clone())),
            RdbValue::Text(s) => {
                if let Some(hex) = s.strip_prefix("\\x").or_else(|| s.strip_prefix("\\X")) {
                    let bytes = model::hex::decode_vec(hex)
                        .map_err(|_| RdbError::invalid_text_rep("invalid bytea hex literal"))?;
                    Ok(RdbValue::Bytea(bytes))
                } else {
                    Ok(RdbValue::Bytea(s.as_bytes().to_vec()))
                }
            }
            _ => Err(RdbError::datatype_mismatch("cannot cast value to bytea")),
        },
        RdbColumnType::Jsonb => match val {
            RdbValue::Jsonb(s) | RdbValue::Text(s) => Ok(RdbValue::Jsonb(validate_jsonb(s)?)),
            _ => Err(RdbError::datatype_mismatch("cannot cast value to jsonb")),
        },
        RdbColumnType::Uuid => match val {
            RdbValue::Uuid(u) => Ok(RdbValue::Uuid(*u)),
            RdbValue::Text(s) => Ok(RdbValue::Uuid(parse_uuid(s)?)),
            _ => Err(RdbError::datatype_mismatch("cannot cast value to uuid")),
        },
        RdbColumnType::Timestamp => Ok(RdbValue::Timestamp(to_timestamp_us(val)?)),
        RdbColumnType::Timestamptz => Ok(RdbValue::Timestamptz(to_timestamp_us(val)?)),
        RdbColumnType::Vector(expected_dim) => {
            let vec = to_vector(val)?;
            if let Some(dim) = expected_dim
                && vec.len() != *dim as usize
            {
                return Err(RdbError::invalid_text_rep(format!(
                    "expected {dim} dimensions, not {}",
                    vec.len()
                )));
            }
            Ok(RdbValue::Vector(vec))
        }
        RdbColumnType::Array(inner) => match val {
            RdbValue::Array(elems) => {
                let mut out = Vec::with_capacity(elems.len());
                for e in elems {
                    out.push(cast_value(e, inner)?);
                }
                Ok(RdbValue::Array(out))
            }
            _ => Err(RdbError::datatype_mismatch("cannot cast value to array")),
        },
    }
}

fn cast_int(val: &RdbValue, ty: &str, min: i64, max: i64) -> RdbResult<i64> {
    let n = match val {
        RdbValue::Int2(v) => Some(i64::from(*v)),
        RdbValue::Int4(v) => Some(i64::from(*v)),
        RdbValue::Int8(v) => Some(*v),
        RdbValue::Bool(b) => Some(i64::from(*b)),
        RdbValue::Float4(_) | RdbValue::Float8(_) => {
            // `-2^63` and `+2^63` are both exact in IEEE 754 `f64`; `i64::MAX` is not.
            let (rounded, lo) = (to_f64(val)?.round_ties_even(), i64::MIN as f64);
            (lo..-lo).contains(&rounded).then_some(rounded as i64)
        }
        RdbValue::Numeric(s) => {
            let (neg, _, exp, mut digs) = parse_decimal(s).ok_or_else(|| invalid_numeric(s))?;
            let e = exp.unwrap_or(-1);
            (e < 20).then_some(()).and_then(|()| {
                let mut d = || digs.next().map_or(0, |b| u64::from(b - b'0'));
                let mag = (0..e).fold(0u64, |m, _| m * 10 + d()) + u64::from(e >= 0 && d() >= 5);
                let v = if neg { mag.wrapping_neg() } else { mag } as i64;
                (mag <= i64::MAX as u64 + u64::from(neg)).then_some(v)
            })
        }
        RdbValue::Text(s) => {
            return match ty {
                "smallint" => parse_int2_text(s).map(i64::from),
                "integer" => parse_int4_text(s).map(i64::from),
                _ => parse_int8_text(s),
            };
        }
        _ => return Err(RdbError::datatype_mismatch("expected integer value")),
    };
    n.filter(|v| (min..=max).contains(v)).ok_or_else(|| {
        RdbError::new(
            RdbErrorCode::NumericValueOutOfRange,
            format!("{ty} out of range"),
        )
    })
}

fn cast_float(val: &RdbValue, f32_target: bool, check_underflow: bool) -> RdbResult<RdbValue> {
    let int_val = match val {
        RdbValue::Int2(v) => Some(i64::from(*v)),
        RdbValue::Int4(v) => Some(i64::from(*v)),
        RdbValue::Int8(v) => Some(*v),
        _ => None,
    };
    if let Some(v) = int_val {
        return Ok(if f32_target {
            RdbValue::Float4(v as f32)
        } else {
            RdbValue::Float8(v as f64)
        });
    }
    match val {
        RdbValue::Float4(v) => Ok(if f32_target {
            RdbValue::Float4(*v)
        } else {
            RdbValue::Float8(*v as f64)
        }),
        RdbValue::Float8(v) if !f32_target => Ok(RdbValue::Float8(*v)),
        RdbValue::Float8(v) => {
            let out = *v as f32;
            check_float_range(
                "real",
                v.is_finite() && *v != 0.0,
                out.is_finite(),
                out == 0.0,
                check_underflow,
            )?;
            Ok(RdbValue::Float4(out))
        }
        RdbValue::Numeric(s) | RdbValue::Text(s) => {
            if f32_target {
                parse_float4_text(s, check_underflow).map(RdbValue::Float4)
            } else {
                parse_float8_text(s, check_underflow).map(RdbValue::Float8)
            }
        }
        _ => Err(RdbError::datatype_mismatch("expected numeric value")),
    }
}

pub fn to_i64(val: &RdbValue) -> RdbResult<i64> {
    cast_int(val, "bigint", i64::MIN, i64::MAX)
}

pub fn to_f64(val: &RdbValue) -> RdbResult<f64> {
    match val {
        RdbValue::Int2(v) => Ok(*v as f64),
        RdbValue::Int4(v) => Ok(*v as f64),
        RdbValue::Int8(v) => Ok(*v as f64),
        RdbValue::Float4(v) => Ok(*v as f64),
        RdbValue::Float8(v) => Ok(*v),
        RdbValue::Numeric(s) | RdbValue::Text(s) => s.trim().parse::<f64>().map_err(|_| {
            RdbError::invalid_text_rep(format!(
                "invalid input syntax for type double precision: \"{s}\""
            ))
        }),
        _ => Err(RdbError::datatype_mismatch("expected numeric value")),
    }
}

/// Convert a numeric value to `f64` using the same checked range rules as explicit `FLOAT8` casts.
pub(super) fn to_f64_checked(val: &RdbValue) -> RdbResult<f64> {
    match cast_float(val, false, true)? {
        RdbValue::Float8(v) => Ok(v),
        _ => unreachable!(),
    }
}

pub fn to_vector(val: &RdbValue) -> RdbResult<Vec<f32>> {
    let nonempty = |len: usize| {
        (len != 0)
            .then_some(())
            .ok_or_else(|| RdbError::invalid_text_rep("vector must have at least 1 dimension"))
    };
    let finite = |f: f32| {
        f.is_finite()
            .then_some(f)
            .ok_or_else(|| RdbError::invalid_text_rep("vector components must be finite"))
    };
    match val {
        RdbValue::Vector(v) => {
            nonempty(v.len())?;
            for &f in v {
                finite(f)?;
            }
            Ok(v.clone())
        }
        RdbValue::Text(s) => parse_vector_text(s),
        RdbValue::Array(elems) => {
            nonempty(elems.len())?;
            elems
                .iter()
                .map(|e| match cast_float(e, true, false)? {
                    RdbValue::Float4(f) => finite(f),
                    _ => unreachable!(),
                })
                .collect()
        }
        _ => Err(RdbError::datatype_mismatch("expected vector value")),
    }
}

pub fn parse_uuid(raw: &str) -> RdbResult<[u8; 16]> {
    let err =
        || RdbError::invalid_text_rep(format!("invalid input syntax for type uuid: \"{raw}\""));
    let trimmed = raw.trim();
    let body = match trimmed.strip_prefix('{') {
        Some(rest) => rest.strip_suffix('}').ok_or_else(err)?,
        None => trimmed,
    };
    let (mut bytes, mut out) = (body.bytes(), [0u8; 16]);
    for pos in 0..32usize {
        let mut b = bytes.next().ok_or_else(err)?;
        if b == b'-' && pos != 0 && pos.is_multiple_of(4) {
            b = bytes.next().ok_or_else(err)?;
        }
        let d = model::hex::nibble(b).ok_or_else(err)?;
        out[pos / 2] |= d << if pos.is_multiple_of(2) { 4 } else { 0 };
    }
    bytes.next().map_or(Ok(out), |_| Err(err()))
}

pub fn to_timestamp_us(val: &RdbValue) -> RdbResult<i64> {
    match val {
        RdbValue::Timestamp(us) | RdbValue::Timestamptz(us) => Ok(*us),
        RdbValue::Int8(n) => Ok(*n),
        RdbValue::Int4(n) => Ok(*n as i64),
        RdbValue::Text(s) => contracts::rdb::parse_timestamp_text(s),
        _ => Err(RdbError::datatype_mismatch("expected timestamp value")),
    }
}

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
            sa == sb
                || match (parse_decimal(sa), parse_decimal(sb)) {
                    (Some((an, _, ae, ad)), Some((bn, _, be, bd))) => {
                        cmp_decimal((an, ae, ad), (bn, be, bd)) == Ordering::Equal
                    }
                    _ => false,
                }
        }
        (RdbValue::Array(xa), RdbValue::Array(xb)) => {
            xa.len() == xb.len() && xa.iter().zip(xb).all(|(x, y)| sql_key_eq(x, y))
        }
        _ => a == b,
    }
}

fn compare_exact_numeric(a: &RdbValue, b: &RdbValue) -> Option<Ordering> {
    let cmp_num_int = |s: &str, v: &RdbValue| {
        matches!(v, RdbValue::Int2(_) | RdbValue::Int4(_) | RdbValue::Int8(_)).then_some(())?;
        let n = to_i64(v).ok()?;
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
                    let ox = match ex {
                        RdbValue::Array(inner) => Some(inner.as_slice()),
                        _ => None,
                    };
                    let oy = match ey {
                        RdbValue::Array(inner) => Some(inner.as_slice()),
                        _ => None,
                    };
                    if ox.is_some() || oy.is_some() {
                        stack.push((ox, oy));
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
    if a.iter().all(|v| !matches!(v, RdbValue::Array(_)))
        && b.iter().all(|v| !matches!(v, RdbValue::Array(_)))
    {
        return Ordering::Equal;
    }
    array_depth(a)
        .cmp(&array_depth(b))
        .then_with(|| compare_array_shape(a, b))
}

/// Compare two SQL values (treating numeric types uniformly; NULL sorts last by default).
pub fn compare_values(a: &RdbValue, b: &RdbValue) -> Ordering {
    match (a, b) {
        (RdbValue::Null, RdbValue::Null) => Ordering::Equal,
        (RdbValue::Null, _) => Ordering::Greater,
        (_, RdbValue::Null) => Ordering::Less,
        (RdbValue::Bool(x), RdbValue::Bool(y)) => x.cmp(y),
        (
            RdbValue::Int2(_) | RdbValue::Int4(_) | RdbValue::Int8(_),
            RdbValue::Int2(_) | RdbValue::Int4(_) | RdbValue::Int8(_),
        ) => to_i64(a).unwrap_or(0).cmp(&to_i64(b).unwrap_or(0)),
        (a, b) if is_num(a) && is_num(b) => {
            if let Some(ord) = compare_exact_numeric(a, b) {
                return ord;
            }
            let fa = to_f64(a).unwrap_or(0.0);
            let fb = to_f64(b).unwrap_or(0.0);
            fa.total_cmp(&fb)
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
        (RdbValue::Array(x), RdbValue::Array(y)) => compare_arrays(x, y),
        _ => a
            .to_pg_text()
            .unwrap_or_default()
            .cmp(&b.to_pg_text().unwrap_or_default()),
    }
}

enum LikeSeg<'a> {
    Literal(Cow<'a, str>),
    Pattern(Vec<Option<char>>),
}

pub(super) fn like_match_values(
    left: &RdbValue,
    right: &RdbValue,
    case_insensitive: bool,
) -> RdbResult<bool> {
    if matches!(left, RdbValue::Bytea(_)) || matches!(right, RdbValue::Bytea(_)) {
        if case_insensitive {
            return Err(RdbError::new(
                RdbErrorCode::UndefinedFunction,
                "operator does not exist: bytea ~~* bytea",
            ));
        }
        fn as_bytes(v: &RdbValue) -> RdbResult<Cow<'_, [u8]>> {
            if let RdbValue::Bytea(b) = v {
                return Ok(Cow::Borrowed(b.as_slice()));
            }
            match cast_value(v, &RdbColumnType::Bytea)? {
                RdbValue::Bytea(b) => Ok(Cow::Owned(b)),
                _ => unreachable!(),
            }
        }
        return like_match_bytes(&as_bytes(left)?, &as_bytes(right)?);
    }
    like_match(
        &left.to_pg_text_cow().unwrap_or_default(),
        &right.to_pg_text_cow().unwrap_or_default(),
        case_insensitive,
    )
}

fn invalid_like_escape() -> RdbError {
    RdbError::new(
        RdbErrorCode::InvalidEscapeSequence,
        "LIKE pattern must not end with escape character",
    )
}

fn like_match_bytes(text: &[u8], pattern: &[u8]) -> RdbResult<bool> {
    let mut segs = Vec::new();
    let mut cur = Vec::new();
    let mut it = pattern.iter().copied();
    while let Some(b) = it.next() {
        match b {
            b'%' => segs.push(std::mem::take(&mut cur)),
            b'\\' => cur.push(Some(it.next().ok_or_else(invalid_like_escape)?)),
            b'_' => cur.push(None),
            b => cur.push(Some(b)),
        }
    }
    segs.push(cur);
    let Some((first, rest_segs)) = segs.split_first() else {
        return Ok(false);
    };
    let Some(rest) = strip_byte_seg(text, first, false) else {
        return Ok(false);
    };
    let Some((last, mid_segs)) = rest_segs.split_last() else {
        return Ok(rest.is_empty());
    };
    let Some(mut mid) = strip_byte_seg(rest, last, true) else {
        return Ok(false);
    };
    Ok(mid_segs.iter().filter(|s| !s.is_empty()).all(|seg| {
        (0..=mid.len().saturating_sub(seg.len())).any(|i| {
            if let Some(next) = strip_byte_seg(&mid[i..], seg, false) {
                mid = next;
                true
            } else {
                false
            }
        })
    }))
}

fn strip_byte_seg<'a>(mut t: &'a [u8], seg: &[Option<u8>], rev: bool) -> Option<&'a [u8]> {
    if t.len() < seg.len() {
        return None;
    }
    let mut sc = seg.iter().copied();
    while let Some(p) = if rev { sc.next_back() } else { sc.next() } {
        let (&b, rest) = if rev {
            t.split_last()?
        } else {
            t.split_first()?
        };
        if p.is_some_and(|p| p != b) {
            return None;
        }
        t = rest;
    }
    Some(t)
}

/// SQL `LIKE` / `ILIKE` matcher supporting `%`, `_`, and default `\` escaping.
pub fn like_match(text: &str, pattern: &str, case_insensitive: bool) -> RdbResult<bool> {
    let t_low = (case_insensitive && !text.is_ascii()).then(|| text.to_lowercase());
    let p_low = (case_insensitive && !pattern.is_ascii()).then(|| pattern.to_lowercase());
    let fold = case_insensitive && (t_low.is_none() || p_low.is_none());
    let segs = parse_like_segs(p_low.as_deref().unwrap_or(pattern))?;
    let Some((first, rest_segs)) = segs.split_first() else {
        return Ok(false);
    };
    let Some(rest) = strip_like_seg(t_low.as_deref().unwrap_or(text), first, fold, false) else {
        return Ok(false);
    };
    let Some((last, mid_segs)) = rest_segs.split_last() else {
        return Ok(rest.is_empty());
    };
    let Some(mut mid) = strip_like_seg(rest, last, fold, true) else {
        return Ok(false);
    };
    Ok(mid_segs
        .iter()
        .filter(|s| !matches!(s, LikeSeg::Literal(l) if l.is_empty()))
        .all(|seg| {
            if let LikeSeg::Literal(lit) = seg
                && !fold
            {
                let Some(i) = mid.find(lit.as_ref()) else {
                    return false;
                };
                mid = &mid[i + lit.len()..];
                return true;
            }
            loop {
                if let Some(next) = strip_like_seg(mid, seg, fold, false) {
                    mid = next;
                    return true;
                }
                let mut chars = mid.chars();
                if chars.next().is_none() {
                    return false;
                }
                mid = chars.as_str();
            }
        }))
}

fn parse_like_segs(pat: &str) -> RdbResult<Vec<LikeSeg<'_>>> {
    let mut segs = Vec::new();
    let mut chars = pat.char_indices();
    let mut start = 0;
    let mut lit: Option<String> = None;
    let mut wild: Option<Vec<Option<char>>> = None;
    let flush = |start: usize,
                 end: usize,
                 lit: &mut Option<String>,
                 wild: &mut Option<Vec<Option<char>>>| {
        match (wild.take(), lit.take()) {
            (Some(p), _) => LikeSeg::Pattern(p),
            (None, Some(s)) => LikeSeg::Literal(Cow::Owned(s)),
            (None, None) => LikeSeg::Literal(Cow::Borrowed(&pat[start..end])),
        }
    };
    while let Some((i, ch)) = chars.next() {
        if ch == '%' {
            segs.push(flush(start, i, &mut lit, &mut wild));
            start = i + 1;
            continue;
        }
        let tok = match ch {
            '\\' => Some(chars.next().ok_or_else(invalid_like_escape)?.1),
            '_' => None,
            c => Some(c),
        };
        match (&mut wild, tok) {
            (Some(p), t) => p.push(t),
            (None, None) => {
                let mut p: Vec<Option<char>> = lit
                    .take()
                    .as_deref()
                    .unwrap_or(&pat[start..i])
                    .chars()
                    .map(Some)
                    .collect();
                p.push(None);
                wild = Some(p);
            }
            (None, Some(c)) => match &mut lit {
                Some(s) => s.push(c),
                None if ch == '\\' => {
                    let mut s = pat[start..i].to_owned();
                    s.push(c);
                    lit = Some(s);
                }
                None => {}
            },
        }
    }
    segs.push(flush(start, pat.len(), &mut lit, &mut wild));
    Ok(segs)
}

fn strip_like_seg<'a>(t: &'a str, seg: &LikeSeg<'_>, fold: bool, rev: bool) -> Option<&'a str> {
    let mut tc = t.chars();
    let step = |tc: &mut std::str::Chars<'a>, p: Option<char>| {
        let c = if rev { tc.next_back()? } else { tc.next()? };
        match p {
            None => Some(()),
            Some(p) if p == c || (fold && p.eq_ignore_ascii_case(&c)) => Some(()),
            Some(_) => None,
        }
    };
    match seg {
        LikeSeg::Literal(lit) if !fold => {
            return if rev {
                t.strip_suffix(lit.as_ref())
            } else {
                t.strip_prefix(lit.as_ref())
            };
        }
        LikeSeg::Literal(lit) => {
            let mut sc = lit.chars();
            while let Some(p) = if rev { sc.next_back() } else { sc.next() } {
                step(&mut tc, Some(p))?;
            }
        }
        LikeSeg::Pattern(pat) => {
            let mut sc = pat.iter().copied();
            while let Some(p) = if rev { sc.next_back() } else { sc.next() } {
                step(&mut tc, p)?;
            }
        }
    }
    Some(tc.as_str())
}
