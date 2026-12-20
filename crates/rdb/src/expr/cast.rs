//! SQL type casting, literal parsing (`vector`, `uuid`, `timestamp`, `bytea`),
//! value ordering, and `LIKE`/`ILIKE` pattern matching.

use super::jsonb::validate_jsonb;
pub use contracts::rdb::parse_vector_text;
use contracts::rdb::{RdbColumnType, RdbError, RdbResult, RdbValue};
use std::cmp::Ordering;

/// Cast or coerce `val` to `target` column type with PostgreSQL-compatible error codes (`22P02`).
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
            let v = to_i64(val)?;
            let n = i16::try_from(v)
                .map_err(|_| RdbError::invalid_text_rep("smallint out of range"))?;
            Ok(RdbValue::Int2(n))
        }
        RdbColumnType::Int4 => {
            let v = to_i64(val)?;
            let n =
                i32::try_from(v).map_err(|_| RdbError::invalid_text_rep("integer out of range"))?;
            Ok(RdbValue::Int4(n))
        }
        RdbColumnType::Int8 => Ok(RdbValue::Int8(to_i64(val)?)),
        RdbColumnType::Float4 => Ok(RdbValue::Float4(to_f64(val)? as f32)),
        RdbColumnType::Float8 => Ok(RdbValue::Float8(to_f64(val)?)),
        RdbColumnType::Numeric => match val {
            RdbValue::Numeric(s) => Ok(RdbValue::Numeric(s.clone())),
            RdbValue::Int2(v) => Ok(RdbValue::Numeric(v.to_string())),
            RdbValue::Int4(v) => Ok(RdbValue::Numeric(v.to_string())),
            RdbValue::Int8(v) => Ok(RdbValue::Numeric(v.to_string())),
            RdbValue::Float4(v) => Ok(RdbValue::Numeric(v.to_string())),
            RdbValue::Float8(v) => Ok(RdbValue::Numeric(v.to_string())),
            RdbValue::Text(s) => {
                let t = s.trim();
                t.parse::<f64>().map_err(|_| invalid_numeric(s))?;
                Ok(RdbValue::Numeric(t.to_owned()))
            }
            _ => Err(RdbError::datatype_mismatch("cannot cast value to numeric")),
        },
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

pub fn to_i64(val: &RdbValue) -> RdbResult<i64> {
    match val {
        RdbValue::Int2(v) => Ok(*v as i64),
        RdbValue::Int4(v) => Ok(*v as i64),
        RdbValue::Int8(v) => Ok(*v),
        RdbValue::Float4(v) => Ok(*v as i64),
        RdbValue::Float8(v) => Ok(*v as i64),
        RdbValue::Numeric(s) | RdbValue::Text(s) => s.trim().parse::<i64>().map_err(|_| {
            RdbError::invalid_text_rep(format!("invalid input syntax for type integer: \"{s}\""))
        }),
        RdbValue::Bool(b) => Ok(i64::from(*b)),
        _ => Err(RdbError::datatype_mismatch("expected integer value")),
    }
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

pub fn to_vector(val: &RdbValue) -> RdbResult<Vec<f32>> {
    match val {
        RdbValue::Vector(v) => Ok(v.clone()),
        RdbValue::Text(s) => parse_vector_text(s),
        RdbValue::Array(elems) => elems.iter().map(|e| to_f64(e).map(|f| f as f32)).collect(),
        _ => Err(RdbError::datatype_mismatch("expected vector value")),
    }
}

pub fn parse_uuid(raw: &str) -> RdbResult<[u8; 16]> {
    let cleaned: String = raw.trim().chars().filter(|&c| c != '-').collect();
    if cleaned.len() != 32 {
        return Err(RdbError::invalid_text_rep(format!(
            "invalid input syntax for type uuid: \"{raw}\""
        )));
    }
    let bytes = model::hex::decode_vec(&cleaned)
        .map_err(|_| RdbError::invalid_text_rep(format!("invalid uuid: \"{raw}\"")))?;
    let mut arr = [0u8; 16];
    arr.copy_from_slice(&bytes);
    Ok(arr)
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

pub(super) fn invalid_numeric(raw: &str) -> RdbError {
    RdbError::invalid_text_rep(format!("invalid input syntax for type numeric: \"{raw}\""))
}

/// Borrowed exact finite base-10 decimal (`sign * 0.<digits> * 10^exponent`).
/// Preserves the trimmed unsigned `magnitude` slice for scale-preserving unary operations
/// without imposing `CanonicalNumber`'s 128-byte / 100k-exponent limits.
#[derive(Clone, Copy)]
pub(super) struct ExactDecimal<'a> {
    pub(super) negative: bool,
    pub(super) magnitude: &'a str,
    exponent: i128,
    int_sig: &'a [u8],
    frac_sig: &'a [u8],
}

impl<'a> ExactDecimal<'a> {
    pub(super) fn parse(raw: &'a str) -> Option<Self> {
        let trimmed = raw.trim();
        let (negative, magnitude) = match trimmed.as_bytes().first()? {
            b'-' => (true, &trimmed[1..]),
            b'+' => (false, &trimmed[1..]),
            _ => (false, trimmed),
        };
        let (mantissa, explicit_exp) = match magnitude.find(['e', 'E']) {
            Some(i) => (&magnitude[..i], magnitude[i + 1..].parse::<i128>().ok()?),
            None => (magnitude, 0),
        };
        let (int_part, frac_part) = match mantissa.find('.') {
            Some(i) => (&mantissa[..i], &mantissa[i + 1..]),
            None => (mantissa, ""),
        };
        if (int_part.is_empty() && frac_part.is_empty())
            || !int_part.bytes().all(|b| b.is_ascii_digit())
            || !frac_part.bytes().all(|b| b.is_ascii_digit())
        {
            return None;
        }
        let int_b = int_part.as_bytes();
        let frac_b = frac_part.as_bytes();
        let Some(first) = int_b.iter().chain(frac_b).position(|&b| b != b'0') else {
            return Some(Self {
                negative: false,
                magnitude,
                exponent: 0,
                int_sig: b"",
                frac_sig: b"",
            });
        };
        let last_rev = int_b
            .iter()
            .chain(frac_b)
            .rev()
            .position(|&b| b != b'0')
            .unwrap_or(0);
        let last = int_b.len() + frac_b.len() - 1 - last_rev;
        let shift = i128::try_from(int_b.len()).ok()? - i128::try_from(first).ok()?;
        let exponent = explicit_exp.checked_add(shift)?;
        let (int_sig, frac_sig) = if first < int_b.len() {
            let int_end = (last + 1).min(int_b.len());
            let frac_end = (last + 1).saturating_sub(int_b.len());
            (&int_b[first..int_end], &frac_b[..frac_end])
        } else {
            (
                &b""[..],
                &frac_b[first - int_b.len()..last + 1 - int_b.len()],
            )
        };
        Some(Self {
            negative,
            magnitude,
            exponent,
            int_sig,
            frac_sig,
        })
    }

    fn from_i64(n: i64, buf: &'a mut [u8; 20]) -> Self {
        let mut v = n.unsigned_abs();
        if v == 0 {
            return Self {
                negative: false,
                magnitude: "0",
                exponent: 0,
                int_sig: b"",
                frac_sig: b"",
            };
        }
        let mut start = buf.len();
        while v > 0 {
            start -= 1;
            buf[start] = b'0' + (v % 10) as u8;
            v /= 10;
        }
        let raw_len = buf.len() - start;
        let mut end = buf.len();
        while end > start && buf[end - 1] == b'0' {
            end -= 1;
        }
        Self {
            negative: n < 0,
            magnitude: "",
            exponent: raw_len as i128,
            int_sig: &buf[start..end],
            frac_sig: b"",
        }
    }

    pub(super) fn is_zero(self) -> bool {
        self.int_sig.is_empty() && self.frac_sig.is_empty()
    }
}

impl Ord for ExactDecimal<'_> {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self.is_zero(), other.is_zero()) {
            (true, true) => return Ordering::Equal,
            (true, false) => {
                return if other.negative {
                    Ordering::Greater
                } else {
                    Ordering::Less
                };
            }
            (false, true) => {
                return if self.negative {
                    Ordering::Less
                } else {
                    Ordering::Greater
                };
            }
            (false, false) => {}
        }
        match (self.negative, other.negative) {
            (true, false) => return Ordering::Less,
            (false, true) => return Ordering::Greater,
            _ => {}
        }
        let mag_ord = self.exponent.cmp(&other.exponent).then_with(|| {
            self.int_sig
                .iter()
                .chain(self.frac_sig)
                .cmp(other.int_sig.iter().chain(other.frac_sig))
        });
        if self.negative {
            mag_ord.reverse()
        } else {
            mag_ord
        }
    }
}

impl PartialOrd for ExactDecimal<'_> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl PartialEq for ExactDecimal<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Eq for ExactDecimal<'_> {}

fn compare_exact_numeric(a: &RdbValue, b: &RdbValue) -> Option<Ordering> {
    let exact_int = |v: &RdbValue| match v {
        RdbValue::Int2(n) => Some(i64::from(*n)),
        RdbValue::Int4(n) => Some(i64::from(*n)),
        RdbValue::Int8(n) => Some(*n),
        _ => None,
    };
    match (a, b) {
        (RdbValue::Numeric(sa), RdbValue::Numeric(sb)) => {
            Some(ExactDecimal::parse(sa)?.cmp(&ExactDecimal::parse(sb)?))
        }
        (RdbValue::Numeric(sa), other) => {
            let mut buf = [0u8; 20];
            Some(ExactDecimal::parse(sa)?.cmp(&ExactDecimal::from_i64(exact_int(other)?, &mut buf)))
        }
        (other, RdbValue::Numeric(sb)) => {
            let mut buf = [0u8; 20];
            Some(ExactDecimal::from_i64(exact_int(other)?, &mut buf).cmp(&ExactDecimal::parse(sb)?))
        }
        _ => None,
    }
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
        (
            RdbValue::Int2(_)
            | RdbValue::Int4(_)
            | RdbValue::Int8(_)
            | RdbValue::Float4(_)
            | RdbValue::Float8(_)
            | RdbValue::Numeric(_),
            RdbValue::Int2(_)
            | RdbValue::Int4(_)
            | RdbValue::Int8(_)
            | RdbValue::Float4(_)
            | RdbValue::Float8(_)
            | RdbValue::Numeric(_),
        ) => {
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
        _ => a
            .to_pg_text()
            .unwrap_or_default()
            .cmp(&b.to_pg_text().unwrap_or_default()),
    }
}

/// SQL `LIKE` / `ILIKE` matcher supporting `%` and `_` wildcards.
pub fn like_match(text: &str, pattern: &str, case_insensitive: bool) -> bool {
    let t_low = (case_insensitive && !text.is_ascii()).then(|| text.to_lowercase());
    let p_low = (case_insensitive && !pattern.is_ascii()).then(|| pattern.to_lowercase());
    let fold = case_insensitive && (t_low.is_none() || p_low.is_none());
    let mut segs = p_low.as_deref().unwrap_or(pattern).split('%');
    let Some(rest) = strip_like_seg(
        t_low.as_deref().unwrap_or(text),
        segs.next().unwrap_or_default(),
        fold,
        false,
    ) else {
        return false;
    };
    let Some(last) = segs.next_back() else {
        return rest.is_empty();
    };
    let Some(mut mid) = strip_like_seg(rest, last, fold, true) else {
        return false;
    };
    segs.filter(|s| !s.is_empty()).all(|seg| {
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
    })
}

fn strip_like_seg<'a>(t: &'a str, seg: &str, fold: bool, rev: bool) -> Option<&'a str> {
    let (mut tc, mut sc) = (t.chars(), seg.chars());
    while let Some(p) = if rev { sc.next_back() } else { sc.next() } {
        let c = if rev { tc.next_back()? } else { tc.next()? };
        if p != '_' && p != c && !(fold && p.eq_ignore_ascii_case(&c)) {
            return None;
        }
    }
    Some(tc.as_str())
}
