//! Pure SQL boolean-logic, comparison, arithmetic, unary, and vector distance operations.

use super::cast::{
    compare_values, invalid_numeric, parse_decimal, to_f64_checked, to_i64, to_vector_cow,
};
use super::decimal::{division_by_zero, eval_decimal_binary};
use crate::sql::ast::{BinaryOp, Expr, UnaryOp};
use contracts::rdb::{RdbError, RdbErrorCode, RdbResult, RdbValue, check_float_range};
use std::borrow::Cow;
use std::cmp::Ordering;

pub(crate) fn as_bool(v: &RdbValue) -> RdbResult<Option<bool>> {
    match v {
        RdbValue::Null => Ok(None),
        RdbValue::Bool(b) => Ok(Some(*b)),
        _ => Err(RdbError::datatype_mismatch("expected boolean expression")),
    }
}

pub(super) fn eval_logic(op: BinaryOp, lb: Option<bool>, rb: Option<bool>) -> Option<bool> {
    match (op, lb, rb) {
        (BinaryOp::And, Some(false), _) | (BinaryOp::And, _, Some(false)) => Some(false),
        (BinaryOp::And, Some(true), Some(true)) => Some(true),
        (BinaryOp::Or, Some(true), _) | (BinaryOp::Or, _, Some(true)) => Some(true),
        (BinaryOp::Or, Some(false), Some(false)) => Some(false),
        (BinaryOp::And | BinaryOp::Or, _, _) => None,
        _ => unreachable!(),
    }
}

pub(super) fn eval_cmp(op: BinaryOp, cmp: impl FnOnce() -> Ordering) -> Option<bool> {
    Some(match op {
        BinaryOp::Eq => cmp() == Ordering::Equal,
        BinaryOp::NotEq => cmp() != Ordering::Equal,
        BinaryOp::Lt => cmp() == Ordering::Less,
        BinaryOp::LtEq => cmp() != Ordering::Greater,
        BinaryOp::Gt => cmp() == Ordering::Greater,
        BinaryOp::GtEq => cmp() != Ordering::Less,
        _ => return None,
    })
}

pub(super) fn eval_row_comparison(
    op: BinaryOp,
    l_elems: &[Expr],
    r_elems: &[Expr],
    mut compare_pair: impl FnMut(&Expr, &Expr) -> RdbResult<Option<Ordering>>,
) -> RdbResult<RdbValue> {
    if l_elems.len() != r_elems.len() {
        return Err(RdbError::datatype_mismatch(format!(
            "cannot compare rows of different lengths ({} vs {})",
            l_elems.len(),
            r_elems.len()
        )));
    }
    let Some(eq_match) = eval_cmp(op, || Ordering::Equal) else {
        return Err(RdbError::datatype_mismatch(
            "row-value expressions only support comparison operators",
        ));
    };
    let mut saw_null = false;
    for (le, re) in l_elems.iter().zip(r_elems.iter()) {
        match compare_pair(le, re)? {
            None if matches!(op, BinaryOp::Eq | BinaryOp::NotEq) => saw_null = true,
            None => return Ok(RdbValue::Null),
            Some(Ordering::Equal) => {}
            Some(ord) => return Ok(RdbValue::Bool(eval_cmp(op, || ord).unwrap_or(eq_match))),
        }
    }
    Ok(if saw_null {
        RdbValue::Null
    } else {
        RdbValue::Bool(eq_match)
    })
}

#[derive(Clone, Copy)]
pub(super) enum NumericUnaryOp {
    Pos,
    Neg,
    Abs,
}

pub(super) fn eval_unary<'o>(op: UnaryOp, v: Cow<'o, RdbValue>) -> RdbResult<Cow<'o, RdbValue>> {
    match op {
        UnaryOp::Not => Ok(Cow::Owned(
            as_bool(&v)?.map_or(RdbValue::Null, |b| RdbValue::Bool(!b)),
        )),
        UnaryOp::Pos => eval_numeric_unary(v, NumericUnaryOp::Pos),
        UnaryOp::Neg => eval_numeric_unary(v, NumericUnaryOp::Neg),
    }
}

pub(super) fn eval_numeric_unary<'o>(
    v: Cow<'o, RdbValue>,
    op: NumericUnaryOp,
) -> RdbResult<Cow<'o, RdbValue>> {
    macro_rules! int_unary {
        ($n:expr, $var:ident) => {
            match op {
                NumericUnaryOp::Pos => Ok(v),
                NumericUnaryOp::Neg => $n
                    .checked_neg()
                    .map(|x| Cow::Owned(RdbValue::$var(x)))
                    .ok_or_else(integer_overflow),
                NumericUnaryOp::Abs => $n
                    .checked_abs()
                    .map(|x| Cow::Owned(RdbValue::$var(x)))
                    .ok_or_else(integer_overflow),
            }
        };
    }
    macro_rules! float_unary {
        ($f:expr, $var:ident) => {
            Ok(match op {
                NumericUnaryOp::Pos => v,
                NumericUnaryOp::Neg => Cow::Owned(RdbValue::$var(-$f)),
                NumericUnaryOp::Abs => Cow::Owned(RdbValue::$var($f.abs())),
            })
        };
    }
    match &*v {
        RdbValue::Null => Ok(v),
        RdbValue::Int2(n) => int_unary!(*n, Int2),
        RdbValue::Int4(n) => int_unary!(*n, Int4),
        RdbValue::Int8(n) => int_unary!(*n, Int8),
        RdbValue::Float4(f) => float_unary!(*f, Float4),
        RdbValue::Float8(f) => float_unary!(*f, Float8),
        RdbValue::Numeric(s) => {
            let (neg, mag, exp, _) = parse_decimal(s).ok_or_else(|| invalid_numeric(s))?;
            let out_neg = exp.is_some()
                && match op {
                    NumericUnaryOp::Pos => neg,
                    NumericUnaryOp::Neg => !neg,
                    NumericUnaryOp::Abs => false,
                };
            if out_neg == neg && s.len() == mag.len() + usize::from(neg) {
                return Ok(v);
            }
            let out = if out_neg {
                let mut buf = String::with_capacity(mag.len() + 1);
                buf.push('-');
                buf.push_str(mag);
                buf
            } else {
                mag.to_owned()
            };
            Ok(Cow::Owned(RdbValue::Numeric(out)))
        }
        _ => Err(RdbError::datatype_mismatch(match op {
            NumericUnaryOp::Abs => "abs requires numeric argument",
            NumericUnaryOp::Pos | NumericUnaryOp::Neg => "cannot negate non-numeric value",
        })),
    }
}

pub(super) fn eval_scalar_binary<'o>(
    op: BinaryOp,
    lv: Cow<'o, RdbValue>,
    rv: Cow<'o, RdbValue>,
) -> RdbResult<Cow<'o, RdbValue>> {
    if let Some(matched) = eval_cmp(op, || compare_values(&lv, &rv)) {
        return Ok(Cow::Owned(RdbValue::Bool(matched)));
    }
    Ok(Cow::Owned(match op {
        BinaryOp::Concat => {
            match (&*lv, &*rv) {
                (RdbValue::Text(_), RdbValue::Text(r)) if r.is_empty() => return Ok(lv),
                (RdbValue::Text(l), RdbValue::Text(_)) if l.is_empty() => return Ok(rv),
                _ => {}
            }
            let (Some(l), Some(r)) = (into_pg_text_cow(lv), into_pg_text_cow(rv)) else {
                return Ok(Cow::Owned(RdbValue::Null));
            };
            if r.is_empty() {
                RdbValue::Text(l.into_owned())
            } else if l.is_empty() {
                RdbValue::Text(r.into_owned())
            } else {
                RdbValue::Text(match (l, r) {
                    (Cow::Owned(mut l), r) if l.capacity() - l.len() >= r.len() => {
                        l.push_str(&r);
                        l
                    }
                    (l, Cow::Owned(mut r)) if r.capacity() - r.len() >= l.len() => {
                        r.insert_str(0, &l);
                        r
                    }
                    (Cow::Owned(mut l), r) => {
                        l.reserve_exact(r.len());
                        l.push_str(&r);
                        l
                    }
                    (l, r) => {
                        let mut buf = String::with_capacity(l.len() + r.len());
                        buf.push_str(&l);
                        buf.push_str(&r);
                        buf
                    }
                })
            }
        }
        BinaryOp::Add | BinaryOp::Sub | BinaryOp::Mul | BinaryOp::Div | BinaryOp::Mod => {
            eval_arithmetic(op, &lv, &rv)?
        }
        BinaryOp::VecL2 | BinaryOp::VecCosine | BinaryOp::VecInner => {
            let (a, b) = (to_vector_cow(&lv)?, to_vector_cow(&rv)?);
            if a.len() != b.len() {
                return Err(RdbError::invalid_text_rep(format!(
                    "different vector dimensions {} and {}",
                    a.len(),
                    b.len()
                )));
            }
            let dist = match op {
                // pgvector `<->` returns Euclidean (L2) distance = sqrt(sum((a-b)^2)).
                BinaryOp::VecL2 => vector::simd::l2_squared_f32(&a, &b).sqrt(),
                // pgvector `<=>` returns cosine distance = 1 - cosine_similarity.
                BinaryOp::VecCosine => vector::simd::cosine_distance_f32(&a, &b),
                // pgvector `<#>` returns negative inner product = -dot(a, b).
                BinaryOp::VecInner => -vector::simd::dot_f32(&a, &b),
                _ => unreachable!(),
            };
            RdbValue::Float8(dist as f64)
        }
        _ => unreachable!(),
    }))
}

fn into_pg_text_cow(v: Cow<'_, RdbValue>) -> Option<Cow<'_, str>> {
    match v {
        Cow::Borrowed(v) => v.to_pg_text_cow(),
        Cow::Owned(RdbValue::Bool(b)) => Some(Cow::Borrowed(if b { "t" } else { "f" })),
        Cow::Owned(RdbValue::Text(s) | RdbValue::Numeric(s) | RdbValue::Jsonb(s)) => {
            Some(Cow::Owned(s))
        }
        Cow::Owned(v) => v.to_pg_text_cow().map(|s| Cow::Owned(s.into_owned())),
    }
}

fn eval_arithmetic(op: BinaryOp, lv: &RdbValue, rv: &RdbValue) -> RdbResult<RdbValue> {
    let is_int =
        |v: &RdbValue| matches!(v, RdbValue::Int2(_) | RdbValue::Int4(_) | RdbValue::Int8(_));
    let is_num = |v: &RdbValue| matches!(v, RdbValue::Numeric(_));
    if is_int(lv) && is_int(rv) {
        let (a, b) = (to_i64(lv)?, to_i64(rv)?);
        if b == 0 && matches!(op, BinaryOp::Div | BinaryOp::Mod) {
            return Err(division_by_zero());
        }
        let res = match op {
            BinaryOp::Add => a.checked_add(b).ok_or_else(integer_overflow)?,
            BinaryOp::Sub => a.checked_sub(b).ok_or_else(integer_overflow)?,
            BinaryOp::Mul => a.checked_mul(b).ok_or_else(integer_overflow)?,
            BinaryOp::Div => a.checked_div(b).ok_or_else(integer_overflow)?,
            // `b != 0`, so `None` only occurs for `i64::MIN % -1`, which is 0 in PostgreSQL.
            BinaryOp::Mod => a.checked_rem(b).unwrap_or(0),
            _ => unreachable!(),
        };
        return Ok(RdbValue::Int8(res));
    }
    if (is_num(lv) || is_num(rv)) && (is_num(lv) || is_int(lv)) && (is_num(rv) || is_int(rv)) {
        return eval_decimal_binary(op, lv, rv);
    }
    let (a, b) = (to_f64_checked(lv)?, to_f64_checked(rv)?);
    if b == 0.0 && matches!(op, BinaryOp::Div | BinaryOp::Mod) {
        return Err(division_by_zero());
    }
    let out = match op {
        BinaryOp::Add => a + b,
        BinaryOp::Sub => a - b,
        BinaryOp::Mul => a * b,
        BinaryOp::Div => a / b,
        BinaryOp::Mod => a % b,
        _ => unreachable!(),
    };
    if !matches!(op, BinaryOp::Mod) {
        let underflow = matches!(op, BinaryOp::Mul | BinaryOp::Div);
        let finite_in = a.is_finite() && b.is_finite() && (!underflow || (a != 0.0 && b != 0.0));
        check_float_range(
            "double precision",
            finite_in,
            out.is_finite(),
            out == 0.0,
            underflow,
        )?;
    }
    Ok(RdbValue::Float8(out))
}

pub(crate) fn integer_overflow() -> RdbError {
    RdbError::new(RdbErrorCode::NumericValueOutOfRange, "integer overflow")
}

pub(super) fn undefined_function(name: &str) -> RdbError {
    RdbError::new(
        RdbErrorCode::UndefinedFunction,
        format!("function {name}() does not exist"),
    )
}
