//! Recursive SQL expression evaluator backing the public entry points in `super`.

use super::binding::RowLookup;
use super::cast::{cast_value, compare_values, like_match_values};
use super::jsonb::eval_jsonb_arrow;
use super::operators::{
    NumericUnaryOp, as_bool, eval_logic, eval_numeric_unary, eval_row_comparison,
    eval_scalar_binary, eval_unary, undefined_function,
};
use super::{AggEvalFn, BoundExprFn, EvalContext};
use crate::sql::ast::{BinaryOp, Expr};
use contracts::rdb::{RdbColumnType, RdbError, RdbOutboxMessage, RdbResult, RdbValue};
use std::borrow::Cow;
use std::cmp::Ordering;

pub(super) fn eval_with<const HAS_BOUND: bool>(
    expr: &Expr,
    lookup: RowLookup<'_, '_>,
    left: &[RdbValue],
    right: &[RdbValue],
    ctx: &mut EvalContext<'_>,
    resolve_bound: Option<&BoundExprFn<'_>>,
    agg: Option<&mut AggEvalFn<'_>>,
) -> RdbResult<RdbValue> {
    Evaluator::<HAS_BOUND> {
        lookup,
        left,
        right,
        ctx,
        resolve_bound,
        agg,
    }
    .eval(expr)
}

struct Evaluator<'a, 'b, 'v, 'ctx, 'agg, 'bound, const HAS_BOUND: bool> {
    lookup: RowLookup<'a, 'b>,
    left: &'v [RdbValue],
    right: &'v [RdbValue],
    ctx: &'v mut EvalContext<'ctx>,
    resolve_bound: Option<&'v BoundExprFn<'bound>>,
    agg: Option<&'v mut AggEvalFn<'agg>>,
}

impl<'a, 'b, 'v, 'ctx, 'agg, 'bound, const HAS_BOUND: bool>
    Evaluator<'a, 'b, 'v, 'ctx, 'agg, 'bound, HAS_BOUND>
{
    fn eval(&mut self, expr: &Expr) -> RdbResult<RdbValue> {
        self.eval_operand(expr).map(Cow::into_owned)
    }

    #[inline(always)]
    fn eval_operand<'o>(&mut self, expr: &'o Expr) -> RdbResult<Cow<'o, RdbValue>>
    where
        'v: 'o,
        'ctx: 'o,
    {
        if HAS_BOUND && let Some(val) = self.resolve_bound.and_then(|f| f(expr)) {
            return Ok(Cow::Owned(val));
        }
        match expr {
            Expr::Literal(v) => Ok(Cow::Borrowed(v)),
            Expr::Param(idx) => self
                .ctx
                .params
                .get(idx.saturating_sub(1))
                .map(Cow::Borrowed)
                .ok_or_else(|| {
                    RdbError::invalid_text_rep(format!("missing bind parameter ${idx}"))
                }),
            Expr::Column { table, name } => self
                .lookup
                .get(self.left, self.right, table.as_deref(), name)
                .map(Cow::Borrowed),
            other => self.eval_computed(other),
        }
    }

    #[inline(never)]
    fn eval_computed<'o>(&mut self, expr: &'o Expr) -> RdbResult<Cow<'o, RdbValue>>
    where
        'v: 'o,
        'ctx: 'o,
    {
        Ok(Cow::Owned(match expr {
            Expr::Literal(_) | Expr::Param(_) | Expr::Column { .. } => unreachable!(),
            Expr::Unary { op, expr } => return eval_unary(*op, self.eval_operand(expr)?),
            Expr::IsNull { expr, negated } => {
                RdbValue::Bool(self.eval_operand(expr)?.is_null() != *negated)
            }
            Expr::Cast { expr, target } => {
                let val = self.eval_operand(expr)?;
                if matches!(
                    (&*val, target),
                    (RdbValue::Text(_), RdbColumnType::Text)
                        | (RdbValue::Bytea(_), RdbColumnType::Bytea)
                ) {
                    return Ok(val);
                }
                cast_value(&val, target)?
            }
            Expr::InList {
                expr,
                list,
                negated,
            } => {
                let lhs = self.eval_operand(expr)?;
                if lhs.is_null() {
                    return Ok(Cow::Owned(RdbValue::Null));
                }
                let mut saw_null = false;
                for item in list {
                    let rhs = self.eval_operand(item)?;
                    if rhs.is_null() {
                        saw_null = true;
                        continue;
                    }
                    if compare_values(&lhs, &rhs) == Ordering::Equal {
                        return Ok(Cow::Owned(RdbValue::Bool(!*negated)));
                    }
                }
                if saw_null {
                    RdbValue::Null
                } else {
                    RdbValue::Bool(*negated)
                }
            }
            Expr::Between {
                expr,
                low,
                high,
                negated,
            } => {
                let v = self.eval_operand(expr)?;
                let lo = self.eval_operand(low)?;
                let hi = self.eval_operand(high)?;
                let ge = (!v.is_null() && !lo.is_null())
                    .then(|| compare_values(&v, &lo) != Ordering::Less);
                let le = (!v.is_null() && !hi.is_null())
                    .then(|| compare_values(&v, &hi) != Ordering::Greater);
                eval_logic(BinaryOp::And, ge, le).map_or(RdbValue::Null, |inside| {
                    RdbValue::Bool(if *negated { !inside } else { inside })
                })
            }
            Expr::Case {
                operand,
                when_then,
                else_expr,
            } => {
                let op_val = operand
                    .as_deref()
                    .map(|e| self.eval_operand(e))
                    .transpose()?;
                for (cond, result) in when_then {
                    let cv = self.eval_operand(cond)?;
                    let matched = match op_val.as_deref() {
                        Some(ov) => {
                            !ov.is_null()
                                && !cv.is_null()
                                && compare_values(ov, &cv) == Ordering::Equal
                        }
                        None => as_bool(&cv)? == Some(true),
                    };
                    if matched {
                        return self.eval_operand(result);
                    }
                }
                return else_expr
                    .as_deref()
                    .map_or(Ok(Cow::Owned(RdbValue::Null)), |e| self.eval_operand(e));
            }
            Expr::Array(elems) => RdbValue::Array(self.eval_all(elems)?),
            Expr::Row(_) => {
                return Err(RdbError::feature_not_supported(
                    "row-value constructors are only supported in comparisons",
                ));
            }
            Expr::Binary { left, op, right } => return self.eval_binary(*op, left, right),
            Expr::Aggregate(call) => self.agg.as_deref_mut().map_or_else(
                || Err(undefined_function(call.func().as_str())),
                |hook| hook(call, self.ctx),
            )?,
            Expr::Function {
                schema,
                name,
                args,
                star,
                distinct,
            } => {
                if *star || *distinct {
                    return Err(if schema.is_some() {
                        undefined_function(name)
                    } else if *star {
                        RdbError::syntax(format!("{name}(*) is not supported"))
                    } else {
                        RdbError::syntax(format!("DISTINCT is not supported for {name}()"))
                    });
                }
                return self.eval_function(schema.as_deref(), name, args);
            }
        }))
    }

    fn eval_binary<'o>(
        &mut self,
        op: BinaryOp,
        left: &'o Expr,
        right: &'o Expr,
    ) -> RdbResult<Cow<'o, RdbValue>>
    where
        'v: 'o,
        'ctx: 'o,
    {
        if let (Expr::Row(l_elems), Expr::Row(r_elems)) = (left, right) {
            return eval_row_comparison(op, l_elems, r_elems, |l, r| {
                let lv = self.eval_operand(l)?;
                let rv = self.eval_operand(r)?;
                Ok((!lv.is_null() && !rv.is_null()).then(|| compare_values(&lv, &rv)))
            })
            .map(Cow::Owned);
        }
        if matches!((left, right), (Expr::Row(_), _) | (_, Expr::Row(_))) {
            return Err(RdbError::datatype_mismatch(
                "row-value comparison requires row-value expressions on both sides",
            ));
        }
        let lv = self.eval_operand(left)?;
        let rv = self.eval_operand(right)?;
        Ok(Cow::Owned(match op {
            BinaryOp::And | BinaryOp::Or => {
                eval_logic(op, as_bool(&lv)?, as_bool(&rv)?).map_or(RdbValue::Null, RdbValue::Bool)
            }
            _ if lv.is_null() || rv.is_null() => RdbValue::Null,
            BinaryOp::Like | BinaryOp::ILike => {
                like_match_values(&lv, &rv, op == BinaryOp::ILike).map(RdbValue::Bool)?
            }
            BinaryOp::JsonArrow | BinaryOp::JsonArrowText => {
                eval_jsonb_arrow(&lv, &rv, op == BinaryOp::JsonArrowText)?
            }
            _ => return eval_scalar_binary(op, lv, rv),
        }))
    }

    fn eval_function<'o>(
        &mut self,
        schema: Option<&str>,
        name: &str,
        args: &'o [Expr],
    ) -> RdbResult<Cow<'o, RdbValue>>
    where
        'v: 'o,
        'ctx: 'o,
    {
        // Sequence advancement is a write even when invoked from SELECT. Explicit
        // sequence calls remain unsupported for writable sessions.
        if self.ctx.session.read_only
            && matches!(name, "nextval" | "setval")
            && schema.is_none_or(|s| s == "pg_catalog")
        {
            return Err(RdbError::read_only_transaction());
        }
        if let Some(s) = schema {
            match s {
                "pg_catalog" => {}
                "aws_commons"
                    if name == "create_sqs_queue_arn" && (1..=3).contains(&args.len()) =>
                {
                    let vals = self.eval_all(args)?;
                    let queue_name =
                        text_arg(&vals, 0, "create_sqs_queue_arn requires queue_name")?;
                    let region = vals
                        .get(1)
                        .and_then(RdbValue::to_pg_text)
                        .unwrap_or_else(|| self.ctx.region.to_owned());
                    let account = vals
                        .get(2)
                        .and_then(RdbValue::to_pg_text)
                        .unwrap_or_else(|| "000000000000".to_owned());
                    // Explicit AWS Aurora SQL compatibility: the AWS wire ARN form.
                    return Ok(Cow::Owned(RdbValue::Text(contracts::sqs::queue_aws_arn(
                        &region,
                        &account,
                        &queue_name,
                    ))));
                }
                "aws_sqs" if name == "send_message" && (2..=4).contains(&args.len()) => {
                    if self.ctx.session.read_only {
                        return Err(RdbError::read_only_transaction());
                    }
                    let vals = self.eval_all(args)?;
                    let queue =
                        text_arg(&vals, 0, "aws_sqs.send_message requires queue_url_or_arn")?;
                    crate::mvcc::outbox::validate_outbox_destination(&queue)?;
                    let body = text_arg(&vals, 1, "aws_sqs.send_message requires message_body")?;
                    self.ctx.outbox.push(RdbOutboxMessage {
                        queue_url_or_arn: queue,
                        body,
                        message_group_id: vals.get(2).and_then(RdbValue::to_pg_text),
                        message_deduplication_id: vals.get(3).and_then(RdbValue::to_pg_text),
                    });
                    return Ok(Cow::Owned(RdbValue::Text("staged".into())));
                }
                _ => return Err(undefined_function(name)),
            }
        }

        Ok(Cow::Owned(match name {
            "coalesce" if !args.is_empty() => {
                for a in args {
                    let v = self.eval_operand(a)?;
                    if !v.is_null() {
                        return Ok(v);
                    }
                }
                RdbValue::Null
            }
            "nullif" => {
                let [left, right] = args else {
                    return Err(RdbError::syntax("NULLIF requires 2 arguments"));
                };
                let (a, b) = (self.eval_operand(left)?, self.eval_operand(right)?);
                if !a.is_null() && !b.is_null() && compare_values(&a, &b) == Ordering::Equal {
                    RdbValue::Null
                } else {
                    return Ok(a);
                }
            }
            "now" | "clock_timestamp" | "statement_timestamp" | "transaction_timestamp"
                if args.is_empty() =>
            {
                RdbValue::Timestamptz((model::time::now_ms() as i64).saturating_mul(1000))
            }
            "current_database" if args.is_empty() => {
                RdbValue::Text(self.ctx.session.database.clone())
            }
            "current_schema" if args.is_empty() => RdbValue::Text(self.ctx.session.schema.clone()),
            "current_user" | "session_user" if args.is_empty() => {
                RdbValue::Text(self.ctx.session.user.clone())
            }
            "version" if args.is_empty() => RdbValue::Text(
                "PostgreSQL 16.4 (Gamja Aurora-Compatible Distributed MVCC RDB)".into(),
            ),
            "lower" | "upper" | "char_length" | "character_length" | "length" | "octet_length"
            | "trim" | "btrim" => {
                let who = if name == "octet_length" {
                    "octet_length"
                } else {
                    "function"
                };
                let val = self.eval_unary_arg(args, who)?;
                match (name, &*val) {
                    ("length" | "octet_length", RdbValue::Bytea(b)) => {
                        return Ok(Cow::Owned(RdbValue::Int4(b.len() as i32)));
                    }
                    ("trim" | "btrim", RdbValue::Text(s)) => {
                        let (start, end) = trim_spaces_range(s);
                        if start == 0 && end == s.len() {
                            return Ok(val);
                        }
                        if matches!(val, Cow::Owned(_)) {
                            let mut out = val.into_owned();
                            if let RdbValue::Text(t) = &mut out {
                                trim_spaces_in_place(t, start, end);
                            }
                            return Ok(Cow::Owned(out));
                        }
                        return Ok(Cow::Owned(RdbValue::Text(s[start..end].to_owned())));
                    }
                    ("lower" | "upper", RdbValue::Text(s)) => {
                        let lower = name == "lower";
                        let Some(pos) = ascii_case_change_offset(s.as_bytes(), lower) else {
                            return Ok(val);
                        };
                        if matches!(val, Cow::Owned(_)) && s.as_bytes()[pos..].is_ascii() {
                            let mut out = val.into_owned();
                            if let RdbValue::Text(t) = &mut out {
                                fold_ascii_case(&mut t[pos..], lower);
                            }
                            return Ok(Cow::Owned(out));
                        }
                        return Ok(Cow::Owned(RdbValue::Text(fold_changed_case(s, pos, lower))));
                    }
                    _ => {}
                }
                val.to_pg_text_cow().map_or(RdbValue::Null, |s| match name {
                    "lower" | "upper" => RdbValue::Text(fold_case_cow(s, name == "lower")),
                    "trim" | "btrim" => RdbValue::Text(trim_spaces_cow(s)),
                    "octet_length" => RdbValue::Int4(s.len() as i32),
                    _ => RdbValue::Int4(s.chars().count() as i32),
                })
            }
            "abs" => {
                let val = self.eval_unary_arg(args, "abs")?;
                return eval_numeric_unary(val, NumericUnaryOp::Abs);
            }
            _ => return Err(undefined_function(name)),
        }))
    }

    fn eval_all(&mut self, exprs: &[Expr]) -> RdbResult<Vec<RdbValue>> {
        exprs.iter().map(|e| self.eval(e)).collect()
    }

    fn eval_unary_arg<'o>(&mut self, args: &'o [Expr], who: &str) -> RdbResult<Cow<'o, RdbValue>>
    where
        'v: 'o,
        'ctx: 'o,
    {
        let [arg] = args else {
            return Err(RdbError::syntax(format!("{who} requires 1 argument")));
        };
        self.eval_operand(arg)
    }
}

fn text_arg(vals: &[RdbValue], idx: usize, msg: &str) -> RdbResult<String> {
    vals.get(idx)
        .and_then(RdbValue::to_pg_text)
        .ok_or_else(|| RdbError::invalid_text_rep(msg))
}

fn ascii_case_change_offset(bytes: &[u8], lower: bool) -> Option<usize> {
    const HIGH: u64 = 0x8080_8080_8080_8080;
    let base = if lower { b'A' } else { b'a' };
    // Per-byte adds stay <= 190 for ASCII (< 128), so lane carries only occur when HIGH is already set.
    let lo_add = u64::from_ne_bytes([128 - base; 8]);
    let hi_add = u64::from_ne_bytes([128 - (base + 26); 8]);
    let (chunks, rem) = bytes.as_chunks::<64>();
    for (i, chunk) in chunks.iter().enumerate() {
        let (words, _) = chunk.as_chunks::<8>();
        let mut hit = 0u64;
        for &word in words {
            let w = u64::from_ne_bytes(word);
            hit |= w | (w.wrapping_add(lo_add) & !w.wrapping_add(hi_add));
        }
        if (hit & HIGH) != 0 {
            return Some(i * 64);
        }
    }
    rem.iter()
        .any(|&b| !b.is_ascii() || b.wrapping_sub(base) < 26)
        .then_some(chunks.len() * 64)
}

fn fold_case_cow(s: Cow<'_, str>, lower: bool) -> String {
    let Some(pos) = ascii_case_change_offset(s.as_bytes(), lower) else {
        return s.into_owned();
    };
    if matches!(s, Cow::Owned(_)) && s.as_bytes()[pos..].is_ascii() {
        let mut out = s.into_owned();
        fold_ascii_case(&mut out[pos..], lower);
        return out;
    }
    fold_changed_case(&s, pos, lower)
}

fn fold_changed_case(s: &str, pos: usize, lower: bool) -> String {
    if pos > 0 && pos >= s.len().div_ceil(2) && s.as_bytes()[pos..].is_ascii() {
        let mut out = s.to_owned();
        fold_ascii_case(&mut out[pos..], lower);
        out
    } else if lower {
        s.to_lowercase()
    } else {
        s.to_uppercase()
    }
}

fn trim_spaces_range(s: &str) -> (usize, usize) {
    let bytes = s.as_bytes();
    let end = bytes.iter().rposition(|&b| b != b' ').map_or(0, |i| i + 1);
    let start = bytes[..end].iter().position(|&b| b != b' ').unwrap_or(0);
    (start, end)
}

fn trim_spaces_in_place(t: &mut String, start: usize, end: usize) {
    if end < t.len() {
        t.truncate(end);
    }
    if start > 0 {
        t.drain(..start);
    }
}

fn trim_spaces_cow(s: Cow<'_, str>) -> String {
    let (start, end) = trim_spaces_range(&s);
    match s {
        Cow::Owned(mut t) => {
            trim_spaces_in_place(&mut t, start, end);
            t
        }
        Cow::Borrowed(b) => b[start..end].to_owned(),
    }
}

fn fold_ascii_case(s: &mut str, lower: bool) {
    if lower {
        s.make_ascii_lowercase();
    } else {
        s.make_ascii_uppercase();
    }
}
