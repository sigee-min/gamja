//! SQL expression evaluator supporting arithmetic, 3-valued boolean logic, `IN`/`BETWEEN`/`LIKE`,
//! `CASE WHEN`, JSONB `->`/`->>`, `pgvector` `<->`/`<=>`/`<#>`, `COALESCE`, `NOW()`,
//! `aws_commons.create_sqs_queue_arn`, and `aws_sqs.send_message` transactional outbox staging.

mod binding;
pub mod cast;
pub(crate) mod decimal;
mod immutable;
pub mod jsonb;
mod operators;
mod probe;
mod slots;

use crate::sql::ast::{AggCall, BinaryOp, Expr};
pub use binding::EvalRow;
use binding::RowLookup;
pub(crate) use binding::{BindScope, bind_expr_columns, bind_expr_in_scope, undefined_column};
use cast::{cast_value, compare_values, like_match_values};
use contracts::rdb::{RdbError, RdbOutboxMessage, RdbResult, RdbSessionContext, RdbValue};
pub(crate) use immutable::validate_immutable_expr;
use jsonb::eval_jsonb_arrow;
pub use operators::as_bool;
pub(crate) use operators::integer_overflow;
use operators::{
    NumericUnaryOp, eval_logic, eval_numeric_unary, eval_row_comparison, eval_scalar_binary,
    eval_unary, undefined_function,
};
pub(crate) use probe::probe_slots;
pub(crate) use slots::{ColumnIndex, resolve_column_index};
use std::cmp::Ordering;

/// Evaluation context carrying bound `$N` parameters, session metadata, region, and outbox collector.
pub struct EvalContext<'a> {
    pub session: &'a RdbSessionContext,
    pub params: &'a [RdbValue],
    pub region: &'a str,
    pub outbox: &'a mut Vec<RdbOutboxMessage>,
}

pub(crate) type AggEvalFn<'a> =
    dyn FnMut(&AggCall, &mut EvalContext<'_>) -> RdbResult<RdbValue> + 'a;

pub(crate) type BoundExprFn<'a> = dyn Fn(&Expr) -> Option<RdbValue> + 'a;

/// Evaluate `expr` against `row` and `ctx`.
pub fn eval_expr(expr: &Expr, row: &EvalRow<'_>, ctx: &mut EvalContext<'_>) -> RdbResult<RdbValue> {
    eval_expr_joined(expr, row.columns, row.values, &[], ctx)
}

/// Evaluate `expr` against split left/right row slices without materializing a combined row.
pub(crate) fn eval_expr_joined(
    expr: &Expr,
    columns: &[(Option<String>, String)],
    left: &[RdbValue],
    right: &[RdbValue],
    ctx: &mut EvalContext<'_>,
) -> RdbResult<RdbValue> {
    eval_with::<false>(expr, RowLookup::Cols(columns), left, right, ctx, None, None)
}

/// Evaluate `expr` against split left/right rows sharing a table schema via `index`.
pub(crate) fn eval_expr_aliased<'a>(
    expr: &Expr,
    index: &mut ColumnIndex<'a>,
    left_alias: &'a str,
    right_alias: &'a str,
    left: &[RdbValue],
    right: &[RdbValue],
    ctx: &mut EvalContext<'_>,
) -> RdbResult<RdbValue> {
    let lookup = RowLookup::Aliased(index, left_alias, right_alias);
    eval_with::<false>(expr, lookup, left, right, ctx, None, None)
}

/// Evaluate `expr` using scalar semantics while resolving aggregate calls via `eval_agg`
/// and optional prebound subtrees via `resolve_bound`.
pub(crate) fn eval_expr_with_agg(
    expr: &Expr,
    row: &EvalRow<'_>,
    ctx: &mut EvalContext<'_>,
    resolve_bound: Option<&BoundExprFn<'_>>,
    eval_agg: &mut AggEvalFn<'_>,
) -> RdbResult<RdbValue> {
    let (cols, vals) = (RowLookup::Cols(row.columns), row.values);
    if resolve_bound.is_some() {
        eval_with::<true>(expr, cols, vals, &[], ctx, resolve_bound, Some(eval_agg))
    } else {
        eval_with::<false>(expr, cols, vals, &[], ctx, None, Some(eval_agg))
    }
}

fn eval_with<const HAS_BOUND: bool>(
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
        let mut slot = None;
        match self.eval_operand(expr, &mut slot)? {
            Some(v) => Ok(v.clone()),
            None => Ok(slot.unwrap_or(RdbValue::Null)),
        }
    }

    #[inline(always)]
    fn eval_operand<'o>(
        &mut self,
        expr: &'o Expr,
        slot: &mut Option<RdbValue>,
    ) -> RdbResult<Option<&'o RdbValue>>
    where
        'v: 'o,
        'ctx: 'o,
    {
        if HAS_BOUND && let Some(val) = self.resolve_bound.and_then(|f| f(expr)) {
            *slot = Some(val);
            return Ok(None);
        }
        match expr {
            Expr::Literal(v) => Ok(Some(v)),
            Expr::Param(idx) => self
                .ctx
                .params
                .get(idx.saturating_sub(1))
                .map(Some)
                .ok_or_else(|| {
                    RdbError::invalid_text_rep(format!("missing bind parameter ${idx}"))
                }),
            Expr::Column { table, name } => self
                .lookup
                .get(self.left, self.right, table.as_deref(), name)
                .map(Some),
            other => {
                *slot = Some(self.eval_computed(other)?);
                Ok(None)
            }
        }
    }

    #[inline(never)]
    fn eval_computed(&mut self, expr: &Expr) -> RdbResult<RdbValue> {
        match expr {
            Expr::Literal(_) | Expr::Param(_) | Expr::Column { .. } => unreachable!(),
            Expr::Unary { op, expr } => eval_unary(*op, self.eval(expr)?),
            Expr::IsNull { expr, negated } => {
                let mut slot = None;
                let is_null = self
                    .eval_operand(expr, &mut slot)?
                    .or(slot.as_ref())
                    .is_none_or(RdbValue::is_null);
                Ok(RdbValue::Bool(is_null != *negated))
            }
            Expr::Cast { expr, target } => {
                let v = self.eval(expr)?;
                cast_value(&v, target)
            }
            Expr::InList {
                expr,
                list,
                negated,
            } => {
                let mut lhs_slot = None;
                let Some(lhs) = self
                    .eval_operand(expr, &mut lhs_slot)?
                    .or(lhs_slot.as_ref())
                    .filter(|v| !v.is_null())
                else {
                    return Ok(RdbValue::Null);
                };
                let mut saw_null = false;
                for item in list {
                    let mut rhs_slot = None;
                    let Some(rhs) = self
                        .eval_operand(item, &mut rhs_slot)?
                        .or(rhs_slot.as_ref())
                        .filter(|v| !v.is_null())
                    else {
                        saw_null = true;
                        continue;
                    };
                    if compare_values(lhs, rhs) == Ordering::Equal {
                        return Ok(RdbValue::Bool(!*negated));
                    }
                }
                Ok(if saw_null {
                    RdbValue::Null
                } else {
                    RdbValue::Bool(*negated)
                })
            }
            Expr::Between {
                expr,
                low,
                high,
                negated,
            } => {
                let (mut vs, mut ls, mut hs) = (None, None, None);
                let v = self.eval_operand(expr, &mut vs)?;
                let lo = self.eval_operand(low, &mut ls)?;
                let hi = self.eval_operand(high, &mut hs)?;
                let v = v.or(vs.as_ref()).unwrap_or(&RdbValue::Null);
                let lo = lo.or(ls.as_ref()).unwrap_or(&RdbValue::Null);
                let hi = hi.or(hs.as_ref()).unwrap_or(&RdbValue::Null);
                let ge = (!v.is_null() && !lo.is_null())
                    .then(|| compare_values(v, lo) != Ordering::Less);
                let le = (!v.is_null() && !hi.is_null())
                    .then(|| compare_values(v, hi) != Ordering::Greater);
                Ok(
                    eval_logic(BinaryOp::And, ge, le).map_or(RdbValue::Null, |inside| {
                        RdbValue::Bool(if *negated { !inside } else { inside })
                    }),
                )
            }
            Expr::Case {
                operand,
                when_then,
                else_expr,
            } => {
                let mut op_slot = None;
                let op_val = operand
                    .as_deref()
                    .map(|e| self.eval_operand(e, &mut op_slot))
                    .transpose()?
                    .map(|ov| ov.or(op_slot.as_ref()).unwrap_or(&RdbValue::Null));
                for (cond, result) in when_then {
                    let mut when_slot = None;
                    let cv = self
                        .eval_operand(cond, &mut when_slot)?
                        .or(when_slot.as_ref())
                        .unwrap_or(&RdbValue::Null);
                    let matched = match op_val {
                        Some(ov) => {
                            !ov.is_null()
                                && !cv.is_null()
                                && compare_values(ov, cv) == Ordering::Equal
                        }
                        None => as_bool(cv)? == Some(true),
                    };
                    if matched {
                        return self.eval(result);
                    }
                }
                else_expr
                    .as_deref()
                    .map_or(Ok(RdbValue::Null), |e| self.eval(e))
            }
            Expr::Array(elems) => Ok(RdbValue::Array(self.eval_all(elems)?)),
            Expr::Row(_) => Err(RdbError::feature_not_supported(
                "row-value constructors are only supported in comparisons",
            )),
            Expr::Binary { left, op, right } => self.eval_binary(*op, left, right),
            Expr::Aggregate(call) => self.agg.as_deref_mut().map_or_else(
                || Err(undefined_function(call.func().as_str())),
                |hook| hook(call, self.ctx),
            ),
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
                self.eval_function(schema.as_deref(), name, args)
            }
        }
    }

    fn eval_binary(&mut self, op: BinaryOp, left: &Expr, right: &Expr) -> RdbResult<RdbValue> {
        if let (Expr::Row(l_elems), Expr::Row(r_elems)) = (left, right) {
            return eval_row_comparison(op, l_elems, r_elems, |l, r| {
                Ok((self.eval(l)?, self.eval(r)?))
            });
        }
        if matches!((left, right), (Expr::Row(_), _) | (_, Expr::Row(_))) {
            return Err(RdbError::datatype_mismatch(
                "row-value comparison requires row-value expressions on both sides",
            ));
        }
        let (mut lo, mut ro) = (None, None);
        let l = self.eval_operand(left, &mut lo)?;
        let r = self.eval_operand(right, &mut ro)?;
        let (Some(lv), Some(rv)) = (l.or(lo.as_ref()), r.or(ro.as_ref())) else {
            return Ok(RdbValue::Null);
        };
        match op {
            BinaryOp::And | BinaryOp::Or => {
                Ok(eval_logic(op, as_bool(lv)?, as_bool(rv)?)
                    .map_or(RdbValue::Null, RdbValue::Bool))
            }
            _ if lv.is_null() || rv.is_null() => Ok(RdbValue::Null),
            BinaryOp::Like | BinaryOp::ILike => {
                like_match_values(lv, rv, op == BinaryOp::ILike).map(RdbValue::Bool)
            }
            BinaryOp::JsonArrow | BinaryOp::JsonArrowText => {
                eval_jsonb_arrow(lv, rv, op == BinaryOp::JsonArrowText)
            }
            _ => eval_scalar_binary(op, lv, rv),
        }
    }

    fn eval_function(
        &mut self,
        schema: Option<&str>,
        name: &str,
        args: &[Expr],
    ) -> RdbResult<RdbValue> {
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
                    return Ok(RdbValue::Text(contracts::sqs::queue_aws_arn(
                        &region,
                        &account,
                        &queue_name,
                    )));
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
                    return Ok(RdbValue::Text("staged".into()));
                }
                _ => return Err(undefined_function(name)),
            }
        }

        match name {
            "coalesce" => {
                for a in args {
                    let v = self.eval(a)?;
                    if !v.is_null() {
                        return Ok(v);
                    }
                }
                Ok(RdbValue::Null)
            }
            "nullif" => {
                if args.len() != 2 {
                    return Err(RdbError::syntax("NULLIF requires 2 arguments"));
                }
                let (a, b) = (self.eval(&args[0])?, self.eval(&args[1])?);
                if !a.is_null() && !b.is_null() && compare_values(&a, &b) == Ordering::Equal {
                    Ok(RdbValue::Null)
                } else {
                    Ok(a)
                }
            }
            "now" | "clock_timestamp" | "statement_timestamp" | "transaction_timestamp"
                if args.is_empty() =>
            {
                Ok(RdbValue::Timestamptz(
                    (model::time::now_ms() as i64).saturating_mul(1000),
                ))
            }
            "current_database" if args.is_empty() => {
                Ok(RdbValue::Text(self.ctx.session.database.clone()))
            }
            "current_schema" if args.is_empty() => {
                Ok(RdbValue::Text(self.ctx.session.schema.clone()))
            }
            "current_user" | "session_user" if args.is_empty() => {
                Ok(RdbValue::Text(self.ctx.session.user.clone()))
            }
            "version" if args.is_empty() => Ok(RdbValue::Text(
                "PostgreSQL 16.4 (Gamja Aurora-Compatible Distributed MVCC RDB)".into(),
            )),
            "lower" => self.eval_unary_text(args, |s| RdbValue::Text(s.to_lowercase())),
            "upper" => self.eval_unary_text(args, |s| RdbValue::Text(s.to_uppercase())),
            "char_length" | "character_length" => {
                self.eval_unary_text(args, |s| RdbValue::Int4(s.chars().count() as i32))
            }
            "length" | "octet_length" => {
                let is_octet = name == "octet_length";
                let [arg] = args else {
                    let who = if is_octet { "octet_length" } else { "function" };
                    return Err(RdbError::syntax(format!("{who} requires 1 argument")));
                };
                let mut slot = None;
                let v = self.eval_operand(arg, &mut slot)?.or(slot.as_ref());
                let len = match v {
                    Some(RdbValue::Bytea(b)) => Some(b.len()),
                    _ => v
                        .and_then(RdbValue::to_pg_text_cow)
                        .map(|s| if is_octet { s.len() } else { s.chars().count() }),
                };
                Ok(len.map_or(RdbValue::Null, |n| RdbValue::Int4(n as i32)))
            }
            "trim" | "btrim" => self.eval_unary_text(args, |s| RdbValue::Text(s.trim().to_owned())),
            "abs" => {
                if args.len() != 1 {
                    return Err(RdbError::syntax("abs requires 1 argument"));
                }
                eval_numeric_unary(self.eval(&args[0])?, NumericUnaryOp::Abs)
            }
            _ => Err(undefined_function(name)),
        }
    }

    fn eval_all(&mut self, exprs: &[Expr]) -> RdbResult<Vec<RdbValue>> {
        exprs.iter().map(|e| self.eval(e)).collect()
    }

    fn eval_unary_text(
        &mut self,
        args: &[Expr],
        f: impl FnOnce(&str) -> RdbValue,
    ) -> RdbResult<RdbValue> {
        let [arg] = args else {
            return Err(RdbError::syntax("function requires 1 argument"));
        };
        let mut slot = None;
        let val = self.eval_operand(arg, &mut slot)?.or(slot.as_ref());
        Ok(val
            .and_then(RdbValue::to_pg_text_cow)
            .map_or(RdbValue::Null, |s| f(&s)))
    }
}

fn text_arg(vals: &[RdbValue], idx: usize, msg: &str) -> RdbResult<String> {
    vals.get(idx)
        .and_then(RdbValue::to_pg_text)
        .ok_or_else(|| RdbError::invalid_text_rep(msg))
}

/// Evaluate a column's `default_sql` as a pure immutable constant typed to `col.col_type`.
/// Returns `RdbValue::Null` when `default_sql` is absent.
pub(crate) fn eval_immutable_default(col: &crate::catalog::ColumnDef) -> RdbResult<RdbValue> {
    let Some(def_sql) = &col.default_sql else {
        return Ok(RdbValue::Null);
    };
    let expr = crate::sql::parse_expr_str(def_sql)?;
    validate_immutable_expr(&expr, None)?;
    // `validate_immutable_expr` guarantees no session/param/region/outbox/clock access.
    let session = RdbSessionContext::default();
    let mut outbox = Vec::new();
    let mut ctx = EvalContext {
        session: &session,
        params: &[],
        region: "",
        outbox: &mut outbox,
    };
    let val = eval_expr(&expr, &EvalRow::empty(), &mut ctx)?;
    cast_value(&val, &col.col_type)
}

/// Precompute once-evaluated immutable missing-column values for `tbl`.
/// Dynamic/volatile defaults and sequence columns resolve to `RdbValue::Null` here and are
/// never materialized as fake constants (they are physically stored on every row that uses them).
pub(crate) fn prepare_missing_defaults(tbl: &crate::catalog::TableMeta) -> Vec<RdbValue> {
    if tbl
        .columns
        .iter()
        .all(|c| c.default_sql.is_none() || c.is_serial || c.is_identity)
    {
        return Vec::new();
    }
    tbl.columns
        .iter()
        .map(|col| {
            if col.is_serial || col.is_identity || col.default_sql.is_none() {
                RdbValue::Null
            } else {
                eval_immutable_default(col).unwrap_or(RdbValue::Null)
            }
        })
        .collect()
}

#[cfg(test)]
mod tests;
