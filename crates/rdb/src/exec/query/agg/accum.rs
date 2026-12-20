//! Aggregate call discovery and group accumulator evaluation.

use super::keys::KeyIndex;
use crate::{
    exec::transaction::StatementSession,
    expr::{
        BoundExprFn, EvalContext, EvalRow,
        cast::{compare_values, sql_key_eq, to_f64, to_i64},
        decimal::Decimal,
        eval_expr, eval_expr_with_agg, integer_overflow,
    },
    sql::ast::{AggCall, AggFunc, Expr, SelectItem, SelectStmt},
};
use contracts::rdb::{RdbResult, RdbValue, check_float_range};
use std::cmp::Ordering;

enum SumAcc {
    Int(i128),
    Dec(Decimal),
    Float(f64),
}

pub(super) fn eval_agg_expr(
    expr: &Expr,
    outer_erow: &EvalRow<'_>,
    columns: &[(Option<String>, String)],
    group_rows: &[&Vec<RdbValue>],
    resolve_bound: Option<&BoundExprFn<'_>>,
    session: &StatementSession<'_>,
    ctx: &mut EvalContext<'_>,
) -> RdbResult<RdbValue> {
    eval_expr_with_agg(expr, outer_erow, ctx, resolve_bound, &mut |call, ctx| {
        let (func, arg_expr, distinct) = match call {
            AggCall::CountStar => return Ok(RdbValue::Int8(group_rows.len() as i64)),
            AggCall::Expr {
                func,
                expr,
                distinct,
            } => (*func, expr.as_ref(), *distinct),
        };
        let (mut cnt, mut sum) = (0u64, SumAcc::Int(0));
        let mut best: Option<RdbValue> = None;
        let mut seen = (distinct && !matches!(func, AggFunc::Min | AggFunc::Max))
            .then(|| (KeyIndex::new(), Vec::new()));
        let mut acc = |v: &RdbValue| -> RdbResult<()> {
            cnt += 1;
            if matches!(func, AggFunc::Sum | AggFunc::Avg) {
                let is_int = matches!(v, RdbValue::Int2(_) | RdbValue::Int4(_) | RdbValue::Int8(_));
                match (&mut sum, v) {
                    (SumAcc::Int(si), _) if is_int => {
                        *si = si
                            .checked_add(i128::from(to_i64(v)?))
                            .ok_or_else(integer_overflow)?;
                    }
                    (SumAcc::Int(si), RdbValue::Numeric(_)) => {
                        sum = SumAcc::Dec(Decimal::from_i128(*si).add(&Decimal::from_value(v)?)?);
                    }
                    (SumAcc::Dec(d), _) if is_int || matches!(v, RdbValue::Numeric(_)) => {
                        *d = d.add(&Decimal::from_value(v)?)?;
                    }
                    (cur, _) => {
                        let base = match cur {
                            SumAcc::Float(sf) => *sf,
                            SumAcc::Int(si) => *si as f64,
                            SumAcc::Dec(d) => d.to_f64()?,
                        };
                        let add = to_f64(v)?;
                        let out = base + add;
                        check_float_range(
                            "double precision",
                            base.is_finite() && add.is_finite(),
                            out.is_finite(),
                            out == 0.0,
                            false,
                        )?;
                        *cur = SumAcc::Float(out);
                    }
                }
            }
            Ok(())
        };
        for row in group_rows {
            session.check_timeout()?;
            let row_erow = EvalRow {
                columns,
                values: row,
            };
            let v = eval_expr(arg_expr, &row_erow, ctx)?;
            if v.is_null() {
                continue;
            }
            if matches!(func, AggFunc::Min | AggFunc::Max) {
                let want = if func == AggFunc::Max {
                    Ordering::Greater
                } else {
                    Ordering::Less
                };
                if best
                    .as_ref()
                    .is_none_or(|cur| compare_values(&v, cur) == want)
                {
                    best = Some(v);
                }
            } else if let Some((index, values)) = seen.as_mut() {
                let hash = index.hash(std::iter::once(&v));
                let Err(slot) = index.probe(hash, |i| sql_key_eq(&values[i], &v)) else {
                    continue;
                };
                acc(&v)?;
                index.insert(slot, hash, values.len());
                values.push(v);
            } else {
                acc(&v)?;
            }
        }
        match (func, sum) {
            (AggFunc::Count, _) => Ok(RdbValue::Int8(cnt as i64)),
            (AggFunc::Min | AggFunc::Max, _) => Ok(best.unwrap_or(RdbValue::Null)),
            (_, _) if cnt == 0 => Ok(RdbValue::Null),
            (AggFunc::Avg, SumAcc::Int(si)) => Ok(RdbValue::Float8(si as f64 / cnt as f64)),
            (AggFunc::Avg, SumAcc::Dec(d)) => d.div(&Decimal::from_u64(cnt))?.to_rdb_value(),
            (AggFunc::Avg, SumAcc::Float(sf)) => Ok(RdbValue::Float8(sf / cnt as f64)),
            (AggFunc::Sum, SumAcc::Int(si)) => Ok(RdbValue::Int8(
                i64::try_from(si).map_err(|_| integer_overflow())?,
            )),
            (AggFunc::Sum, SumAcc::Dec(d)) => d.to_rdb_value(),
            (AggFunc::Sum, SumAcc::Float(sf)) => Ok(RdbValue::Float8(sf)),
        }
    })
}

pub(in crate::exec::query) fn stmt_has_agg(stmt: &SelectStmt) -> bool {
    !stmt.group_by.is_empty()
        || stmt.having.is_some()
        || stmt
            .projection
            .iter()
            .any(|item| matches!(item, SelectItem::Expr { expr, .. } if expr_has_agg(expr)))
        || stmt.order_by.iter().any(|item| expr_has_agg(&item.expr))
}

pub(super) fn push_children<'a>(expr: &'a Expr, out: &mut Vec<&'a Expr>) {
    match expr {
        Expr::Literal(_) | Expr::Param(_) | Expr::Column { .. } | Expr::Aggregate(_) => {}
        Expr::Unary { expr, .. } | Expr::Cast { expr, .. } | Expr::IsNull { expr, .. } => {
            out.push(expr);
        }
        Expr::Binary { left, right, .. } => out.extend([left.as_ref(), right.as_ref()]),
        Expr::InList { expr, list, .. } => {
            out.push(expr);
            out.extend(list);
        }
        Expr::Between {
            expr, low, high, ..
        } => out.extend([expr.as_ref(), low.as_ref(), high.as_ref()]),
        Expr::Case {
            operand,
            when_then,
            else_expr,
        } => {
            out.extend(operand.as_deref());
            out.extend(else_expr.as_deref());
            when_then.iter().for_each(|(c, r)| out.extend([c, r]));
        }
        Expr::Function { args, .. } | Expr::Array(args) | Expr::Row(args) => out.extend(args),
    }
}

pub(super) fn walk_expr<'a>(expr: &'a Expr, visit: &mut impl FnMut(&'a Expr) -> bool) {
    if !visit(expr)
        || matches!(
            expr,
            Expr::Literal(_) | Expr::Param(_) | Expr::Column { .. } | Expr::Aggregate(_)
        )
    {
        return;
    }
    let mut stack = Vec::new();
    push_children(expr, &mut stack);
    while let Some(cur) = stack.pop() {
        if visit(cur) {
            push_children(cur, &mut stack);
        }
    }
}

pub(super) fn expr_has_agg(expr: &Expr) -> bool {
    let mut found = false;
    walk_expr(expr, &mut |e| {
        found |= matches!(e, Expr::Aggregate(_));
        !found
    });
    found
}
