//! Aggregate call discovery and group accumulator evaluation.

use super::keys::KeyIndex;
use crate::{
    exec::transaction::StatementSession,
    expr::{
        BoundExprFn, EvalContext, EvalRow,
        cast::{compare_values, sql_key_eq, to_f64, to_i64},
        eval_expr, eval_expr_with_agg,
    },
    sql::ast::{AggCall, AggFunc, Expr, SelectItem, SelectStmt},
};
use contracts::rdb::{RdbError, RdbResult, RdbValue};
use std::cmp::Ordering;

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
        let (mut cnt, mut sum_f, mut sum_i, mut all_int) = (0u64, 0.0f64, 0i128, true);
        let mut best: Option<RdbValue> = None;
        let mut seen = (distinct && !matches!(func, AggFunc::Min | AggFunc::Max))
            .then(|| (KeyIndex::new(), Vec::new()));
        let mut acc = |v: &RdbValue| -> RdbResult<()> {
            cnt += 1;
            if matches!(func, AggFunc::Sum | AggFunc::Avg) {
                if all_int && matches!(v, RdbValue::Int2(_) | RdbValue::Int4(_) | RdbValue::Int8(_))
                {
                    sum_i = sum_i
                        .checked_add(i128::from(to_i64(v)?))
                        .ok_or_else(|| RdbError::invalid_text_rep("integer overflow"))?;
                } else {
                    if all_int {
                        sum_f = sum_i as f64;
                        all_int = false;
                    }
                    sum_f += to_f64(v)?;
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
        match func {
            AggFunc::Count => Ok(RdbValue::Int8(cnt as i64)),
            AggFunc::Min | AggFunc::Max => Ok(best.unwrap_or(RdbValue::Null)),
            _ if cnt == 0 => Ok(RdbValue::Null),
            AggFunc::Avg => Ok(RdbValue::Float8(
                if all_int { sum_i as f64 } else { sum_f } / cnt as f64,
            )),
            AggFunc::Sum if all_int => {
                Ok(RdbValue::Int8(i64::try_from(sum_i).map_err(|_| {
                    RdbError::invalid_text_rep("integer overflow")
                })?))
            }
            AggFunc::Sum => Ok(RdbValue::Float8(sum_f)),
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
