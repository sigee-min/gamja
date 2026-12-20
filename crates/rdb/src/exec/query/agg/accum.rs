//! Aggregate call discovery and group accumulator evaluation.

use super::keys::KeyIndex;
use crate::{
    exec::transaction::StatementSession,
    expr::{
        BoundExprFn, EvalContext, EvalRow,
        cast::{compare_values, sql_key_eq, to_f64, to_i64},
        decimal::Decimal,
        eval_expr, eval_expr_with_agg, integer_overflow, resolve_column_index, undefined_column,
    },
    sql::ast::{AggCall, AggFunc, Expr, SelectItem, SelectStmt},
};
use contracts::rdb::{RdbResult, RdbValue, check_float_range};
use std::{borrow::Cow, cmp::Ordering};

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
        let mut best: Option<Cow<'_, RdbValue>> = None;
        let mut seen: Option<(KeyIndex, Vec<Cow<'_, RdbValue>>)> = (distinct
            && !matches!(func, AggFunc::Min | AggFunc::Max))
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
        let direct_col = match arg_expr {
            Expr::Column { table, name } if !group_rows.is_empty() => {
                session.check_timeout()?;
                Some((
                    resolve_column_index(columns, table.as_deref(), name)
                        .ok_or_else(|| undefined_column(table.as_deref(), name))?,
                    table.as_deref(),
                    name.as_str(),
                ))
            }
            _ => None,
        };
        for (i, row) in group_rows.iter().enumerate() {
            if direct_col.is_none() || i != 0 {
                session.check_timeout()?;
            }
            let v = match direct_col {
                Some((idx, table, name)) => {
                    Cow::Borrowed(row.get(idx).ok_or_else(|| undefined_column(table, name))?)
                }
                None => Cow::Owned(eval_expr(
                    arg_expr,
                    &EvalRow {
                        columns,
                        values: row,
                    },
                    ctx,
                )?),
            };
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
                    .is_none_or(|cur| compare_values(v.as_ref(), cur.as_ref()) == want)
                {
                    best = Some(v);
                }
            } else if let Some((index, values)) = seen.as_mut() {
                let hash = index.hash(std::iter::once(v.as_ref()));
                let Err(slot) = index.probe(hash, |i| sql_key_eq(values[i].as_ref(), v.as_ref()))
                else {
                    continue;
                };
                acc(v.as_ref())?;
                index.insert(slot, hash, values.len());
                values.push(v);
            } else {
                acc(v.as_ref())?;
            }
        }
        match (func, sum) {
            (AggFunc::Count, _) => Ok(RdbValue::Int8(cnt as i64)),
            (AggFunc::Min | AggFunc::Max, _) => Ok(best.map_or(RdbValue::Null, Cow::into_owned)),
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

pub(super) fn expr_has_agg(expr: &Expr) -> bool {
    if matches!(expr, Expr::Aggregate(_)) {
        return true;
    }
    let mut stack = Vec::new();
    let mut cur = expr;
    loop {
        if cur
            .try_for_each_child(|child| {
                if matches!(child, Expr::Aggregate(_)) {
                    return Err(());
                }
                stack.push(child);
                Ok(())
            })
            .is_err()
        {
            return true;
        }
        let Some(next) = stack.pop() else {
            return false;
        };
        cur = next;
    }
}
