//! Projection, `GROUP BY`, `HAVING`, and aggregate evaluation (`COUNT`, `SUM`, `AVG`, `MIN`, `MAX`).

use super::{MaterializedRelation, SelectExecCtx, default_expr_name};
use crate::{
    exec::projection::PlainProjection,
    expr::{
        EvalContext, EvalRow,
        cast::{compare_values, to_f64, to_i64},
        eval_expr, eval_expr_with_agg, is_truthy,
    },
    sql::ast::{Expr, SelectItem, SelectStmt},
};
use contracts::rdb::{
    RdbColumnMeta, RdbColumnType, RdbError, RdbOutboxMessage, RdbResult, RdbValue,
};
use std::cmp::Ordering;

pub(super) type SortCarrier = Option<(Vec<(Option<String>, String)>, Vec<Vec<RdbValue>>)>;

pub(super) fn eval_plain_select(
    stmt: &SelectStmt,
    rel: &MaterializedRelation,
    session: &crate::exec::transaction::StatementSession<'_>,
    params: &[RdbValue],
    region: &str,
    outbox: &mut Vec<RdbOutboxMessage>,
) -> RdbResult<(Vec<RdbColumnMeta>, Vec<Vec<RdbValue>>, SortCarrier)> {
    let mut projection = PlainProjection::new(&stmt.projection, &rel.columns, &rel.col_types);
    let mut out_rows = Vec::with_capacity(rel.rows.len());
    let mut ctx = EvalContext {
        session,
        params,
        region,
        outbox,
    };

    for row in &rel.rows {
        session.check_timeout()?;
        let erow = EvalRow {
            columns: &rel.columns,
            values: row,
        };
        let projected = projection.eval_row(&erow, &mut ctx)?;
        if let Some(columns) = projection.inferred_columns(&projected) {
            projection.columns = columns;
        }
        out_rows.push(projected);
    }

    Ok((
        projection.columns,
        out_rows,
        Some((rel.columns.clone(), rel.rows.clone())),
    ))
}

pub(super) fn eval_grouped_select(
    stmt: &SelectStmt,
    rel: &MaterializedRelation,
    session: &crate::exec::transaction::StatementSession<'_>,
    params: &[RdbValue],
    region: &str,
    outbox: &mut Vec<RdbOutboxMessage>,
) -> RdbResult<(Vec<RdbColumnMeta>, Vec<Vec<RdbValue>>, SortCarrier)> {
    let mut groups: Vec<(Vec<RdbValue>, Vec<&Vec<RdbValue>>)> = Vec::new();
    for row in &rel.rows {
        session.check_timeout()?;
        let erow = EvalRow {
            columns: &rel.columns,
            values: row,
        };
        let mut key = Vec::with_capacity(stmt.group_by.len());
        for ge in &stmt.group_by {
            let mut ctx = EvalContext {
                session,
                params,
                region,
                outbox,
            };
            key.push(eval_expr(ge, &erow, &mut ctx)?);
        }
        if let Some((_, members)) = groups.iter_mut().find(|(k, _)| *k == key) {
            members.push(row);
        } else {
            groups.push((key, vec![row]));
        }
    }
    // Global aggregate over 0 rows produces 1 aggregate row (e.g. COUNT(*) = 0).
    if groups.is_empty() && stmt.group_by.is_empty() {
        groups.push((Vec::new(), Vec::new()));
    }

    let mut out_cols: Vec<RdbColumnMeta> = stmt
        .projection
        .iter()
        .map(|item| match item {
            SelectItem::Expr { expr, alias } => RdbColumnMeta::simple(
                alias.clone().unwrap_or_else(|| default_expr_name(expr)),
                RdbColumnType::Text,
                true,
            ),
            _ => RdbColumnMeta::simple("?", RdbColumnType::Text, true),
        })
        .collect();

    let mut out_rows = Vec::new();
    for (_, group_rows) in &groups {
        session.check_timeout()?;
        let mut ctx = EvalContext {
            session,
            params,
            region,
            outbox,
        };
        if let Some(having) = &stmt.having
            && !is_truthy(&eval_agg_expr(
                having,
                &rel.columns,
                group_rows,
                session,
                &mut ctx,
            )?)
        {
            continue;
        }
        let mut projected = Vec::with_capacity(stmt.projection.len());
        for (idx, item) in stmt.projection.iter().enumerate() {
            if let SelectItem::Expr { expr, .. } = item {
                let val = eval_agg_expr(expr, &rel.columns, group_rows, session, &mut ctx)?;
                if !val.is_null() {
                    let ty = val.inferred_type();
                    out_cols[idx].type_oid = ty.pg_type_oid();
                    out_cols[idx].col_type = ty;
                }
                projected.push(val);
            }
        }
        out_rows.push(projected);
    }

    Ok((out_cols, out_rows, None))
}

fn eval_agg_expr(
    expr: &Expr,
    columns: &[(Option<String>, String)],
    group_rows: &[&Vec<RdbValue>],
    session: &crate::exec::transaction::StatementSession<'_>,
    ctx: &mut EvalContext<'_>,
) -> RdbResult<RdbValue> {
    let erow = EvalRow {
        columns,
        values: group_rows
            .first()
            .copied()
            .map_or(&[][..], |v| v.as_slice()),
    };
    eval_expr_with_agg(
        expr,
        &erow,
        ctx,
        &mut |schema, name, args, star, distinct, ctx| {
            if schema.is_some() {
                return Ok(None);
            }
            let for_each_non_null = |dedup: bool,
                                     ctx: &mut EvalContext<'_>,
                                     on_val: &mut dyn FnMut(RdbValue) -> RdbResult<()>|
             -> RdbResult<()> {
                let mut seen: Option<Vec<RdbValue>> = dedup.then(Vec::new);
                for row in group_rows {
                    session.check_timeout()?;
                    let row_erow = EvalRow {
                        columns,
                        values: row,
                    };
                    let v = eval_expr(&args[0], &row_erow, ctx)?;
                    if v.is_null() {
                        continue;
                    }
                    if let Some(seen) = seen.as_mut() {
                        if seen.contains(&v) {
                            continue;
                        }
                        seen.push(v.clone());
                    }
                    on_val(v)?;
                }
                Ok(())
            };
            Ok(match name.to_ascii_lowercase().as_str() {
                "count" => {
                    if star {
                        Some(RdbValue::Int8(group_rows.len() as i64))
                    } else {
                        let mut cnt = 0i64;
                        for_each_non_null(distinct, ctx, &mut |_| {
                            cnt += 1;
                            Ok(())
                        })?;
                        Some(RdbValue::Int8(cnt))
                    }
                }
                "sum" | "avg" => {
                    let mut sum_f = 0.0f64;
                    let mut sum_i = 0i128;
                    let mut all_int = true;
                    let mut cnt = 0u64;
                    for_each_non_null(distinct, ctx, &mut |v| {
                        cnt += 1;
                        if all_int
                            && matches!(
                                v,
                                RdbValue::Int2(_) | RdbValue::Int4(_) | RdbValue::Int8(_)
                            )
                        {
                            sum_i = sum_i
                                .checked_add(i128::from(to_i64(&v)?))
                                .ok_or_else(|| RdbError::invalid_text_rep("integer overflow"))?;
                        } else {
                            if all_int {
                                sum_f = sum_i as f64;
                                all_int = false;
                            }
                            sum_f += to_f64(&v)?;
                        }
                        Ok(())
                    })?;
                    if cnt == 0 {
                        Some(RdbValue::Null)
                    } else if name.eq_ignore_ascii_case("avg") {
                        let total = if all_int { sum_i as f64 } else { sum_f };
                        Some(RdbValue::Float8(total / cnt as f64))
                    } else if all_int {
                        let sum = i64::try_from(sum_i)
                            .map_err(|_| RdbError::invalid_text_rep("integer overflow"))?;
                        Some(RdbValue::Int8(sum))
                    } else {
                        Some(RdbValue::Float8(sum_f))
                    }
                }
                "min" | "max" => {
                    let is_max = name.eq_ignore_ascii_case("max");
                    let mut best: Option<RdbValue> = None;
                    for_each_non_null(false, ctx, &mut |v| {
                        best = match best.take() {
                            None => Some(v),
                            Some(cur) => {
                                let ord = compare_values(&v, &cur);
                                if (is_max && ord == Ordering::Greater)
                                    || (!is_max && ord == Ordering::Less)
                                {
                                    Some(v)
                                } else {
                                    Some(cur)
                                }
                            }
                        };
                        Ok(())
                    })?;
                    Some(best.unwrap_or(RdbValue::Null))
                }
                _ => None,
            })
        },
    )
}

pub(super) fn select_item_has_agg(item: &SelectItem) -> bool {
    match item {
        SelectItem::Expr { expr, .. } => expr_has_agg(expr),
        _ => false,
    }
}

fn expr_has_agg(expr: &Expr) -> bool {
    match expr {
        Expr::Function {
            schema: None,
            name,
            args,
            ..
        } => {
            matches!(
                name.to_ascii_lowercase().as_str(),
                "count" | "sum" | "avg" | "min" | "max"
            ) || args.iter().any(expr_has_agg)
        }
        Expr::Binary { left, right, .. } => expr_has_agg(left) || expr_has_agg(right),
        Expr::Unary { expr, .. } | Expr::Cast { expr, .. } | Expr::IsNull { expr, .. } => {
            expr_has_agg(expr)
        }
        Expr::Case {
            operand,
            when_then,
            else_expr,
        } => {
            operand.as_deref().is_some_and(expr_has_agg)
                || when_then
                    .iter()
                    .any(|(c, r)| expr_has_agg(c) || expr_has_agg(r))
                || else_expr.as_deref().is_some_and(expr_has_agg)
        }
        Expr::Array(elems) | Expr::Row(elems) => elems.iter().any(expr_has_agg),
        _ => false,
    }
}

pub(super) type SortSourceRows = (Vec<(Option<String>, String)>, Vec<Vec<RdbValue>>);

pub(super) fn sort_projected_rows(
    sctx: &SelectExecCtx<'_>,
    proj_cols: &[RdbColumnMeta],
    proj_rows: Vec<Vec<RdbValue>>,
    sort_rows: Option<&SortSourceRows>,
    region: &str,
) -> RdbResult<Vec<Vec<RdbValue>>> {
    let mut order_keys: Vec<Vec<RdbValue>> = Vec::with_capacity(proj_rows.len());
    let out_col_names: Vec<(Option<String>, String)> =
        proj_cols.iter().map(|c| (None, c.name.clone())).collect();
    for (idx, row) in proj_rows.iter().enumerate() {
        sctx.session.check_timeout()?;
        let mut combined_cols =
            sort_rows.map_or_else(|| out_col_names.clone(), |(sc, _)| sc.clone());
        let mut combined_vals = sort_rows.map_or_else(|| row.clone(), |(_, sr)| sr[idx].clone());
        combined_cols.extend(out_col_names.iter().cloned());
        combined_vals.extend(row.iter().cloned());
        let erow = EvalRow {
            columns: &combined_cols,
            values: &combined_vals,
        };
        let mut keys = Vec::with_capacity(sctx.stmt.order_by.len());
        let mut dummy_outbox = Vec::new();
        for item in &sctx.stmt.order_by {
            let mut ctx = EvalContext {
                session: sctx.session,
                params: sctx.params,
                region,
                outbox: &mut dummy_outbox,
            };
            keys.push(eval_expr(&item.expr, &erow, &mut ctx)?);
        }
        order_keys.push(keys);
    }
    let mut perm: Vec<usize> = (0..proj_rows.len()).collect();
    perm.sort_by(|&a, &b| {
        for (i, item) in sctx.stmt.order_by.iter().enumerate() {
            let va = &order_keys[a][i];
            let vb = &order_keys[b][i];
            let ord = match (va.is_null(), vb.is_null()) {
                (true, true) => Ordering::Equal,
                (true, false) => {
                    if item.nulls_first.unwrap_or(item.desc) {
                        Ordering::Less
                    } else {
                        Ordering::Greater
                    }
                }
                (false, true) => {
                    if item.nulls_first.unwrap_or(item.desc) {
                        Ordering::Greater
                    } else {
                        Ordering::Less
                    }
                }
                (false, false) => {
                    let raw = compare_values(va, vb);
                    if item.desc { raw.reverse() } else { raw }
                }
            };
            if ord != Ordering::Equal {
                return ord;
            }
        }
        Ordering::Equal
    });
    Ok(perm.iter().map(|&i| proj_rows[i].clone()).collect())
}
