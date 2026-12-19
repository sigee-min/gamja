//! Projection, `GROUP BY`, `HAVING`, and aggregate evaluation (`COUNT`, `SUM`, `AVG`, `MIN`, `MAX`).

use super::MaterializedRelation;
use crate::{
    exec::projection::PlainProjection,
    expr::{
        EvalContext, EvalRow,
        cast::{compare_values, to_f64, to_i64},
        eval_expr, eval_expr_with_agg, is_truthy, resolve_column_index,
    },
    sql::ast::{AggCall, AggFunc, Expr, OrderByItem, SelectItem, SelectStmt},
};
use contracts::rdb::{
    RdbColumnMeta, RdbColumnType, RdbError, RdbOutboxMessage, RdbResult, RdbValue,
};
use std::cmp::Ordering;

pub(super) type OrderKeys = Vec<Vec<RdbValue>>;

type GroupInput<'a> = (&'a [(Option<String>, String)], &'a [&'a Vec<RdbValue>]);

#[derive(Clone, Copy)]
enum GroupExpr<'a> {
    Column(usize),
    Expr(&'a Expr),
}

enum OrderKey<'a> {
    Output(usize),
    Fallback(usize),
    Expr(&'a Expr),
}

fn resolve_ordinal(clause: &str, expr: &Expr, len: usize) -> RdbResult<Option<usize>> {
    let Expr::Literal(RdbValue::Int8(pos)) = expr else {
        return Ok(None);
    };
    let idx = usize::try_from(*pos).ok().and_then(|p| p.checked_sub(1));
    match idx.filter(|&i| i < len) {
        Some(i) => Ok(Some(i)),
        None => Err(RdbError::syntax(format!(
            "{clause} position {pos} is not in select list"
        ))),
    }
}

pub(super) fn eval_plain_select(
    stmt: &SelectStmt,
    rel: &MaterializedRelation,
    eval_order_by: bool,
    session: &crate::exec::transaction::StatementSession<'_>,
    params: &[RdbValue],
    region: &str,
    outbox: &mut Vec<RdbOutboxMessage>,
) -> RdbResult<(Vec<RdbColumnMeta>, Vec<Vec<RdbValue>>, OrderKeys)> {
    let mut projection = PlainProjection::new(&stmt.projection, &rel.columns, &rel.col_types);
    let order_scope = if eval_order_by {
        Some(OrderByScope::new(
            &stmt.order_by,
            &projection.columns,
            &rel.columns,
            None,
            params,
            region,
        )?)
    } else {
        None
    };
    let mut out_rows = Vec::with_capacity(rel.rows.len());
    let mut order_keys = Vec::with_capacity(if eval_order_by { rel.rows.len() } else { 0 });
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
        if let Some(scope) = &order_scope {
            order_keys.push(scope.eval_keys(&projected, row, None, session)?);
        }
        out_rows.push(projected);
    }

    Ok((projection.columns, out_rows, order_keys))
}

pub(super) fn eval_grouped_select(
    stmt: &SelectStmt,
    rel: &MaterializedRelation,
    session: &crate::exec::transaction::StatementSession<'_>,
    params: &[RdbValue],
    region: &str,
    outbox: &mut Vec<RdbOutboxMessage>,
) -> RdbResult<(Vec<RdbColumnMeta>, Vec<Vec<RdbValue>>, OrderKeys)> {
    let mut out_cols = Vec::with_capacity(stmt.projection.len());
    let mut proj = Vec::with_capacity(stmt.projection.len());
    for item in &stmt.projection {
        match item {
            SelectItem::Wildcard | SelectItem::QualifiedWildcard(_) => {
                for (idx, ((qualifier, name), ty)) in
                    rel.columns.iter().zip(&rel.col_types).enumerate()
                {
                    if let SelectItem::QualifiedWildcard(wanted) = item
                        && !qualifier
                            .as_deref()
                            .is_some_and(|q| q.eq_ignore_ascii_case(wanted))
                    {
                        continue;
                    }
                    out_cols.push(RdbColumnMeta::simple(name, ty.clone(), true));
                    proj.push(GroupExpr::Column(idx));
                }
            }
            SelectItem::Expr { expr, alias } => {
                out_cols.push(RdbColumnMeta::simple(
                    alias
                        .clone()
                        .unwrap_or_else(|| super::default_expr_name(expr)),
                    RdbColumnType::Text,
                    true,
                ));
                proj.push(GroupExpr::Expr(expr));
            }
        }
    }
    let group_keys: Vec<GroupExpr<'_>> = stmt
        .group_by
        .iter()
        .map(|ge| {
            let key = match resolve_ordinal("GROUP BY", ge, proj.len())? {
                Some(idx) => proj[idx],
                None => GroupExpr::Expr(ge),
            };
            if let GroupExpr::Expr(expr) = key
                && expr_has_agg(expr)
            {
                return Err(RdbError::syntax(
                    "aggregate functions are not allowed in GROUP BY",
                ));
            }
            Ok(key)
        })
        .collect::<RdbResult<_>>()?;
    let order_scope = if !stmt.order_by.is_empty() {
        Some(OrderByScope::new(
            &stmt.order_by,
            &out_cols,
            &rel.columns,
            Some(&group_keys),
            params,
            region,
        )?)
    } else {
        None
    };

    let mut groups: Vec<(Vec<RdbValue>, Vec<&Vec<RdbValue>>)> = Vec::new();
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
        let mut key = Vec::with_capacity(group_keys.len());
        for ge in &group_keys {
            let val = match ge {
                GroupExpr::Column(col_idx) => row[*col_idx].clone(),
                GroupExpr::Expr(expr) => eval_expr(expr, &erow, &mut ctx)?,
            };
            key.push(val);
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

    let mut out_rows = Vec::new();
    let mut order_keys = Vec::with_capacity(if order_scope.is_some() {
        groups.len()
    } else {
        0
    });
    for (group_key, group_rows) in &groups {
        session.check_timeout()?;
        let group_erow = EvalRow {
            columns: &rel.columns,
            values: group_rows
                .first()
                .copied()
                .map_or(&[][..], |v| v.as_slice()),
        };
        let mut ctx = EvalContext {
            session,
            params,
            region,
            outbox,
        };
        if let Some(having) = &stmt.having
            && !is_truthy(&eval_agg_expr(
                having,
                &group_erow,
                &rel.columns,
                group_rows,
                session,
                &mut ctx,
            )?)
        {
            continue;
        }
        let mut projected = Vec::with_capacity(proj.len());
        for (idx, item) in proj.iter().enumerate() {
            let val = match item {
                GroupExpr::Column(col_idx) => {
                    group_erow.values.get(*col_idx).cloned().ok_or_else(|| {
                        RdbError::undefined_column(format!(
                            "column \"{}\" does not exist",
                            rel.columns[*col_idx].1
                        ))
                    })?
                }
                GroupExpr::Expr(expr) => eval_agg_expr(
                    expr,
                    &group_erow,
                    &rel.columns,
                    group_rows,
                    session,
                    &mut ctx,
                )?,
            };
            if !val.is_null() {
                let ty = val.inferred_type();
                out_cols[idx].type_oid = ty.pg_type_oid();
                out_cols[idx].col_type = ty;
            }
            projected.push(val);
        }
        if let Some(scope) = &order_scope {
            order_keys.push(scope.eval_keys(
                &projected,
                group_key,
                Some((&rel.columns, group_rows)),
                session,
            )?);
        }
        out_rows.push(projected);
    }

    Ok((out_cols, out_rows, order_keys))
}

fn eval_agg_expr(
    expr: &Expr,
    outer_erow: &EvalRow<'_>,
    columns: &[(Option<String>, String)],
    group_rows: &[&Vec<RdbValue>],
    session: &crate::exec::transaction::StatementSession<'_>,
    ctx: &mut EvalContext<'_>,
) -> RdbResult<RdbValue> {
    eval_expr_with_agg(expr, outer_erow, ctx, &mut |call, ctx| {
        let (func, arg_expr, distinct) = match call {
            AggCall::CountStar => return Ok(RdbValue::Int8(group_rows.len() as i64)),
            AggCall::Expr {
                func,
                expr,
                distinct,
            } => (*func, expr.as_ref(), *distinct),
        };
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
                let v = eval_expr(arg_expr, &row_erow, ctx)?;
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
        match func {
            AggFunc::Count => {
                let mut cnt = 0i64;
                for_each_non_null(distinct, ctx, &mut |_| {
                    cnt += 1;
                    Ok(())
                })?;
                Ok(RdbValue::Int8(cnt))
            }
            AggFunc::Sum | AggFunc::Avg => {
                let mut sum_f = 0.0f64;
                let mut sum_i = 0i128;
                let mut all_int = true;
                let mut cnt = 0u64;
                for_each_non_null(distinct, ctx, &mut |v| {
                    cnt += 1;
                    if all_int
                        && matches!(v, RdbValue::Int2(_) | RdbValue::Int4(_) | RdbValue::Int8(_))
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
                    Ok(RdbValue::Null)
                } else if func == AggFunc::Avg {
                    let total = if all_int { sum_i as f64 } else { sum_f };
                    Ok(RdbValue::Float8(total / cnt as f64))
                } else if all_int {
                    let sum = i64::try_from(sum_i)
                        .map_err(|_| RdbError::invalid_text_rep("integer overflow"))?;
                    Ok(RdbValue::Int8(sum))
                } else {
                    Ok(RdbValue::Float8(sum_f))
                }
            }
            AggFunc::Min | AggFunc::Max => {
                let is_max = func == AggFunc::Max;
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
                Ok(best.unwrap_or(RdbValue::Null))
            }
        }
    })
}

pub(super) fn stmt_has_agg(stmt: &SelectStmt) -> bool {
    !stmt.group_by.is_empty()
        || stmt.having.is_some()
        || stmt.projection.iter().any(select_item_has_agg)
        || stmt.order_by.iter().any(|item| expr_has_agg(&item.expr))
}

fn select_item_has_agg(item: &SelectItem) -> bool {
    match item {
        SelectItem::Expr { expr, .. } => expr_has_agg(expr),
        _ => false,
    }
}

fn expr_has_agg(expr: &Expr) -> bool {
    match expr {
        Expr::Literal(_) | Expr::Param(_) | Expr::Column { .. } => false,
        Expr::Aggregate(_) => true,
        Expr::Function { args, .. } => args.iter().any(expr_has_agg),
        Expr::Binary { left, right, .. } => expr_has_agg(left) || expr_has_agg(right),
        Expr::Unary { expr, .. } | Expr::Cast { expr, .. } | Expr::IsNull { expr, .. } => {
            expr_has_agg(expr)
        }
        Expr::InList { expr, list, .. } => expr_has_agg(expr) || list.iter().any(expr_has_agg),
        Expr::Between {
            expr, low, high, ..
        } => expr_has_agg(expr) || expr_has_agg(low) || expr_has_agg(high),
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
    }
}

/// Canonical ORDER BY binding scope shared by plain and grouped queries.
///
/// Output columns/aliases appear first without a table qualifier so a bare name prefers a
/// matching output alias. Qualified references skip output entries and bind against fallback
/// columns (all source columns for plain queries; resolved grouping keys for grouped queries).
struct OrderByScope<'a> {
    keys: Vec<OrderKey<'a>>,
    params: &'a [RdbValue],
    region: &'a str,
    columns: Vec<(Option<String>, String)>,
    group_key_indices: Vec<usize>,
}

impl<'a> OrderByScope<'a> {
    fn new(
        order_by: &'a [OrderByItem],
        out_cols: &[RdbColumnMeta],
        input_cols: &[(Option<String>, String)],
        group_by: Option<&[GroupExpr<'_>]>,
        params: &'a [RdbValue],
        region: &'a str,
    ) -> RdbResult<Self> {
        let mut columns = Vec::with_capacity(
            out_cols.len() + group_by.map_or(input_cols.len(), <[GroupExpr<'_>]>::len),
        );
        columns.extend(out_cols.iter().map(|c| (None, c.name.clone())));
        let mut group_key_indices = Vec::new();
        match group_by {
            None => columns.extend(input_cols.iter().cloned()),
            Some(exprs) => {
                for (key_idx, expr) in exprs.iter().enumerate() {
                    let col_idx = match expr {
                        GroupExpr::Column(col_idx) => Some(*col_idx),
                        GroupExpr::Expr(Expr::Column { table, name }) => {
                            resolve_column_index(input_cols, table.as_deref(), name)
                        }
                        GroupExpr::Expr(_) => None,
                    };
                    if let Some(col_idx) = col_idx {
                        columns.push(input_cols[col_idx].clone());
                        group_key_indices.push(key_idx);
                    }
                }
            }
        }
        let keys: Vec<OrderKey<'a>> = order_by
            .iter()
            .map(|item| {
                if let Some(idx) = resolve_ordinal("ORDER BY", &item.expr, out_cols.len())? {
                    return Ok(OrderKey::Output(idx));
                }
                Ok(match &item.expr {
                    Expr::Column { table, name } => {
                        match resolve_column_index(&columns, table.as_deref(), name) {
                            Some(slot) if slot < out_cols.len() => OrderKey::Output(slot),
                            Some(slot) => {
                                let fb = slot - out_cols.len();
                                OrderKey::Fallback(if group_by.is_some() {
                                    group_key_indices[fb]
                                } else {
                                    fb
                                })
                            }
                            None => OrderKey::Expr(&item.expr),
                        }
                    }
                    _ => OrderKey::Expr(&item.expr),
                })
            })
            .collect::<RdbResult<_>>()?;
        if !keys.iter().any(|k| matches!(k, OrderKey::Expr(_))) {
            columns.clear();
            group_key_indices.clear();
        }
        Ok(Self {
            keys,
            params,
            region,
            columns,
            group_key_indices,
        })
    }

    fn eval_keys(
        &self,
        projected: &[RdbValue],
        fallback: &[RdbValue],
        group: Option<GroupInput<'_>>,
        session: &crate::exec::transaction::StatementSession<'_>,
    ) -> RdbResult<Vec<RdbValue>> {
        let mut values: Option<Vec<RdbValue>> = None;
        let mut keys = Vec::with_capacity(self.keys.len());
        let mut dummy_outbox = Vec::new();
        for key in &self.keys {
            let val = match key {
                OrderKey::Output(idx) => projected[*idx].clone(),
                OrderKey::Fallback(idx) => fallback[*idx].clone(),
                OrderKey::Expr(expr) => {
                    let row_vals = values.get_or_insert_with(|| {
                        let mut v = Vec::with_capacity(self.columns.len());
                        v.extend_from_slice(projected);
                        if group.is_some() {
                            v.extend(self.group_key_indices.iter().map(|&i| fallback[i].clone()));
                        } else {
                            v.extend_from_slice(fallback);
                        }
                        v
                    });
                    let sort_erow = EvalRow {
                        columns: &self.columns,
                        values: row_vals,
                    };
                    let mut ctx = EvalContext {
                        session,
                        params: self.params,
                        region: self.region,
                        outbox: &mut dummy_outbox,
                    };
                    match group {
                        Some((cols, rows)) => {
                            eval_agg_expr(expr, &sort_erow, cols, rows, session, &mut ctx)?
                        }
                        None => eval_expr(expr, &sort_erow, &mut ctx)?,
                    }
                }
            };
            keys.push(val);
        }
        Ok(keys)
    }
}

pub(super) fn sort_projected_rows(
    order_by: &[OrderByItem],
    proj_rows: Vec<Vec<RdbValue>>,
    order_keys: OrderKeys,
) -> Vec<Vec<RdbValue>> {
    debug_assert_eq!(proj_rows.len(), order_keys.len());
    let mut keyed: Vec<(Vec<RdbValue>, Vec<RdbValue>)> =
        proj_rows.into_iter().zip(order_keys).collect();
    keyed.sort_by(|(_, ka), (_, kb)| {
        for (i, item) in order_by.iter().enumerate() {
            let (va, vb) = (&ka[i], &kb[i]);
            let nulls_ord = if item.nulls_first.unwrap_or(item.desc) {
                Ordering::Less
            } else {
                Ordering::Greater
            };
            let ord = match (va.is_null(), vb.is_null()) {
                (true, true) => Ordering::Equal,
                (true, false) => nulls_ord,
                (false, true) => nulls_ord.reverse(),
                (false, false) if item.desc => compare_values(va, vb).reverse(),
                (false, false) => compare_values(va, vb),
            };
            if ord != Ordering::Equal {
                return ord;
            }
        }
        Ordering::Equal
    });
    keyed.into_iter().map(|(row, _)| row).collect()
}
