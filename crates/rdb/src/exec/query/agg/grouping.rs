//! Plain and grouped `SELECT` projection, `GROUP BY` partitioning, and `HAVING` filtering.

use super::{
    accum::{eval_agg_expr, expr_has_agg},
    keys::KeyIndex,
    order::{
        GroupExpr, OrderByScope, OrderInput, OrderKeys, bind_group_expr, grouping_error,
        resolve_ordinal,
    },
};
use crate::{
    exec::{
        projection::{PlainProjection, ProjectionValue},
        query::MaterializedRelation,
        transaction::StatementSession,
    },
    expr::{
        BoundExprFn, ColumnIndex, EvalContext, EvalRow, as_bool, bind_expr_columns,
        cast::sql_key_eq, eval_expr, undefined_column,
    },
    sql::ast::{Expr, SelectStmt},
};
use contracts::rdb::{RdbColumnMeta, RdbError, RdbResult, RdbValue};
use std::borrow::Cow;

pub(in crate::exec::query) fn eval_select_rows<'a>(
    stmt: &SelectStmt,
    rel: &'a MaterializedRelation,
    has_aggs: bool,
    eval_order_by: bool,
    session: &StatementSession<'_>,
    ctx: &mut EvalContext<'_>,
) -> RdbResult<(Vec<RdbColumnMeta>, Vec<Vec<RdbValue>>, OrderKeys<'a>)> {
    let (params, region) = (ctx.params, ctx.region);
    let mut projection = PlainProjection::new(
        &stmt.projection,
        &rel.columns,
        &rel.col_types,
        session.param_oids(),
    )?;
    let mut input_lookup = ColumnIndex::new(&rel.columns);
    let group_keys: Vec<GroupExpr<'_>> = if has_aggs {
        stmt.group_by
            .iter()
            .map(|ge| {
                let raw = match resolve_ordinal("GROUP BY", ge, projection.values().len())? {
                    Some(idx) => match projection.values()[idx] {
                        ProjectionValue::Input(col_idx) => return Ok(GroupExpr::Column(col_idx)),
                        ProjectionValue::Expr { expr, .. } => expr,
                    },
                    None => ge,
                };
                if let Expr::Column { table, name } = raw {
                    return input_lookup
                        .resolve(table.as_deref(), name)
                        .map(GroupExpr::Column)
                        .ok_or_else(|| undefined_column(table.as_deref(), name));
                }
                if expr_has_agg(raw) {
                    return Err(RdbError::syntax(
                        "aggregate functions are not allowed in GROUP BY",
                    ));
                }
                bind_expr_columns(raw, &mut input_lookup)?;
                Ok(GroupExpr::Expr(raw))
            })
            .collect::<RdbResult<_>>()?
    } else {
        Vec::new()
    };
    let order_scope = eval_order_by
        .then(|| {
            OrderByScope::new(
                &stmt.order_by,
                &projection.columns,
                &rel.columns,
                has_aggs.then_some(group_keys.as_slice()),
                &mut input_lookup,
                params,
                region,
            )
        })
        .transpose()?;
    let init_cap = if has_aggs { 0 } else { rel.rows.len() };
    let mut out_rows = Vec::with_capacity(init_cap);
    let mut order_keys = order_scope.as_ref().map_or_else(
        || OrderKeys::Output(Vec::new()),
        |s| s.new_order_keys(init_cap),
    );
    if !has_aggs {
        for row in &rel.rows {
            session.check_timeout()?;
            let erow = EvalRow {
                columns: &rel.columns,
                values: row,
            };
            let projected = projection.eval_row(&erow, ctx)?;
            if let Some(cols) = projection.inferred_columns(&projected) {
                projection.columns = cols;
            }
            if let Some(scope) = &order_scope {
                scope.eval_keys(&projected, OrderInput::Row(row), session, &mut order_keys)?;
            }
            out_rows.push(projected);
        }
        return Ok((projection.columns, out_rows, order_keys));
    }

    // Bind SELECT and HAVING strictly against resolved group keys before reading any rows.
    enum BoundProj<'a> {
        GroupKey(usize),
        Expr {
            expr: &'a Expr,
            group_keys: Vec<(&'a Expr, usize)>,
        },
    }
    let bound_proj: Vec<BoundProj<'_>> = projection
        .values()
        .iter()
        .map(|item| match item {
            ProjectionValue::Input(col_idx) => group_keys
                .iter()
                .position(|ge| matches!(ge, GroupExpr::Column(c) if c == col_idx))
                .map(BoundProj::GroupKey)
                .ok_or_else(|| grouping_error(&rel.columns, *col_idx)),
            ProjectionValue::Expr { expr, .. } => {
                let mut bound = Vec::new();
                bind_group_expr(
                    expr,
                    &group_keys,
                    &rel.columns,
                    &mut input_lookup,
                    true,
                    &mut bound,
                )?;
                Ok(BoundProj::Expr {
                    expr,
                    group_keys: bound,
                })
            }
        })
        .collect::<RdbResult<_>>()?;
    let bound_having = stmt
        .having
        .as_ref()
        .map(|having| {
            let mut bound = Vec::new();
            bind_group_expr(
                having,
                &group_keys,
                &rel.columns,
                &mut input_lookup,
                true,
                &mut bound,
            )?;
            Ok::<_, RdbError>((having, bound))
        })
        .transpose()?;

    type GroupEntry<'r> = (Vec<Cow<'r, RdbValue>>, Vec<&'r Vec<RdbValue>>);
    let mut groups: Vec<GroupEntry<'_>> = Vec::new();
    if group_keys.is_empty() {
        for _ in &rel.rows {
            session.check_timeout()?;
        }
        groups.push((Vec::new(), rel.rows.iter().collect()));
    } else {
        let mut index = KeyIndex::new();
        let mut key: Vec<Cow<'_, RdbValue>> = Vec::with_capacity(group_keys.len());
        for row in &rel.rows {
            session.check_timeout()?;
            let erow = EvalRow {
                columns: &rel.columns,
                values: row,
            };
            key.clear();
            for ge in &group_keys {
                key.push(match ge {
                    GroupExpr::Column(col_idx) => Cow::Borrowed(&row[*col_idx]),
                    GroupExpr::Expr(expr) => Cow::Owned(eval_expr(expr, &erow, ctx)?),
                });
            }
            let hash = index.hash(key.iter().map(Cow::as_ref));
            match index.probe(hash, |i| {
                groups[i]
                    .0
                    .iter()
                    .zip(key.iter())
                    .all(|(a, b)| sql_key_eq(a.as_ref(), b.as_ref()))
            }) {
                Ok(idx) => groups[idx].1.push(row),
                Err(slot) => {
                    index.insert(slot, hash, groups.len());
                    groups.push((
                        std::mem::replace(&mut key, Vec::with_capacity(group_keys.len())),
                        vec![row],
                    ));
                }
            }
        }
    }
    if let OrderKeys::Eval { values, width, .. } = &mut order_keys {
        values.reserve(groups.len().saturating_mul(*width));
    }
    for (mut group_key, group_rows) in groups {
        session.check_timeout()?;
        let eval_agg = |e, bound: &[(&Expr, usize)], ctx: &mut EvalContext<'_>| {
            let lookup_bound = |sub: &Expr| {
                bound
                    .iter()
                    .find(|(b, _)| std::ptr::eq(*b, sub))
                    .map(|(_, idx)| group_key[*idx].as_ref().clone())
            };
            let resolve: Option<&BoundExprFn<'_>> = (!bound.is_empty()).then_some(&lookup_bound);
            eval_agg_expr(
                e,
                &EvalRow::empty(),
                &rel.columns,
                &group_rows,
                resolve,
                session,
                ctx,
            )
        };
        if let Some((having, bound)) = &bound_having
            && as_bool(&eval_agg(having, bound, ctx)?)? != Some(true)
        {
            continue;
        }
        let mut projected = Vec::with_capacity(bound_proj.len());
        for (idx, item) in bound_proj.iter().enumerate() {
            projected.push(match item {
                BoundProj::GroupKey(key_idx) => group_key[*key_idx].as_ref().clone(),
                BoundProj::Expr { expr, group_keys } => {
                    projection.coerce_value(idx, eval_agg(expr, group_keys, ctx)?)?
                }
            });
        }
        if let Some(cols) = projection.inferred_columns(&projected) {
            projection.columns = cols;
        }
        if let Some(scope) = &order_scope {
            let input = OrderInput::Group {
                keys: &mut group_key,
                cols: &rel.columns,
                rows: &group_rows,
            };
            scope.eval_keys(&projected, input, session, &mut order_keys)?;
        }
        out_rows.push(projected);
    }

    Ok((projection.columns, out_rows, order_keys))
}
