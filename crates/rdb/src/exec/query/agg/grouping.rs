//! Plain and grouped `SELECT` projection, `GROUP BY` partitioning, and `HAVING` filtering.

use super::{
    accum::eval_agg_expr,
    binding::{BoundProj, GroupExpr, bind_select},
    keys::KeyIndex,
    order::{OrderByScope, OrderInput, OrderKeys},
};
use crate::{
    exec::{query::MaterializedRelation, transaction::StatementSession},
    expr::{BoundExprFn, EvalContext, EvalRow, as_bool, cast::sql_key_eq, eval_expr},
    sql::ast::{Expr, SelectStmt},
};
use contracts::rdb::{RdbColumnMeta, RdbResult, RdbValue};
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
    let mut bound = bind_select(
        stmt,
        &rel.columns,
        &rel.col_types,
        session.param_oids(),
        Some(has_aggs),
        eval_order_by,
    )?;
    let order_scope = bound
        .order_by
        .map(|ob| OrderByScope::new(ob, params, region));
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
            let projected = bound.projection.eval_row(&erow, ctx)?;
            if let Some(cols) = bound.projection.inferred_columns(&projected) {
                bound.projection.columns = cols;
            }
            if let Some(scope) = &order_scope {
                scope.eval_keys(&projected, OrderInput::Row(row), session, &mut order_keys)?;
            }
            out_rows.push(projected);
        }
        return Ok((bound.projection.columns, out_rows, order_keys));
    }

    let group_keys = bound.group_keys;
    let bound_proj = bound.bound_proj;
    let bound_having = bound.bound_having;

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
        let eval_agg = |e, bound_keys: &[(&Expr, usize)], ctx: &mut EvalContext<'_>| {
            let lookup_bound = |sub: &Expr| {
                bound_keys
                    .iter()
                    .find(|(b, _)| std::ptr::eq(*b, sub))
                    .map(|(_, idx)| group_key[*idx].as_ref().clone())
            };
            let resolve: Option<&BoundExprFn<'_>> =
                (!bound_keys.is_empty()).then_some(&lookup_bound);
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
        if let Some((having, bound_keys)) = &bound_having
            && as_bool(&eval_agg(having, bound_keys, ctx)?)? != Some(true)
        {
            continue;
        }
        let mut projected = Vec::with_capacity(bound_proj.len());
        for (idx, item) in bound_proj.iter().enumerate() {
            projected.push(match item {
                BoundProj::GroupKey(key_idx) => group_key[*key_idx].as_ref().clone(),
                BoundProj::Expr { expr, group_keys } => bound
                    .projection
                    .coerce_value(idx, eval_agg(expr, group_keys, ctx)?)?,
            });
        }
        if let Some(cols) = bound.projection.inferred_columns(&projected) {
            bound.projection.columns = cols;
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

    Ok((bound.projection.columns, out_rows, order_keys))
}
