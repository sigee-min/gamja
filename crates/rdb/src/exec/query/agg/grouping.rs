//! Plain and grouped `SELECT` projection, `GROUP BY` partitioning, and `HAVING` filtering.

use super::{
    accum::{eval_agg_expr, expr_has_agg},
    keys::KeyIndex,
    order::{GroupExpr, OrderByScope, OrderKeys, resolve_ordinal},
};
use crate::{
    exec::{
        projection::{PlainProjection, ProjectionValue},
        query::MaterializedRelation,
        transaction::StatementSession,
    },
    expr::{EvalContext, EvalRow, as_bool, cast::sql_key_eq, eval_expr, resolve_column_index},
    sql::ast::{Expr, SelectStmt},
};
use contracts::rdb::{RdbColumnMeta, RdbError, RdbResult, RdbValue};
use std::borrow::Cow;

pub(in crate::exec::query) fn eval_select_rows(
    stmt: &SelectStmt,
    rel: &MaterializedRelation,
    has_aggs: bool,
    eval_order_by: bool,
    session: &StatementSession<'_>,
    ctx: &mut EvalContext<'_>,
) -> RdbResult<(Vec<RdbColumnMeta>, Vec<Vec<RdbValue>>, OrderKeys)> {
    let (params, region) = (ctx.params, ctx.region);
    let mut projection = PlainProjection::new(&stmt.projection, &rel.columns, &rel.col_types)?;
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
                if let Expr::Column { table, name } = raw
                    && let Some(col_idx) =
                        resolve_column_index(&rel.columns, table.as_deref(), name)
                {
                    return Ok(GroupExpr::Column(col_idx));
                }
                if expr_has_agg(raw) {
                    return Err(RdbError::syntax(
                        "aggregate functions are not allowed in GROUP BY",
                    ));
                }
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
                scope.eval_keys(&projected, row, None, session, &mut order_keys)?;
            }
            out_rows.push(projected);
        }
        return Ok((projection.columns, out_rows, order_keys));
    }

    let mut groups: Vec<(Vec<RdbValue>, Vec<&Vec<RdbValue>>)> = Vec::new();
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
                    .all(|(a, b)| sql_key_eq(a, b.as_ref()))
            }) {
                Ok(idx) => groups[idx].1.push(row),
                Err(slot) => {
                    index.insert(slot, hash, groups.len());
                    groups.push((key.drain(..).map(Cow::into_owned).collect(), vec![row]));
                }
            }
        }
    }
    if let OrderKeys::Eval { values, .. } = &mut order_keys {
        values.reserve(groups.len().saturating_mul(stmt.order_by.len()));
    }
    for (group_key, group_rows) in &groups {
        session.check_timeout()?;
        let group_erow = EvalRow {
            columns: &rel.columns,
            values: group_rows.first().map_or(&[][..], |v| v.as_slice()),
        };
        let eval_agg = |e, ctx: &mut EvalContext<'_>| {
            eval_agg_expr(e, &group_erow, &rel.columns, group_rows, None, session, ctx)
        };
        if let Some(having) = &stmt.having
            && as_bool(&eval_agg(having, ctx)?)? != Some(true)
        {
            continue;
        }
        let mut projected = Vec::with_capacity(projection.values().len());
        for item in projection.values() {
            projected.push(match item {
                ProjectionValue::Input(col_idx) => {
                    group_erow.values.get(*col_idx).cloned().ok_or_else(|| {
                        RdbError::undefined_column(format!(
                            "column \"{}\" does not exist",
                            rel.columns[*col_idx].1
                        ))
                    })?
                }
                ProjectionValue::Expr { expr, .. } => eval_agg(expr, ctx)?,
            });
        }
        if let Some(cols) = projection.inferred_columns(&projected) {
            projection.columns = cols;
        }
        if let Some(scope) = &order_scope {
            scope.eval_keys(
                &projected,
                group_key,
                Some((&rel.columns, group_rows)),
                session,
                &mut order_keys,
            )?;
        }
        out_rows.push(projected);
    }

    Ok((projection.columns, out_rows, order_keys))
}
