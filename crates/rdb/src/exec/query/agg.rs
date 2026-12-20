//! Projection, `GROUP BY`, `HAVING`, and aggregate evaluation (`COUNT`, `SUM`, `AVG`, `MIN`, `MAX`).

use super::MaterializedRelation;
use crate::{
    exec::{
        projection::{PlainProjection, ProjectionValue},
        transaction::StatementSession,
    },
    expr::{
        BoundExprFn, EvalContext, EvalRow, as_bool,
        cast::{compare_values, hash_sql_key, sql_key_eq, to_f64, to_i64},
        eval_expr, eval_expr_joined, eval_expr_with_agg, resolve_column_index,
    },
    sql::ast::{AggCall, AggFunc, Expr, OrderByItem, SelectItem, SelectStmt},
};
use contracts::rdb::{RdbColumnMeta, RdbError, RdbOutboxMessage, RdbResult, RdbValue};
use std::borrow::Cow;
use std::cmp::Ordering;
use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hash, Hasher};

/// Collision-safe open-addressed index mapping key hashes to stable row/group positions.
pub(super) struct KeyIndex {
    hasher: RandomState,
    slots: Vec<(u64, usize)>,
    len: usize,
}

impl KeyIndex {
    pub(super) fn new() -> Self {
        Self {
            hasher: RandomState::new(),
            slots: Vec::new(),
            len: 0,
        }
    }

    pub(super) fn hash<'a>(&self, vals: impl ExactSizeIterator<Item = &'a RdbValue>) -> u64 {
        let mut h = self.hasher.build_hasher();
        vals.len().hash(&mut h);
        for v in vals {
            hash_sql_key(v, &mut h);
        }
        h.finish()
    }

    pub(super) fn probe(
        &mut self,
        hash: u64,
        mut matches: impl FnMut(usize) -> bool,
    ) -> Result<usize, usize> {
        if self.len * 2 >= self.slots.len() {
            let cap = (self.slots.len() * 2).max(16);
            let mut grown = vec![(0, usize::MAX); cap];
            let mask = cap - 1;
            for &(h, idx) in &self.slots {
                if idx != usize::MAX {
                    let mut s = (h as usize) & mask;
                    while grown[s].1 != usize::MAX {
                        s = (s + 1) & mask;
                    }
                    grown[s] = (h, idx);
                }
            }
            self.slots = grown;
        }
        let mask = self.slots.len() - 1;
        let mut s = (hash as usize) & mask;
        loop {
            let (h, idx) = self.slots[s];
            if idx == usize::MAX {
                return Err(s);
            }
            if h == hash && matches(idx) {
                return Ok(idx);
            }
            s = (s + 1) & mask;
        }
    }

    pub(super) fn insert(&mut self, slot: usize, hash: u64, idx: usize) {
        self.slots[slot] = (hash, idx);
        self.len += 1;
    }
}

pub(super) enum OrderKeys {
    Output(Vec<usize>),
    Eval { width: usize, values: Vec<RdbValue> },
}

type GroupInput<'a> = (&'a [(Option<String>, String)], &'a [&'a Vec<RdbValue>]);

#[derive(Clone, Copy)]
enum GroupExpr<'a> {
    Column(usize),
    Expr(&'a Expr),
}

enum OrderKey<'a> {
    Output(usize),
    Fallback(usize),
    Expr {
        expr: &'a Expr,
        group_keys: Vec<(&'a Expr, usize)>,
    },
}

fn resolve_ordinal(clause: &str, expr: &Expr, len: usize) -> RdbResult<Option<usize>> {
    let Expr::Literal(RdbValue::Int8(pos)) = expr else {
        return Ok(None);
    };
    usize::try_from(*pos)
        .ok()
        .and_then(|p| p.checked_sub(1))
        .filter(|&i| i < len)
        .map(Some)
        .ok_or_else(|| RdbError::syntax(format!("{clause} position {pos} is not in select list")))
}

pub(super) fn eval_select_rows(
    stmt: &SelectStmt,
    rel: &MaterializedRelation,
    has_aggs: bool,
    eval_order_by: bool,
    session: &StatementSession<'_>,
    params: &[RdbValue],
    region: &str,
    outbox: &mut Vec<RdbOutboxMessage>,
) -> RdbResult<(Vec<RdbColumnMeta>, Vec<Vec<RdbValue>>, OrderKeys)> {
    let mut projection = PlainProjection::new(&stmt.projection, &rel.columns, &rel.col_types)?;
    let group_keys: Vec<GroupExpr<'_>> = if has_aggs {
        stmt.group_by
            .iter()
            .map(|ge| {
                let key = match resolve_ordinal("GROUP BY", ge, projection.values().len())? {
                    Some(idx) => match projection.values()[idx] {
                        ProjectionValue::Input(col_idx) => GroupExpr::Column(col_idx),
                        ProjectionValue::Expr { expr, .. } => GroupExpr::Expr(expr),
                    },
                    None => GroupExpr::Expr(ge),
                };
                let key = match key {
                    GroupExpr::Expr(Expr::Column { table, name }) => {
                        resolve_column_index(&rel.columns, table.as_deref(), name)
                            .map_or(key, GroupExpr::Column)
                    }
                    other => other,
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
    let mut ctx = EvalContext {
        session,
        params,
        region,
        outbox,
    };
    let mut out_rows = Vec::with_capacity(if has_aggs { 0 } else { rel.rows.len() });
    let mut order_keys = order_scope.as_ref().map_or_else(
        || OrderKeys::Output(Vec::new()),
        |s| s.new_order_keys(if has_aggs { 0 } else { rel.rows.len() }),
    );
    if !has_aggs {
        for row in &rel.rows {
            session.check_timeout()?;
            let erow = EvalRow {
                columns: &rel.columns,
                values: row,
            };
            let projected = projection.eval_row(&erow, &mut ctx)?;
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
                    GroupExpr::Expr(expr) => Cow::Owned(eval_expr(expr, &erow, &mut ctx)?),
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
            && as_bool(&eval_agg(having, &mut ctx)?)? != Some(true)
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
                ProjectionValue::Expr { expr, .. } => eval_agg(expr, &mut ctx)?,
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

fn eval_agg_expr(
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
        let mut seen: Option<(KeyIndex, Vec<RdbValue>)> = (distinct
            && !matches!(func, AggFunc::Min | AggFunc::Max))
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

pub(super) fn stmt_has_agg(stmt: &SelectStmt) -> bool {
    !stmt.group_by.is_empty()
        || stmt.having.is_some()
        || stmt
            .projection
            .iter()
            .any(|item| matches!(item, SelectItem::Expr { expr, .. } if expr_has_agg(expr)))
        || stmt.order_by.iter().any(|item| expr_has_agg(&item.expr))
}

fn walk_expr<'a>(expr: &'a Expr, visit: &mut impl FnMut(&'a Expr) -> bool) {
    if !visit(expr) {
        return;
    }
    match expr {
        Expr::Literal(_) | Expr::Param(_) | Expr::Column { .. } | Expr::Aggregate(_) => {}
        Expr::Unary { expr, .. } | Expr::Cast { expr, .. } | Expr::IsNull { expr, .. } => {
            walk_expr(expr, visit);
        }
        Expr::Binary { left, right, .. } => {
            walk_expr(left, visit);
            walk_expr(right, visit);
        }
        Expr::InList { expr, list, .. } => {
            walk_expr(expr, visit);
            list.iter().for_each(|e| walk_expr(e, visit));
        }
        Expr::Between {
            expr, low, high, ..
        } => {
            for e in [expr, low, high] {
                walk_expr(e, visit);
            }
        }
        Expr::Case {
            operand,
            when_then,
            else_expr,
        } => {
            if let Some(op) = operand {
                walk_expr(op, visit);
            }
            for (c, r) in when_then {
                walk_expr(c, visit);
                walk_expr(r, visit);
            }
            if let Some(el) = else_expr {
                walk_expr(el, visit);
            }
        }
        Expr::Function { args, .. } | Expr::Array(args) | Expr::Row(args) => {
            args.iter().for_each(|e| walk_expr(e, visit));
        }
    }
}

fn expr_has_agg(expr: &Expr) -> bool {
    let mut found = false;
    walk_expr(expr, &mut |e| {
        if matches!(e, Expr::Aggregate(_)) {
            found = true;
        }
        !found
    });
    found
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
                    if let GroupExpr::Column(col_idx) = expr {
                        columns.push(input_cols[*col_idx].clone());
                        group_key_indices.push(key_idx);
                    }
                }
            }
        }
        let has_computed_group_keys = group_by.is_some_and(|exprs| {
            exprs
                .iter()
                .any(|ge| matches!(ge, GroupExpr::Expr(g) if !matches!(g, Expr::Column { .. })))
        });
        let keys: Vec<OrderKey<'a>> = order_by
            .iter()
            .map(|item| {
                if let Some(idx) = resolve_ordinal("ORDER BY", &item.expr, out_cols.len())? {
                    return Ok(OrderKey::Output(idx));
                }
                if let Expr::Column { table, name } = &item.expr
                    && let Some(slot) = resolve_column_index(&columns, table.as_deref(), name)
                {
                    return Ok(if slot < out_cols.len() {
                        OrderKey::Output(slot)
                    } else {
                        let fb = slot - out_cols.len();
                        OrderKey::Fallback(if group_by.is_some() {
                            group_key_indices[fb]
                        } else {
                            fb
                        })
                    });
                }
                let mut group_keys = Vec::new();
                if let Some(exprs) = group_by.filter(|_| has_computed_group_keys) {
                    bind_computed_group_subtrees(&item.expr, exprs, input_cols, &mut group_keys);
                }
                Ok(
                    if group_keys.len() == 1 && std::ptr::eq(group_keys[0].0, &item.expr) {
                        OrderKey::Fallback(group_keys[0].1)
                    } else {
                        OrderKey::Expr {
                            expr: &item.expr,
                            group_keys,
                        }
                    },
                )
            })
            .collect::<RdbResult<_>>()?;
        if !keys.iter().any(|k| matches!(k, OrderKey::Expr { .. })) {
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

    fn new_order_keys(&self, cap: usize) -> OrderKeys {
        self.keys
            .iter()
            .map(|k| match k {
                OrderKey::Output(idx) => Some(*idx),
                _ => None,
            })
            .collect::<Option<_>>()
            .map_or_else(
                || OrderKeys::Eval {
                    width: self.keys.len(),
                    values: Vec::with_capacity(cap.saturating_mul(self.keys.len())),
                },
                OrderKeys::Output,
            )
    }

    fn eval_keys(
        &self,
        projected: &[RdbValue],
        fallback: &[RdbValue],
        group: Option<GroupInput<'_>>,
        session: &StatementSession<'_>,
        out: &mut OrderKeys,
    ) -> RdbResult<()> {
        let OrderKeys::Eval { values: dst, .. } = out else {
            return Ok(());
        };
        let mut values: Option<Vec<RdbValue>> = None;
        let mut dummy_outbox = Vec::new();
        for key in &self.keys {
            dst.push(match key {
                OrderKey::Output(idx) => projected[*idx].clone(),
                OrderKey::Fallback(idx) => fallback[*idx].clone(),
                OrderKey::Expr { expr, group_keys } => {
                    let mut ctx = EvalContext {
                        session,
                        params: self.params,
                        region: self.region,
                        outbox: &mut dummy_outbox,
                    };
                    match group {
                        Some((cols, rows)) => {
                            let row_vals = values.get_or_insert_with(|| {
                                let mut v = Vec::with_capacity(self.columns.len());
                                v.extend_from_slice(projected);
                                v.extend(
                                    self.group_key_indices.iter().map(|&i| fallback[i].clone()),
                                );
                                v
                            });
                            let sort_erow = EvalRow {
                                columns: &self.columns,
                                values: row_vals,
                            };
                            let lookup_bound = |sub: &Expr| {
                                group_keys
                                    .iter()
                                    .find(|(bound, _)| std::ptr::eq(*bound, sub))
                                    .map(|(_, idx)| fallback[*idx].clone())
                            };
                            eval_agg_expr(
                                expr,
                                &sort_erow,
                                cols,
                                rows,
                                Some(&lookup_bound),
                                session,
                                &mut ctx,
                            )?
                        }
                        None => {
                            eval_expr_joined(expr, &self.columns, projected, fallback, &mut ctx)?
                        }
                    }
                }
            });
        }
        Ok(())
    }
}

fn bind_computed_group_subtrees<'a>(
    expr: &'a Expr,
    group_by: &[GroupExpr<'_>],
    input_cols: &[(Option<String>, String)],
    out: &mut Vec<(&'a Expr, usize)>,
) {
    // Aggregate arguments remain scoped to group member rows, not ORDER BY slots.
    walk_expr(expr, &mut |e| {
        if matches!(e, Expr::Aggregate(_)) {
            return false;
        }
        if !matches!(e, Expr::Column { .. })
            && let Some(key_idx) = group_by.iter().position(|ge| {
                matches!(ge, GroupExpr::Expr(g) if !matches!(g, Expr::Column { .. }) && bound_expr_eq(e, g, input_cols))
            })
        {
            out.push((e, key_idx));
            return false;
        }
        true
    });
}

fn bound_expr_eq(left: &Expr, right: &Expr, cols: &[(Option<String>, String)]) -> bool {
    let eq = |a, b| bound_expr_eq(a, b, cols);
    let seq = |a: &[Expr], b: &[Expr]| {
        a.len() == b.len() && a.iter().zip(b).all(|(x, y)| bound_expr_eq(x, y, cols))
    };
    let opt = |a: Option<&Expr>, b: Option<&Expr>| match (a, b) {
        (None, None) => true,
        (Some(x), Some(y)) => bound_expr_eq(x, y, cols),
        _ => false,
    };
    match (left, right) {
        (Expr::Literal(a), Expr::Literal(b)) => a == b,
        (Expr::Param(a), Expr::Param(b)) => a == b,
        (
            Expr::Column {
                table: t1,
                name: n1,
            },
            Expr::Column {
                table: t2,
                name: n2,
            },
        ) => {
            let i = resolve_column_index(cols, t1.as_deref(), n1);
            i.is_some() && i == resolve_column_index(cols, t2.as_deref(), n2)
        }
        (Expr::Unary { op: o1, expr: e1 }, Expr::Unary { op: o2, expr: e2 }) => {
            o1 == o2 && eq(e1, e2)
        }
        (
            Expr::Binary {
                left: l1,
                op: o1,
                right: r1,
            },
            Expr::Binary {
                left: l2,
                op: o2,
                right: r2,
            },
        ) => o1 == o2 && eq(l1, l2) && eq(r1, r2),
        (
            Expr::IsNull {
                expr: e1,
                negated: n1,
            },
            Expr::IsNull {
                expr: e2,
                negated: n2,
            },
        ) => n1 == n2 && eq(e1, e2),
        (
            Expr::InList {
                expr: e1,
                list: l1,
                negated: n1,
            },
            Expr::InList {
                expr: e2,
                list: l2,
                negated: n2,
            },
        ) => n1 == n2 && eq(e1, e2) && seq(l1, l2),
        (
            Expr::Between {
                expr: e1,
                low: a1,
                high: b1,
                negated: n1,
            },
            Expr::Between {
                expr: e2,
                low: a2,
                high: b2,
                negated: n2,
            },
        ) => n1 == n2 && eq(e1, e2) && eq(a1, a2) && eq(b1, b2),
        (
            Expr::Cast {
                expr: e1,
                target: t1,
            },
            Expr::Cast {
                expr: e2,
                target: t2,
            },
        ) => t1 == t2 && eq(e1, e2),
        (
            Expr::Case {
                operand: o1,
                when_then: w1,
                else_expr: e1,
            },
            Expr::Case {
                operand: o2,
                when_then: w2,
                else_expr: e2,
            },
        ) => {
            opt(o1.as_deref(), o2.as_deref())
                && opt(e1.as_deref(), e2.as_deref())
                && w1.len() == w2.len()
                && w1
                    .iter()
                    .zip(w2)
                    .all(|((c1, r1), (c2, r2))| eq(c1, c2) && eq(r1, r2))
        }
        (
            Expr::Function {
                schema: s1,
                name: n1,
                args: a1,
                star: st1,
                distinct: d1,
            },
            Expr::Function {
                schema: s2,
                name: n2,
                args: a2,
                star: st2,
                distinct: d2,
            },
        ) => {
            let schema_eq = match (s1.as_deref(), s2.as_deref()) {
                (None, None) => true,
                (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
                _ => false,
            };
            schema_eq && n1.eq_ignore_ascii_case(n2) && st1 == st2 && d1 == d2 && seq(a1, a2)
        }
        (Expr::Array(a), Expr::Array(b)) | (Expr::Row(a), Expr::Row(b)) => seq(a, b),
        _ => false,
    }
}

fn cmp_order_val(item: &OrderByItem, va: &RdbValue, vb: &RdbValue) -> Ordering {
    let nf = item.nulls_first.unwrap_or(item.desc);
    match (va.is_null(), vb.is_null()) {
        (true, true) => Ordering::Equal,
        (true, false) if nf => Ordering::Less,
        (true, false) => Ordering::Greater,
        (false, true) if nf => Ordering::Greater,
        (false, true) => Ordering::Less,
        (false, false) if item.desc => compare_values(vb, va),
        (false, false) => compare_values(va, vb),
    }
}

pub(super) fn select_order_indices(
    order_by: &[OrderByItem],
    keys: Option<&OrderKeys>,
    rows: &[Vec<RdbValue>],
    off: Option<usize>,
    lim: Option<usize>,
) -> Vec<usize> {
    let n = rows.len();
    let offset = off.unwrap_or(0);
    let end = lim.map_or(n, |l| offset.saturating_add(l).min(n));
    if offset >= end {
        return Vec::new();
    }
    let Some(keys) = keys else {
        return (offset..end).collect();
    };
    let cmp_key = |a: usize, b: usize| {
        for (i, item) in order_by.iter().enumerate() {
            let (va, vb) = match keys {
                OrderKeys::Output(cols) => (&rows[a][cols[i]], &rows[b][cols[i]]),
                OrderKeys::Eval { width, values } => {
                    (&values[a * width + i], &values[b * width + i])
                }
            };
            let ord = cmp_order_val(item, va, vb);
            if ord != Ordering::Equal {
                return ord;
            }
        }
        Ordering::Equal
    };
    if end == 1 {
        let mut best = 0;
        for i in 1..n {
            if cmp_key(i, best) == Ordering::Less {
                best = i;
            }
        }
        return vec![best];
    }
    let cmp_stable = |a: usize, b: usize| cmp_key(a, b).then_with(|| a.cmp(&b));
    if end < n && end <= n / 8 && end <= 4096 {
        let mut heap: Vec<usize> = (0..end).collect();
        let sift_down = |h: &mut [usize], mut p: usize, val: usize| {
            while p * 2 + 1 < h.len() {
                let mut c = p * 2 + 1;
                if c + 1 < h.len() && cmp_stable(h[c + 1], h[c]) == Ordering::Greater {
                    c += 1;
                }
                if cmp_stable(h[c], val) != Ordering::Greater {
                    break;
                }
                h[p] = h[c];
                p = c;
            }
            h[p] = val;
        };
        for p in (0..end / 2).rev() {
            let val = heap[p];
            sift_down(&mut heap, p, val);
        }
        for i in end..n {
            if cmp_key(i, heap[0]) == Ordering::Less {
                sift_down(&mut heap, 0, i);
            }
        }
        heap.sort_unstable_by(|&a, &b| cmp_stable(a, b));
        heap.drain(..offset);
        return heap;
    }
    if let [item] = order_by {
        let mut keyed: Vec<(&RdbValue, usize)> = match keys {
            OrderKeys::Output(cols) => rows
                .iter()
                .enumerate()
                .map(|(i, r)| (&r[cols[0]], i))
                .collect(),
            OrderKeys::Eval { values, .. } => {
                values.iter().enumerate().map(|(i, v)| (v, i)).collect()
            }
        };
        keyed.sort_by(|(va, _), (vb, _)| cmp_order_val(item, va, vb));
        return keyed
            .into_iter()
            .skip(offset)
            .take(end - offset)
            .map(|(_, i)| i)
            .collect();
    }
    let mut indices: Vec<usize> = (0..n).collect();
    indices.sort_by(|&a, &b| cmp_key(a, b));
    indices.drain(..offset);
    indices.truncate(end - offset);
    indices
}
