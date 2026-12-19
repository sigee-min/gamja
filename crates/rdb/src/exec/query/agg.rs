//! Projection, `GROUP BY`, `HAVING`, and aggregate evaluation (`COUNT`, `SUM`, `AVG`, `MIN`, `MAX`).

use super::MaterializedRelation;
use crate::{
    exec::{projection::PlainProjection, transaction::StatementSession},
    expr::{
        BoundExprFn, EvalContext, EvalRow, as_bool,
        cast::{compare_values, to_f64, to_i64},
        eval_expr, eval_expr_joined, eval_expr_with_agg, resolve_column_index,
    },
    sql::ast::{AggCall, AggFunc, Expr, OrderByItem, SelectItem, SelectStmt},
};
use contracts::rdb::{
    RdbColumnMeta, RdbColumnType, RdbError, RdbOutboxMessage, RdbResult, RdbValue,
};
use std::borrow::Cow;
use std::cmp::Ordering;
use std::collections::{HashMap, hash_map::Entry, hash_map::RandomState};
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
            v.hash(&mut h);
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
    Expr {
        expr: &'a Expr,
        group_keys: Vec<(&'a Expr, usize)>,
    },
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
    session: &StatementSession<'_>,
    params: &[RdbValue],
    region: &str,
    outbox: &mut Vec<RdbOutboxMessage>,
) -> RdbResult<(Vec<RdbColumnMeta>, Vec<Vec<RdbValue>>, OrderKeys)> {
    let mut projection = PlainProjection::new(&stmt.projection, &rel.columns, &rel.col_types)?;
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
    session: &StatementSession<'_>,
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
    if group_keys.is_empty() {
        let mut members = Vec::with_capacity(rel.rows.len());
        for row in &rel.rows {
            session.check_timeout()?;
            members.push(row);
        }
        groups.push((Vec::new(), members));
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
            match index.probe(hash, |i| groups[i].0.iter().eq(key.iter().map(Cow::as_ref))) {
                Ok(idx) => groups[idx].1.push(row),
                Err(slot) => {
                    index.insert(slot, hash, groups.len());
                    groups.push((key.drain(..).map(Cow::into_owned).collect(), vec![row]));
                }
            }
        }
    }

    let mut out_rows = Vec::new();
    let mut order_keys = Vec::with_capacity(order_scope.as_ref().map_or(0, |_| groups.len()));
    for (group_key, group_rows) in &groups {
        session.check_timeout()?;
        let group_erow = EvalRow {
            columns: &rel.columns,
            values: group_rows.first().map_or(&[][..], |v| v.as_slice()),
        };
        if let Some(having) = &stmt.having
            && as_bool(&eval_agg_expr(
                having,
                &group_erow,
                &rel.columns,
                group_rows,
                None,
                session,
                &mut ctx,
            )?)? != Some(true)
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
                    None,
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
        let mut seen =
            (distinct && !matches!(func, AggFunc::Min | AggFunc::Max)).then(HashMap::new);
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
            } else if let Some(set) = seen.as_mut() {
                let Entry::Vacant(entry) = set.entry(v) else {
                    continue;
                };
                acc(entry.key())?;
                entry.insert(());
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
                            None => OrderKey::Expr {
                                expr: &item.expr,
                                group_keys: Vec::new(),
                            },
                        }
                    }
                    expr => {
                        if let Some(exprs) = group_by.filter(|_| has_computed_group_keys) {
                            if let Some(idx) = find_computed_group_key(expr, exprs, input_cols) {
                                OrderKey::Fallback(idx)
                            } else {
                                let mut group_keys = Vec::new();
                                bind_computed_group_subtrees(
                                    expr,
                                    exprs,
                                    input_cols,
                                    &mut group_keys,
                                );
                                OrderKey::Expr { expr, group_keys }
                            }
                        } else {
                            OrderKey::Expr {
                                expr,
                                group_keys: Vec::new(),
                            }
                        }
                    }
                })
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

    fn eval_keys(
        &self,
        projected: &[RdbValue],
        fallback: &[RdbValue],
        group: Option<GroupInput<'_>>,
        session: &StatementSession<'_>,
    ) -> RdbResult<Vec<RdbValue>> {
        let mut values: Option<Vec<RdbValue>> = None;
        let mut keys = Vec::with_capacity(self.keys.len());
        let mut dummy_outbox = Vec::new();
        for key in &self.keys {
            let val = match key {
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
                            let resolve_bound = (!group_keys.is_empty())
                                .then_some(&lookup_bound as &BoundExprFn<'_>);
                            eval_agg_expr(
                                expr,
                                &sort_erow,
                                cols,
                                rows,
                                resolve_bound,
                                session,
                                &mut ctx,
                            )?
                        }
                        None => {
                            eval_expr_joined(expr, &self.columns, projected, fallback, &mut ctx)?
                        }
                    }
                }
            };
            keys.push(val);
        }
        Ok(keys)
    }
}

fn find_computed_group_key(
    expr: &Expr,
    group_by: &[GroupExpr<'_>],
    input_cols: &[(Option<String>, String)],
) -> Option<usize> {
    if matches!(expr, Expr::Column { .. }) {
        return None;
    }
    group_by.iter().position(|ge| match ge {
        GroupExpr::Column(_) => false,
        GroupExpr::Expr(g) => {
            !matches!(g, Expr::Column { .. }) && bound_expr_eq(expr, g, input_cols)
        }
    })
}

fn bind_computed_group_subtrees<'a>(
    expr: &'a Expr,
    group_by: &[GroupExpr<'_>],
    input_cols: &[(Option<String>, String)],
    out: &mut Vec<(&'a Expr, usize)>,
) {
    if let Some(key_idx) = find_computed_group_key(expr, group_by, input_cols) {
        out.push((expr, key_idx));
        return;
    }
    match expr {
        // Aggregate arguments remain scoped to group member rows, not ORDER BY slots.
        Expr::Literal(_) | Expr::Param(_) | Expr::Column { .. } | Expr::Aggregate(_) => {}
        Expr::Unary { expr, .. } | Expr::IsNull { expr, .. } | Expr::Cast { expr, .. } => {
            bind_computed_group_subtrees(expr, group_by, input_cols, out);
        }
        Expr::Binary { left, right, .. } => {
            bind_computed_group_subtrees(left, group_by, input_cols, out);
            bind_computed_group_subtrees(right, group_by, input_cols, out);
        }
        Expr::InList { expr, list, .. } => {
            bind_computed_group_subtrees(expr, group_by, input_cols, out);
            for item in list {
                bind_computed_group_subtrees(item, group_by, input_cols, out);
            }
        }
        Expr::Between {
            expr, low, high, ..
        } => {
            bind_computed_group_subtrees(expr, group_by, input_cols, out);
            bind_computed_group_subtrees(low, group_by, input_cols, out);
            bind_computed_group_subtrees(high, group_by, input_cols, out);
        }
        Expr::Case {
            operand,
            when_then,
            else_expr,
        } => {
            if let Some(op) = operand {
                bind_computed_group_subtrees(op, group_by, input_cols, out);
            }
            for (cond, res) in when_then {
                bind_computed_group_subtrees(cond, group_by, input_cols, out);
                bind_computed_group_subtrees(res, group_by, input_cols, out);
            }
            if let Some(el) = else_expr {
                bind_computed_group_subtrees(el, group_by, input_cols, out);
            }
        }
        Expr::Function { args, .. } | Expr::Array(args) | Expr::Row(args) => {
            for arg in args {
                bind_computed_group_subtrees(arg, group_by, input_cols, out);
            }
        }
    }
}

fn bound_expr_eq(left: &Expr, right: &Expr, input_cols: &[(Option<String>, String)]) -> bool {
    let slice_eq = |a: &[Expr], b: &[Expr]| {
        a.len() == b.len()
            && a.iter()
                .zip(b)
                .all(|(x, y)| bound_expr_eq(x, y, input_cols))
    };
    let opt_eq = |a: Option<&Expr>, b: Option<&Expr>| match (a, b) {
        (None, None) => true,
        (Some(x), Some(y)) => bound_expr_eq(x, y, input_cols),
        _ => false,
    };
    match (left, right) {
        (Expr::Literal(a), Expr::Literal(b)) => a == b,
        (Expr::Param(a), Expr::Param(b)) => a == b,
        (
            Expr::Column {
                table: lt,
                name: ln,
            },
            Expr::Column {
                table: rt,
                name: rn,
            },
        ) => {
            let idx = resolve_column_index(input_cols, lt.as_deref(), ln);
            idx.is_some() && idx == resolve_column_index(input_cols, rt.as_deref(), rn)
        }
        (Expr::Unary { op: lo, expr: le }, Expr::Unary { op: ro, expr: re }) => {
            lo == ro && bound_expr_eq(le, re, input_cols)
        }
        (
            Expr::Binary {
                left: ll,
                op: lo,
                right: lr,
            },
            Expr::Binary {
                left: rl,
                op: ro,
                right: rr,
            },
        ) => lo == ro && bound_expr_eq(ll, rl, input_cols) && bound_expr_eq(lr, rr, input_cols),
        (
            Expr::IsNull {
                expr: le,
                negated: ln,
            },
            Expr::IsNull {
                expr: re,
                negated: rn,
            },
        ) => ln == rn && bound_expr_eq(le, re, input_cols),
        (
            Expr::InList {
                expr: le,
                list: ll,
                negated: ln,
            },
            Expr::InList {
                expr: re,
                list: rl,
                negated: rn,
            },
        ) => ln == rn && bound_expr_eq(le, re, input_cols) && slice_eq(ll, rl),
        (
            Expr::Between {
                expr: le,
                low: llo,
                high: lhi,
                negated: ln,
            },
            Expr::Between {
                expr: re,
                low: rlo,
                high: rhi,
                negated: rn,
            },
        ) => {
            ln == rn
                && bound_expr_eq(le, re, input_cols)
                && bound_expr_eq(llo, rlo, input_cols)
                && bound_expr_eq(lhi, rhi, input_cols)
        }
        (
            Expr::Cast {
                expr: le,
                target: lt,
            },
            Expr::Cast {
                expr: re,
                target: rt,
            },
        ) => lt == rt && bound_expr_eq(le, re, input_cols),
        (
            Expr::Case {
                operand: lo,
                when_then: lw,
                else_expr: le,
            },
            Expr::Case {
                operand: ro,
                when_then: rw,
                else_expr: re,
            },
        ) => {
            opt_eq(lo.as_deref(), ro.as_deref())
                && opt_eq(le.as_deref(), re.as_deref())
                && lw.len() == rw.len()
                && lw.iter().zip(rw).all(|((lc, lr), (rc, rr))| {
                    bound_expr_eq(lc, rc, input_cols) && bound_expr_eq(lr, rr, input_cols)
                })
        }
        (
            Expr::Function {
                schema: ls,
                name: ln,
                args: la,
                star: lstar,
                distinct: ldist,
            },
            Expr::Function {
                schema: rs,
                name: rn,
                args: ra,
                star: rstar,
                distinct: rdist,
            },
        ) => {
            let schema_eq = match (ls.as_deref(), rs.as_deref()) {
                (None, None) => true,
                (Some(l), Some(r)) => l.eq_ignore_ascii_case(r),
                _ => false,
            };
            schema_eq
                && ln.eq_ignore_ascii_case(rn)
                && lstar == rstar
                && ldist == rdist
                && slice_eq(la, ra)
        }
        (Expr::Array(la), Expr::Array(ra)) | (Expr::Row(la), Expr::Row(ra)) => slice_eq(la, ra),
        _ => false,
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
