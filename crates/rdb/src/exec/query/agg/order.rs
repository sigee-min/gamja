//! `ORDER BY` binding scope, computed group-key matching, and top-k/sort selection.

use super::accum::eval_agg_expr;
use crate::{
    exec::transaction::StatementSession,
    expr::{
        ColumnIndex, EvalContext, EvalRow, bind_expr_columns, cast::compare_values,
        eval_expr_joined, resolve_column_index, undefined_column,
    },
    sql::ast::{BinaryOp, Expr, OrderByItem, UnaryOp},
};
use contracts::rdb::{RdbColumnMeta, RdbColumnType, RdbError, RdbErrorCode, RdbResult, RdbValue};
use std::{borrow::Cow, cmp::Ordering};

#[derive(Clone, Copy)]
pub(in crate::exec::query) enum OrderSlot {
    Output(usize),
    Eval(usize),
}

pub(in crate::exec::query) enum OrderKeys<'a> {
    Output(Vec<usize>),
    Eval {
        slots: Vec<OrderSlot>,
        width: usize,
        values: Vec<Cow<'a, RdbValue>>,
    },
}

pub(super) enum OrderInput<'r, 'b> {
    Row(&'r [RdbValue]),
    Group {
        keys: &'b mut [Cow<'r, RdbValue>],
        cols: &'b [(Option<String>, String)],
        rows: &'b [&'r Vec<RdbValue>],
    },
}

#[derive(Clone, Copy)]
pub(super) enum GroupExpr<'a> {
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

pub(super) fn resolve_ordinal(clause: &str, expr: &Expr, len: usize) -> RdbResult<Option<usize>> {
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

/// Canonical ORDER BY binding scope shared by plain and grouped queries.
///
/// Output columns/aliases appear first without a table qualifier so a bare name prefers a
/// matching output alias. Qualified references skip output entries and bind against fallback
/// columns (all source columns for plain queries; resolved grouping keys for grouped queries).
pub(super) struct OrderByScope<'a> {
    keys: Vec<OrderKey<'a>>,
    params: &'a [RdbValue],
    region: &'a str,
    columns: Vec<(Option<String>, String)>,
    group_key_indices: Vec<usize>,
}

impl<'a> OrderByScope<'a> {
    pub(super) fn new(
        order_by: &'a [OrderByItem],
        out_cols: &[RdbColumnMeta],
        input_cols: &[(Option<String>, String)],
        group_by: Option<&[GroupExpr<'_>]>,
        input_lookup: &mut ColumnIndex<'_>,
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
        let mut needs_scope = false;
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
                let expr_needs_scope = match group_by {
                    Some(exprs) => bind_group_expr(
                        &item.expr,
                        exprs,
                        input_cols,
                        input_lookup,
                        false,
                        &mut group_keys,
                    )?,
                    None => true,
                };
                if group_keys.len() == 1 && std::ptr::eq(group_keys[0].0, &item.expr) {
                    return Ok(OrderKey::Fallback(group_keys[0].1));
                }
                needs_scope |= expr_needs_scope;
                Ok(OrderKey::Expr {
                    expr: &item.expr,
                    group_keys,
                })
            })
            .collect::<RdbResult<_>>()?;
        if !needs_scope {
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

    pub(super) fn new_order_keys<'r>(&self, cap: usize) -> OrderKeys<'r> {
        let width = self
            .keys
            .iter()
            .filter(|k| !matches!(k, OrderKey::Output(_)))
            .count();
        if width == 0 {
            let mut cols = Vec::with_capacity(self.keys.len());
            for key in &self.keys {
                if let OrderKey::Output(idx) = key {
                    cols.push(*idx);
                }
            }
            return OrderKeys::Output(cols);
        }
        let mut next = 0;
        let mut slots = Vec::with_capacity(self.keys.len());
        for key in &self.keys {
            slots.push(match key {
                OrderKey::Output(idx) => OrderSlot::Output(*idx),
                OrderKey::Fallback(_) | OrderKey::Expr { .. } => {
                    next += 1;
                    OrderSlot::Eval(next - 1)
                }
            });
        }
        OrderKeys::Eval {
            slots,
            width,
            values: Vec::with_capacity(cap.saturating_mul(width)),
        }
    }

    pub(super) fn eval_keys<'r>(
        &self,
        projected: &[RdbValue],
        mut input: OrderInput<'r, '_>,
        session: &StatementSession<'_>,
        out: &mut OrderKeys<'r>,
    ) -> RdbResult<()> {
        let OrderKeys::Eval { values: dst, .. } = out else {
            return Ok(());
        };
        let mut values: Option<Vec<RdbValue>> = None;
        let mut dummy_outbox = Vec::new();
        for (pos, key) in self.keys.iter().enumerate() {
            let val = match key {
                OrderKey::Output(_) => continue,
                OrderKey::Fallback(idx) => match &mut input {
                    OrderInput::Row(row) => Cow::Borrowed(&row[*idx]),
                    OrderInput::Group { keys, .. } => {
                        let reused = self.keys[pos + 1..].iter().any(|k| match k {
                            OrderKey::Fallback(i) => i == idx,
                            OrderKey::Expr { group_keys, .. } => {
                                group_keys.iter().any(|(_, i)| i == idx)
                            }
                            OrderKey::Output(_) => false,
                        });
                        if matches!(keys[*idx], Cow::Owned(_)) && !reused {
                            std::mem::replace(&mut keys[*idx], Cow::Owned(RdbValue::Null))
                        } else {
                            keys[*idx].clone()
                        }
                    }
                },
                OrderKey::Expr { expr, group_keys } => {
                    let mut ctx = EvalContext {
                        session,
                        params: self.params,
                        region: self.region,
                        outbox: &mut dummy_outbox,
                    };
                    Cow::Owned(match &input {
                        OrderInput::Row(row) => {
                            eval_expr_joined(expr, &self.columns, projected, row, &mut ctx)?
                        }
                        OrderInput::Group { keys, cols, rows } => {
                            let sort_erow = if self.columns.is_empty() {
                                EvalRow::empty()
                            } else {
                                let row_vals = values.get_or_insert_with(|| {
                                    let mut v = Vec::with_capacity(self.columns.len());
                                    v.extend_from_slice(projected);
                                    v.extend(
                                        self.group_key_indices
                                            .iter()
                                            .map(|&i| keys[i].as_ref().clone()),
                                    );
                                    v
                                });
                                EvalRow {
                                    columns: &self.columns,
                                    values: row_vals,
                                }
                            };
                            let lookup_bound = |sub: &Expr| {
                                group_keys
                                    .iter()
                                    .find(|(bound, _)| std::ptr::eq(*bound, sub))
                                    .map(|(_, idx)| keys[*idx].as_ref().clone())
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
                    })
                }
            };
            dst.push(val);
        }
        Ok(())
    }
}

pub(super) fn grouping_error(columns: &[(Option<String>, String)], col_idx: usize) -> RdbError {
    let (table, name) = &columns[col_idx];
    let col = match table.as_deref() {
        Some(t) => format!("{t}.{name}"),
        None => name.clone(),
    };
    RdbError::grouping_error(format!(
        "column \"{col}\" must appear in the GROUP BY clause or be used in an aggregate function"
    ))
}

fn reject_nested_agg(expr: &Expr) -> RdbResult<()> {
    expr.try_for_each_child(|child| match child {
        Expr::Aggregate(call) => Err(RdbError::new(
            RdbErrorCode::UndefinedFunction,
            format!("function {}() does not exist", call.func().as_str()),
        )),
        _ => reject_nested_agg(child),
    })
}

pub(super) fn bind_group_expr<'a>(
    expr: &'a Expr,
    group_by: &[GroupExpr<'_>],
    input_cols: &[(Option<String>, String)],
    input_lookup: &mut ColumnIndex<'_>,
    strict: bool,
    out: &mut Vec<(&'a Expr, usize)>,
) -> RdbResult<bool> {
    // Aggregate arguments remain scoped to group member rows, not outer group slots.
    if matches!(expr, Expr::Aggregate(_)) {
        reject_nested_agg(expr)?;
        bind_expr_columns(expr, input_lookup)?;
        return Ok(false);
    }
    if let Expr::Column { table, name } = expr {
        if !strict {
            return Ok(true);
        }
        let col_idx = input_lookup
            .resolve(table.as_deref(), name)
            .ok_or_else(|| undefined_column(table.as_deref(), name))?;
        let key_idx = group_by
            .iter()
            .position(|ge| matches!(ge, GroupExpr::Column(c) if *c == col_idx))
            .ok_or_else(|| grouping_error(input_cols, col_idx))?;
        out.push((expr, key_idx));
        return Ok(false);
    }
    if let Some(key_idx) = group_by
        .iter()
        .position(|ge| matches!(ge, GroupExpr::Expr(g) if bound_expr_eq(expr, g, input_cols)))
    {
        out.push((expr, key_idx));
        return Ok(false);
    }
    let mut unbound = false;
    expr.try_for_each_child(|child| {
        unbound |= bind_group_expr(child, group_by, input_cols, input_lookup, strict, out)?;
        Ok::<(), RdbError>(())
    })?;
    Ok(unbound)
}

struct Ci<'a>(&'a str);

impl PartialEq for Ci<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.0.eq_ignore_ascii_case(other.0)
    }
}

#[derive(PartialEq)]
enum ExprHead<'a> {
    Literal(&'a RdbValue),
    Param(usize),
    Column(usize),
    Unary(UnaryOp),
    Binary(BinaryOp),
    IsNull(bool),
    InList(bool, usize),
    Between(bool),
    Cast(&'a RdbColumnType),
    Case(bool, bool, usize),
    Function(Option<Ci<'a>>, Ci<'a>, bool, bool, usize),
    Array(usize),
    Row(usize),
}

fn unpack<'a>(
    expr: &'a Expr,
    cols: &[(Option<String>, String)],
    out: &mut Vec<&'a Expr>,
) -> Option<ExprHead<'a>> {
    use Expr as E;
    use ExprHead as H;
    let head = match expr {
        E::Literal(v) => H::Literal(v),
        E::Param(i) => H::Param(*i),
        E::Column { table, name } => H::Column(resolve_column_index(cols, table.as_deref(), name)?),
        E::Unary { op, .. } => H::Unary(*op),
        E::Binary { op, .. } => H::Binary(*op),
        E::IsNull { negated, .. } => H::IsNull(*negated),
        E::InList { list, negated, .. } => H::InList(*negated, list.len()),
        E::Between { negated, .. } => H::Between(*negated),
        E::Cast { target, .. } => H::Cast(target),
        E::Case {
            operand,
            when_then,
            else_expr,
        } => H::Case(operand.is_some(), else_expr.is_some(), when_then.len()),
        E::Function {
            schema,
            name,
            args,
            star,
            distinct,
        } => H::Function(
            schema.as_deref().map(Ci),
            Ci(name),
            *star,
            *distinct,
            args.len(),
        ),
        E::Array(a) => H::Array(a.len()),
        E::Row(a) => H::Row(a.len()),
        E::Aggregate(_) => return None,
    };
    let _ = expr.try_for_each_child(|child| {
        out.push(child);
        Ok::<(), std::convert::Infallible>(())
    });
    Some(head)
}

fn bound_expr_eq(left: &Expr, right: &Expr, cols: &[(Option<String>, String)]) -> bool {
    let (mut ls, mut rs) = (vec![left], vec![right]);
    while let (Some(l), Some(r)) = (ls.pop(), rs.pop()) {
        let Some(lh) = unpack(l, cols, &mut ls) else {
            return false;
        };
        if unpack(r, cols, &mut rs).as_ref() != Some(&lh) {
            return false;
        }
    }
    ls.len() == rs.len()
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

pub(in crate::exec::query) fn select_order_indices(
    order_by: &[OrderByItem],
    keys: Option<&OrderKeys<'_>>,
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
                OrderKeys::Eval {
                    slots,
                    width,
                    values,
                } => match slots[i] {
                    OrderSlot::Output(col) => (&rows[a][col], &rows[b][col]),
                    OrderSlot::Eval(slot) => (
                        values[a * width + slot].as_ref(),
                        values[b * width + slot].as_ref(),
                    ),
                },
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
            OrderKeys::Eval { values, .. } => values
                .iter()
                .enumerate()
                .map(|(i, v)| (v.as_ref(), i))
                .collect(),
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
