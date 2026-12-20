//! Runtime `ORDER BY` key evaluation and top-k/sort selection.

use super::{
    accum::eval_agg_expr,
    binding::{BoundOrderBy, OrderKey},
};
use crate::{
    exec::transaction::StatementSession,
    expr::{EvalContext, EvalRow, cast::compare_values, eval_expr_joined},
    sql::ast::{Expr, OrderByItem},
};
use contracts::rdb::{RdbResult, RdbValue};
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

pub(super) struct OrderByScope<'a> {
    bound: BoundOrderBy<'a>,
    params: &'a [RdbValue],
    region: &'a str,
}

impl<'a> OrderByScope<'a> {
    pub(super) fn new(bound: BoundOrderBy<'a>, params: &'a [RdbValue], region: &'a str) -> Self {
        Self {
            bound,
            params,
            region,
        }
    }

    pub(super) fn new_order_keys<'r>(&self, cap: usize) -> OrderKeys<'r> {
        let width = self
            .bound
            .keys
            .iter()
            .filter(|k| !matches!(k, OrderKey::Output(_)))
            .count();
        if width == 0 {
            let mut cols = Vec::with_capacity(self.bound.keys.len());
            for key in &self.bound.keys {
                if let OrderKey::Output(idx) = key {
                    cols.push(*idx);
                }
            }
            return OrderKeys::Output(cols);
        }
        let mut next = 0;
        let mut slots = Vec::with_capacity(self.bound.keys.len());
        for key in &self.bound.keys {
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
        for (pos, key) in self.bound.keys.iter().enumerate() {
            let val = match key {
                OrderKey::Output(_) => continue,
                OrderKey::Fallback(idx) => match &mut input {
                    OrderInput::Row(row) => Cow::Borrowed(&row[*idx]),
                    OrderInput::Group { keys, .. } => {
                        let reused = self.bound.keys[pos + 1..].iter().any(|k| match k {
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
                            eval_expr_joined(expr, &self.bound.columns, projected, row, &mut ctx)?
                        }
                        OrderInput::Group { keys, cols, rows } => {
                            let sort_erow = if self.bound.columns.is_empty() {
                                EvalRow::empty()
                            } else {
                                let row_vals = values.get_or_insert_with(|| {
                                    let mut v = Vec::with_capacity(self.bound.columns.len());
                                    v.extend_from_slice(projected);
                                    v.extend(
                                        self.bound
                                            .group_key_indices
                                            .iter()
                                            .map(|&i| keys[i].as_ref().clone()),
                                    );
                                    v
                                });
                                EvalRow {
                                    columns: &self.bound.columns,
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
