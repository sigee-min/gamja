//! Primary-key order matching and composite row-value keyset bound analysis
//! (`ORDER BY pk1, pk2 ASC` pushdown and `(a, b) > ($1, $2)` scan-start seeks).

use super::{
    PlanRequest,
    analyze::{
        ColBounds, KeyRangeBounds, eval_const_for_col, flatten_and, flip_comparison,
        is_order_pushdown_type, resolve_table_col,
    },
};
use crate::{
    catalog::TableMeta,
    sql::ast::{BinaryOp, Expr, OrderByItem, SelectItem},
    storage::keys::{encode_order_key, table_row_prefix},
};
use branch::keys as bkeys;
use contracts::rdb::RdbValue;
use std::{cmp::Ordering, collections::BTreeMap};

#[derive(Clone, Debug)]
pub(super) struct ByteRange {
    pub(super) start_key: Vec<u8>,
    pub(super) start_inclusive: bool,
    pub(super) end_key: Option<Vec<u8>>,
    pub(super) end_inclusive: bool,
}

impl ByteRange {
    pub(super) fn empty(base_prefix: &[u8]) -> Self {
        Self {
            start_key: base_prefix.to_vec(),
            start_inclusive: false,
            end_key: Some(base_prefix.to_vec()),
            end_inclusive: false,
        }
    }

    pub(super) fn full_prefix(base_prefix: &[u8]) -> Self {
        Self {
            start_key: base_prefix.to_vec(),
            start_inclusive: true,
            end_key: bkeys::prefix_end(base_prefix),
            end_inclusive: false,
        }
    }

    pub(super) fn from_tuple(
        (start_key, start_inclusive, end_key, end_inclusive): KeyRangeBounds,
    ) -> Self {
        Self {
            start_key,
            start_inclusive,
            end_key,
            end_inclusive,
        }
    }

    pub(super) fn intersect(&self, other: &Self) -> Self {
        let (start_key, start_inclusive) = match self.start_key.cmp(&other.start_key) {
            Ordering::Greater => (self.start_key.clone(), self.start_inclusive),
            Ordering::Less => (other.start_key.clone(), other.start_inclusive),
            Ordering::Equal => (
                self.start_key.clone(),
                self.start_inclusive && other.start_inclusive,
            ),
        };
        let (end_key, end_inclusive) = match (&self.end_key, &other.end_key) {
            (None, None) => (None, false),
            (Some(a), None) => (Some(a.clone()), self.end_inclusive),
            (None, Some(b)) => (Some(b.clone()), other.end_inclusive),
            (Some(a), Some(b)) => match a.cmp(b) {
                Ordering::Less => (Some(a.clone()), self.end_inclusive),
                Ordering::Greater => (Some(b.clone()), other.end_inclusive),
                Ordering::Equal => (Some(a.clone()), self.end_inclusive && other.end_inclusive),
            },
        };
        Self {
            start_key,
            start_inclusive,
            end_key,
            end_inclusive,
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        let Some(end) = &self.end_key else {
            return false;
        };
        match self.start_key.cmp(end) {
            Ordering::Greater => true,
            Ordering::Equal => !(self.start_inclusive && self.end_inclusive),
            Ordering::Less => false,
        }
    }
}

/// Returns `true` iff `order_by` is an exact ascending match for `tbl.primary_key_cols`
/// (same column order, every PK column non-nullable and order-preserving in `encode_order_key`)
/// and no bare `ORDER BY` column is shadowed by an output alias in `projection`.
pub(crate) fn order_by_matches_pk(
    order_by: &[OrderByItem],
    projection: &[SelectItem],
    tbl: &TableMeta,
    alias: Option<&str>,
) -> bool {
    if tbl.primary_key_cols.is_empty() || order_by.len() != tbl.primary_key_cols.len() {
        return false;
    }
    order_by
        .iter()
        .zip(tbl.primary_key_cols.iter())
        .all(|(item, &pk_idx)| {
            if item.desc
                || tbl.columns[pk_idx].nullable
                || !is_order_pushdown_type(&tbl.columns[pk_idx].col_type)
            {
                return false;
            }
            matches!(
                &item.expr,
                Expr::Column { table, name }
                    if !(table.is_none()
                        && projection.iter().any(|p| matches!(
                            p,
                            SelectItem::Expr { alias: Some(a), .. } if a.eq_ignore_ascii_case(name)
                        )))
                        && resolve_table_col(tbl, alias, table.as_deref(), name) == Some(pk_idx)
            )
        })
}

/// Extract primary-key row-value comparison bounds such as `(a, b) > ($1, $2)` (or flipped
/// `($1, $2) < (a, b)`) into a tight [`ByteRange`] over the table row keyspace. Row-value
/// equalities `(a, b) = ($1, $2)` also populate `col_bounds` so `PkPoint` lookup triggers.
pub(super) fn extract_pk_tuple_bounds(
    selection: &Expr,
    req: &PlanRequest<'_>,
    col_bounds: &mut BTreeMap<usize, ColBounds>,
) -> Option<ByteRange> {
    let pk = &req.tbl.primary_key_cols;
    if pk.is_empty() {
        return None;
    }
    let base_pfx = table_row_prefix(req.root_db_id, req.tbl.table_oid);
    let prefix_range = ByteRange::full_prefix(&base_pfx);
    let mut conjuncts = Vec::new();
    flatten_and(selection, &mut conjuncts);
    let mut combined: Option<ByteRange> = None;

    for expr in conjuncts {
        let Expr::Binary { left, op, right } = expr else {
            continue;
        };
        let (Expr::Row(lhs), Expr::Row(rhs)) = (left.as_ref(), right.as_ref()) else {
            continue;
        };
        if lhs.is_empty() || lhs.len() != rhs.len() || lhs.len() > pk.len() {
            continue;
        }
        let matched = if let Some(vals) = match_pk_row_and_consts(lhs, rhs, req) {
            Some((*op, vals))
        } else if let Some(flipped) = flip_comparison(*op)
            && let Some(vals) = match_pk_row_and_consts(rhs, lhs, req)
        {
            Some((flipped, vals))
        } else {
            None
        };
        let Some((eff_op, vals)) = matched else {
            continue;
        };
        if eff_op == BinaryOp::Eq {
            for (&pk_idx, val) in pk.iter().zip(vals) {
                col_bounds.entry(pk_idx).or_default().add_eq(val);
            }
            continue;
        }
        let is_full_pk = vals.len() == pk.len();
        let mut key = Vec::with_capacity(base_pfx.len() + vals.len() * 12);
        key.extend_from_slice(&base_pfx);
        key.extend_from_slice(&encode_order_key(&vals));

        let cand = match eff_op {
            BinaryOp::Gt => {
                if is_full_pk {
                    ByteRange {
                        start_key: key,
                        start_inclusive: false,
                        end_key: prefix_range.end_key.clone(),
                        end_inclusive: false,
                    }
                } else {
                    match bkeys::prefix_end(&key) {
                        Some(next) => ByteRange {
                            start_key: next,
                            start_inclusive: true,
                            end_key: prefix_range.end_key.clone(),
                            end_inclusive: false,
                        },
                        None => ByteRange::empty(&base_pfx),
                    }
                }
            }
            BinaryOp::GtEq => ByteRange {
                start_key: key,
                start_inclusive: true,
                end_key: prefix_range.end_key.clone(),
                end_inclusive: false,
            },
            BinaryOp::Lt => ByteRange {
                start_key: base_pfx.clone(),
                start_inclusive: true,
                end_key: Some(key),
                end_inclusive: false,
            },
            BinaryOp::LtEq => {
                if is_full_pk {
                    ByteRange {
                        start_key: base_pfx.clone(),
                        start_inclusive: true,
                        end_key: Some(key),
                        end_inclusive: true,
                    }
                } else {
                    ByteRange {
                        start_key: base_pfx.clone(),
                        start_inclusive: true,
                        end_key: bkeys::prefix_end(&key),
                        end_inclusive: false,
                    }
                }
            }
            _ => continue,
        };
        let clamped = cand.intersect(&prefix_range);
        combined = Some(match combined {
            None => clamped,
            Some(prev) => prev.intersect(&clamped),
        });
    }
    combined
}

fn match_pk_row_and_consts(
    col_exprs: &[Expr],
    const_exprs: &[Expr],
    req: &PlanRequest<'_>,
) -> Option<Vec<RdbValue>> {
    let mut vals = Vec::with_capacity(col_exprs.len());
    for ((ce, ve), &pk_idx) in col_exprs
        .iter()
        .zip(const_exprs.iter())
        .zip(req.tbl.primary_key_cols.iter())
    {
        let Expr::Column { table, name } = ce else {
            return None;
        };
        if resolve_table_col(req.tbl, req.alias, table.as_deref(), name) != Some(pk_idx) {
            return None;
        }
        let val = eval_const_for_col(ve, &req.tbl.columns[pk_idx].col_type, req)?;
        vals.push(val);
    }
    Some(vals)
}
