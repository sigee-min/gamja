//! Predicate & join-key analysis backing [`super::plan_table_access`] and [`super::plan_join_lookup`].

use super::{PlanRequest, RdbAccessPlan};
use crate::{
    catalog::{IndexMethod, TableMeta, VectorOpClass},
    exec::query::{PageClause, eval_page_clause},
    expr::{
        ColumnIndex, EvalContext, EvalRow,
        cast::{cast_value, compare_values, to_vector},
        eval_expr,
    },
    sql::ast::{BinaryOp, Expr},
    storage::keys::encode_order_key,
};
use branch::keys as bkeys;
use contracts::rdb::{RdbColumnType, RdbResult, RdbValue};
use std::{cmp::Ordering, collections::BTreeMap};

#[derive(Clone, Debug, Default)]
pub(super) struct ColBounds {
    pub(super) eq: Option<RdbValue>,
    pub(super) lower: Option<(RdbValue, bool)>,
    pub(super) upper: Option<(RdbValue, bool)>,
    pub(super) contradiction: bool,
}

impl ColBounds {
    pub(super) fn add_eq(&mut self, val: RdbValue) {
        if let Some(prev) = &self.eq {
            if compare_values(prev, &val) != Ordering::Equal {
                self.contradiction = true;
            }
        } else {
            self.eq = Some(val);
        }
    }

    fn add_lower(&mut self, val: RdbValue, inclusive: bool) {
        Self::tighten(&mut self.lower, val, inclusive, Ordering::Greater);
    }

    fn add_upper(&mut self, val: RdbValue, inclusive: bool) {
        Self::tighten(&mut self.upper, val, inclusive, Ordering::Less);
    }

    fn tighten(
        slot: &mut Option<(RdbValue, bool)>,
        val: RdbValue,
        inclusive: bool,
        better: Ordering,
    ) {
        match slot {
            None => *slot = Some((val, inclusive)),
            Some((cur, cur_inc)) => match compare_values(&val, cur) {
                ord if ord == better => *slot = Some((val, inclusive)),
                Ordering::Equal if !inclusive && *cur_inc => *cur_inc = false,
                _ => {}
            },
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        if self.contradiction {
            return true;
        }
        if let (Some((lo, lo_inc)), Some((hi, hi_inc))) = (&self.lower, &self.upper) {
            match compare_values(lo, hi) {
                Ordering::Greater => return true,
                Ordering::Equal if !(*lo_inc && *hi_inc) => return true,
                _ => {}
            }
        }
        false
    }
}

pub(super) fn flatten_and<'a>(expr: &'a Expr, out: &mut Vec<&'a Expr>) {
    if let Expr::Binary {
        left,
        op: BinaryOp::And,
        right,
    } = expr
    {
        flatten_and(left, out);
        flatten_and(right, out);
    } else {
        out.push(expr);
    }
}

fn is_const_expr(expr: &Expr) -> bool {
    match expr {
        Expr::Literal(_) | Expr::Param(_) => true,
        Expr::Column { .. } => false,
        Expr::Unary { expr, .. } | Expr::Cast { expr, .. } | Expr::IsNull { expr, .. } => {
            is_const_expr(expr)
        }
        Expr::Binary { left, right, .. } => is_const_expr(left) && is_const_expr(right),
        Expr::Array(elems) | Expr::Row(elems) => elems.iter().all(is_const_expr),
        _ => false,
    }
}

pub(crate) fn is_order_pushdown_type(ty: &RdbColumnType) -> bool {
    !matches!(
        ty,
        RdbColumnType::Numeric
            // The key encoder canonicalizes signed zero, while SQL distinguishes it.
            | RdbColumnType::Float4
            | RdbColumnType::Float8
            | RdbColumnType::Jsonb
            | RdbColumnType::Array(_)
            | RdbColumnType::Vector(_)
    )
}

/// Returns `true` when `lhs_ty` and `rhs_ty` belong to an order-preserving comparison
/// family whose SQL equality maps bijectively onto `rhs_ty`'s stored order key.
pub(super) fn is_order_pushdown_pair(lhs_ty: &RdbColumnType, rhs_ty: &RdbColumnType) -> bool {
    is_order_pushdown_type(rhs_ty)
        && (lhs_ty == rhs_ty
            || matches!(
                (lhs_ty, rhs_ty),
                (
                    RdbColumnType::Int2 | RdbColumnType::Int4 | RdbColumnType::Int8,
                    RdbColumnType::Int2 | RdbColumnType::Int4 | RdbColumnType::Int8,
                ) | (
                    RdbColumnType::Timestamp | RdbColumnType::Timestamptz,
                    RdbColumnType::Timestamp | RdbColumnType::Timestamptz,
                )
            ))
}

fn eval_const(expr: &Expr, req: &PlanRequest<'_>) -> RdbResult<RdbValue> {
    let mut dummy = Vec::new();
    let mut ctx = EvalContext {
        session: req.session,
        params: req.params,
        region: req.region,
        outbox: &mut dummy,
    };
    eval_expr(expr, &EvalRow::empty(), &mut ctx)
}

pub(super) fn eval_const_for_col(
    expr: &Expr,
    col_ty: &RdbColumnType,
    req: &PlanRequest<'_>,
) -> Option<RdbValue> {
    if !is_const_expr(expr) || !is_order_pushdown_type(col_ty) {
        return None;
    }
    let raw = eval_const(expr, req).ok()?;
    // A round-trip comparison alone is insufficient: a float cursor can compare
    // equal to multiple distinct BIGINT keys. Accept only comparison families
    // whose SQL comparison preserves the stored column's key order.
    if raw.is_null() || !is_order_pushdown_pair(&raw.inferred_type(), col_ty) {
        return None;
    }
    let casted = cast_value(&raw, col_ty).ok()?;
    (compare_values(&raw, &casted) == Ordering::Equal).then_some(casted)
}

pub(super) fn resolve_col(
    tbl: &TableMeta,
    alias: Option<&str>,
    col_idx: &mut ColumnIndex<'_>,
    qualifier: Option<&str>,
    col_name: &str,
) -> Option<usize> {
    (!qualifier.is_some_and(|q| !q.eq_ignore_ascii_case(alias.unwrap_or(&tbl.name))))
        .then(|| col_idx.resolve(None, col_name))
        .flatten()
}

pub(super) fn resolve_table_col(
    tbl: &TableMeta,
    alias: Option<&str>,
    qualifier: Option<&str>,
    col_name: &str,
) -> Option<usize> {
    resolve_col(
        tbl,
        alias,
        &mut ColumnIndex::for_table(&tbl.columns),
        qualifier,
        col_name,
    )
}

pub(super) fn resolve_lhs_col(
    lhs_columns: &[(Option<String>, String)],
    qualifier: Option<&str>,
    name: &str,
) -> Option<usize> {
    if let Some(q) = qualifier {
        lhs_columns.iter().position(|(t, c)| {
            t.as_deref().is_some_and(|tn| tn.eq_ignore_ascii_case(q))
                && c.eq_ignore_ascii_case(name)
        })
    } else {
        let mut iter = lhs_columns
            .iter()
            .enumerate()
            .filter(|(_, (_, c))| c.eq_ignore_ascii_case(name));
        let first = iter.next()?;
        iter.next().is_none().then_some(first.0)
    }
}

pub(super) fn extract_column_bounds(
    selection: &Expr,
    req: &PlanRequest<'_>,
    col_idx: &mut ColumnIndex<'_>,
) -> BTreeMap<usize, ColBounds> {
    let mut conjuncts = Vec::new();
    flatten_and(selection, &mut conjuncts);
    let mut out: BTreeMap<usize, ColBounds> = BTreeMap::new();

    for expr in conjuncts {
        match expr {
            Expr::Binary { left, op, right } => {
                let Some(flipped) = flip_comparison(*op) else {
                    continue;
                };
                let (table, name, val_expr, eff_op) = match (left.as_ref(), right.as_ref()) {
                    (Expr::Column { table, name }, v) => (table, name, v, *op),
                    (v, Expr::Column { table, name }) => (table, name, v, flipped),
                    _ => continue,
                };
                if let Some(cidx) = resolve_col(req.tbl, req.alias, col_idx, table.as_deref(), name)
                    && let Some(val) =
                        eval_const_for_col(val_expr, &req.tbl.columns[cidx].col_type, req)
                {
                    let b = out.entry(cidx).or_default();
                    match eff_op {
                        BinaryOp::Eq => b.add_eq(val),
                        BinaryOp::Gt | BinaryOp::GtEq => b.add_lower(val, eff_op == BinaryOp::GtEq),
                        BinaryOp::Lt | BinaryOp::LtEq => b.add_upper(val, eff_op == BinaryOp::LtEq),
                        _ => {}
                    }
                }
            }
            Expr::Between {
                expr: inner,
                low,
                high,
                negated: false,
            } => {
                if let Expr::Column { table, name } = inner.as_ref()
                    && let Some(cidx) =
                        resolve_col(req.tbl, req.alias, col_idx, table.as_deref(), name)
                {
                    let ty = &req.tbl.columns[cidx].col_type;
                    if let Some(lo) = eval_const_for_col(low, ty, req) {
                        out.entry(cidx).or_default().add_lower(lo, true);
                    }
                    if let Some(hi) = eval_const_for_col(high, ty, req) {
                        out.entry(cidx).or_default().add_upper(hi, true);
                    }
                }
            }
            _ => {}
        }
    }
    out
}

pub(super) fn flip_comparison(op: BinaryOp) -> Option<BinaryOp> {
    match op {
        BinaryOp::Eq => Some(BinaryOp::Eq),
        BinaryOp::Lt => Some(BinaryOp::Gt),
        BinaryOp::LtEq => Some(BinaryOp::GtEq),
        BinaryOp::Gt => Some(BinaryOp::Lt),
        BinaryOp::GtEq => Some(BinaryOp::LtEq),
        _ => None,
    }
}

pub(super) fn collect_all_eq(
    cols: &[usize],
    bounds: &BTreeMap<usize, ColBounds>,
) -> Option<Vec<RdbValue>> {
    if !cols
        .iter()
        .all(|c| bounds.get(c).is_some_and(|b| b.eq.is_some()))
    {
        return None;
    }
    let mut vals = Vec::with_capacity(cols.len());
    for c in cols {
        vals.push(bounds.get(c)?.eq.clone()?);
    }
    Some(vals)
}

pub(super) type KeyRangeBounds = (Vec<u8>, bool, Option<Vec<u8>>, bool);

pub(super) fn build_key_range(
    base_prefix: &[u8],
    cols: &[usize],
    bounds: &BTreeMap<usize, ColBounds>,
) -> Option<KeyRangeBounds> {
    let mut eq_vals = Vec::new();
    let mut range_col: Option<&ColBounds> = None;
    for c in cols {
        match bounds.get(c) {
            Some(b) if b.eq.is_some() => eq_vals.extend(b.eq.clone()),
            Some(b) if b.lower.is_some() || b.upper.is_some() => {
                range_col = Some(b);
                break;
            }
            _ => break,
        }
    }
    if eq_vals.is_empty() && range_col.is_none() {
        return None;
    }

    let mut eq_prefix = Vec::with_capacity(base_prefix.len() + eq_vals.len() * 12);
    eq_prefix.extend_from_slice(base_prefix);
    eq_prefix.extend_from_slice(&encode_order_key(&eq_vals));

    let Some(rb) = range_col else {
        let end = bkeys::prefix_end(&eq_prefix);
        return Some((eq_prefix, true, end, false));
    };

    let encode_at = |v: &RdbValue| {
        let mut k = eq_prefix.clone();
        k.extend_from_slice(&encode_order_key(std::slice::from_ref(v)));
        k
    };
    let start_key = match &rb.lower {
        Some((lo, true)) => encode_at(lo),
        Some((lo, false)) => {
            let Some(next) = bkeys::prefix_end(&encode_at(lo)) else {
                return Some((
                    base_prefix.to_vec(),
                    false,
                    Some(base_prefix.to_vec()),
                    false,
                ));
            };
            next
        }
        None => [eq_prefix.as_slice(), &[0x01]].concat(),
    };
    let end_key = match &rb.upper {
        Some((hi, true)) => bkeys::prefix_end(&encode_at(hi)),
        Some((hi, false)) => Some(encode_at(hi)),
        None => bkeys::prefix_end(&eq_prefix),
    };

    Some((start_key, true, end_key, false))
}

const MAX_VECTOR_TOPK: usize = 1024;

pub(super) fn try_plan_vector_topk(
    req: &PlanRequest<'_>,
    col_idx: &mut ColumnIndex<'_>,
) -> RdbResult<Option<RdbAccessPlan>> {
    let [first_order] = req.order_by else {
        return Ok(None);
    };
    if first_order.desc {
        return Ok(None);
    }
    let Expr::Binary { left, op, right } = &first_order.expr else {
        return Ok(None);
    };
    let want_op = match op {
        BinaryOp::VecL2 => VectorOpClass::L2,
        BinaryOp::VecCosine => VectorOpClass::Cosine,
        BinaryOp::VecInner => VectorOpClass::InnerProduct,
        _ => return Ok(None),
    };
    let (table, name, q_expr) = match (left.as_ref(), right.as_ref()) {
        (Expr::Column { table, name }, q) | (q, Expr::Column { table, name }) => (table, name, q),
        _ => return Ok(None),
    };
    let Some(cidx) = resolve_col(req.tbl, req.alias, col_idx, table.as_deref(), name) else {
        return Ok(None);
    };
    if !is_const_expr(q_expr) {
        return Ok(None);
    }
    let col = &req.tbl.columns[cidx];
    if col.nullable && first_order.nulls_first.unwrap_or(false) {
        return Ok(None);
    }
    let Some(ix) = req.indexes.iter().find(|ix| {
        matches!(ix.method, IndexMethod::Hnsw | IndexMethod::Spfresh)
            && ix
                .columns
                .first()
                .is_some_and(|c| c.eq_ignore_ascii_case(&col.name))
            && ix.vector_op_class.unwrap_or(VectorOpClass::L2) == want_op
    }) else {
        return Ok(None);
    };
    let page = |c, e| eval_page_clause(c, e, req.session, req.params, req.region);
    let limit = page(PageClause::Limit, req.limit)?;
    let offset = page(PageClause::Offset, req.offset)?.unwrap_or(0);
    let Some(limit) = limit.filter(|&l| l > 0) else {
        return Ok(None);
    };
    let Some(top_k) = limit
        .checked_add(offset)
        .filter(|&w| (1..=MAX_VECTOR_TOPK).contains(&w))
    else {
        return Ok(None);
    };
    let q_val = eval_const(q_expr, req)?;
    if q_val.is_null() {
        return Ok(None);
    }
    Ok(Some(RdbAccessPlan::VectorTopK {
        index_oid: ix.index_oid,
        query: to_vector(&q_val)?,
        metric: want_op.to_distance_metric(),
        top_k,
        fallback_if_short: col.nullable,
    }))
}
