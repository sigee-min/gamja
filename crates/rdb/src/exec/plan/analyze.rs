//! Predicate & join-key analysis backing [`super::plan_table_access`] and [`super::plan_join_lookup`].

use super::{PlanRequest, RdbAccessPlan};
use crate::{
    catalog::{IndexMeta, IndexMethod, TableMeta, VectorOpClass},
    expr::{
        EvalContext, EvalRow,
        cast::{cast_value, compare_values, to_i64, to_vector},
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
        match &self.lower {
            None => self.lower = Some((val, inclusive)),
            Some((cur, cur_inc)) => match compare_values(&val, cur) {
                Ordering::Greater => self.lower = Some((val, inclusive)),
                Ordering::Equal if !inclusive && *cur_inc => self.lower = Some((val, false)),
                _ => {}
            },
        }
    }

    fn add_upper(&mut self, val: RdbValue, inclusive: bool) {
        match &self.upper {
            None => self.upper = Some((val, inclusive)),
            Some((cur, cur_inc)) => match compare_values(&val, cur) {
                Ordering::Less => self.upper = Some((val, inclusive)),
                Ordering::Equal if !inclusive && *cur_inc => self.upper = Some((val, false)),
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
    if !is_order_pushdown_type(rhs_ty) {
        return false;
    }
    let integer = |ty: &RdbColumnType| {
        matches!(
            ty,
            RdbColumnType::Int2 | RdbColumnType::Int4 | RdbColumnType::Int8
        )
    };
    let timestamp =
        |ty: &RdbColumnType| matches!(ty, RdbColumnType::Timestamp | RdbColumnType::Timestamptz);
    lhs_ty == rhs_ty
        || (integer(lhs_ty) && integer(rhs_ty))
        || (timestamp(lhs_ty) && timestamp(rhs_ty))
}

pub(super) fn eval_const_for_col(
    expr: &Expr,
    col_ty: &RdbColumnType,
    req: &PlanRequest<'_>,
) -> Option<RdbValue> {
    if !is_const_expr(expr) || !is_order_pushdown_type(col_ty) {
        return None;
    }
    let mut dummy = Vec::new();
    let mut ctx = EvalContext {
        session: req.session,
        params: req.params,
        region: req.region,
        outbox: &mut dummy,
    };
    let raw = eval_expr(expr, &EvalRow::empty(), &mut ctx).ok()?;
    // A round-trip comparison alone is insufficient: a float cursor can compare
    // equal to multiple distinct BIGINT keys. Accept only comparison families
    // whose SQL comparison preserves the stored column's key order.
    if raw.is_null() || !is_order_pushdown_pair(&raw.inferred_type(), col_ty) {
        return None;
    }
    let casted = cast_value(&raw, col_ty).ok()?;
    if compare_values(&raw, &casted) != Ordering::Equal {
        return None;
    }
    Some(casted)
}

pub(super) fn resolve_table_col(
    tbl: &TableMeta,
    alias: Option<&str>,
    qualifier: Option<&str>,
    col_name: &str,
) -> Option<usize> {
    if qualifier.is_some_and(|q| !q.eq_ignore_ascii_case(alias.unwrap_or(&tbl.name))) {
        return None;
    }
    tbl.column_index(col_name)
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
        if iter.next().is_some() {
            return None;
        }
        Some(first.0)
    }
}

pub(super) fn extract_column_bounds(
    selection: &Expr,
    req: &PlanRequest<'_>,
) -> BTreeMap<usize, ColBounds> {
    let mut conjuncts = Vec::new();
    flatten_and(selection, &mut conjuncts);
    let mut out: BTreeMap<usize, ColBounds> = BTreeMap::new();

    for expr in conjuncts {
        match expr {
            Expr::Binary { left, op, right } => {
                if let Expr::Column { table, name } = left.as_ref()
                    && let Some(cidx) =
                        resolve_table_col(req.tbl, req.alias, table.as_deref(), name)
                    && let Some(val) =
                        eval_const_for_col(right, &req.tbl.columns[cidx].col_type, req)
                {
                    apply_bound(out.entry(cidx).or_default(), *op, val);
                } else if let Expr::Column { table, name } = right.as_ref()
                    && let Some(cidx) =
                        resolve_table_col(req.tbl, req.alias, table.as_deref(), name)
                    && let Some(val) =
                        eval_const_for_col(left, &req.tbl.columns[cidx].col_type, req)
                    && let Some(flipped) = flip_comparison(*op)
                {
                    apply_bound(out.entry(cidx).or_default(), flipped, val);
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
                        resolve_table_col(req.tbl, req.alias, table.as_deref(), name)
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

fn apply_bound(b: &mut ColBounds, op: BinaryOp, val: RdbValue) {
    match op {
        BinaryOp::Eq => b.add_eq(val),
        BinaryOp::Gt => b.add_lower(val, false),
        BinaryOp::GtEq => b.add_lower(val, true),
        BinaryOp::Lt => b.add_upper(val, false),
        BinaryOp::LtEq => b.add_upper(val, true),
        _ => {}
    }
}

pub(super) fn resolve_index_col_indices(tbl: &TableMeta, ix: &IndexMeta) -> Option<Vec<usize>> {
    if ix.columns.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(ix.columns.len());
    for cname in &ix.columns {
        out.push(tbl.column_index(cname)?);
    }
    Some(out)
}

pub(super) fn collect_all_eq(
    cols: &[usize],
    bounds: &BTreeMap<usize, ColBounds>,
) -> Option<Vec<RdbValue>> {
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
        let Some(b) = bounds.get(c) else {
            break;
        };
        if let Some(eq) = &b.eq {
            eq_vals.push(eq.clone());
        } else if b.lower.is_some() || b.upper.is_some() {
            range_col = Some(b);
            break;
        } else {
            break;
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

    let start_key = match &rb.lower {
        Some((lo, true)) => {
            let mut k = eq_prefix.clone();
            k.extend_from_slice(&encode_order_key(std::slice::from_ref(lo)));
            k
        }
        Some((lo, false)) => {
            let mut k = eq_prefix.clone();
            k.extend_from_slice(&encode_order_key(std::slice::from_ref(lo)));
            match bkeys::prefix_end(&k) {
                Some(next) => next,
                None => {
                    return Some((
                        base_prefix.to_vec(),
                        false,
                        Some(base_prefix.to_vec()),
                        false,
                    ));
                }
            }
        }
        None => {
            let mut k = eq_prefix.clone();
            k.push(0x01);
            k
        }
    };

    let end_key = match &rb.upper {
        Some((hi, true)) => {
            let mut k = eq_prefix.clone();
            k.extend_from_slice(&encode_order_key(std::slice::from_ref(hi)));
            bkeys::prefix_end(&k)
        }
        Some((hi, false)) => {
            let mut k = eq_prefix.clone();
            k.extend_from_slice(&encode_order_key(std::slice::from_ref(hi)));
            Some(k)
        }
        None => bkeys::prefix_end(&eq_prefix),
    };

    Some((start_key, true, end_key, false))
}

const MAX_VECTOR_TOPK: usize = 1024;

fn resolve_vector_topk(req: &PlanRequest<'_>) -> RdbResult<Option<usize>> {
    let Some(lim_expr) = req.limit else {
        return Ok(None);
    };
    let mut dummy = Vec::new();
    let mut eval_i64 = |expr: &Expr| -> RdbResult<i64> {
        let mut ctx = EvalContext {
            session: req.session,
            params: req.params,
            region: req.region,
            outbox: &mut dummy,
        };
        to_i64(&eval_expr(expr, &EvalRow::empty(), &mut ctx)?)
    };
    let raw_limit = eval_i64(lim_expr)?;
    if raw_limit <= 0 {
        return Ok(None);
    }
    let raw_offset = match req.offset {
        Some(off_expr) => eval_i64(off_expr)?,
        None => 0,
    };
    let (Ok(limit), Ok(offset)) = (
        usize::try_from(raw_limit),
        usize::try_from(raw_offset.max(0)),
    ) else {
        return Ok(None);
    };
    Ok(limit
        .checked_add(offset)
        .filter(|&window| (1..=MAX_VECTOR_TOPK).contains(&window)))
}

pub(super) fn try_plan_vector_topk(req: &PlanRequest<'_>) -> RdbResult<Option<RdbAccessPlan>> {
    let Some(first_order) = req.order_by.first() else {
        return Ok(None);
    };
    if first_order.desc {
        return Ok(None);
    }
    let Expr::Binary { left, op, right } = &first_order.expr else {
        return Ok(None);
    };
    let (metric, want_op) = match op {
        BinaryOp::VecL2 => (vector::DistanceMetric::L2, VectorOpClass::L2),
        BinaryOp::VecCosine => (vector::DistanceMetric::Cosine, VectorOpClass::Cosine),
        BinaryOp::VecInner => (vector::DistanceMetric::Dot, VectorOpClass::InnerProduct),
        _ => return Ok(None),
    };
    let (col_idx, q_expr) = match (left.as_ref(), right.as_ref()) {
        (Expr::Column { table, name }, q) => (
            resolve_table_col(req.tbl, req.alias, table.as_deref(), name),
            q,
        ),
        (q, Expr::Column { table, name }) => (
            resolve_table_col(req.tbl, req.alias, table.as_deref(), name),
            q,
        ),
        _ => return Ok(None),
    };
    let Some(col_idx) = col_idx else {
        return Ok(None);
    };
    if !is_const_expr(q_expr) {
        return Ok(None);
    }
    let col_name = req.tbl.columns[col_idx].name.as_str();
    let nullable = req.tbl.columns[col_idx].nullable;
    if nullable && first_order.nulls_first.unwrap_or(first_order.desc) {
        return Ok(None);
    }
    let matches_col = |ix: &&IndexMeta| {
        matches!(ix.method, IndexMethod::Hnsw | IndexMethod::Spfresh)
            && ix
                .columns
                .first()
                .is_some_and(|c| c.eq_ignore_ascii_case(col_name))
    };
    let Some(ix) = req
        .indexes
        .iter()
        .find(|ix| matches_col(ix) && ix.vector_op_class == Some(want_op))
        .or_else(|| req.indexes.iter().find(matches_col))
    else {
        return Ok(None);
    };
    let Some(top_k) = resolve_vector_topk(req)? else {
        return Ok(None);
    };
    let mut dummy = Vec::new();
    let mut ctx = EvalContext {
        session: req.session,
        params: req.params,
        region: req.region,
        outbox: &mut dummy,
    };
    let q_val = eval_expr(q_expr, &EvalRow::empty(), &mut ctx)?;
    if q_val.is_null() {
        return Ok(None);
    }
    let qv = to_vector(&q_val)?;
    Ok(Some(RdbAccessPlan::VectorTopK {
        index_oid: ix.index_oid,
        query: qv,
        metric,
        top_k,
        fallback_if_short: nullable,
    }))
}
