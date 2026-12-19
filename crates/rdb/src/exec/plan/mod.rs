//! Unified physical access planner (`RdbAccessPlan`) shared across `SELECT`, indexed `JOIN`s,
//! `UPDATE`, `DELETE`, `EXPLAIN`, and `FOREIGN KEY` parent-key existence lookups.

mod analyze;
mod cap;
mod execute;
mod explain;
mod keyset;
mod scan;

pub(crate) use analyze::is_order_pushdown_type;
pub(crate) use cap::{StreamCapConfig, expr_is_side_effect_free};
pub(crate) use execute::{PlanExecSpec, estimate_row_bytes};
pub(crate) use keyset::order_by_matches_pk;
pub(crate) use scan::ParentKeyLookup;

use crate::{
    catalog::{IndexMeta, IndexMethod, TableMeta},
    sql::ast::{BinaryOp, Expr, OrderByItem, SelectItem},
    storage::keys::{encode_order_key, index_prefix, table_row_prefix},
};
use analyze::{
    ColBounds, build_key_range, collect_all_eq, extract_column_bounds, flatten_and,
    resolve_index_col_indices, resolve_lhs_col, resolve_rhs_col, try_plan_vector_topk,
};
use contracts::rdb::{RdbColumnType, RdbResult, RdbSessionContext, RdbValue};
use keyset::{ByteRange, extract_pk_tuple_bounds};
use std::collections::BTreeMap;

/// Single canonical physical access path across `SELECT`, `UPDATE`, `DELETE`, indexed joins,
/// and `FOREIGN KEY` parent-key existence checks.
#[derive(Clone, Debug)]
pub(crate) enum RdbAccessPlan {
    /// Exact primary-key point lookup (`O(1)` KV `get`).
    PkPoint { encoded_pk: Vec<u8> },
    /// Primary-key prefix/range scan (`O(log N + K)` KV range scan).
    PkRange {
        start_key: Vec<u8>,
        start_inclusive: bool,
        end_key: Option<Vec<u8>>,
        end_inclusive: bool,
    },
    /// Secondary B-tree index point lookup (`O(1)` for unique, `O(log N + K)` for non-unique).
    BTreeIndexPoint {
        index_oid: u32,
        unique: bool,
        encoded_prefix: Vec<u8>,
    },
    /// Secondary B-tree index range scan (`O(log N + K)`).
    BTreeIndexRange {
        index_oid: u32,
        unique: bool,
        start_key: Vec<u8>,
        start_inclusive: bool,
        end_key: Option<Vec<u8>>,
        end_inclusive: bool,
    },
    /// Native `pgvector` HNSW/SPFresh Top-K ANN index lookup.
    VectorTopK {
        index_oid: u32,
        query: Vec<f32>,
        metric: vector::DistanceMetric,
        top_k: usize,
    },
    /// Bounded streaming sequential table scan via `volume::Snapshot::scan_prefix_iter`
    /// with inline `WHERE` filtering and optional `OFFSET + LIMIT` early termination.
    StreamingSeqScan,
}

impl RdbAccessPlan {
    /// Returns `true` when this plan yields rows strictly in ascending primary-key order.
    pub(crate) fn scans_in_pk_order(&self) -> bool {
        matches!(
            self,
            Self::PkPoint { .. }
                | Self::PkRange { .. }
                | Self::StreamingSeqScan
                | Self::BTreeIndexPoint { unique: true, .. }
        )
    }

    pub(crate) fn describe(&self) -> String {
        match self {
            Self::PkPoint { .. } => "PkPoint".into(),
            Self::PkRange { .. } => "PkRange".into(),
            Self::BTreeIndexPoint {
                index_oid, unique, ..
            } => format!("BTreeIndexPoint(oid={index_oid}, unique={unique})"),
            Self::BTreeIndexRange {
                index_oid, unique, ..
            } => format!("BTreeIndexRange(oid={index_oid}, unique={unique})"),
            Self::VectorTopK {
                index_oid, top_k, ..
            } => format!("VectorTopK(oid={index_oid}, top_k={top_k})"),
            Self::StreamingSeqScan => "StreamingSeqScan".into(),
        }
    }
}

/// Inputs for selecting a physical [`RdbAccessPlan`] over a table.
pub(crate) struct PlanRequest<'a> {
    pub(crate) root_db_id: u32,
    pub(crate) tbl: &'a TableMeta,
    pub(crate) alias: Option<&'a str>,
    pub(crate) indexes: &'a [IndexMeta],
    pub(crate) selection: Option<&'a Expr>,
    pub(crate) projection: &'a [SelectItem],
    pub(crate) order_by: &'a [OrderByItem],
    pub(crate) limit: Option<&'a Expr>,
    pub(crate) offset: Option<&'a Expr>,
    pub(crate) allow_vector_topk: bool,
    pub(crate) session: &'a RdbSessionContext,
    pub(crate) params: &'a [RdbValue],
    pub(crate) region: &'a str,
}

/// Indexed equijoin lookup descriptor for `INNER` / `LEFT` joins against a physical RHS table.
#[derive(Clone, Debug)]
pub(crate) enum JoinLookupPlan {
    Pk {
        lhs_col_indices: Vec<usize>,
        rhs_col_types: Vec<RdbColumnType>,
    },
    BTreeIndex {
        index_oid: u32,
        unique: bool,
        lhs_col_indices: Vec<usize>,
        rhs_col_types: Vec<RdbColumnType>,
    },
}

/// Select the lowest-cost [`RdbAccessPlan`] for `req`.
pub(crate) fn plan_table_access(req: &PlanRequest<'_>) -> RdbResult<RdbAccessPlan> {
    let mut bounds = req
        .selection
        .map(|sel| extract_column_bounds(sel, req))
        .unwrap_or_default();
    let pk_tuple_range = req
        .selection
        .and_then(|sel| extract_pk_tuple_bounds(sel, req, &mut bounds));

    if bounds.values().any(ColBounds::is_empty) {
        let pfx = table_row_prefix(req.root_db_id, req.tbl.table_oid);
        return Ok(RdbAccessPlan::PkRange {
            start_key: pfx.clone(),
            start_inclusive: false,
            end_key: Some(pfx),
            end_inclusive: false,
        });
    }

    if !req.tbl.primary_key_cols.is_empty()
        && let Some(vals) = collect_all_eq(&req.tbl.primary_key_cols, &bounds)
    {
        return Ok(RdbAccessPlan::PkPoint {
            encoded_pk: encode_order_key(&vals),
        });
    }

    let pk_range = if !req.tbl.primary_key_cols.is_empty() {
        let base_pfx = table_row_prefix(req.root_db_id, req.tbl.table_oid);
        let prefix_range = ByteRange::full_prefix(&base_pfx);
        let col_range = build_key_range(&base_pfx, &req.tbl.primary_key_cols, &bounds)
            .map(ByteRange::from_tuple)
            .map(|r| r.intersect(&prefix_range));
        match (col_range, pk_tuple_range) {
            (Some(a), Some(b)) => Some(a.intersect(&b)),
            (Some(a), None) | (None, Some(a)) => Some(a),
            (None, None) => None,
        }
    } else {
        None
    };

    if let Some(r) = &pk_range
        && r.is_empty()
    {
        let pfx = table_row_prefix(req.root_db_id, req.tbl.table_oid);
        return Ok(RdbAccessPlan::PkRange {
            start_key: pfx.clone(),
            start_inclusive: false,
            end_key: Some(pfx),
            end_inclusive: false,
        });
    }

    // Unique secondary index point lookup returns at most 1 row (always PK-ordered).
    for ix in req
        .indexes
        .iter()
        .filter(|ix| ix.method == IndexMethod::BTree && ix.unique)
    {
        if let Some(cols) = resolve_index_col_indices(req.tbl, ix)
            && let Some(vals) = collect_all_eq(&cols, &bounds)
        {
            return Ok(RdbAccessPlan::BTreeIndexPoint {
                index_oid: ix.index_oid,
                unique: true,
                encoded_prefix: encode_order_key(&vals),
            });
        }
    }

    // When ORDER BY matches PK ASC and a PK keyset/range bound exists, prefer PkRange over
    // non-unique secondary index lookups so LIMIT pushdown & sort elision stay active.
    let pk_ordered_query = order_by_matches_pk(req.order_by, req.projection, req.tbl, req.alias);
    if pk_ordered_query && let Some(r) = pk_range.clone() {
        return Ok(RdbAccessPlan::PkRange {
            start_key: r.start_key,
            start_inclusive: r.start_inclusive,
            end_key: r.end_key,
            end_inclusive: r.end_inclusive,
        });
    }

    for ix in req
        .indexes
        .iter()
        .filter(|ix| ix.method == IndexMethod::BTree && !ix.unique)
    {
        if let Some(cols) = resolve_index_col_indices(req.tbl, ix)
            && let Some(vals) = collect_all_eq(&cols, &bounds)
        {
            return Ok(RdbAccessPlan::BTreeIndexPoint {
                index_oid: ix.index_oid,
                unique: false,
                encoded_prefix: encode_order_key(&vals),
            });
        }
    }

    if req.allow_vector_topk
        && req.selection.is_none()
        && let Some(plan) = try_plan_vector_topk(req)?
    {
        return Ok(plan);
    }

    if let Some(r) = pk_range {
        return Ok(RdbAccessPlan::PkRange {
            start_key: r.start_key,
            start_inclusive: r.start_inclusive,
            end_key: r.end_key,
            end_inclusive: r.end_inclusive,
        });
    }

    for ix in req
        .indexes
        .iter()
        .filter(|ix| ix.method == IndexMethod::BTree)
    {
        if let Some(cols) = resolve_index_col_indices(req.tbl, ix) {
            let base_pfx = index_prefix(req.root_db_id, req.tbl.table_oid, ix.index_oid);
            if let Some((start_key, start_inclusive, end_key, end_inclusive)) =
                build_key_range(&base_pfx, &cols, &bounds)
            {
                return Ok(RdbAccessPlan::BTreeIndexRange {
                    index_oid: ix.index_oid,
                    unique: ix.unique,
                    start_key,
                    start_inclusive,
                    end_key,
                    end_inclusive,
                });
            }
        }
    }

    Ok(RdbAccessPlan::StreamingSeqScan)
}

/// Plan an indexed equijoin lookup on `rhs_tbl` for `lhs JOIN rhs ON <on_expr>`.
pub(crate) fn plan_join_lookup(
    lhs_columns: &[(Option<String>, String)],
    rhs_tbl: &TableMeta,
    rhs_alias: &str,
    rhs_indexes: &[IndexMeta],
    on_expr: Option<&Expr>,
) -> Option<JoinLookupPlan> {
    let on = on_expr?;
    let mut conjuncts = Vec::new();
    flatten_and(on, &mut conjuncts);

    let mut eq_map: BTreeMap<usize, usize> = BTreeMap::new();
    for expr in conjuncts {
        let Expr::Binary {
            left,
            op: BinaryOp::Eq,
            right,
        } = expr
        else {
            continue;
        };
        let (
            Expr::Column {
                table: lt,
                name: ln,
            },
            Expr::Column {
                table: rt,
                name: rn,
            },
        ) = (left.as_ref(), right.as_ref())
        else {
            continue;
        };
        if let (Some(l_idx), Some(r_idx)) = (
            resolve_lhs_col(lhs_columns, lt.as_deref(), ln),
            resolve_rhs_col(rhs_tbl, rhs_alias, rt.as_deref(), rn),
        ) {
            if is_order_pushdown_type(&rhs_tbl.columns[r_idx].col_type) {
                eq_map.entry(r_idx).or_insert(l_idx);
            }
        } else if let (Some(r_idx), Some(l_idx)) = (
            resolve_rhs_col(rhs_tbl, rhs_alias, lt.as_deref(), ln),
            resolve_lhs_col(lhs_columns, rt.as_deref(), rn),
        ) && is_order_pushdown_type(&rhs_tbl.columns[r_idx].col_type)
        {
            eq_map.entry(r_idx).or_insert(l_idx);
        }
    }
    if eq_map.is_empty() {
        return None;
    }

    if !rhs_tbl.primary_key_cols.is_empty()
        && rhs_tbl
            .primary_key_cols
            .iter()
            .all(|rc| eq_map.contains_key(rc))
    {
        return Some(JoinLookupPlan::Pk {
            lhs_col_indices: rhs_tbl
                .primary_key_cols
                .iter()
                .map(|rc| eq_map[rc])
                .collect(),
            rhs_col_types: rhs_tbl
                .primary_key_cols
                .iter()
                .map(|&rc| rhs_tbl.columns[rc].col_type.clone())
                .collect(),
        });
    }

    for want_unique in [true, false] {
        for ix in rhs_indexes
            .iter()
            .filter(|ix| ix.method == IndexMethod::BTree && ix.unique == want_unique)
        {
            if let Some(rcols) = resolve_index_col_indices(rhs_tbl, ix)
                && rcols.iter().all(|rc| eq_map.contains_key(rc))
            {
                return Some(JoinLookupPlan::BTreeIndex {
                    index_oid: ix.index_oid,
                    unique: ix.unique,
                    lhs_col_indices: rcols.iter().map(|rc| eq_map[rc]).collect(),
                    rhs_col_types: rcols
                        .iter()
                        .map(|&rc| rhs_tbl.columns[rc].col_type.clone())
                        .collect(),
                });
            }
        }
    }
    None
}
