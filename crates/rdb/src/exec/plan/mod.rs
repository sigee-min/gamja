//! Unified physical access planner (`RdbAccessPlan`) shared across `SELECT`, indexed `JOIN`s,
//! `UPDATE`, `DELETE`, `EXPLAIN`, and `FOREIGN KEY` parent-key existence lookups.

mod analyze;
mod cap;
mod execute;
mod explain;
mod join;
mod keyset;
mod scan;

pub(crate) use analyze::is_order_pushdown_type;
pub(crate) use cap::{StreamCapConfig, expr_is_side_effect_free};
pub(crate) use execute::{PlanExecSpec, estimate_row_bytes};
pub(crate) use join::{JoinLookupPlan, plan_join_lookup, plan_materialized_equijoin};
pub(crate) use keyset::order_by_matches_pk;
pub(crate) use scan::{ParentKeyLookup, fk_ref_reservation_key, is_pk_or_unique_index_key};

use crate::{
    catalog::{IndexMeta, IndexMethod, TableMeta},
    expr::ColumnIndex,
    sql::ast::{Expr, JoinKind, SelectStmt},
    storage::keys::{encode_order_key, index_prefix, table_row_prefix},
};
use analyze::{
    ColBounds, build_key_range, encode_all_eq, extract_column_bounds, try_plan_vector_topk,
};
use contracts::rdb::{RdbResult, RdbSessionContext, RdbValue};
use keyset::{ByteRange, extract_pk_tuple_bounds};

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
        fallback_if_short: bool,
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

#[derive(Clone, Copy, Default)]
pub(crate) enum PlanSource<'a> {
    Select(&'a SelectStmt),
    Modify(Option<&'a Expr>),
    #[default]
    JoinInput,
}

/// Inputs for selecting a physical [`RdbAccessPlan`] over a table.
pub(crate) struct PlanRequest<'a> {
    pub(crate) root_db_id: u32,
    pub(crate) tbl: &'a TableMeta,
    pub(crate) alias: Option<&'a str>,
    pub(crate) indexes: &'a [IndexMeta],
    pub(crate) source: PlanSource<'a>,
    pub(crate) session: &'a RdbSessionContext,
    pub(crate) params: &'a [RdbValue],
    pub(crate) region: &'a str,
}

/// Select the lowest-cost [`RdbAccessPlan`] for `req`.
pub(crate) fn plan_table_access(req: &PlanRequest<'_>) -> RdbResult<RdbAccessPlan> {
    let (selection, select) = match req.source {
        PlanSource::Select(stmt) => {
            let selection = if stmt.joins.iter().any(|j| j.kind == JoinKind::Right) {
                None
            } else {
                stmt.selection.as_ref()
            };
            (selection, Some(stmt))
        }
        PlanSource::Modify(selection) => (selection, None),
        PlanSource::JoinInput => return Ok(RdbAccessPlan::StreamingSeqScan),
    };
    let mut col_idx = ColumnIndex::for_table_exact(&req.tbl.columns);
    let mut bounds = selection
        .map(|sel| extract_column_bounds(sel, req, &mut col_idx))
        .unwrap_or_default();
    let pk_tuple_range = selection.and_then(|sel| extract_pk_tuple_bounds(sel, req, &mut bounds));

    let pk_range_plan = |r: ByteRange| RdbAccessPlan::PkRange {
        start_key: r.start_key,
        start_inclusive: r.start_inclusive,
        end_key: r.end_key,
        end_inclusive: r.end_inclusive,
    };
    let empty_pk_range = || {
        pk_range_plan(ByteRange::empty(&table_row_prefix(
            req.root_db_id,
            req.tbl.table_oid,
        )))
    };

    if bounds.values().any(ColBounds::is_empty) {
        return Ok(empty_pk_range());
    }

    if !req.tbl.primary_key_cols.is_empty()
        && let Some(encoded_pk) = encode_all_eq(&req.tbl.primary_key_cols, &bounds)
    {
        return Ok(RdbAccessPlan::PkPoint { encoded_pk });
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
        return Ok(empty_pk_range());
    }

    let want_range = pk_range.is_none();
    let mut range_cand: Option<(usize, &IndexMeta, Vec<usize>)> = None;
    let mut cols_buf: Vec<usize> = Vec::new();
    let mut ix_col_idx = ColumnIndex::for_table(&req.tbl.columns);
    for unique in [true, false] {
        // When ORDER BY matches PK ASC and a PK keyset/range bound exists, prefer PkRange over
        // non-unique secondary index lookups so LIMIT pushdown & sort elision stay active.
        if !unique
            && let Some(stmt) = select
            && order_by_matches_pk(stmt, req.tbl, req.alias)
            && let Some(r) = pk_range
        {
            return Ok(pk_range_plan(r));
        }
        if bounds.is_empty() {
            break;
        }
        'ix: for (i, ix) in req.indexes.iter().enumerate() {
            if ix.method != IndexMethod::BTree || ix.unique != unique {
                continue;
            }
            let Some((first, rest)) = ix.columns.split_first() else {
                continue;
            };
            let Some((c0, b0)) = ix_col_idx
                .resolve(None, first)
                .and_then(|c| Some((c, bounds.get(&c)?)))
            else {
                continue;
            };
            let has_eq = b0.eq.is_some();
            let need_range = want_range
                && range_cand.as_ref().is_none_or(|(best, _, _)| i < *best)
                && (has_eq || b0.lower.is_some() || b0.upper.is_some());
            if !has_eq && !need_range {
                continue;
            }
            cols_buf.clear();
            let mut all_eq = has_eq;
            if !rest.is_empty() {
                cols_buf.push(c0);
                for name in rest {
                    let Some(c) = ix_col_idx.resolve(None, name) else {
                        continue 'ix;
                    };
                    if all_eq && bounds.get(&c).is_none_or(|b| b.eq.is_none()) {
                        if !need_range {
                            continue 'ix;
                        }
                        all_eq = false;
                    }
                    cols_buf.push(c);
                }
            }
            if all_eq {
                let encoded = if rest.is_empty() {
                    b0.eq
                        .as_ref()
                        .map(|v| encode_order_key(std::slice::from_ref(v)))
                } else {
                    encode_all_eq(&cols_buf, &bounds)
                };
                if let Some(encoded_prefix) = encoded {
                    return Ok(RdbAccessPlan::BTreeIndexPoint {
                        index_oid: ix.index_oid,
                        unique,
                        encoded_prefix,
                    });
                }
            }
            if need_range {
                if rest.is_empty() {
                    cols_buf.push(c0);
                }
                range_cand = Some((i, ix, std::mem::take(&mut cols_buf)));
            }
        }
    }

    if let Some(stmt) = select
        && super::query::select_allows_vector_topk(stmt, req.session)
        && let Some(plan) = try_plan_vector_topk(req, stmt, &mut col_idx)?
    {
        return Ok(plan);
    }

    if let Some(r) = pk_range {
        return Ok(pk_range_plan(r));
    }

    if let Some((_, ix, cols)) = range_cand {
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

    Ok(RdbAccessPlan::StreamingSeqScan)
}
