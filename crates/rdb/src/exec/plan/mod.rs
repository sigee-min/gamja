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
pub(crate) use scan::{ParentKeyLookup, fk_ref_reservation_key, is_pk_or_unique_index_key};

use crate::{
    catalog::{IndexMeta, IndexMethod, TableMeta},
    expr::resolve_column_index,
    sql::ast::{BinaryOp, Expr, JoinKind, OrderByItem, SelectItem},
    storage::keys::{encode_order_key, index_prefix, table_row_prefix},
};
use analyze::{
    ColBounds, build_key_range, collect_all_eq, extract_column_bounds, flatten_and,
    is_order_pushdown_pair, resolve_index_col_indices, resolve_lhs_col, resolve_table_col,
    try_plan_vector_topk,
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
pub(crate) struct JoinLookupPlan {
    /// `None` for primary-key lookup; `Some((index_oid, unique))` for a secondary B-tree index.
    pub(crate) index: Option<(u32, bool)>,
    pub(crate) lhs_col_indices: Vec<usize>,
    pub(crate) rhs_col_types: Vec<RdbColumnType>,
}

impl JoinLookupPlan {
    pub(crate) fn describe(&self) -> String {
        match self.index {
            None => "PkPoint".into(),
            Some((index_oid, unique)) => {
                format!("BTreeIndexPoint(oid={index_oid}, unique={unique})")
            }
        }
    }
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

    let empty_pk_range = || {
        let pfx = table_row_prefix(req.root_db_id, req.tbl.table_oid);
        RdbAccessPlan::PkRange {
            start_key: pfx.clone(),
            start_inclusive: false,
            end_key: Some(pfx),
            end_inclusive: false,
        }
    };
    let pk_range_plan = |r: ByteRange| RdbAccessPlan::PkRange {
        start_key: r.start_key,
        start_inclusive: r.start_inclusive,
        end_key: r.end_key,
        end_inclusive: r.end_inclusive,
    };

    if bounds.values().any(ColBounds::is_empty) {
        return Ok(empty_pk_range());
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
        return Ok(empty_pk_range());
    }

    let index_point = |unique: bool| {
        req.indexes
            .iter()
            .filter(|ix| ix.method == IndexMethod::BTree && ix.unique == unique)
            .find_map(|ix| {
                let cols = resolve_index_col_indices(req.tbl, ix)?;
                let vals = collect_all_eq(&cols, &bounds)?;
                Some(RdbAccessPlan::BTreeIndexPoint {
                    index_oid: ix.index_oid,
                    unique,
                    encoded_prefix: encode_order_key(&vals),
                })
            })
    };

    // Unique secondary index point lookup returns at most 1 row (always PK-ordered).
    if let Some(plan) = index_point(true) {
        return Ok(plan);
    }

    // When ORDER BY matches PK ASC and a PK keyset/range bound exists, prefer PkRange over
    // non-unique secondary index lookups so LIMIT pushdown & sort elision stay active.
    let pk_ordered_query = order_by_matches_pk(req.order_by, req.projection, req.tbl, req.alias);
    if pk_ordered_query && let Some(r) = pk_range.clone() {
        return Ok(pk_range_plan(r));
    }

    if let Some(plan) = index_point(false) {
        return Ok(plan);
    }

    if req.allow_vector_topk
        && req.selection.is_none()
        && let Some(plan) = try_plan_vector_topk(req)?
    {
        return Ok(plan);
    }

    if let Some(r) = pk_range {
        return Ok(pk_range_plan(r));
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

fn resolve_join_eq_pair<'a>(
    lhs_columns: &[(Option<String>, String)],
    lhs_col_types: &[RdbColumnType],
    expr: &Expr,
    resolve_rhs: impl Fn(Option<&str>, &str) -> Option<(usize, &'a RdbColumnType)>,
) -> Option<(usize, usize)> {
    let Expr::Binary {
        left,
        op: BinaryOp::Eq,
        right,
    } = expr
    else {
        return None;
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
        return None;
    };
    let rhs = |q: Option<&str>, n: &str| {
        resolve_column_index(lhs_columns, q, n)
            .is_none()
            .then(|| resolve_rhs(q, n))
            .flatten()
    };
    let (l, (r, rty)) = resolve_lhs_col(lhs_columns, lt.as_deref(), ln)
        .zip(rhs(rt.as_deref(), rn))
        .or_else(|| resolve_lhs_col(lhs_columns, rt.as_deref(), rn).zip(rhs(lt.as_deref(), ln)))?;
    is_order_pushdown_pair(lhs_col_types.get(l)?, rty).then_some((l, r))
}

/// Extract unambiguous opposite-side safe equijoin column pairs when every conjunct of `on`
/// qualifies (no residual expressions, ambiguous names, or unsafe numeric coercions).
pub(crate) fn plan_materialized_equijoin(
    lhs_columns: &[(Option<String>, String)],
    lhs_col_types: &[RdbColumnType],
    rhs_columns: &[(Option<String>, String)],
    rhs_col_types: &[RdbColumnType],
    on: &Expr,
) -> Option<Vec<(usize, usize)>> {
    let mut conjuncts = Vec::new();
    flatten_and(on, &mut conjuncts);
    let mut pairs = Vec::with_capacity(conjuncts.len());
    for expr in conjuncts {
        let pair = resolve_join_eq_pair(lhs_columns, lhs_col_types, expr, |q, n| {
            let r = resolve_lhs_col(rhs_columns, q, n)?;
            Some((r, rhs_col_types.get(r)?))
        })?;
        if !pairs.contains(&pair) {
            pairs.push(pair);
        }
    }
    (!pairs.is_empty()).then_some(pairs)
}

/// Plan an indexed equijoin lookup on `rhs_tbl` for `lhs <kind> JOIN rhs ON <on_expr>`.
pub(crate) fn plan_join_lookup(
    kind: JoinKind,
    lhs_columns: &[(Option<String>, String)],
    lhs_col_types: &[RdbColumnType],
    rhs_tbl: &TableMeta,
    rhs_alias: &str,
    rhs_indexes: &[IndexMeta],
    on_expr: Option<&Expr>,
) -> Option<JoinLookupPlan> {
    if !matches!(kind, JoinKind::Inner | JoinKind::Left) {
        return None;
    }
    let mut conjuncts = Vec::new();
    flatten_and(on_expr?, &mut conjuncts);

    let mut eq_map: BTreeMap<usize, usize> = BTreeMap::new();
    for expr in conjuncts {
        if let Some((l, r)) = resolve_join_eq_pair(lhs_columns, lhs_col_types, expr, |q, n| {
            let r = resolve_table_col(rhs_tbl, Some(rhs_alias), q, n)?;
            Some((r, &rhs_tbl.columns[r].col_type))
        }) {
            eq_map.entry(r).or_insert(l);
        }
    }
    let build_plan = |index: Option<(u32, bool)>, rcols: &[usize]| -> Option<JoinLookupPlan> {
        let lhs_col_indices = rcols
            .iter()
            .map(|rc| eq_map.get(rc).copied())
            .collect::<Option<Vec<_>>>()?;
        let rhs_col_types = rcols
            .iter()
            .map(|&rc| rhs_tbl.columns[rc].col_type.clone())
            .collect();
        Some(JoinLookupPlan {
            index,
            lhs_col_indices,
            rhs_col_types,
        })
    };

    if !rhs_tbl.primary_key_cols.is_empty()
        && let Some(plan) = build_plan(None, &rhs_tbl.primary_key_cols)
    {
        return Some(plan);
    }
    for want_unique in [true, false] {
        for ix in rhs_indexes
            .iter()
            .filter(|ix| ix.method == IndexMethod::BTree && ix.unique == want_unique)
        {
            if let Some(rcols) = resolve_index_col_indices(rhs_tbl, ix)
                && let Some(plan) = build_plan(Some((ix.index_oid, ix.unique)), &rcols)
            {
                return Some(plan);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        catalog::{ColumnDef, IndexMeta, IndexMethod, TableMeta},
        sql::parse_expr_str,
    };

    fn col(name: &str, is_pk: bool) -> ColumnDef {
        ColumnDef {
            name: name.into(),
            col_type: RdbColumnType::Int4,
            nullable: !is_pk,
            default_sql: None,
            is_serial: false,
            is_identity: false,
            is_primary_key: is_pk,
            is_unique: is_pk,
        }
    }

    #[test]
    fn plan_join_lookup_respects_rhs_alias_and_lhs_shadowing() {
        let tbl = TableMeta {
            table_oid: 1,
            db_id: 1,
            schema_name: "public".into(),
            name: "t".into(),
            owner: "postgres".into(),
            columns: vec![col("id", true), col("val", false)],
            constraints: vec![],
            primary_key_cols: vec![0],
            schema_version: 1,
            created_at_ms: 0,
        };
        let sec_idx = IndexMeta {
            index_oid: 2,
            db_id: 1,
            schema_name: "public".into(),
            table_oid: 1,
            table_name: "t".into(),
            name: "idx_t_val".into(),
            unique: false,
            method: IndexMethod::BTree,
            columns: vec!["val".into()],
            vector_op_class: None,
            created_at_ms: 0,
        };
        let t_lhs = vec![
            (Some("t".into()), "id".into()),
            (Some("t".into()), "val".into()),
        ];
        let a_lhs = vec![
            (Some("a".into()), "id".into()),
            (Some("a".into()), "val".into()),
        ];
        let dup_lhs = vec![
            (Some("t".into()), "id".into()),
            (Some("u".into()), "id".into()),
            (Some("t".into()), "val".into()),
        ];

        for (lhs, rhs_alias, on_sql, expected) in [
            (&t_lhs, "b", "t.val = t.id", None),
            (&t_lhs, "b", "t.val = t.id AND b.id <> t.id", None),
            (&t_lhs, "b", "t.val = id", None),
            (&dup_lhs, "b", "t.val = id", None),
            (&t_lhs, "t", "t.val = t.id", None),
            (&t_lhs, "b", "t.id = t.val", None),
            (&t_lhs, "b", "t.val = b.id", Some("pk")),
            (&t_lhs, "b", "b.id = t.val", Some("pk")),
            (&t_lhs, "b", "T.val = B.id", Some("pk")),
            (&t_lhs, "b", "t.val = b.id AND b.id <> t.id", Some("pk")),
            (&a_lhs, "t", "a.val = t.id", Some("pk")),
            (&t_lhs, "b", "t.id = b.val", Some("idx")),
            (&t_lhs, "b", "t.id = b.val AND b.id <> t.id", Some("idx")),
        ] {
            let lhs_types = vec![RdbColumnType::Int4; lhs.len()];
            let on = parse_expr_str(on_sql).expect("valid ON expression");
            let plan = plan_join_lookup(
                JoinKind::Inner,
                lhs,
                &lhs_types,
                &tbl,
                rhs_alias,
                std::slice::from_ref(&sec_idx),
                Some(&on),
            );
            let kind = plan.as_ref().map(|p| match p.index {
                None => "pk",
                Some((index_oid, _)) => {
                    assert_eq!(index_oid, 2);
                    "idx"
                }
            });
            assert_eq!(kind, expected, "alias={rhs_alias} on={on_sql}");
            let rhs_cols = [
                (Some(rhs_alias.into()), "id".into()),
                (Some(rhs_alias.into()), "val".into()),
            ];
            let eq = plan_materialized_equijoin(
                lhs,
                &lhs_types,
                &rhs_cols,
                &[RdbColumnType::Int4, RdbColumnType::Int4],
                &on,
            );
            assert_eq!(eq.is_some(), expected.is_some() && !on_sql.contains("<>"));
        }
        assert_eq!(
            plan_materialized_equijoin(
                &t_lhs,
                &[RdbColumnType::Int4, RdbColumnType::Int4],
                &[(None, "x".into()), (None, "x".into())],
                &[RdbColumnType::Int4, RdbColumnType::Int4],
                &parse_expr_str("t.val = x").expect("valid ON"),
            ),
            None
        );
    }

    #[test]
    fn plan_join_lookup_checks_both_operand_types_and_mixed_composite_keys() {
        let typed_col = |name: &str, col_type: RdbColumnType, is_pk: bool| ColumnDef {
            name: name.into(),
            col_type,
            nullable: !is_pk,
            default_sql: None,
            is_serial: false,
            is_identity: false,
            is_primary_key: is_pk,
            is_unique: is_pk,
        };
        let make_tbl = |cols: Vec<ColumnDef>, pk: Vec<usize>| TableMeta {
            table_oid: 1,
            db_id: 1,
            schema_name: "public".into(),
            name: "r".into(),
            owner: "postgres".into(),
            columns: cols,
            constraints: vec![],
            primary_key_cols: pk,
            schema_version: 1,
            created_at_ms: 0,
        };
        let make_idx = |oid: u32, name: &str, cols: &[&str]| IndexMeta {
            index_oid: oid,
            db_id: 1,
            schema_name: "public".into(),
            table_oid: 1,
            table_name: "r".into(),
            name: name.into(),
            unique: false,
            method: IndexMethod::BTree,
            columns: cols.iter().map(|c| (*c).into()).collect(),
            vector_op_class: None,
            created_at_ms: 0,
        };
        let plan_kind = |plan: Option<JoinLookupPlan>| {
            plan.map(|p| {
                (
                    if p.index.is_some() { "idx" } else { "pk" },
                    p.lhs_col_indices,
                )
            })
        };

        let lhs_cols = vec![(Some("l".into()), "k".into())];
        for (lty, rty, want_ok) in [
            (RdbColumnType::Int2, RdbColumnType::Int4, true),
            (RdbColumnType::Int4, RdbColumnType::Int8, true),
            (RdbColumnType::Int8, RdbColumnType::Int4, true),
            (RdbColumnType::Timestamp, RdbColumnType::Timestamptz, true),
            (RdbColumnType::Numeric, RdbColumnType::Int4, false),
            (RdbColumnType::Float8, RdbColumnType::Int8, false),
            (RdbColumnType::Float4, RdbColumnType::Int8, false),
            (RdbColumnType::Text, RdbColumnType::Int4, false),
            (RdbColumnType::Int4, RdbColumnType::Numeric, false),
            (RdbColumnType::Int8, RdbColumnType::Float8, false),
        ] {
            let tbl = make_tbl(
                vec![
                    typed_col("id", rty.clone(), true),
                    typed_col("val", rty, false),
                ],
                vec![0],
            );
            let idx = make_idx(2, "idx_r_val", &["val"]);
            let lty_slice = std::slice::from_ref(&lty);
            for (on_sql, want_tag) in [
                ("l.k = r.id", "pk"),
                ("r.id = l.k", "pk"),
                ("l.k = r.val", "idx"),
                ("r.val = l.k", "idx"),
            ] {
                let on = parse_expr_str(on_sql).expect("valid ON expression");
                let got = plan_kind(plan_join_lookup(
                    JoinKind::Inner,
                    &lhs_cols,
                    lty_slice,
                    &tbl,
                    "r",
                    std::slice::from_ref(&idx),
                    Some(&on),
                ));
                let expected = want_ok.then_some((want_tag, vec![0]));
                assert_eq!(got, expected, "lty={lty:?} on={on_sql}");
            }
        }

        // Mixed composite PK (id, tag): exclude unsafe NUMERIC=INT component before picking plan.
        let comp_tbl = make_tbl(
            vec![
                typed_col("id", RdbColumnType::Int4, true),
                typed_col("tag", RdbColumnType::Int4, true),
            ],
            vec![0, 1],
        );
        let tag_idx = make_idx(3, "idx_r_tag", &["tag"]);
        let mix_cols = vec![
            (Some("l".into()), "n".into()),
            (Some("l".into()), "i".into()),
            (Some("l".into()), "t".into()),
        ];
        let mix_types = vec![
            RdbColumnType::Numeric,
            RdbColumnType::Int4,
            RdbColumnType::Int8,
        ];
        let on_unsafe_pk = parse_expr_str("l.n = r.id AND l.t = r.tag").expect("valid ON");
        assert_eq!(
            plan_kind(plan_join_lookup(
                JoinKind::Inner,
                &mix_cols,
                &mix_types,
                &comp_tbl,
                "r",
                &[],
                Some(&on_unsafe_pk)
            )),
            None
        );
        assert_eq!(
            plan_kind(plan_join_lookup(
                JoinKind::Inner,
                &mix_cols,
                &mix_types,
                &comp_tbl,
                "r",
                std::slice::from_ref(&tag_idx),
                Some(&on_unsafe_pk),
            )),
            Some(("idx", vec![2]))
        );
        let on_safe_override =
            parse_expr_str("l.n = r.id AND l.i = r.id AND l.t = r.tag").expect("valid ON");
        assert_eq!(
            plan_kind(plan_join_lookup(
                JoinKind::Inner,
                &mix_cols,
                &mix_types,
                &comp_tbl,
                "r",
                std::slice::from_ref(&tag_idx),
                Some(&on_safe_override),
            )),
            Some(("pk", vec![1, 2]))
        );
        let rhs_mix = [
            (Some("r".into()), "id".into()),
            (Some("r".into()), "tag".into()),
        ];
        let rhs_mix_ty = [RdbColumnType::Int4, RdbColumnType::Int4];
        assert_eq!(
            plan_materialized_equijoin(&mix_cols, &mix_types, &rhs_mix, &rhs_mix_ty, &on_unsafe_pk),
            None
        );
        let on_dup = parse_expr_str("l.i = r.id AND l.i = r.id AND l.t = r.tag").expect("valid ON");
        assert_eq!(
            plan_materialized_equijoin(&mix_cols, &mix_types, &rhs_mix, &rhs_mix_ty, &on_dup),
            Some(vec![(1, 0), (2, 1)])
        );
    }
}
