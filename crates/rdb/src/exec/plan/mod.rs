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
    expr::{ColumnIndex, probe_slots},
    sql::ast::{BinaryOp, Expr, JoinKind, OrderByItem, SelectItem},
    storage::keys::{encode_order_key, index_prefix, table_row_prefix},
};
use analyze::{
    ColBounds, build_key_range, collect_all_eq, extract_column_bounds, flatten_and,
    is_order_pushdown_pair, resolve_col, try_plan_vector_topk,
};
use contracts::rdb::{RdbColumnType, RdbResult, RdbSessionContext, RdbValue};
use keyset::{ByteRange, extract_pk_tuple_bounds};
use std::collections::{BTreeMap, hash_map::RandomState};
use std::hash::BuildHasher;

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
    let mut col_idx = ColumnIndex::for_table(&req.tbl.columns);
    let mut bounds = req
        .selection
        .map(|sel| extract_column_bounds(sel, req, &mut col_idx))
        .unwrap_or_default();
    let pk_tuple_range = req
        .selection
        .and_then(|sel| extract_pk_tuple_bounds(sel, req, &mut bounds));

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

    let want_range = pk_range.is_none();
    let mut range_cand: Option<(usize, &IndexMeta, Vec<usize>)> = None;
    let mut cols_buf: Vec<usize> = Vec::new();
    for unique in [true, false] {
        // When ORDER BY matches PK ASC and a PK keyset/range bound exists, prefer PkRange over
        // non-unique secondary index lookups so LIMIT pushdown & sort elision stay active.
        if !unique
            && order_by_matches_pk(req.order_by, req.projection, req.tbl, req.alias)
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
            let Some((c0, b0)) = col_idx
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
                    let Some(c) = col_idx.resolve(None, name) else {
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
                    collect_all_eq(&cols_buf, &bounds).map(|v| encode_order_key(&v))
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

    if req.allow_vector_topk
        && req.selection.is_none()
        && let Some(plan) = try_plan_vector_topk(req, &mut col_idx)?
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

fn resolve_join_eq_pair<'a>(
    lhs_col_idx: &mut ColumnIndex<'_>,
    lhs_col_types: &[RdbColumnType],
    expr: &Expr,
    mut resolve_rhs: impl FnMut(Option<&str>, &str) -> Option<(usize, &'a RdbColumnType)>,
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
    let (lt, rt) = (lt.as_deref(), rt.as_deref());
    let (l, (r, rty)) = match lhs_col_idx.resolve_unique(lt, ln) {
        Err(()) => return None,
        Ok(Some(l)) => match lhs_col_idx.resolve_unique(rt, rn) {
            Ok(None) => (l, resolve_rhs(rt, rn)?),
            Ok(Some(_)) | Err(()) => return None,
        },
        Ok(None) => match lhs_col_idx.resolve_unique(rt, rn) {
            Ok(Some(l)) => (l, resolve_rhs(lt, ln)?),
            Ok(None) | Err(()) => return None,
        },
    };
    is_order_pushdown_pair(lhs_col_types.get(l)?, rty).then_some((l, r))
}

struct PairSeen {
    seed: u64,
    slots: Vec<usize>,
}

impl PairSeen {
    const LINEAR_LIMIT: usize = 8;

    fn hash(&self, (l, r): (usize, usize)) -> u64 {
        const PRIME: u64 = 0x517c_c1b7_2722_0a95;
        let h = (self.seed ^ l as u64).wrapping_mul(PRIME);
        let h = (h ^ r as u64).wrapping_mul(PRIME);
        h ^ (h >> 32)
    }

    fn probe(&self, pairs: &[(usize, usize)], pair: (usize, usize)) -> (usize, bool) {
        probe_slots(&self.slots, self.hash(pair), |&entry| {
            if entry == 0 {
                Some(false)
            } else {
                (pairs[entry - 1] == pair).then_some(true)
            }
        })
    }

    fn build(pairs: &[(usize, usize)], expected: usize) -> Self {
        let cap = expected
            .max(pairs.len())
            .saturating_mul(2)
            .next_power_of_two();
        let mut this = Self {
            seed: RandomState::new().hash_one(0u64),
            slots: vec![0usize; cap],
        };
        for (idx, &pair) in pairs.iter().enumerate() {
            let (pos, _) = this.probe(pairs, pair);
            this.slots[pos] = idx + 1;
        }
        this
    }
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
    let expected = conjuncts.len();
    let mut lhs_col_idx = ColumnIndex::new(lhs_columns);
    let mut rhs_col_idx = ColumnIndex::new(rhs_columns);
    let mut pairs = Vec::with_capacity(expected);
    let mut seen: Option<PairSeen> = None;
    for expr in conjuncts {
        let pair = resolve_join_eq_pair(&mut lhs_col_idx, lhs_col_types, expr, |q, n| {
            let r = rhs_col_idx.resolve_unique(q, n).ok()??;
            Some((r, rhs_col_types.get(r)?))
        })?;
        if seen.is_none() && pairs.len() < PairSeen::LINEAR_LIMIT {
            if !pairs.contains(&pair) {
                pairs.push(pair);
            }
            continue;
        }
        let table = seen.get_or_insert_with(|| PairSeen::build(&pairs, expected));
        let (pos, found) = table.probe(&pairs, pair);
        if !found {
            pairs.push(pair);
            table.slots[pos] = pairs.len();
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

    let mut lhs_col_idx = ColumnIndex::new(lhs_columns);
    let mut rhs_col_idx = ColumnIndex::for_table(&rhs_tbl.columns);
    let mut eq_map: BTreeMap<usize, usize> = BTreeMap::new();
    for expr in conjuncts {
        if let Some((l, r)) = resolve_join_eq_pair(&mut lhs_col_idx, lhs_col_types, expr, |q, n| {
            let r = resolve_col(rhs_tbl, Some(rhs_alias), &mut rhs_col_idx, q, n)?;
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
            if !ix.columns.is_empty()
                && let Some(rcols) = ix
                    .columns
                    .iter()
                    .map(|c| rhs_col_idx.resolve(None, c))
                    .collect::<Option<Vec<_>>>()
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
            (&dup_lhs, "b", "id = t.val", None),
            (&dup_lhs, "b", "id = b.val", None),
            (&dup_lhs, "b", "b.val = id", None),
            (&dup_lhs, "b", "t.id = b.val", Some("idx")),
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
        // Wide SlotTable (len >= 16): DUP_BIT shadowing and qualified first-match.
        let mut wide = dup_lhs.clone();
        wide.push((Some("t".into()), "id".into()));
        wide.extend((0..14).map(|i| (Some("t".into()), format!("c{i}"))));
        let wt = vec![RdbColumnType::Int4; wide.len()];
        let rb = [
            (Some("b".into()), "id".into()),
            (Some("b".into()), "val".into()),
        ];
        let rt = [RdbColumnType::Int4, RdbColumnType::Int4];
        for (sql, want_eq, want_lk) in [
            (
                "t.c0=b.id AND t.c1=b.id AND b.id=t.id",
                Some(vec![(4, 0), (5, 0), (0, 0)]),
                true,
            ),
            ("c0=c1 AND c2=c3 AND id=b.id AND b.id=id", None, false),
            ("c0=c1 AND c2=c3 AND c4=id", None, false),
            (
                "t.c0=b.id AND t.c1=b.id AND t.c2=b.id AND b.val=id",
                None,
                true,
            ),
        ] {
            let on = parse_expr_str(sql).expect("valid ON");
            assert_eq!(
                plan_materialized_equijoin(&wide, &wt, &rb, &rt, &on),
                want_eq,
                "{sql}"
            );
            let lk = plan_join_lookup(JoinKind::Inner, &wide, &wt, &tbl, "b", &[], Some(&on));
            assert_eq!(lk.is_some(), want_lk, "{sql}");
        }
        // Wide equijoin dedup (>= PairSeen::LINEAR_LIMIT): order, reversed dups, shared LHS/RHS, fallbacks.
        let rwide: Vec<_> = (0..12)
            .map(|i| (Some("b".into()), format!("r{i}")))
            .collect();
        let rwt = vec![RdbColumnType::Int4; 12];
        let mut rwt_bad = rwt.clone();
        rwt_bad[11] = RdbColumnType::Float8;
        let base_10: Vec<_> = (0..10).map(|i| (4 + i, i)).collect();
        let pfx = "t.c0=b.r0 AND b.r1=t.c1 AND t.c2=b.r2 AND b.r3=t.c3 AND t.c4=b.r4 AND b.r5=t.c5 AND t.c6=b.r6 AND b.r7=t.c7 AND t.c8=b.r8 AND b.r9=t.c9";
        for (tail, rt, add) in [
            (
                "b.r0=t.c0 AND t.c9=b.r9 AND t.c10=b.r10",
                &rwt,
                Some(&[(14, 10)][..]),
            ),
            (
                "t.c0=b.r11 AND t.c11=b.r0",
                &rwt,
                Some(&[(4, 11), (15, 0)][..]),
            ),
            ("t.c11=b.r11", &rwt_bad, None),
            ("t.c0<>b.r0", &rwt, None),
            ("id=b.r0", &rwt, None),
        ] {
            let on = parse_expr_str(&format!("{pfx} AND {tail}")).expect("valid ON");
            let want = add.map(|x| [&base_10[..], x].concat());
            assert_eq!(
                plan_materialized_equijoin(&wide, &wt, &rwide, rt, &on),
                want,
                "{tail}"
            );
        }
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

        let wtbl = make_tbl(
            (0..32).map(|i| col(&format!("c{i}"), false)).collect(),
            vec![],
        );
        let mut u3 = make_idx(3, "ix3", &["c29", "c28"]);
        u3.unique = true;
        let widx = [
            make_idx(1, "ix1", &["c31", "no_such"]),
            make_idx(2, "ix2", &["c31", "c30"]),
            u3,
        ];
        let session = RdbSessionContext::default();
        for (alias, sql, want) in [
            (
                Some("a"),
                "a.C31 = 1 AND 1 = A.c30 AND a.c29 = 2 AND a.c28 = 3",
                "BTreeIndexPoint(oid=3, unique=true)",
            ),
            (Some("a"), "r.c31 = 1 AND r.c30 = 1", "StreamingSeqScan"),
            (
                None,
                "c31 = 1 AND c30 > 1 AND c29 >= 2 AND c28 BETWEEN 1 AND 5 AND c27 <> 9",
                "BTreeIndexRange(oid=2, unique=false)",
            ),
            (None, "c31 > 1", "BTreeIndexRange(oid=2, unique=false)"),
        ] {
            let sel = parse_expr_str(sql).expect("valid WHERE");
            let req = PlanRequest {
                root_db_id: 1,
                tbl: &wtbl,
                alias,
                indexes: &widx,
                selection: Some(&sel),
                projection: &[],
                order_by: &[],
                limit: None,
                offset: None,
                allow_vector_topk: false,
                session: &session,
                params: &[],
                region: "us-east-1",
            };
            assert_eq!(plan_table_access(&req).expect("plan").describe(), want);
        }

        // Vector top-k: validate OFFSET before filtering out absent/zero LIMIT.
        let vtbl = make_tbl(
            vec![typed_col("emb", RdbColumnType::Vector(Some(3)), false)],
            vec![],
        );
        let mut vidx = make_idx(4, "ix_emb", &["emb"]);
        vidx.method = IndexMethod::Hnsw;
        vidx.vector_op_class = Some(crate::catalog::VectorOpClass::L2);
        let vord = [OrderByItem {
            expr: parse_expr_str("emb <-> '[0.9, 0.1, 0.0]'").expect("valid vec expr"),
            desc: false,
            nulls_first: None,
        }];
        for (lim, off, want) in [
            (None, Some("-1"), Err("2201X")),
            (Some("0"), Some("-1"), Err("2201X")),
            (Some("1"), Some("0"), Ok("VectorTopK(oid=4, top_k=1)")),
        ] {
            let lim = lim.map(|s| parse_expr_str(s).expect("valid limit"));
            let off = off.map(|s| parse_expr_str(s).expect("valid offset"));
            let req = PlanRequest {
                root_db_id: 1,
                tbl: &vtbl,
                alias: None,
                indexes: std::slice::from_ref(&vidx),
                selection: None,
                projection: &[],
                order_by: &vord,
                limit: lim.as_ref(),
                offset: off.as_ref(),
                allow_vector_topk: true,
                session: &session,
                params: &[],
                region: "us-east-1",
            };
            let got = plan_table_access(&req)
                .map(|p| p.describe())
                .map_err(|e| e.sqlstate());
            assert_eq!(got.as_deref(), want.as_deref(), "lim={lim:?} off={off:?}");
        }
    }
}
