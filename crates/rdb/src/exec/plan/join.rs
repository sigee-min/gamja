//! Indexed equijoin lookup and materialized equijoin pair planning.

use super::analyze::{flatten_and, is_order_pushdown_pair, resolve_col};
use crate::catalog::{IndexMeta, IndexMethod, TableMeta};
use crate::expr::{ColumnIndex, probe_slots};
use crate::sql::ast::{BinaryOp, Expr, JoinKind};
use contracts::rdb::RdbColumnType;
use std::collections::{BTreeMap, hash_map::RandomState};
use std::hash::BuildHasher;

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
    let (l, (r, rty)) = match (
        lhs_col_idx.resolve_unique(lt, ln).ok()?,
        lhs_col_idx.resolve_unique(rt, rn).ok()?,
    ) {
        (Some(l), None) => (l, resolve_rhs(rt, rn)?),
        (None, Some(l)) => (l, resolve_rhs(lt, ln)?),
        _ => return None,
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
        let h = ((self.seed ^ l as u64).wrapping_mul(PRIME) ^ r as u64).wrapping_mul(PRIME);
        h ^ (h >> 32)
    }

    fn probe(&self, pairs: &[(usize, usize)], pair: (usize, usize)) -> (usize, bool) {
        probe_slots(&self.slots, self.hash(pair), |&e| {
            (e == 0)
                .then_some(false)
                .or_else(|| (pairs[e - 1] == pair).then_some(true))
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
    let mut rhs_col_idx = ColumnIndex::for_table_exact(&rhs_tbl.columns);
    let mut eq_map: BTreeMap<usize, usize> = BTreeMap::new();
    for expr in conjuncts {
        if let Some((l, r)) = resolve_join_eq_pair(&mut lhs_col_idx, lhs_col_types, expr, |q, n| {
            let r = resolve_col(rhs_tbl, Some(rhs_alias), &mut rhs_col_idx, q, n)?;
            Some((r, &rhs_tbl.columns[r].col_type))
        }) {
            eq_map.entry(r).or_insert(l);
        }
    }
    let build_plan = |index: Option<(u32, bool)>, rcols: &[usize]| {
        (!rcols.is_empty()).then_some(())?;
        Some(JoinLookupPlan {
            index,
            lhs_col_indices: rcols
                .iter()
                .map(|rc| eq_map.get(rc).copied())
                .collect::<Option<_>>()?,
            rhs_col_types: rcols
                .iter()
                .map(|&rc| rhs_tbl.columns[rc].col_type.clone())
                .collect(),
        })
    };

    build_plan(None, &rhs_tbl.primary_key_cols).or_else(|| {
        let mut rhs_ix_col_idx = ColumnIndex::for_table(&rhs_tbl.columns);
        [true, false].into_iter().find_map(|unique| {
            rhs_indexes.iter().find_map(|ix| {
                if ix.method != IndexMethod::BTree || ix.unique != unique {
                    return None;
                }
                let rcols: Vec<_> = ix
                    .columns
                    .iter()
                    .map(|c| rhs_ix_col_idx.resolve(None, c))
                    .collect::<Option<_>>()?;
                build_plan(Some((ix.index_oid, ix.unique)), &rcols)
            })
        })
    })
}

#[cfg(test)]
mod tests;
