//! Indexed nested-loop `JOIN` execution (via `RdbAccessPlan::PkPoint` / `BTreeIndexPoint`)
//! and bounded fallback nested-loop `JOIN` execution with `OutOfMemory` caps.

use super::{MaterializedRelation, SelectExecCtx, resolve_as_of_clause};
use crate::{
    exec::{
        RdbEngine,
        plan::{JoinLookupPlan, PlanExecSpec, RdbAccessPlan, estimate_row_bytes, plan_join_lookup},
        table_eval_columns,
    },
    expr::{
        EvalContext,
        cast::{cast_value, compare_values},
        eval_expr_joined, is_truthy,
    },
    sql::ast::{Expr, JoinClause, JoinKind},
    storage::keys::encode_order_key,
};
use contracts::rdb::{RdbError, RdbOutboxMessage, RdbResult, RdbValue};
use std::{cmp::Ordering, iter::repeat_n};

pub(super) struct JoinEvalCtx<'a> {
    pub(super) session: &'a crate::exec::transaction::StatementSession<'a>,
    pub(super) params: &'a [RdbValue],
    pub(super) region: &'a str,
    pub(super) max_query_bytes: usize,
    pub(super) outbox: &'a mut Vec<RdbOutboxMessage>,
}

impl RdbEngine {
    pub(super) fn try_indexed_join(
        &self,
        lhs: &MaterializedRelation,
        join: &JoinClause,
        sctx: &SelectExecCtx<'_>,
        outbox: &mut Vec<RdbOutboxMessage>,
    ) -> RdbResult<Option<MaterializedRelation>> {
        if !matches!(join.kind, JoinKind::Inner | JoinKind::Left) {
            return Ok(None);
        }
        let tref = &join.table;
        if tref.schema.is_none() && sctx.ctes.contains_key(&tref.name.to_ascii_lowercase()) {
            return Ok(None);
        }
        let s = tref.schema.as_deref().unwrap_or(&sctx.session.schema);
        let Some(rhs_tbl) = self.catalog.get_table(sctx.db.db_id, s, &tref.name)? else {
            return Ok(None);
        };
        let rhs_alias = tref.alias.as_deref().unwrap_or(&tref.name);
        let rhs_indexes = self
            .catalog
            .list_indexes_for_table(sctx.db.db_id, rhs_tbl.table_oid)?;
        let Some(lookup) = plan_join_lookup(
            &lhs.columns,
            &lhs.col_types,
            &rhs_tbl,
            rhs_alias,
            &rhs_indexes,
            join.on.as_ref(),
        ) else {
            return Ok(None);
        };

        let as_of = resolve_as_of_clause(
            tref.as_of_system_time.as_ref(),
            sctx.session,
            sctx.params,
            &self.config.region,
        )?;
        let mut columns = lhs.columns.clone();
        columns.extend(table_eval_columns(&rhs_tbl, Some(rhs_alias)));
        let mut col_types = lhs.col_types.clone();
        col_types.extend(rhs_tbl.columns.iter().map(|c| c.col_type.clone()));

        let mut jctx = JoinEvalCtx {
            session: sctx.session,
            params: sctx.params,
            region: &self.config.region,
            max_query_bytes: self.config.max_query_bytes,
            outbox,
        };
        let mut out = BoundedRows::new(jctx.max_query_bytes);
        for lrow in &lhs.rows {
            jctx.session.check_timeout()?;
            let mut any_match = false;
            if let Some(plan) = build_join_row_plan(&lookup, lrow) {
                let (matches, _): (Vec<Vec<RdbValue>>, _) = self.execute_access_plan(
                    &plan,
                    &PlanExecSpec {
                        tx_id: jctx.session.tx_id,
                        db: sctx.db,
                        root_db_id: sctx.db.parent_db_id.unwrap_or(sctx.db.db_id),
                        tbl: &rhs_tbl,
                        alias: Some(rhs_alias),
                        as_of,
                        filter: None,
                        skip_offset: 0,
                        take_limit: None,
                        stream_cap: None,
                        session: jctx.session,
                        params: jctx.params,
                    },
                    jctx.outbox,
                )?;
                for rrow in matches {
                    jctx.session.check_timeout()?;
                    if eval_join_on(join.on.as_ref(), &columns, lrow, &rrow, &mut jctx)? {
                        any_match = true;
                        out.push(lrow.iter().cloned(), rrow)?;
                    }
                }
            }
            if !any_match && join.kind == JoinKind::Left {
                out.push(
                    lrow.iter().cloned(),
                    repeat_n(RdbValue::Null, rhs_tbl.columns.len()),
                )?;
            }
        }
        Ok(Some(out.finish(columns, col_types)))
    }
}

pub(super) fn apply_join(
    lhs: MaterializedRelation,
    rhs: MaterializedRelation,
    kind: JoinKind,
    on: Option<&Expr>,
    jctx: &mut JoinEvalCtx<'_>,
) -> RdbResult<MaterializedRelation> {
    let (lhs_cols_len, rhs_cols_len) = (lhs.columns.len(), rhs.columns.len());
    let (mut columns, mut col_types) = (lhs.columns, lhs.col_types);
    columns.extend(rhs.columns);
    col_types.extend(rhs.col_types);

    let mut out = BoundedRows::new(jctx.max_query_bytes);
    let mut rhs_matched = (kind == JoinKind::Right).then(|| vec![false; rhs.rows.len()]);

    for lrow in &lhs.rows {
        jctx.session.check_timeout()?;
        let mut any_match = false;
        for (ri, rrow) in rhs.rows.iter().enumerate() {
            jctx.session.check_timeout()?;
            if eval_join_on(on, &columns, lrow, rrow, jctx)? {
                any_match = true;
                if let Some(rm) = rhs_matched.as_mut() {
                    rm[ri] = true;
                }
                out.push(lrow.iter().cloned(), rrow.iter().cloned())?;
            }
        }
        if !any_match && kind == JoinKind::Left {
            out.push(lrow.iter().cloned(), repeat_n(RdbValue::Null, rhs_cols_len))?;
        }
    }

    if let Some(rhs_matched) = rhs_matched {
        for (ri, rrow) in rhs.rows.into_iter().enumerate() {
            jctx.session.check_timeout()?;
            if !rhs_matched[ri] {
                out.push(repeat_n(RdbValue::Null, lhs_cols_len), rrow)?;
            }
        }
    }

    Ok(out.finish(columns, col_types))
}

fn eval_join_on(
    on: Option<&Expr>,
    columns: &[(Option<String>, String)],
    lrow: &[RdbValue],
    rrow: &[RdbValue],
    jctx: &mut JoinEvalCtx<'_>,
) -> RdbResult<bool> {
    on.map_or(Ok(true), |pred| {
        let mut ctx = EvalContext {
            session: jctx.session,
            params: jctx.params,
            region: jctx.region,
            outbox: jctx.outbox,
        };
        Ok(is_truthy(&eval_expr_joined(
            pred, columns, lrow, rrow, &mut ctx,
        )?))
    })
}

fn build_join_row_plan(lookup: &JoinLookupPlan, lrow: &[RdbValue]) -> Option<RdbAccessPlan> {
    let encode = |cols: &[usize], types: &[contracts::rdb::RdbColumnType]| {
        cols.iter()
            .zip(types)
            .map(|(&li, rty)| {
                let raw = lrow.get(li).filter(|v| !v.is_null())?;
                let casted = cast_value(raw, rty).ok()?;
                (compare_values(raw, &casted) == Ordering::Equal).then_some(casted)
            })
            .collect::<Option<Vec<_>>>()
            .map(|vals| encode_order_key(&vals))
    };
    match lookup {
        JoinLookupPlan::Pk {
            lhs_col_indices,
            rhs_col_types,
        } => Some(RdbAccessPlan::PkPoint {
            encoded_pk: encode(lhs_col_indices, rhs_col_types)?,
        }),
        JoinLookupPlan::BTreeIndex {
            index_oid,
            unique,
            lhs_col_indices,
            rhs_col_types,
        } => Some(RdbAccessPlan::BTreeIndexPoint {
            index_oid: *index_oid,
            unique: *unique,
            encoded_prefix: encode(lhs_col_indices, rhs_col_types)?,
        }),
    }
}

struct BoundedRows {
    rows: Vec<Vec<RdbValue>>,
    used: usize,
    max: usize,
}

impl BoundedRows {
    fn new(max: usize) -> Self {
        Self {
            rows: Vec::new(),
            used: 0,
            max,
        }
    }

    fn push(
        &mut self,
        left: impl IntoIterator<Item = RdbValue, IntoIter: ExactSizeIterator>,
        right: impl IntoIterator<Item = RdbValue, IntoIter: ExactSizeIterator>,
    ) -> RdbResult<()> {
        let (left, right) = (left.into_iter(), right.into_iter());
        let mut row = Vec::with_capacity(left.len() + right.len());
        row.extend(left);
        row.extend(right);
        self.used = self.used.saturating_add(estimate_row_bytes(None, &row));
        if self.used > self.max {
            return Err(RdbError::out_of_memory(format!(
                "query working memory exceeded {} byte ceiling",
                self.max
            )));
        }
        self.rows.push(row);
        Ok(())
    }

    fn finish(
        self,
        columns: Vec<(Option<String>, String)>,
        col_types: Vec<contracts::rdb::RdbColumnType>,
    ) -> MaterializedRelation {
        MaterializedRelation {
            columns,
            col_types,
            row_keys: vec![None; self.rows.len()],
            rows: self.rows,
        }
    }
}
