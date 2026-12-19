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
        EvalContext, EvalRow,
        cast::{cast_value, compare_values},
        eval_expr, is_truthy,
    },
    sql::ast::{Expr, JoinClause, JoinKind},
    storage::keys::encode_order_key,
};
use contracts::rdb::{RdbColumnType, RdbError, RdbOutboxMessage, RdbResult, RdbValue};
use std::cmp::Ordering;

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

        let root_db_id = sctx.db.parent_db_id.unwrap_or(sctx.db.db_id);
        let as_of = resolve_as_of_clause(
            tref.as_of_system_time.as_ref(),
            sctx.session,
            sctx.params,
            &self.config.region,
        )?;
        let rhs_cols = table_eval_columns(&rhs_tbl, Some(rhs_alias));
        let rhs_types: Vec<RdbColumnType> =
            rhs_tbl.columns.iter().map(|c| c.col_type.clone()).collect();
        let mut columns = lhs.columns.clone();
        columns.extend(rhs_cols);
        let mut col_types = lhs.col_types.clone();
        col_types.extend(rhs_types);

        let mut out_rows = Vec::new();
        let mut used_bytes = 0usize;
        for lrow in &lhs.rows {
            sctx.session.check_timeout()?;
            let mut any_match = false;
            if let Some(plan) = build_join_row_plan(&lookup, lrow) {
                let (matches, _) = self.execute_access_plan(
                    &plan,
                    &PlanExecSpec {
                        tx_id: sctx.session.tx_id,
                        db: sctx.db,
                        root_db_id,
                        tbl: &rhs_tbl,
                        alias: Some(rhs_alias),
                        as_of,
                        filter: None,
                        skip_offset: 0,
                        take_limit: None,
                        stream_cap: None,
                        session: sctx.session,
                        params: sctx.params,
                    },
                    outbox,
                )?;
                for (_, _, rrow) in matches {
                    sctx.session.check_timeout()?;
                    let mut combined = lrow.clone();
                    combined.extend(rrow);
                    let matched = match join.on.as_ref() {
                        Some(pred) => {
                            let erow = EvalRow {
                                columns: &columns,
                                values: &combined,
                            };
                            let mut ctx = EvalContext {
                                session: sctx.session,
                                params: sctx.params,
                                region: &self.config.region,
                                outbox,
                            };
                            is_truthy(&eval_expr(pred, &erow, &mut ctx)?)
                        }
                        None => true,
                    };
                    if matched {
                        any_match = true;
                        push_bounded_row(
                            &mut out_rows,
                            &mut used_bytes,
                            self.config.max_query_bytes,
                            combined,
                        )?;
                    }
                }
            }
            if !any_match && join.kind == JoinKind::Left {
                let mut combined = lrow.clone();
                combined.extend(vec![RdbValue::Null; rhs_tbl.columns.len()]);
                push_bounded_row(
                    &mut out_rows,
                    &mut used_bytes,
                    self.config.max_query_bytes,
                    combined,
                )?;
            }
        }
        let row_keys = vec![None; out_rows.len()];
        Ok(Some(MaterializedRelation {
            columns,
            col_types,
            row_keys,
            rows: out_rows,
        }))
    }
}

pub(super) fn apply_join(
    lhs: MaterializedRelation,
    rhs: MaterializedRelation,
    kind: JoinKind,
    on: Option<&Expr>,
    jctx: &mut JoinEvalCtx<'_>,
) -> RdbResult<MaterializedRelation> {
    let mut columns = lhs.columns.clone();
    columns.extend(rhs.columns.iter().cloned());
    let mut col_types = lhs.col_types.clone();
    col_types.extend(rhs.col_types.iter().cloned());

    let mut out_rows = Vec::new();
    let mut used_bytes = 0usize;
    let mut rhs_matched = vec![false; rhs.rows.len()];

    for lrow in &lhs.rows {
        jctx.session.check_timeout()?;
        let mut any_match = false;
        for (ri, rrow) in rhs.rows.iter().enumerate() {
            jctx.session.check_timeout()?;
            let mut combined = lrow.clone();
            combined.extend(rrow.iter().cloned());
            let matched = match on {
                Some(pred) => {
                    let erow = EvalRow {
                        columns: &columns,
                        values: &combined,
                    };
                    let mut ctx = EvalContext {
                        session: jctx.session,
                        params: jctx.params,
                        region: jctx.region,
                        outbox: jctx.outbox,
                    };
                    is_truthy(&eval_expr(pred, &erow, &mut ctx)?)
                }
                None => true,
            };
            if matched {
                any_match = true;
                rhs_matched[ri] = true;
                push_bounded_row(
                    &mut out_rows,
                    &mut used_bytes,
                    jctx.max_query_bytes,
                    combined,
                )?;
            }
        }
        if !any_match && kind == JoinKind::Left {
            let mut combined = lrow.clone();
            combined.extend(vec![RdbValue::Null; rhs.columns.len()]);
            push_bounded_row(
                &mut out_rows,
                &mut used_bytes,
                jctx.max_query_bytes,
                combined,
            )?;
        }
    }

    if kind == JoinKind::Right {
        for (ri, rrow) in rhs.rows.iter().enumerate() {
            jctx.session.check_timeout()?;
            if !rhs_matched[ri] {
                let mut combined = vec![RdbValue::Null; lhs.columns.len()];
                combined.extend(rrow.iter().cloned());
                push_bounded_row(
                    &mut out_rows,
                    &mut used_bytes,
                    jctx.max_query_bytes,
                    combined,
                )?;
            }
        }
    }

    let row_keys = vec![None; out_rows.len()];
    Ok(MaterializedRelation {
        columns,
        col_types,
        row_keys,
        rows: out_rows,
    })
}

fn build_join_row_plan(lookup: &JoinLookupPlan, lrow: &[RdbValue]) -> Option<RdbAccessPlan> {
    let (lhs_cols, rhs_types) = match lookup {
        JoinLookupPlan::Pk {
            lhs_col_indices,
            rhs_col_types,
        }
        | JoinLookupPlan::BTreeIndex {
            lhs_col_indices,
            rhs_col_types,
            ..
        } => (lhs_col_indices, rhs_col_types),
    };
    let mut key_vals = Vec::with_capacity(lhs_cols.len());
    for (&li, rty) in lhs_cols.iter().zip(rhs_types.iter()) {
        let raw = lrow.get(li)?;
        if raw.is_null() {
            return None;
        }
        let casted = cast_value(raw, rty).ok()?;
        if compare_values(raw, &casted) != Ordering::Equal {
            return None;
        }
        key_vals.push(casted);
    }
    let encoded = encode_order_key(&key_vals);
    match lookup {
        JoinLookupPlan::Pk { .. } => Some(RdbAccessPlan::PkPoint {
            encoded_pk: encoded,
        }),
        JoinLookupPlan::BTreeIndex {
            index_oid, unique, ..
        } => Some(RdbAccessPlan::BTreeIndexPoint {
            index_oid: *index_oid,
            unique: *unique,
            encoded_prefix: encoded,
        }),
    }
}

fn push_bounded_row(
    out_rows: &mut Vec<Vec<RdbValue>>,
    used_bytes: &mut usize,
    max_bytes: usize,
    row: Vec<RdbValue>,
) -> RdbResult<()> {
    *used_bytes = used_bytes.saturating_add(estimate_row_bytes(None, &row));
    if *used_bytes > max_bytes {
        return Err(RdbError::out_of_memory(format!(
            "query working memory exceeded {max_bytes} byte ceiling"
        )));
    }
    out_rows.push(row);
    Ok(())
}
