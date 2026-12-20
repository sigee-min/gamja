//! Indexed nested-loop `JOIN` execution (via `RdbAccessPlan::PkPoint` / `BTreeIndexPoint`)
//! and bounded materialized equijoin / fallback nested-loop `JOIN` execution.

mod lookup;
mod rows;

use super::{
    KeyedScanRows, MaterializedRelation, NO_LOCK_KEY, ResolvedRelation, SelectExecCtx,
    resolve_as_of_clause,
};
use crate::{
    exec::{
        RdbEngine,
        plan::{
            JoinLookupPlan, PlanExecSpec, RdbAccessPlan, plan_join_lookup,
            plan_materialized_equijoin,
        },
        table_eval_columns,
    },
    expr::{
        EvalContext, as_bool,
        cast::{cast_value, compare_values},
        eval_expr_joined,
    },
    sql::ast::{Expr, JoinClause, JoinKind},
    storage::keys::encode_order_key_into,
};
use contracts::rdb::{RdbColumnType, RdbOutboxMessage, RdbResult, RdbValue};
use lookup::{build_rhs_lookup, extract_row_key};
use rows::{BoundedRows, LockSide};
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
        resolved: &ResolvedRelation,
        sctx: &SelectExecCtx<'_>,
        outbox: &mut Vec<RdbOutboxMessage>,
    ) -> RdbResult<Option<MaterializedRelation>> {
        let ResolvedRelation::Table {
            tbl: rhs_tbl,
            indexes: rhs_indexes,
        } = resolved
        else {
            return Ok(None);
        };
        let tref = &join.table;
        let rhs_alias = tref.alias.as_deref().unwrap_or(&tref.name);
        let Some(lookup) = plan_join_lookup(
            join.kind,
            &lhs.columns,
            &lhs.col_types,
            rhs_tbl,
            rhs_alias,
            rhs_indexes,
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
        columns.extend(table_eval_columns(rhs_tbl, Some(rhs_alias)));
        let mut col_types = lhs.col_types.clone();
        col_types.extend(rhs_tbl.columns.iter().map(|c| c.col_type.clone()));

        let mut jctx = JoinEvalCtx {
            session: sctx.session,
            params: sctx.params,
            region: &self.config.region,
            max_query_bytes: self.config.max_query_bytes,
            outbox,
        };
        let mut lhs_lock = lhs
            .row_locks
            .as_ref()
            .map(|l| (l, vec![NO_LOCK_KEY; l.keys.len()]));
        let mut out = BoundedRows::new(
            jctx.max_query_bytes,
            join.kind,
            rhs_tbl.columns.len(),
            lhs.row_locks.as_ref().map(|l| l.width + 1),
        );
        let mut plan = match lookup.index {
            None => RdbAccessPlan::PkPoint {
                encoded_pk: Vec::new(),
            },
            Some((index_oid, unique)) => RdbAccessPlan::BTreeIndexPoint {
                index_oid,
                unique,
                encoded_prefix: Vec::new(),
            },
        };
        let root_db_id = sctx.db.parent_db_id.unwrap_or(sctx.db.db_id);
        for (li, lrow) in lhs.rows.iter().enumerate() {
            jctx.session.check_timeout()?;
            let mut any_match = false;
            let encoded = match &mut plan {
                RdbAccessPlan::PkPoint { encoded_pk } => encoded_pk,
                RdbAccessPlan::BTreeIndexPoint { encoded_prefix, .. } => encoded_prefix,
                _ => unreachable!(),
            };
            if encode_join_row_key(&lookup, lrow, encoded) {
                let spec = PlanExecSpec {
                    tx_id: jctx.session.tx_id,
                    db: sctx.db,
                    root_db_id,
                    tbl: rhs_tbl,
                    alias: Some(rhs_alias),
                    as_of,
                    filter: None,
                    skip_offset: 0,
                    take_limit: None,
                    stream_cap: None,
                    session: jctx.session,
                    params: jctx.params,
                };
                let (rrows, rkeys): (Vec<Vec<RdbValue>>, Vec<Option<Vec<u8>>>) =
                    if out.locks.is_some() {
                        let ((k, r), _): (KeyedScanRows, _) =
                            self.execute_access_plan(&plan, &spec, jctx.outbox)?;
                        (r, k)
                    } else {
                        (
                            self.execute_access_plan(&plan, &spec, jctx.outbox)?.0,
                            Vec::new(),
                        )
                    };
                let mut rkeys = rkeys.into_iter();
                for rrow in rrows {
                    let rk = rkeys.next().flatten();
                    jctx.session.check_timeout()?;
                    if eval_join_on(join.on.as_ref(), &columns, lrow, &rrow, &mut jctx)? {
                        any_match = true;
                        out.push(
                            lrow.iter().cloned(),
                            rrow,
                            lhs_lock.as_mut().map(|(l, r)| LockSide::borrowed(l, r, li)),
                            out.locks.is_some().then_some(LockSide::Direct(rk)),
                        )?;
                    }
                }
            }
            if !any_match && out.pad_left {
                out.push(
                    lrow.iter().cloned(),
                    repeat_n(RdbValue::Null, out.rhs_cols_len),
                    lhs_lock.as_mut().map(|(l, r)| LockSide::borrowed(l, r, li)),
                    out.locks.is_some().then_some(LockSide::Direct(None)),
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
    let lookup = (!lhs.rows.is_empty() && !rhs.rows.is_empty() && kind != JoinKind::Cross)
        .then_some(on)
        .flatten()
        .and_then(|pred| {
            plan_materialized_equijoin(
                &lhs.columns,
                &lhs.col_types,
                &rhs.columns,
                &rhs.col_types,
                pred,
            )
        })
        .map(|pairs| {
            build_rhs_lookup(
                &rhs.rows,
                &rhs.col_types,
                pairs,
                kind == JoinKind::Right,
                jctx.max_query_bytes,
                jctx.session,
            )
        })
        .transpose()?
        .flatten();

    let (lhs_cols_len, rhs_cols_len) = (lhs.columns.len(), rhs.columns.len());
    let (mut columns, mut col_types) = (lhs.columns, lhs.col_types);
    columns.extend(rhs.columns);
    col_types.extend(rhs.col_types);

    let mut lhs_lock = lhs.row_locks.map(|l| (vec![NO_LOCK_KEY; l.keys.len()], l));
    let mut rhs_lock = rhs.row_locks.map(|r| (vec![NO_LOCK_KEY; r.keys.len()], r));
    let lock_width = (lhs_lock.is_some() || rhs_lock.is_some()).then(|| {
        lhs_lock.as_ref().map_or(0, |(_, l)| l.width)
            + rhs_lock.as_ref().map_or(0, |(_, r)| r.width)
    });

    let mut out = BoundedRows::new(jctx.max_query_bytes, kind, rhs_cols_len, lock_width);
    let mut rhs_matched = (kind == JoinKind::Right).then(|| vec![false; rhs.rows.len()]);
    let mut probe_buf = Vec::new();

    for (li, lrow) in lhs.rows.iter().enumerate() {
        jctx.session.check_timeout()?;
        let mut any_match = false;
        let mut emit = |ri: usize| -> RdbResult<()> {
            any_match = true;
            if let Some(rm) = rhs_matched.as_mut() {
                rm[ri] = true;
            }
            out.push(
                lrow.iter().cloned(),
                rhs.rows[ri].iter().cloned(),
                lhs_lock.as_mut().map(|l| LockSide::owned(l, Some(li))),
                rhs_lock.as_mut().map(|r| LockSide::owned(r, Some(ri))),
            )
        };
        let mut used_lookup = false;
        if let Some(lookup) = &lookup
            && let Ok(key) = extract_row_key(
                lrow,
                &col_types[..lhs_cols_len],
                &lookup.pairs,
                true,
                &mut probe_buf,
            )
        {
            if let Some(key) = key
                && let Some(mut cur) = lookup.head(key)
            {
                while cur != u32::MAX {
                    jctx.session.check_timeout()?;
                    let ri = cur as usize;
                    cur = lookup.next[ri];
                    emit(ri)?;
                }
            }
            used_lookup = true;
        }
        if !used_lookup {
            for (ri, rrow) in rhs.rows.iter().enumerate() {
                jctx.session.check_timeout()?;
                if eval_join_on(on, &columns, lrow, rrow, jctx)? {
                    emit(ri)?;
                }
            }
        }
        if !any_match && out.pad_left {
            out.push(
                lrow.iter().cloned(),
                repeat_n(RdbValue::Null, out.rhs_cols_len),
                lhs_lock.as_mut().map(|l| LockSide::owned(l, Some(li))),
                rhs_lock.as_mut().map(|r| LockSide::owned(r, None)),
            )?;
        }
    }

    drop(lookup);
    if let Some(rhs_matched) = rhs_matched {
        for (ri, rrow) in rhs.rows.into_iter().enumerate() {
            jctx.session.check_timeout()?;
            if !rhs_matched[ri] {
                out.push(
                    repeat_n(RdbValue::Null, lhs_cols_len),
                    rrow,
                    lhs_lock.as_mut().map(|l| LockSide::owned(l, None)),
                    rhs_lock.as_mut().map(|r| LockSide::owned(r, Some(ri))),
                )?;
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
        Ok(as_bool(&eval_expr_joined(pred, columns, lrow, rrow, &mut ctx)?)? == Some(true))
    })
}

fn encode_join_row_key(lookup: &JoinLookupPlan, lrow: &[RdbValue], out: &mut Vec<u8>) -> bool {
    use {RdbColumnType as T, RdbValue as V};
    out.clear();
    for (&li, rty) in lookup.lhs_col_indices.iter().zip(&lookup.rhs_col_types) {
        let Some(raw) = lrow.get(li).filter(|v| !v.is_null()) else {
            return false;
        };
        let casted = match (raw, rty) {
            (V::Bool(_), T::Bool)
            | (V::Int2(_), T::Int2)
            | (V::Int4(_), T::Int4)
            | (V::Int8(_), T::Int8)
            | (V::Text(_), T::Text)
            | (V::Bytea(_), T::Bytea)
            | (V::Uuid(_), T::Uuid)
            | (V::Timestamp(_), T::Timestamp)
            | (V::Timestamptz(_), T::Timestamptz) => None,
            _ => {
                let Ok(val) = cast_value(raw, rty) else {
                    return false;
                };
                if compare_values(raw, &val) != Ordering::Equal {
                    return false;
                }
                Some(val)
            }
        };
        encode_order_key_into(out, std::iter::once(casted.as_ref().unwrap_or(raw)));
    }
    true
}
