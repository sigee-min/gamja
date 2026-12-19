//! Indexed nested-loop `JOIN` execution (via `RdbAccessPlan::PkPoint` / `BTreeIndexPoint`)
//! and bounded materialized equijoin / fallback nested-loop `JOIN` execution.

use super::{MaterializedRelation, SelectExecCtx, resolve_as_of_clause};
use crate::{
    exec::{
        RdbEngine,
        plan::{
            JoinLookupPlan, PlanExecSpec, RdbAccessPlan, estimate_row_bytes, plan_join_lookup,
            plan_materialized_equijoin,
        },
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
use contracts::rdb::{RdbColumnType, RdbError, RdbOutboxMessage, RdbResult, RdbValue};
use std::{
    cmp::Ordering,
    collections::{HashMap, hash_map::Entry},
    iter::repeat_n,
    mem::size_of,
};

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
        let mut out = BoundedRows::new(jctx.max_query_bytes, join.kind, rhs_tbl.columns.len());
        let root_db_id = sctx.db.parent_db_id.unwrap_or(sctx.db.db_id);
        for lrow in &lhs.rows {
            jctx.session.check_timeout()?;
            let mut any_match = false;
            if let Some(plan) = build_join_row_plan(&lookup, lrow) {
                let (matches, _): (Vec<Vec<RdbValue>>, _) = self.execute_access_plan(
                    &plan,
                    &PlanExecSpec {
                        tx_id: jctx.session.tx_id,
                        db: sctx.db,
                        root_db_id,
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
            out.finish_left_row(lrow, any_match)?;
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
                jctx,
            )
        })
        .transpose()?
        .flatten();

    let (lhs_cols_len, rhs_cols_len) = (lhs.columns.len(), rhs.columns.len());
    let (mut columns, mut col_types) = (lhs.columns, lhs.col_types);
    columns.extend(rhs.columns);
    col_types.extend(rhs.col_types);

    let mut out = BoundedRows::new(jctx.max_query_bytes, kind, rhs_cols_len);
    let mut rhs_matched = (kind == JoinKind::Right).then(|| vec![false; rhs.rows.len()]);
    let mut probe_buf = Vec::new();

    for lrow in &lhs.rows {
        jctx.session.check_timeout()?;
        let mut any_match = false;
        let mut emit = |ri: usize| -> RdbResult<()> {
            any_match = true;
            if let Some(rm) = rhs_matched.as_mut() {
                rm[ri] = true;
            }
            out.push(lrow.iter().cloned(), rhs.rows[ri].iter().cloned())
        };
        let used_lookup = if let Some(lookup) = &lookup {
            match extract_row_key(
                lrow,
                &col_types[..lhs_cols_len],
                &lookup.pairs,
                true,
                &mut probe_buf,
            ) {
                Ok(key) => {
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
                    true
                }
                Err(()) => false,
            }
        } else {
            false
        };
        if !used_lookup {
            for (ri, rrow) in rhs.rows.iter().enumerate() {
                jctx.session.check_timeout()?;
                if eval_join_on(on, &columns, lrow, rrow, jctx)? {
                    emit(ri)?;
                }
            }
        }
        out.finish_left_row(lrow, any_match)?;
    }

    drop(lookup);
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

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum JoinKey<'a> {
    Bool(bool),
    Int(i64),
    Text(&'a str),
    Bytea(&'a [u8]),
    Uuid(&'a [u8; 16]),
    Timestamp(i64),
}

enum RhsKeyMap<'a> {
    Single(HashMap<JoinKey<'a>, (u32, u32)>),
    Multi(HashMap<Box<[JoinKey<'a>]>, (u32, u32)>),
}

struct RhsLookup<'a> {
    pairs: Vec<(usize, usize)>,
    map: RhsKeyMap<'a>,
    next: Vec<u32>,
}

impl RhsLookup<'_> {
    fn head(&self, key: &[JoinKey<'_>]) -> Option<u32> {
        match &self.map {
            RhsKeyMap::Single(m) => m.get(key.first()?).map(|&(h, _)| h),
            RhsKeyMap::Multi(m) => m.get(key).map(|&(h, _)| h),
        }
    }
}

fn extract_row_key<'a, 'b>(
    row: &'a [RdbValue],
    col_types: &[RdbColumnType],
    pairs: &[(usize, usize)],
    use_lhs: bool,
    buf: &'b mut Vec<JoinKey<'a>>,
) -> Result<Option<&'b [JoinKey<'a>]>, ()> {
    use RdbColumnType as T;
    use RdbValue as V;
    buf.clear();
    for &(l, r) in pairs {
        let idx = if use_lhs { l } else { r };
        let key = match (row.get(idx).ok_or(())?, col_types.get(idx).ok_or(())?) {
            (V::Null, _) => return Ok(None),
            (V::Bool(b), T::Bool) => JoinKey::Bool(*b),
            (V::Int2(n), T::Int2 | T::Int4 | T::Int8) => JoinKey::Int(i64::from(*n)),
            (V::Int4(n), T::Int2 | T::Int4 | T::Int8) => JoinKey::Int(i64::from(*n)),
            (V::Int8(n), T::Int2 | T::Int4 | T::Int8) => JoinKey::Int(*n),
            (V::Text(s), T::Text) => JoinKey::Text(s),
            (V::Bytea(b), T::Bytea) => JoinKey::Bytea(b),
            (V::Uuid(u), T::Uuid) => JoinKey::Uuid(u),
            (V::Timestamp(u) | V::Timestamptz(u), T::Timestamp | T::Timestamptz) => {
                JoinKey::Timestamp(*u)
            }
            _ => return Err(()),
        };
        buf.push(key);
    }
    Ok(Some(buf.as_slice()))
}

fn build_rhs_lookup<'a>(
    rhs_rows: &'a [Vec<RdbValue>],
    rhs_col_types: &[RdbColumnType],
    pairs: Vec<(usize, usize)>,
    has_right_flags: bool,
    jctx: &JoinEvalCtx<'_>,
) -> RdbResult<Option<RhsLookup<'a>>> {
    if rhs_rows.len() >= u32::MAX as usize {
        return Ok(None);
    }
    let mut used = rhs_rows
        .len()
        .saturating_mul(size_of::<u32>() + usize::from(has_right_flags));
    if used > jctx.max_query_bytes {
        return Ok(None);
    }
    let single = pairs.len() == 1;
    let entry_bytes = if single {
        size_of::<(JoinKey<'a>, (u32, u32))>().saturating_mul(2)
    } else {
        size_of::<(Box<[JoinKey<'a>]>, (u32, u32))>()
            .saturating_mul(2)
            .saturating_add(pairs.len().saturating_mul(size_of::<JoinKey<'a>>()))
    };
    let mut next = vec![u32::MAX; rhs_rows.len()];
    let mut map = if single {
        RhsKeyMap::Single(HashMap::new())
    } else {
        RhsKeyMap::Multi(HashMap::new())
    };
    let mut key_buf = Vec::with_capacity(pairs.len());

    for (ri, rrow) in rhs_rows.iter().enumerate() {
        jctx.session.check_timeout()?;
        let Ok(key_opt) = extract_row_key(rrow, rhs_col_types, &pairs, false, &mut key_buf) else {
            return Ok(None);
        };
        let Some(key_slice) = key_opt else {
            continue;
        };
        let ri = ri as u32;
        match &mut map {
            RhsKeyMap::Single(m) => match m.entry(key_slice[0]) {
                Entry::Occupied(mut e) => {
                    let (_, tail) = e.get_mut();
                    next[*tail as usize] = ri;
                    *tail = ri;
                }
                Entry::Vacant(e) => {
                    used = used.saturating_add(entry_bytes);
                    if used > jctx.max_query_bytes {
                        return Ok(None);
                    }
                    e.insert((ri, ri));
                }
            },
            RhsKeyMap::Multi(m) => {
                if let Some((_, tail)) = m.get_mut(key_slice) {
                    next[*tail as usize] = ri;
                    *tail = ri;
                } else {
                    used = used.saturating_add(entry_bytes);
                    if used > jctx.max_query_bytes {
                        return Ok(None);
                    }
                    m.insert(key_slice.into(), (ri, ri));
                }
            }
        }
    }
    Ok(Some(RhsLookup { pairs, map, next }))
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
    let encoded = lookup
        .lhs_col_indices
        .iter()
        .zip(&lookup.rhs_col_types)
        .map(|(&li, rty)| {
            let raw = lrow.get(li).filter(|v| !v.is_null())?;
            let casted = cast_value(raw, rty).ok()?;
            (compare_values(raw, &casted) == Ordering::Equal).then_some(casted)
        })
        .collect::<Option<Vec<_>>>()
        .map(|vals| encode_order_key(&vals))?;
    Some(match lookup.index {
        None => RdbAccessPlan::PkPoint {
            encoded_pk: encoded,
        },
        Some((index_oid, unique)) => RdbAccessPlan::BTreeIndexPoint {
            index_oid,
            unique,
            encoded_prefix: encoded,
        },
    })
}

struct BoundedRows {
    rows: Vec<Vec<RdbValue>>,
    used: usize,
    max: usize,
    pad_left: bool,
    rhs_cols_len: usize,
}

impl BoundedRows {
    fn new(max: usize, kind: JoinKind, rhs_cols_len: usize) -> Self {
        Self {
            rows: Vec::new(),
            used: 0,
            max,
            pad_left: kind == JoinKind::Left,
            rhs_cols_len,
        }
    }

    fn finish_left_row(&mut self, lrow: &[RdbValue], any_match: bool) -> RdbResult<()> {
        if !any_match && self.pad_left {
            self.push(
                lrow.iter().cloned(),
                repeat_n(RdbValue::Null, self.rhs_cols_len),
            )?;
        }
        Ok(())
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
        col_types: Vec<RdbColumnType>,
    ) -> MaterializedRelation {
        MaterializedRelation {
            columns,
            col_types,
            row_keys: vec![None; self.rows.len()],
            rows: self.rows,
        }
    }
}
