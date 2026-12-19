//! Indexed nested-loop `JOIN` execution (via `RdbAccessPlan::PkPoint` / `BTreeIndexPoint`)
//! and bounded materialized equijoin / fallback nested-loop `JOIN` execution.

use super::{
    KeyedScanRows, MaterializedRelation, NO_LOCK_KEY, RelationRowLocks, SelectExecCtx,
    resolve_as_of_clause,
};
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
        let lock_width = lhs.row_locks.as_ref().map(|l| l.width + 1);
        let mut lhs_remap = lhs
            .row_locks
            .as_ref()
            .map(|l| vec![NO_LOCK_KEY; l.keys.len()]);
        let mut out = BoundedRows::new(
            jctx.max_query_bytes,
            join.kind,
            rhs_tbl.columns.len(),
            lock_width,
        );
        let root_db_id = sctx.db.parent_db_id.unwrap_or(sctx.db.db_id);
        for (li, lrow) in lhs.rows.iter().enumerate() {
            jctx.session.check_timeout()?;
            let mut any_match = false;
            if let Some(plan) = build_join_row_plan(&lookup, lrow) {
                let spec = PlanExecSpec {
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
                };
                if out.locks.is_some() {
                    let ((rkeys, rrows), _): (KeyedScanRows, _) =
                        self.execute_access_plan(&plan, &spec, jctx.outbox)?;
                    for (rk, rrow) in rkeys.into_iter().zip(rrows) {
                        jctx.session.check_timeout()?;
                        if eval_join_on(join.on.as_ref(), &columns, lrow, &rrow, &mut jctx)? {
                            any_match = true;
                            out.push_indexed_locked(
                                lrow.iter().cloned(),
                                rrow,
                                lhs.row_locks.as_ref(),
                                lhs_remap.as_deref_mut(),
                                Some(li),
                                rk,
                            )?;
                        }
                    }
                } else {
                    let (matches, _): (Vec<Vec<RdbValue>>, _) =
                        self.execute_access_plan(&plan, &spec, jctx.outbox)?;
                    for rrow in matches {
                        jctx.session.check_timeout()?;
                        if eval_join_on(join.on.as_ref(), &columns, lrow, &rrow, &mut jctx)? {
                            any_match = true;
                            out.push(lrow.iter().cloned(), rrow)?;
                        }
                    }
                }
            }
            if !any_match && out.pad_left {
                let rhs_nulls = repeat_n(RdbValue::Null, out.rhs_cols_len);
                if out.locks.is_some() {
                    out.push_indexed_locked(
                        lrow.iter().cloned(),
                        rhs_nulls,
                        lhs.row_locks.as_ref(),
                        lhs_remap.as_deref_mut(),
                        Some(li),
                        None,
                    )?;
                } else {
                    out.push(lrow.iter().cloned(), rhs_nulls)?;
                }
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
                jctx,
            )
        })
        .transpose()?
        .flatten();

    let (lhs_cols_len, rhs_cols_len) = (lhs.columns.len(), rhs.columns.len());
    let (mut columns, mut col_types) = (lhs.columns, lhs.col_types);
    columns.extend(rhs.columns);
    col_types.extend(rhs.col_types);

    let mut lhs_locks = lhs.row_locks;
    let mut rhs_locks = rhs.row_locks;
    let lock_width = (lhs_locks.is_some() || rhs_locks.is_some()).then(|| {
        lhs_locks.as_ref().map_or(0, |l| l.width) + rhs_locks.as_ref().map_or(0, |r| r.width)
    });
    let mut lhs_remap = lhs_locks.as_ref().map(|l| vec![NO_LOCK_KEY; l.keys.len()]);
    let mut rhs_remap = rhs_locks.as_ref().map(|r| vec![NO_LOCK_KEY; r.keys.len()]);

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
            if out.locks.is_some() {
                out.push_join_locked(
                    lrow.iter().cloned(),
                    rhs.rows[ri].iter().cloned(),
                    lhs_locks.as_mut(),
                    lhs_remap.as_deref_mut(),
                    Some(li),
                    rhs_locks.as_mut(),
                    rhs_remap.as_deref_mut(),
                    Some(ri),
                )
            } else {
                out.push(lrow.iter().cloned(), rhs.rows[ri].iter().cloned())
            }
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
        if !any_match && out.pad_left {
            let rhs_nulls = repeat_n(RdbValue::Null, out.rhs_cols_len);
            if out.locks.is_some() {
                out.push_join_locked(
                    lrow.iter().cloned(),
                    rhs_nulls,
                    lhs_locks.as_mut(),
                    lhs_remap.as_deref_mut(),
                    Some(li),
                    rhs_locks.as_mut(),
                    rhs_remap.as_deref_mut(),
                    None,
                )?;
            } else {
                out.push(lrow.iter().cloned(), rhs_nulls)?;
            }
        }
    }

    drop(lookup);
    if let Some(rhs_matched) = rhs_matched {
        for (ri, rrow) in rhs.rows.into_iter().enumerate() {
            jctx.session.check_timeout()?;
            if !rhs_matched[ri] {
                let lhs_nulls = repeat_n(RdbValue::Null, lhs_cols_len);
                if out.locks.is_some() {
                    out.push_join_locked(
                        lhs_nulls,
                        rrow,
                        lhs_locks.as_mut(),
                        lhs_remap.as_deref_mut(),
                        None,
                        rhs_locks.as_mut(),
                        rhs_remap.as_deref_mut(),
                        Some(ri),
                    )?;
                } else {
                    out.push(lhs_nulls, rrow)?;
                }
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
    locks: Option<RelationRowLocks>,
    used: usize,
    max: usize,
    pad_left: bool,
    rhs_cols_len: usize,
}

impl BoundedRows {
    fn new(max: usize, kind: JoinKind, rhs_cols_len: usize, lock_width: Option<usize>) -> Self {
        Self {
            rows: Vec::new(),
            locks: lock_width.map(|width| RelationRowLocks {
                keys: Vec::new(),
                entries: Vec::new(),
                width,
            }),
            used: 0,
            max,
            pad_left: kind == JoinKind::Left,
            rhs_cols_len,
        }
    }

    fn build_and_charge_row(
        &mut self,
        left: impl IntoIterator<Item = RdbValue, IntoIter: ExactSizeIterator>,
        right: impl IntoIterator<Item = RdbValue, IntoIter: ExactSizeIterator>,
        extra_bytes: usize,
    ) -> RdbResult<Vec<RdbValue>> {
        let (left, right) = (left.into_iter(), right.into_iter());
        let mut row = Vec::with_capacity(left.len() + right.len());
        row.extend(left);
        row.extend(right);
        self.used = self
            .used
            .saturating_add(estimate_row_bytes(None, &row))
            .saturating_add(extra_bytes);
        if self.used > self.max {
            return Err(RdbError::out_of_memory(format!(
                "query working memory exceeded {} byte ceiling",
                self.max
            )));
        }
        Ok(row)
    }

    fn push(
        &mut self,
        left: impl IntoIterator<Item = RdbValue, IntoIter: ExactSizeIterator>,
        right: impl IntoIterator<Item = RdbValue, IntoIter: ExactSizeIterator>,
    ) -> RdbResult<()> {
        let row = self.build_and_charge_row(left, right, 0)?;
        self.rows.push(row);
        Ok(())
    }

    fn push_indexed_locked(
        &mut self,
        left: impl IntoIterator<Item = RdbValue, IntoIter: ExactSizeIterator>,
        right: impl IntoIterator<Item = RdbValue, IntoIter: ExactSizeIterator>,
        lhs_locks: Option<&RelationRowLocks>,
        lhs_remap: Option<&mut [u32]>,
        lhs_row: Option<usize>,
        rhs_key: Option<Vec<u8>>,
    ) -> RdbResult<()> {
        let lock_bytes = self
            .locks
            .as_ref()
            .map_or(0, |l| l.width.saturating_mul(size_of::<u32>()));
        let row = self.build_and_charge_row(left, right, lock_bytes)?;
        if let Some(out_locks) = self.locks.as_mut() {
            append_side_borrowed(
                out_locks,
                &mut self.used,
                self.max,
                lhs_locks,
                lhs_remap,
                lhs_row,
            )?;
            let rhs_id = match rhs_key {
                Some(k) => intern_lock_key(&mut out_locks.keys, &mut self.used, self.max, k)?,
                None => NO_LOCK_KEY,
            };
            out_locks.entries.push(rhs_id);
        }
        self.rows.push(row);
        Ok(())
    }

    fn push_join_locked(
        &mut self,
        left: impl IntoIterator<Item = RdbValue, IntoIter: ExactSizeIterator>,
        right: impl IntoIterator<Item = RdbValue, IntoIter: ExactSizeIterator>,
        lhs_locks: Option<&mut RelationRowLocks>,
        lhs_remap: Option<&mut [u32]>,
        lhs_row: Option<usize>,
        rhs_locks: Option<&mut RelationRowLocks>,
        rhs_remap: Option<&mut [u32]>,
        rhs_row: Option<usize>,
    ) -> RdbResult<()> {
        let lock_bytes = self
            .locks
            .as_ref()
            .map_or(0, |l| l.width.saturating_mul(size_of::<u32>()));
        let row = self.build_and_charge_row(left, right, lock_bytes)?;
        if let Some(out_locks) = self.locks.as_mut() {
            append_side_owned(
                out_locks,
                &mut self.used,
                self.max,
                lhs_locks,
                lhs_remap,
                lhs_row,
            )?;
            append_side_owned(
                out_locks,
                &mut self.used,
                self.max,
                rhs_locks,
                rhs_remap,
                rhs_row,
            )?;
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
            row_locks: self.locks,
            rows: self.rows,
        }
    }
}

fn intern_lock_key(
    out_keys: &mut Vec<Vec<u8>>,
    used: &mut usize,
    max: usize,
    key: Vec<u8>,
) -> RdbResult<u32> {
    let id = u32::try_from(out_keys.len())
        .map_err(|_| RdbError::out_of_memory("row lock identity table exceeded u32 index range"))?;
    *used = used.saturating_add(size_of::<Vec<u8>>().saturating_add(key.len()));
    if *used > max {
        return Err(RdbError::out_of_memory(format!(
            "query working memory exceeded {max} byte ceiling"
        )));
    }
    out_keys.push(key);
    Ok(id)
}

fn append_remapped_keys(
    out_locks: &mut RelationRowLocks,
    used: &mut usize,
    max: usize,
    src_row: &[u32],
    remap: &mut [u32],
    mut get_key: impl FnMut(usize) -> Vec<u8>,
) -> RdbResult<()> {
    for &src_id in src_row {
        if src_id == NO_LOCK_KEY {
            out_locks.entries.push(NO_LOCK_KEY);
            continue;
        }
        let idx = src_id as usize;
        let dst_id = if remap[idx] != NO_LOCK_KEY {
            remap[idx]
        } else {
            let id = intern_lock_key(&mut out_locks.keys, used, max, get_key(idx))?;
            remap[idx] = id;
            id
        };
        out_locks.entries.push(dst_id);
    }
    Ok(())
}

fn append_side_borrowed(
    out_locks: &mut RelationRowLocks,
    used: &mut usize,
    max: usize,
    locks: Option<&RelationRowLocks>,
    remap: Option<&mut [u32]>,
    row_idx: Option<usize>,
) -> RdbResult<()> {
    let Some(locks) = locks else {
        return Ok(());
    };
    let (Some(ri), Some(remap)) = (row_idx, remap) else {
        out_locks.entries.extend(repeat_n(NO_LOCK_KEY, locks.width));
        return Ok(());
    };
    append_remapped_keys(out_locks, used, max, locks.row_slice(ri), remap, |i| {
        locks.keys[i].clone()
    })
}

fn append_side_owned(
    out_locks: &mut RelationRowLocks,
    used: &mut usize,
    max: usize,
    locks: Option<&mut RelationRowLocks>,
    remap: Option<&mut [u32]>,
    row_idx: Option<usize>,
) -> RdbResult<()> {
    let Some(locks) = locks else {
        return Ok(());
    };
    let (Some(ri), Some(remap)) = (row_idx, remap) else {
        out_locks.entries.extend(repeat_n(NO_LOCK_KEY, locks.width));
        return Ok(());
    };
    let start = ri * locks.width;
    let src_row = &locks.entries[start..start + locks.width];
    let src_keys = &mut locks.keys;
    append_remapped_keys(out_locks, used, max, src_row, remap, |i| {
        std::mem::take(&mut src_keys[i])
    })
}
