//! Indexed nested-loop `JOIN` execution (via `RdbAccessPlan::PkPoint` / `BTreeIndexPoint`)
//! and bounded materialized equijoin / fallback nested-loop `JOIN` execution.

use super::{
    KeyedScanRows, MaterializedRelation, NO_LOCK_KEY, RelationRowLocks, ResolvedRelation,
    SelectExecCtx, resolve_as_of_clause,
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
        EvalContext, as_bool,
        cast::{cast_value, compare_values},
        eval_expr_joined,
    },
    sql::ast::{Expr, JoinClause, JoinKind},
    storage::keys::encode_order_key_into,
};
use contracts::rdb::{RdbColumnType, RdbError, RdbOutboxMessage, RdbResult, RdbValue};
use std::{
    cmp::Ordering,
    collections::{
        HashMap,
        hash_map::{Entry, RandomState},
    },
    hash::BuildHasher,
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
        let lock_width = lhs.row_locks.as_ref().map(|l| l.width + 1);
        let mut lhs_lock = lhs
            .row_locks
            .as_ref()
            .map(|l| (l, vec![NO_LOCK_KEY; l.keys.len()]));
        let mut out = BoundedRows::new(
            jctx.max_query_bytes,
            join.kind,
            rhs_tbl.columns.len(),
            lock_width,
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
                if out.locks.is_some() {
                    let ((rkeys, rrows), _): (KeyedScanRows, _) =
                        self.execute_access_plan(&plan, &spec, jctx.outbox)?;
                    for (rk, rrow) in rkeys.into_iter().zip(rrows) {
                        jctx.session.check_timeout()?;
                        if eval_join_on(join.on.as_ref(), &columns, lrow, &rrow, &mut jctx)? {
                            any_match = true;
                            out.push(
                                lrow.iter().cloned(),
                                rrow,
                                lhs_lock.as_mut().map(|(l, r)| LockSide::borrowed(l, r, li)),
                                Some(LockSide::Direct(rk)),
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
                            out.push(lrow.iter().cloned(), rrow, None, None)?;
                        }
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
                jctx,
            )
        })
        .transpose()?
        .flatten();

    let (lhs_cols_len, rhs_cols_len) = (lhs.columns.len(), rhs.columns.len());
    let (mut columns, mut col_types) = (lhs.columns, lhs.col_types);
    columns.extend(rhs.columns);
    col_types.extend(rhs.col_types);

    let mut lhs_lock = lhs.row_locks.map(|l| {
        let remap = vec![NO_LOCK_KEY; l.keys.len()];
        (l, remap)
    });
    let mut rhs_lock = rhs.row_locks.map(|r| {
        let remap = vec![NO_LOCK_KEY; r.keys.len()];
        (r, remap)
    });
    let lock_width = (lhs_lock.is_some() || rhs_lock.is_some()).then(|| {
        lhs_lock.as_ref().map_or(0, |(l, _)| l.width)
            + rhs_lock.as_ref().map_or(0, |(r, _)| r.width)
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
                lhs_lock
                    .as_mut()
                    .map(|(l, r)| LockSide::owned(l, r, Some(li))),
                rhs_lock
                    .as_mut()
                    .map(|(l, r)| LockSide::owned(l, r, Some(ri))),
            )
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
            out.push(
                lrow.iter().cloned(),
                repeat_n(RdbValue::Null, out.rhs_cols_len),
                lhs_lock
                    .as_mut()
                    .map(|(l, r)| LockSide::owned(l, r, Some(li))),
                rhs_lock.as_mut().map(|(l, r)| LockSide::owned(l, r, None)),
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
                    lhs_lock.as_mut().map(|(l, r)| LockSide::owned(l, r, None)),
                    rhs_lock
                        .as_mut()
                        .map(|(l, r)| LockSide::owned(l, r, Some(ri))),
                )?;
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

struct MultiEntry {
    hash: u64,
    head: u32,
    tail: u32,
}

#[derive(Clone, Copy)]
struct LookupBudget {
    base_bytes: usize,
    max_rows: usize,
    max_bytes: usize,
}

struct MultiKeyMap<'a> {
    key_width: usize,
    hasher: RandomState,
    keys: Vec<JoinKey<'a>>,
    entries: Vec<MultiEntry>,
    slots: Vec<u32>,
}

impl<'a> MultiKeyMap<'a> {
    fn new(key_width: usize) -> Self {
        Self {
            key_width,
            hasher: RandomState::new(),
            keys: Vec::new(),
            entries: Vec::new(),
            slots: Vec::new(),
        }
    }

    fn allocated_bytes(&self) -> usize {
        self.keys
            .capacity()
            .saturating_mul(size_of::<JoinKey<'a>>())
            .saturating_add(
                self.entries
                    .capacity()
                    .saturating_mul(size_of::<MultiEntry>()),
            )
            .saturating_add(self.slots.capacity().saturating_mul(size_of::<u32>()))
    }

    fn key_at(&self, idx: usize) -> &[JoinKey<'a>] {
        let start = idx * self.key_width;
        &self.keys[start..start + self.key_width]
    }

    fn find_empty_slot(&self, hash: u64) -> usize {
        let mask = self.slots.len() - 1;
        let mut pos = (hash as usize) & mask;
        while self.slots[pos] != u32::MAX {
            pos = (pos + 1) & mask;
        }
        pos
    }

    fn probe(&self, hash: u64, key: &[JoinKey<'_>]) -> (usize, Option<u32>) {
        let mask = self.slots.len() - 1;
        let mut pos = (hash as usize) & mask;
        loop {
            let idx = self.slots[pos];
            if idx == u32::MAX {
                return (pos, None);
            }
            if self.entries[idx as usize].hash == hash && self.key_at(idx as usize) == key {
                return (pos, Some(idx));
            }
            pos = (pos + 1) & mask;
        }
    }

    fn head(&self, key: &[JoinKey<'_>]) -> Option<u32> {
        if key.len() != self.key_width || self.slots.is_empty() {
            return None;
        }
        let hash = self.hasher.hash_one(key);
        self.probe(hash, key)
            .1
            .map(|idx| self.entries[idx as usize].head)
    }

    fn grow_for_insert(&mut self, budget: LookupBudget) -> Option<bool> {
        let next_len = self.entries.len() + 1;
        let next_keys_len = self.keys.len().checked_add(self.key_width)?;
        let need_entries = next_len > self.entries.capacity();
        let need_keys = next_keys_len > self.keys.capacity();
        let need_slots = next_len.checked_mul(2).is_none_or(|n| n > self.slots.len());
        if !need_entries && !need_keys && !need_slots {
            return Some(false);
        }

        let entries_cap = if need_entries {
            self.entries
                .capacity()
                .saturating_mul(2)
                .max(budget.max_rows.min(16))
                .min(budget.max_rows)
                .max(next_len)
        } else {
            self.entries.capacity()
        };
        let keys_cap = if need_keys {
            entries_cap.checked_mul(self.key_width)?
        } else {
            self.keys.capacity()
        };
        let slots_cap = if need_slots {
            entries_cap
                .checked_mul(2)
                .and_then(usize::checked_next_power_of_two)?
        } else {
            self.slots.capacity()
        };

        let projected = budget
            .base_bytes
            .checked_add(keys_cap.checked_mul(size_of::<JoinKey<'a>>())?)?
            .checked_add(entries_cap.checked_mul(size_of::<MultiEntry>())?)?
            .checked_add(slots_cap.checked_mul(size_of::<u32>())?)?;
        if projected > budget.max_bytes {
            return None;
        }

        if need_keys {
            self.keys
                .try_reserve_exact(keys_cap.saturating_sub(self.keys.len()))
                .ok()?;
        }
        if need_entries {
            self.entries
                .try_reserve_exact(entries_cap.saturating_sub(self.entries.len()))
                .ok()?;
        }
        if need_slots {
            // Release old slots first so peak matches the projected table size.
            self.slots = Vec::new();
            let mut slots = Vec::new();
            slots.try_reserve_exact(slots_cap).ok()?;
            slots.resize(slots_cap, u32::MAX);
            self.slots = slots;
            for (idx, entry) in self.entries.iter().enumerate() {
                let pos = self.find_empty_slot(entry.hash);
                self.slots[pos] = idx as u32;
            }
        }
        budget
            .base_bytes
            .checked_add(self.allocated_bytes())
            .is_some_and(|b| b <= budget.max_bytes)
            .then_some(need_slots)
    }

    fn insert(
        &mut self,
        key: &[JoinKey<'a>],
        ri: u32,
        next: &mut [u32],
        budget: LookupBudget,
    ) -> bool {
        debug_assert_eq!(key.len(), self.key_width);
        let hash = self.hasher.hash_one(key);
        let mut slot_pos = 0;
        if !self.slots.is_empty() {
            let (pos, existing) = self.probe(hash, key);
            if let Some(idx) = existing {
                let entry = &mut self.entries[idx as usize];
                next[entry.tail as usize] = ri;
                entry.tail = ri;
                return true;
            }
            slot_pos = pos;
        }
        let Some(rebuilt) = self.grow_for_insert(budget) else {
            return false;
        };
        if rebuilt {
            slot_pos = self.find_empty_slot(hash);
        }
        let idx = self.entries.len() as u32;
        self.keys.extend_from_slice(key);
        self.entries.push(MultiEntry {
            hash,
            head: ri,
            tail: ri,
        });
        self.slots[slot_pos] = idx;
        true
    }
}

enum RhsKeyMap<'a> {
    Single(HashMap<JoinKey<'a>, (u32, u32)>),
    Multi(MultiKeyMap<'a>),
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
            RhsKeyMap::Multi(m) => m.head(key),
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
    let right_flag_bytes = rhs_rows.len().saturating_mul(usize::from(has_right_flags));
    let base_bytes_for = |next_len: usize, key_len: usize| {
        next_len
            .checked_mul(size_of::<u32>())
            .and_then(|n| n.checked_add(right_flag_bytes))
            .and_then(|b| {
                key_len
                    .checked_mul(size_of::<JoinKey<'a>>())
                    .and_then(|k| b.checked_add(k))
            })
            .filter(|&b| b <= jctx.max_query_bytes)
    };
    if base_bytes_for(rhs_rows.len(), pairs.len()).is_none() {
        return Ok(None);
    }
    let mut next = Vec::new();
    if next.try_reserve_exact(rhs_rows.len()).is_err() {
        return Ok(None);
    }
    next.resize(rhs_rows.len(), u32::MAX);
    let mut key_buf = Vec::new();
    if key_buf.try_reserve_exact(pairs.len()).is_err() {
        return Ok(None);
    }
    let Some(base_bytes) = base_bytes_for(next.capacity(), key_buf.capacity()) else {
        return Ok(None);
    };
    let single = pairs.len() == 1;
    let entry_bytes = size_of::<(JoinKey<'a>, (u32, u32))>().saturating_mul(2);
    let mut used = base_bytes;
    let budget = LookupBudget {
        base_bytes,
        max_rows: rhs_rows.len(),
        max_bytes: jctx.max_query_bytes,
    };
    let mut map = if single {
        RhsKeyMap::Single(HashMap::new())
    } else {
        RhsKeyMap::Multi(MultiKeyMap::new(pairs.len()))
    };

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
                if !m.insert(key_slice, ri, &mut next, budget) {
                    return Ok(None);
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

    fn push(
        &mut self,
        left: impl IntoIterator<Item = RdbValue, IntoIter: ExactSizeIterator>,
        right: impl IntoIterator<Item = RdbValue, IntoIter: ExactSizeIterator>,
        lhs: Option<LockSide<'_>>,
        rhs: Option<LockSide<'_>>,
    ) -> RdbResult<()> {
        let (left, right) = (left.into_iter(), right.into_iter());
        let mut row = Vec::with_capacity(left.len() + right.len());
        row.extend(left);
        row.extend(right);
        let lock_bytes = self
            .locks
            .as_ref()
            .map_or(0, |l| l.width.saturating_mul(size_of::<u32>()));
        self.used = self
            .used
            .saturating_add(estimate_row_bytes(None, &row))
            .saturating_add(lock_bytes);
        if self.used > self.max {
            return Err(RdbError::out_of_memory(format!(
                "query working memory exceeded {} byte ceiling",
                self.max
            )));
        }
        if let Some(out_locks) = self.locks.as_mut() {
            for side in [lhs, rhs].into_iter().flatten() {
                side.append(out_locks, &mut self.used, self.max)?;
            }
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

enum LockKeys<'a> {
    Borrowed(&'a [Vec<u8>]),
    Owned(&'a mut [Vec<u8>]),
}

enum LockSide<'a> {
    Direct(Option<Vec<u8>>),
    Pad(usize),
    Remap {
        src_row: &'a [u32],
        keys: LockKeys<'a>,
        remap: &'a mut [u32],
    },
}

impl<'a> LockSide<'a> {
    fn borrowed(locks: &'a RelationRowLocks, remap: &'a mut [u32], row_idx: usize) -> Self {
        Self::Remap {
            src_row: locks.row_slice(row_idx),
            keys: LockKeys::Borrowed(&locks.keys),
            remap,
        }
    }

    fn owned(
        locks: &'a mut RelationRowLocks,
        remap: &'a mut [u32],
        row_idx: Option<usize>,
    ) -> Self {
        match row_idx {
            Some(ri) => {
                let start = ri * locks.width;
                Self::Remap {
                    src_row: &locks.entries[start..start + locks.width],
                    keys: LockKeys::Owned(&mut locks.keys),
                    remap,
                }
            }
            None => Self::Pad(locks.width),
        }
    }

    fn append(
        self,
        out_locks: &mut RelationRowLocks,
        used: &mut usize,
        max: usize,
    ) -> RdbResult<()> {
        match self {
            Self::Direct(key) => {
                let id = match key {
                    Some(k) => intern_lock_key(&mut out_locks.keys, used, max, k)?,
                    None => NO_LOCK_KEY,
                };
                out_locks.entries.push(id);
            }
            Self::Pad(width) => out_locks.entries.extend(repeat_n(NO_LOCK_KEY, width)),
            Self::Remap {
                src_row,
                mut keys,
                remap,
            } => {
                for &src_id in src_row {
                    let dst_id = if src_id == NO_LOCK_KEY {
                        NO_LOCK_KEY
                    } else {
                        let idx = src_id as usize;
                        if remap[idx] != NO_LOCK_KEY {
                            remap[idx]
                        } else {
                            let key = match &mut keys {
                                LockKeys::Borrowed(src) => src[idx].clone(),
                                LockKeys::Owned(src) => std::mem::take(&mut src[idx]),
                            };
                            let id = intern_lock_key(&mut out_locks.keys, used, max, key)?;
                            remap[idx] = id;
                            id
                        }
                    };
                    out_locks.entries.push(dst_id);
                }
            }
        }
        Ok(())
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
