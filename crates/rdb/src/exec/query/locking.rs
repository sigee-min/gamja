//! Row-lock identity matrix, `FOR UPDATE`/`FOR SHARE` statement validation, and lock acquisition.

use super::agg::stmt_has_agg;
use crate::{
    exec::transaction::StatementSession,
    mvcc::{RowLockMode, TxManager},
    sql::ast::{JoinKind, SelectStmt},
};
use contracts::rdb::{RdbError, RdbResult, RdbSessionContext, RdbTxId};

pub(super) const NO_LOCK_KEY: u32 = u32::MAX;

/// Compact per-row physical MVCC lock key matrix, allocated only for locking queries inside a tx.
pub(in crate::exec) struct RelationRowLocks {
    /// Interned physical MVCC row keys referenced by `entries`.
    pub(super) keys: Vec<Vec<u8>>,
    /// Row-major matrix of `width` key IDs per row (`NO_LOCK_KEY` for absent/NULL-padded slots).
    pub(super) entries: Vec<u32>,
    /// Number of physical key slots per row.
    pub(super) width: usize,
}

impl RelationRowLocks {
    pub(super) fn from_single_table(row_keys: Vec<Option<Vec<u8>>>) -> RdbResult<Self> {
        let mut keys = Vec::with_capacity(row_keys.len());
        let mut entries = Vec::with_capacity(row_keys.len());
        for rk in row_keys {
            if let Some(k) = rk {
                let id = u32::try_from(keys.len()).map_err(|_| {
                    RdbError::out_of_memory("row lock identity table exceeded u32 index range")
                })?;
                keys.push(k);
                entries.push(id);
            } else {
                entries.push(NO_LOCK_KEY);
            }
        }
        Ok(Self {
            keys,
            entries,
            width: 1,
        })
    }

    pub(super) fn row_slice(&self, row_idx: usize) -> &[u32] {
        let start = row_idx * self.width;
        &self.entries[start..start + self.width]
    }
}

pub(crate) fn validate_locking_stmt(
    stmt: &SelectStmt,
    session: &RdbSessionContext,
    is_cte: impl Fn(&str) -> bool,
) -> RdbResult<()> {
    if stmt.lock_mode.is_none() {
        return Ok(());
    }
    let deny = |msg: &str| {
        Err(RdbError::feature_not_supported(format!(
            "FOR UPDATE/SHARE {msg}"
        )))
    };
    if session.as_of.is_some() {
        return deny("is not supported with AS OF SYSTEM TIME");
    }
    if stmt.distinct {
        return deny("is not allowed with DISTINCT clause");
    }
    if stmt_has_agg(stmt) {
        return deny("is not allowed with GROUP BY, HAVING, or aggregate functions");
    }
    if stmt
        .joins
        .iter()
        .any(|j| matches!(j.kind, JoinKind::Left | JoinKind::Right))
    {
        return deny("cannot be applied to the nullable side of an outer join");
    }
    for tref in stmt.from.iter().chain(stmt.joins.iter().map(|j| &j.table)) {
        if tref.as_of_system_time.is_some() {
            return deny("is not supported with AS OF SYSTEM TIME");
        }
        if tref.schema.is_none() && is_cte(&tref.name) {
            return deny(&format!("is not allowed with CTE \"{}\"", tref.name));
        }
    }
    Ok(())
}

pub(super) fn acquire_selected_row_locks(
    tx_manager: &TxManager,
    session: &StatementSession<'_>,
    tx_id: RdbTxId,
    mode: RowLockMode,
    locks: &RelationRowLocks,
    selected: Option<&[usize]>,
) -> RdbResult<()> {
    if locks.width == 0 || locks.keys.is_empty() {
        return Ok(());
    }
    let mut seen_id = vec![false; locks.keys.len()];
    let mut unique_keys: Vec<&[u8]> = Vec::new();
    let visit = |row_idx: usize| {
        for &id in locks.row_slice(row_idx) {
            if id == NO_LOCK_KEY {
                continue;
            }
            let idx = id as usize;
            if !seen_id[idx] {
                seen_id[idx] = true;
                unique_keys.push(&locks.keys[idx]);
            }
        }
    };
    match selected {
        Some(indices) => indices.iter().copied().for_each(visit),
        None => (0..(locks.entries.len() / locks.width)).for_each(visit),
    }
    unique_keys.sort_unstable();
    unique_keys.dedup();
    for rk in unique_keys {
        session.check_timeout()?;
        tx_manager.acquire_row_lock(tx_id, rk, mode)?;
    }
    Ok(())
}
