//! Bounded join output row assembly and row-lock provenance remapping/interning.

use super::super::{MaterializedRelation, NO_LOCK_KEY, RelationRowLocks};
use crate::{exec::plan::estimate_row_bytes, sql::ast::JoinKind};
use contracts::rdb::{RdbColumnType, RdbError, RdbResult, RdbValue};
use std::{iter::repeat_n, mem::size_of};

pub(super) struct BoundedRows {
    rows: Vec<Vec<RdbValue>>,
    pub(super) locks: Option<RelationRowLocks>,
    used: usize,
    max: usize,
    pub(super) pad_left: bool,
    pub(super) rhs_cols_len: usize,
}

impl BoundedRows {
    pub(super) fn new(
        max: usize,
        kind: JoinKind,
        rhs_cols_len: usize,
        lock_width: Option<usize>,
    ) -> Self {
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

    pub(super) fn push(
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
        charge_memory(
            &mut self.used,
            self.max,
            estimate_row_bytes(None, &row).saturating_add(lock_bytes),
        )?;
        if let Some(out_locks) = self.locks.as_mut() {
            for side in [lhs, rhs].into_iter().flatten() {
                side.append(out_locks, &mut self.used, self.max)?;
            }
        }
        self.rows.push(row);
        Ok(())
    }

    pub(super) fn finish(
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

pub(super) enum LockKeys<'a> {
    Borrowed(&'a [Vec<u8>]),
    Owned(&'a mut [Vec<u8>]),
}

pub(super) enum LockSide<'a> {
    Direct(Option<Vec<u8>>),
    Pad(usize),
    Remap {
        src_row: &'a [u32],
        keys: LockKeys<'a>,
        remap: &'a mut [u32],
    },
}

impl<'a> LockSide<'a> {
    pub(super) fn borrowed(
        locks: &'a RelationRowLocks,
        remap: &'a mut [u32],
        row_idx: usize,
    ) -> Self {
        Self::Remap {
            src_row: locks.row_slice(row_idx),
            keys: LockKeys::Borrowed(&locks.keys),
            remap,
        }
    }

    pub(super) fn owned(
        (remap, locks): &'a mut (Vec<u32>, RelationRowLocks),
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
                    } else if remap[src_id as usize] != NO_LOCK_KEY {
                        remap[src_id as usize]
                    } else {
                        let idx = src_id as usize;
                        let key = match &mut keys {
                            LockKeys::Borrowed(src) => src[idx].clone(),
                            LockKeys::Owned(src) => std::mem::take(&mut src[idx]),
                        };
                        remap[idx] = intern_lock_key(&mut out_locks.keys, used, max, key)?;
                        remap[idx]
                    };
                    out_locks.entries.push(dst_id);
                }
            }
        }
        Ok(())
    }
}

fn charge_memory(used: &mut usize, max: usize, bytes: usize) -> RdbResult<()> {
    *used = used.saturating_add(bytes);
    if *used > max {
        return Err(RdbError::out_of_memory(format!(
            "query working memory exceeded {max} byte ceiling"
        )));
    }
    Ok(())
}

fn intern_lock_key(
    out_keys: &mut Vec<Vec<u8>>,
    used: &mut usize,
    max: usize,
    key: Vec<u8>,
) -> RdbResult<u32> {
    let id = u32::try_from(out_keys.len())
        .map_err(|_| RdbError::out_of_memory("row lock identity table exceeded u32 index range"))?;
    charge_memory(used, max, size_of::<Vec<u8>>().saturating_add(key.len()))?;
    out_keys.push(key);
    Ok(id)
}
