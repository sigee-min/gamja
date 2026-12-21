//! `FOREIGN KEY` parent-key locators, reservation encoding, column matching and existence checks.

use super::{TxScanTarget, drive_model_stream};
use crate::{
    catalog::{DatabaseMeta, IndexMeta, IndexMethod, TableMeta},
    exec::{RdbEngine, plan::is_order_pushdown_type, transaction::StatementSession},
    expr::cast::{cast_value, sql_key_eq},
    storage::{
        branch_io::{read_key, visit_prefix_stream},
        keys::{
            RDB_NS_PREFIX, encode_key_with_values, encode_order_key_into, order_value_min_len,
            table_row_prefix,
        },
        tuple::decode_tuple,
    },
};
use contracts::rdb::{RdbColumnType, RdbError, RdbResult, RdbTxId, RdbValue};
use std::ops::ControlFlow;

/// Parameters for `FOREIGN KEY` parent-key existence lookup.
pub(crate) struct ParentKeyLookup<'a> {
    pub(crate) tx_id: Option<RdbTxId>,
    pub(crate) db: &'a DatabaseMeta,
    pub(crate) root_db_id: u32,
    pub(crate) target_tbl: &'a TableMeta,
    pub(crate) target_indices: &'a [usize],
    pub(crate) vals: &'a [RdbValue],
}

enum TableKeyLocator {
    RowKey(Vec<u8>),
    UniqueIndexKey(Vec<u8>),
    NonUniqueIndexPrefix(Vec<u8>),
    Scan,
}

/// Canonical in-memory reservation key for non-unique or unindexed FK targets (never persisted).
pub(crate) fn fk_ref_reservation_key(
    root_db_id: u32,
    table_oid: u32,
    target_indices: &[usize],
    vals: &[RdbValue],
) -> Vec<u8> {
    let n = target_indices.len().min(vals.len());
    let single;
    let sorted;
    let pairs: &[(usize, &RdbValue)] = if n == 1 {
        single = [(target_indices[0], &vals[0])];
        &single
    } else {
        let mut p: Vec<_> = target_indices.iter().copied().zip(vals.iter()).collect();
        p.sort_by_key(|(idx, _)| *idx);
        sorted = p;
        &sorted
    };
    let val_bytes: usize = pairs.iter().map(|(_, v)| order_value_min_len(v)).sum();
    let mut out = Vec::with_capacity(RDB_NS_PREFIX.len() + 13 + pairs.len() * 4 + val_bytes);
    out.extend_from_slice(RDB_NS_PREFIX);
    out.push(b'f');
    out.extend_from_slice(&root_db_id.to_be_bytes());
    out.extend_from_slice(&table_oid.to_be_bytes());
    out.extend_from_slice(&(pairs.len() as u32).to_be_bytes());
    for (idx, _) in pairs {
        out.extend_from_slice(&(*idx as u32).to_be_bytes());
    }
    encode_order_key_into(&mut out, pairs.iter().map(|(_, v)| *v));
    out
}

/// Returns `true` when `target_indices` matches the table's PK or a unique B-tree index over
/// order-pushdown column types, so existing row/unique reservations already cover it.
pub(crate) fn is_pk_or_unique_index_key(
    tbl: &TableMeta,
    indexes: &[IndexMeta],
    target_indices: &[usize],
) -> bool {
    if target_indices.is_empty() || !all_order_pushdown(tbl, target_indices) {
        return false;
    }
    let col_map = TargetColumnMap::new(target_indices);
    let mut scratch = Vec::new();
    if !tbl.primary_key_cols.is_empty()
        && col_map.matches_key_cols(
            &tbl.primary_key_cols,
            target_indices.len(),
            &mut scratch,
            |&kc| Some(kc),
        )
    {
        return true;
    }
    indexes.iter().any(|ix| {
        ix.unique
            && ix.method == IndexMethod::BTree
            && col_map.matches_key_cols(&ix.columns, target_indices.len(), &mut scratch, |c| {
                tbl.column_index(c)
            })
    })
}

fn all_order_pushdown(tbl: &TableMeta, target_indices: &[usize]) -> bool {
    target_indices
        .iter()
        .all(|&ti| is_order_pushdown_type(&tbl.columns[ti].col_type))
}

impl RdbEngine {
    fn prepare_parent_key_lookup(
        &self,
        session: &StatementSession<'_>,
        lookup: &ParentKeyLookup<'_>,
        cached_indexes: Option<&[IndexMeta]>,
    ) -> RdbResult<Option<(Vec<RdbValue>, TableKeyLocator)>> {
        session.check_timeout()?;
        let (tbl, indices) = (lookup.target_tbl, lookup.target_indices);
        if indices.len() != lookup.vals.len() || lookup.vals.is_empty() {
            return Ok(None);
        }
        let mut casted_vals = Vec::with_capacity(lookup.vals.len());
        for (&ti, v) in indices.iter().zip(lookup.vals.iter()) {
            casted_vals.push(cast_value(v, &tbl.columns[ti].col_type)?);
        }
        if !all_order_pushdown(tbl, indices) {
            return Ok(Some((casted_vals, TableKeyLocator::Scan)));
        }
        let col_map = TargetColumnMap::new(indices);
        let mut scratch_positions = Vec::new();
        if !tbl.primary_key_cols.is_empty()
            && col_map.matches_key_cols(
                &tbl.primary_key_cols,
                indices.len(),
                &mut scratch_positions,
                |&col| Some(col),
            )
        {
            let pos = col_map.winner_slice(&scratch_positions);
            let key = encode_key_with_values(
                b'r',
                lookup.root_db_id,
                tbl.table_oid,
                None,
                pos.iter().map(|&p| &casted_vals[p]),
                None,
            );
            return Ok(Some((casted_vals, TableKeyLocator::RowKey(key))));
        }

        let loaded_indexes;
        let target_indexes = match cached_indexes {
            Some(ixs) => ixs,
            None => {
                loaded_indexes = self
                    .catalog
                    .list_indexes_for_table(lookup.db.db_id, tbl.table_oid)?;
                &loaded_indexes
            }
        };
        let mut best: Option<(u32, bool)> = None;
        let mut best_positions = Vec::new();
        for ix in target_indexes
            .iter()
            .filter(|ix| ix.method == IndexMethod::BTree && ix.columns.len() == indices.len())
        {
            session.check_timeout()?;
            match best {
                Some((best_oid, true)) if !ix.unique || ix.index_oid >= best_oid => continue,
                Some((_, false)) if !ix.unique => continue,
                _ => {}
            }
            if !col_map.matches_key_cols(&ix.columns, indices.len(), &mut scratch_positions, |c| {
                tbl.column_index(c)
            }) {
                continue;
            }
            best = Some((ix.index_oid, ix.unique));
            std::mem::swap(&mut best_positions, &mut scratch_positions);
        }
        let pos = col_map.winner_slice(&best_positions);
        let locator = match best {
            Some((oid, true)) => TableKeyLocator::UniqueIndexKey(encode_key_with_values(
                b'i',
                lookup.root_db_id,
                tbl.table_oid,
                Some(oid),
                pos.iter().map(|&p| &casted_vals[p]),
                None,
            )),
            Some((oid, false)) => TableKeyLocator::NonUniqueIndexPrefix(encode_key_with_values(
                b'i',
                lookup.root_db_id,
                tbl.table_oid,
                Some(oid),
                pos.iter().map(|&p| &casted_vals[p]),
                Some(&[]),
            )),
            None => TableKeyLocator::Scan,
        };
        Ok(Some((casted_vals, locator)))
    }

    fn table_key_exists(
        &self,
        session: &StatementSession<'_>,
        lookup: &ParentKeyLookup<'_>,
        casted_vals: &[RdbValue],
        locator: TableKeyLocator,
    ) -> RdbResult<bool> {
        match locator {
            TableKeyLocator::RowKey(key) | TableKeyLocator::UniqueIndexKey(key) => Ok(self
                .read_kv_in_tx(lookup.tx_id, lookup.db, lookup.root_db_id, &key, None)?
                .is_some()),
            TableKeyLocator::NonUniqueIndexPrefix(pfx) => {
                let mut found = false;
                let target = TxScanTarget {
                    tx_id: lookup.tx_id,
                    db: lookup.db,
                    root_db_id: lookup.root_db_id,
                    as_of: None,
                };
                self.visit_prefix_in_tx(&target, &pfx, 1, |_, _| {
                    found = true;
                    Ok(ControlFlow::Break(()))
                })?;
                Ok(found)
            }
            TableKeyLocator::Scan => {
                let mut found = false;
                self.visit_table_rows_stream(
                    session,
                    lookup.tx_id,
                    lookup.db,
                    lookup.target_tbl,
                    None,
                    |_, row| {
                        let flow = parent_key_match_flow(lookup.target_indices, casted_vals, row);
                        found |= flow.is_break();
                        Ok(flow)
                    },
                )?;
                Ok(found)
            }
        }
    }

    /// Check whether a row exists in `lookup.target_tbl` matching `(target_indices, vals)`
    /// using `O(1)` PK / unique B-tree index point lookup (0 tuple decodes, 0 TOAST reads!).
    pub(crate) fn check_parent_key_exists(
        &self,
        session: &StatementSession<'_>,
        lookup: &ParentKeyLookup<'_>,
    ) -> RdbResult<bool> {
        let Some((casted_vals, locator)) = self.prepare_parent_key_lookup(session, lookup, None)?
        else {
            return Ok(false);
        };
        self.table_key_exists(session, lookup, &casted_vals, locator)
    }

    /// Snapshot-consistent parent-key lookup sharing pre-fetched parent metadata and an
    /// already-opened `volume::Snapshot` (used by fenced `ADD CONSTRAINT FOREIGN KEY`).
    pub(crate) fn check_parent_key_exists_in_snapshot(
        &self,
        session: &StatementSession<'_>,
        snap: &volume::Snapshot,
        lookup: &ParentKeyLookup<'_>,
        target_indexes: &[IndexMeta],
        target_col_types: &[RdbColumnType],
        target_missing: &[RdbValue],
    ) -> RdbResult<bool> {
        let Some((casted_vals, locator)) =
            self.prepare_parent_key_lookup(session, lookup, Some(target_indexes))?
        else {
            return Ok(false);
        };
        let branch = lookup.db.branch_id.as_deref();
        match locator {
            TableKeyLocator::RowKey(key) | TableKeyLocator::UniqueIndexKey(key) => {
                Ok(read_key(snap, branch, None, &key)
                    .map_err(RdbError::from_model_error)?
                    .is_some())
            }
            TableKeyLocator::NonUniqueIndexPrefix(pfx) => drive_model_stream(
                |cb| visit_prefix_stream(snap, branch, None, &pfx, 1, cb),
                |_, _| Ok(ControlFlow::Break(())),
            ),
            TableKeyLocator::Scan => {
                let pfx = table_row_prefix(lookup.root_db_id, lookup.target_tbl.table_oid);
                drive_model_stream(
                    |cb| visit_prefix_stream(snap, branch, None, &pfx, volume::tree::MAX_SCAN, cb),
                    |_, raw| {
                        session.check_timeout()?;
                        let row =
                            decode_tuple(raw, target_col_types, target_missing, self.slab.as_ref())
                                .map_err(RdbError::from_model_error)?;
                        Ok(parent_key_match_flow(
                            lookup.target_indices,
                            &casted_vals,
                            &row,
                        ))
                    },
                )
            }
        }
    }

    /// Acquire the caller's reservation on the canonical parent key BEFORE checking whether the
    /// parent row exists, coordinating child FK writes with concurrent parent removals.
    pub(crate) fn reserve_and_check_parent_key(
        &self,
        session: &StatementSession<'_>,
        lookup: &ParentKeyLookup<'_>,
        reserve: impl FnOnce(&[u8]) -> RdbResult<()>,
    ) -> RdbResult<bool> {
        let Some((casted_vals, locator)) = self.prepare_parent_key_lookup(session, lookup, None)?
        else {
            return Ok(false);
        };
        let fallback;
        let rkey: &[u8] = match &locator {
            TableKeyLocator::RowKey(k) | TableKeyLocator::UniqueIndexKey(k) => k.as_slice(),
            TableKeyLocator::NonUniqueIndexPrefix(_) | TableKeyLocator::Scan => {
                fallback = fk_ref_reservation_key(
                    lookup.root_db_id,
                    lookup.target_tbl.table_oid,
                    lookup.target_indices,
                    &casted_vals,
                );
                fallback.as_slice()
            }
        };
        reserve(rkey)?;
        self.table_key_exists(session, lookup, &casted_vals, locator)
    }
}

fn parent_key_match_flow(
    indices: &[usize],
    vals: &[RdbValue],
    row: &[RdbValue],
) -> ControlFlow<()> {
    if indices
        .iter()
        .zip(vals)
        .all(|(&i, v)| row.get(i).is_some_and(|rv| sql_key_eq(rv, v)))
    {
        ControlFlow::Break(())
    } else {
        ControlFlow::Continue(())
    }
}

enum TargetColumnMap {
    Single(usize),
    Table {
        slots: Vec<(usize, usize)>,
        mask: usize,
        shift: u32,
    },
}

impl TargetColumnMap {
    const EMPTY: usize = usize::MAX;
    const HASH_MUL: usize = if usize::BITS == 64 {
        0x9E37_79B9_7F4A_7C15_u64 as usize
    } else {
        0x9E37_79B9
    };

    fn new(target_indices: &[usize]) -> Self {
        if let &[only] = target_indices {
            return Self::Single(only);
        }
        let cap = (target_indices.len().max(1) * 2).next_power_of_two();
        let mask = cap - 1;
        let shift = usize::BITS - cap.trailing_zeros();
        let mut slots = vec![(Self::EMPTY, 0); cap];
        for (pos, &col) in target_indices.iter().enumerate() {
            let mut idx = col.wrapping_mul(Self::HASH_MUL) >> shift;
            loop {
                let (slot_col, _) = slots[idx];
                if slot_col == col {
                    // Preserve first-position semantics matching `slice::position`.
                    break;
                }
                if slot_col == Self::EMPTY {
                    slots[idx] = (col, pos);
                    break;
                }
                idx = (idx + 1) & mask;
            }
        }
        Self::Table { slots, mask, shift }
    }

    #[inline]
    fn position(&self, col: usize) -> Option<usize> {
        match self {
            Self::Single(only) => (*only == col).then_some(0),
            Self::Table { slots, mask, shift } => {
                let mut idx = col.wrapping_mul(Self::HASH_MUL) >> *shift;
                loop {
                    let (slot_col, pos) = slots[idx];
                    if slot_col == col {
                        return Some(pos);
                    }
                    if slot_col == Self::EMPTY {
                        return None;
                    }
                    idx = (idx + 1) & mask;
                }
            }
        }
    }

    fn matches_key_cols<T>(
        &self,
        cols: &[T],
        expected_len: usize,
        out: &mut Vec<usize>,
        mut to_col_idx: impl FnMut(&T) -> Option<usize>,
    ) -> bool {
        if cols.len() != expected_len {
            return false;
        }
        if let Self::Single(only) = self {
            return to_col_idx(&cols[0]) == Some(*only);
        }
        out.clear();
        out.reserve(expected_len);
        for item in cols {
            let Some(pos) = to_col_idx(item).and_then(|kc| self.position(kc)) else {
                return false;
            };
            out.push(pos);
        }
        true
    }

    #[inline]
    fn winner_slice<'a>(&self, positions: &'a [usize]) -> &'a [usize] {
        if matches!(self, Self::Single(_)) {
            &[0]
        } else {
            positions
        }
    }
}
