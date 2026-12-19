//! Streaming prefix/range KV iteration with 2-way active-TX write-buffer merge
//! and `O(1)` / `O(log N + 1)` `FOREIGN KEY` parent-key existence checks.

use super::is_order_pushdown_type;
use crate::{
    catalog::{DatabaseMeta, IndexMeta, IndexMethod, TableMeta},
    exec::{RdbEngine, transaction::StatementSession},
    expr::cast::cast_value,
    storage::{
        branch_io::{RangeScanSpec, read_key, visit_prefix_stream, visit_range_stream},
        keys::{
            RDB_NS_PREFIX, encode_order_key, index_entry_key, index_prefix, table_row_key,
            table_row_prefix,
        },
        tuple::decode_tuple,
    },
};
use contracts::{
    branch::AsOfPoint,
    rdb::{RdbColumnType, RdbError, RdbResult, RdbTxId, RdbValue},
};
use std::ops::{Bound, ControlFlow};

/// Target table/keyspace context for a streaming scan merged with active TX writes.
pub(super) struct TxScanTarget<'a> {
    pub(super) tx_id: Option<RdbTxId>,
    pub(super) db: &'a DatabaseMeta,
    pub(super) root_db_id: u32,
    pub(super) as_of: Option<AsOfPoint>,
}

/// Parameters for `FOREIGN KEY` parent-key existence lookup.
pub(crate) struct ParentKeyLookup<'a> {
    pub(crate) tx_id: Option<RdbTxId>,
    pub(crate) db: &'a DatabaseMeta,
    pub(crate) root_db_id: u32,
    pub(crate) target_tbl: &'a TableMeta,
    pub(crate) target_indices: &'a [usize],
    pub(crate) vals: &'a [RdbValue],
}

struct TxWriteRange<'a> {
    ssi_prefix: &'a [u8],
    start_key: &'a [u8],
    start_inclusive: bool,
    end_key: Option<&'a [u8]>,
    end_inclusive: bool,
    prefix_mode: bool,
}

type TxWriteEntry = (Vec<u8>, Option<Vec<u8>>);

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
    let mut pairs: Vec<(usize, &RdbValue)> =
        target_indices.iter().copied().zip(vals.iter()).collect();
    pairs.sort_by_key(|(idx, _)| *idx);
    let mut out = Vec::with_capacity(RDB_NS_PREFIX.len() + 1 + 12 + pairs.len() * 16);
    out.extend_from_slice(RDB_NS_PREFIX);
    out.push(b'f');
    out.extend_from_slice(&root_db_id.to_be_bytes());
    out.extend_from_slice(&table_oid.to_be_bytes());
    out.extend_from_slice(&(pairs.len() as u32).to_be_bytes());
    for (idx, _) in &pairs {
        out.extend_from_slice(&(*idx as u32).to_be_bytes());
    }
    let ordered: Vec<RdbValue> = pairs.into_iter().map(|(_, v)| v.clone()).collect();
    out.extend_from_slice(&encode_order_key(&ordered));
    out
}

/// Returns `true` when `target_indices` matches the table's PK or a unique B-tree index over
/// order-pushdown column types, so existing row/unique reservations already cover it.
pub(crate) fn is_pk_or_unique_index_key(
    tbl: &TableMeta,
    indexes: &[IndexMeta],
    target_indices: &[usize],
) -> bool {
    if target_indices.is_empty()
        || !target_indices
            .iter()
            .all(|&ti| is_order_pushdown_type(&tbl.columns[ti].col_type))
    {
        return false;
    }
    if !tbl.primary_key_cols.is_empty() && key_cols_match(&tbl.primary_key_cols, target_indices) {
        return true;
    }
    indexes.iter().any(|ix| {
        ix.unique
            && ix.method == IndexMethod::BTree
            && ix
                .columns
                .iter()
                .map(|c| tbl.column_index(c))
                .collect::<Option<Vec<usize>>>()
                .is_some_and(|cols| key_cols_match(&cols, target_indices))
    })
}

impl RdbEngine {
    /// Stream decoded rows of `tbl` via `volume::Snapshot::scan_prefix_iter` merged with active
    /// TX writes (used by bounded `COPY TO STDOUT`, unindexed FK fallback and DDL backfill).
    pub(crate) fn visit_table_rows_stream(
        &self,
        session: &StatementSession<'_>,
        tx_id: Option<RdbTxId>,
        db: &DatabaseMeta,
        tbl: &TableMeta,
        as_of: Option<AsOfPoint>,
        mut visit: impl FnMut(&[u8], &[RdbValue]) -> RdbResult<ControlFlow<()>>,
    ) -> RdbResult<()> {
        session.check_timeout()?;
        let root_db_id = db.parent_db_id.unwrap_or(db.db_id);
        let pfx = table_row_prefix(root_db_id, tbl.table_oid);
        let col_types: Vec<RdbColumnType> =
            tbl.columns.iter().map(|c| c.col_type.clone()).collect();
        let missing_values = self.missing_defaults(tbl);
        let target = TxScanTarget {
            tx_id,
            db,
            root_db_id,
            as_of,
        };
        self.visit_prefix_in_tx(&target, &pfx, volume::tree::MAX_SCAN, |k, raw| {
            session.check_timeout()?;
            let vals = decode_tuple(raw, &col_types, &missing_values, self.slab.as_ref())
                .map_err(RdbError::from_model_error)?;
            session.check_timeout()?;
            visit(k, &vals)
        })?;
        session.check_timeout()
    }

    fn locate_table_key(
        &self,
        session: &StatementSession<'_>,
        lookup: &ParentKeyLookup<'_>,
        casted_vals: &[RdbValue],
        cached_indexes: Option<&[IndexMeta]>,
    ) -> RdbResult<TableKeyLocator> {
        let ParentKeyLookup {
            db,
            root_db_id,
            target_tbl,
            target_indices,
            ..
        } = *lookup;
        let all_pushdown = target_indices
            .iter()
            .all(|&ti| is_order_pushdown_type(&target_tbl.columns[ti].col_type));
        if !all_pushdown {
            return Ok(TableKeyLocator::Scan);
        }
        if !target_tbl.primary_key_cols.is_empty()
            && target_tbl.primary_key_cols.len() == target_indices.len()
            && let Some(ordered) =
                reorder_vals_for_key(&target_tbl.primary_key_cols, target_indices, casted_vals)
        {
            return Ok(TableKeyLocator::RowKey(table_row_key(
                root_db_id,
                target_tbl.table_oid,
                &encode_order_key(&ordered),
            )));
        }

        let loaded_indexes;
        let target_indexes = match cached_indexes {
            Some(ixs) => ixs,
            None => {
                loaded_indexes = self
                    .catalog
                    .list_indexes_for_table(db.db_id, target_tbl.table_oid)?;
                &loaded_indexes
            }
        };
        let mut best_unique: Option<(u32, Vec<u8>)> = None;
        let mut first_non_unique: Option<Vec<u8>> = None;
        for ix in target_indexes.iter().filter(|ix| {
            ix.method == IndexMethod::BTree && ix.columns.len() == target_indices.len()
        }) {
            session.check_timeout()?;
            let Some(ix_cols) = ix
                .columns
                .iter()
                .map(|c| target_tbl.column_index(c))
                .collect::<Option<Vec<usize>>>()
            else {
                continue;
            };
            let Some(ordered) = reorder_vals_for_key(&ix_cols, target_indices, casted_vals) else {
                continue;
            };
            let enc = encode_order_key(&ordered);
            if ix.unique {
                if best_unique
                    .as_ref()
                    .is_none_or(|(best_oid, _)| ix.index_oid < *best_oid)
                {
                    let ik =
                        index_entry_key(root_db_id, target_tbl.table_oid, ix.index_oid, &enc, None);
                    best_unique = Some((ix.index_oid, ik));
                }
            } else if first_non_unique.is_none() {
                let mut pfx = index_prefix(root_db_id, target_tbl.table_oid, ix.index_oid);
                pfx.extend_from_slice(&enc);
                pfx.push(0x00);
                first_non_unique = Some(pfx);
            }
        }
        if let Some((_, ik)) = best_unique {
            return Ok(TableKeyLocator::UniqueIndexKey(ik));
        }
        if let Some(pfx) = first_non_unique {
            return Ok(TableKeyLocator::NonUniqueIndexPrefix(pfx));
        }
        Ok(TableKeyLocator::Scan)
    }

    fn table_key_exists(
        &self,
        session: &StatementSession<'_>,
        lookup: &ParentKeyLookup<'_>,
        casted_vals: &[RdbValue],
        locator: TableKeyLocator,
    ) -> RdbResult<bool> {
        let ParentKeyLookup {
            tx_id,
            db,
            root_db_id,
            target_tbl,
            target_indices,
            ..
        } = *lookup;
        match locator {
            TableKeyLocator::RowKey(key) | TableKeyLocator::UniqueIndexKey(key) => Ok(self
                .read_kv_in_tx(tx_id, db, root_db_id, &key, None)?
                .is_some()),
            TableKeyLocator::NonUniqueIndexPrefix(pfx) => {
                let mut found = false;
                let target = TxScanTarget {
                    tx_id,
                    db,
                    root_db_id,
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
                self.visit_table_rows_stream(session, tx_id, db, target_tbl, None, |_, row| {
                    if target_indices
                        .iter()
                        .zip(casted_vals.iter())
                        .all(|(&ti, v)| row.get(ti) == Some(v))
                    {
                        found = true;
                        return Ok(ControlFlow::Break(()));
                    }
                    Ok(ControlFlow::Continue(()))
                })?;
                Ok(found)
            }
        }
    }

    fn cast_parent_key_vals(lookup: &ParentKeyLookup<'_>) -> RdbResult<Option<Vec<RdbValue>>> {
        if lookup.target_indices.len() != lookup.vals.len() || lookup.vals.is_empty() {
            return Ok(None);
        }
        let mut casted_vals = Vec::with_capacity(lookup.vals.len());
        for (&ti, v) in lookup.target_indices.iter().zip(lookup.vals.iter()) {
            casted_vals.push(cast_value(v, &lookup.target_tbl.columns[ti].col_type)?);
        }
        Ok(Some(casted_vals))
    }

    /// Check whether a row exists in `lookup.target_tbl` matching `(target_indices, vals)`
    /// using `O(1)` PK / unique B-tree index point lookup (0 tuple decodes, 0 TOAST reads!).
    pub(crate) fn check_parent_key_exists(
        &self,
        session: &StatementSession<'_>,
        lookup: &ParentKeyLookup<'_>,
    ) -> RdbResult<bool> {
        session.check_timeout()?;
        let Some(casted_vals) = Self::cast_parent_key_vals(lookup)? else {
            return Ok(false);
        };
        let locator = self.locate_table_key(session, lookup, &casted_vals, None)?;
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
        session.check_timeout()?;
        let Some(casted_vals) = Self::cast_parent_key_vals(lookup)? else {
            return Ok(false);
        };
        let locator = self.locate_table_key(session, lookup, &casted_vals, Some(target_indexes))?;
        let branch = lookup.db.branch_id.as_deref();
        match locator {
            TableKeyLocator::RowKey(key) | TableKeyLocator::UniqueIndexKey(key) => {
                Ok(read_key(snap, branch, None, &key)
                    .map_err(RdbError::from_model_error)?
                    .is_some())
            }
            TableKeyLocator::NonUniqueIndexPrefix(pfx) => {
                let mut found = false;
                visit_prefix_stream(snap, branch, None, &pfx, 1, |_, _| {
                    found = true;
                    Ok(ControlFlow::Break(()))
                })
                .map_err(RdbError::from_model_error)?;
                Ok(found)
            }
            TableKeyLocator::Scan => {
                let pfx = table_row_prefix(lookup.root_db_id, lookup.target_tbl.table_oid);
                let mut found = false;
                let mut user_err: Option<RdbError> = None;
                visit_prefix_stream(
                    snap,
                    branch,
                    None,
                    &pfx,
                    volume::tree::MAX_SCAN,
                    |_, raw| {
                        let step = (|| -> RdbResult<bool> {
                            session.check_timeout()?;
                            let row = decode_tuple(
                                raw,
                                target_col_types,
                                target_missing,
                                self.slab.as_ref(),
                            )
                            .map_err(RdbError::from_model_error)?;
                            Ok(lookup
                                .target_indices
                                .iter()
                                .zip(casted_vals.iter())
                                .all(|(&ti, v)| row.get(ti) == Some(v)))
                        })();
                        match step {
                            Ok(true) => {
                                found = true;
                                Ok(ControlFlow::Break(()))
                            }
                            Ok(false) => Ok(ControlFlow::Continue(())),
                            Err(e) => {
                                user_err = Some(e);
                                Ok(ControlFlow::Break(()))
                            }
                        }
                    },
                )
                .map_err(RdbError::from_model_error)?;
                if let Some(err) = user_err {
                    return Err(err);
                }
                Ok(found)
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
        session.check_timeout()?;
        let Some(casted_vals) = Self::cast_parent_key_vals(lookup)? else {
            return Ok(false);
        };
        let locator = self.locate_table_key(session, lookup, &casted_vals, None)?;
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

    fn visit_merged_in_tx(
        &self,
        target: &TxScanTarget<'_>,
        range: TxWriteRange<'_>,
        mut visit: impl FnMut(&[u8], &[u8]) -> RdbResult<ControlFlow<()>>,
        stream: impl FnOnce(
            &volume::Snapshot,
            &mut dyn FnMut(&[u8], &[u8]) -> model::Result<ControlFlow<()>>,
        ) -> model::Result<()>,
    ) -> RdbResult<()> {
        let tx_entries = self.extract_tx_writes_in_range(target.tx_id, range)?;
        let store = self.store_for_database(target.root_db_id)?;
        let snap = store.snapshot().map_err(RdbError::from_model_error)?;
        let mut tx_idx = 0usize;
        let mut stopped = false;
        let mut user_err: Option<RdbError> = None;

        stream(
            &snap,
            &mut |bk, bv| match merge_step(bk, bv, &tx_entries, &mut tx_idx, &mut visit) {
                Ok(ControlFlow::Continue(())) => Ok(ControlFlow::Continue(())),
                Ok(ControlFlow::Break(())) => {
                    stopped = true;
                    Ok(ControlFlow::Break(()))
                }
                Err(e) => {
                    user_err = Some(e);
                    stopped = true;
                    Ok(ControlFlow::Break(()))
                }
            },
        )
        .map_err(RdbError::from_model_error)?;

        if let Some(err) = user_err {
            return Err(err);
        }
        if !stopped {
            for (tk, tv) in &tx_entries[tx_idx..] {
                if let Some(v) = tv
                    && matches!(visit(tk, v)?, ControlFlow::Break(()))
                {
                    break;
                }
            }
        }
        Ok(())
    }

    pub(super) fn visit_prefix_in_tx(
        &self,
        target: &TxScanTarget<'_>,
        prefix: &[u8],
        page_size: usize,
        visit: impl FnMut(&[u8], &[u8]) -> RdbResult<ControlFlow<()>>,
    ) -> RdbResult<()> {
        self.visit_merged_in_tx(
            target,
            TxWriteRange {
                ssi_prefix: prefix,
                start_key: prefix,
                start_inclusive: true,
                end_key: None,
                end_inclusive: false,
                prefix_mode: true,
            },
            visit,
            |snap, on_entry| {
                visit_prefix_stream(
                    snap,
                    target.db.branch_id.as_deref(),
                    target.as_of,
                    prefix,
                    page_size,
                    on_entry,
                )
            },
        )
    }

    pub(super) fn visit_range_in_tx(
        &self,
        target: &TxScanTarget<'_>,
        ssi_prefix: &[u8],
        spec: RangeScanSpec<'_>,
        visit: impl FnMut(&[u8], &[u8]) -> RdbResult<ControlFlow<()>>,
    ) -> RdbResult<()> {
        self.visit_merged_in_tx(
            target,
            TxWriteRange {
                ssi_prefix,
                start_key: spec.start_key,
                start_inclusive: spec.start_inclusive,
                end_key: spec.end_key,
                end_inclusive: spec.end_inclusive,
                prefix_mode: false,
            },
            visit,
            |snap, on_entry| visit_range_stream(snap, spec, on_entry),
        )
    }

    fn extract_tx_writes_in_range(
        &self,
        tx_id: Option<RdbTxId>,
        range: TxWriteRange<'_>,
    ) -> RdbResult<Vec<TxWriteEntry>> {
        let Some(tid) = tx_id else {
            return Ok(Vec::new());
        };
        self.tx_manager.with_tx_mut(tid, |tx| {
            tx.record_read_prefix(range.ssi_prefix);
            let mut entries = Vec::new();
            if range.prefix_mode {
                let start = Bound::Included(range.start_key.to_vec());
                for (k, v) in tx.writes.range((start, Bound::Unbounded)) {
                    if !k.starts_with(range.start_key) {
                        break;
                    }
                    entries.push((k.clone(), v.clone()));
                }
            } else {
                let start = if range.start_inclusive {
                    Bound::Included(range.start_key.to_vec())
                } else {
                    Bound::Excluded(range.start_key.to_vec())
                };
                let end = match (range.end_key, range.end_inclusive) {
                    (None, _) => Bound::Unbounded,
                    (Some(e), true) => Bound::Included(e.to_vec()),
                    (Some(e), false) => Bound::Excluded(e.to_vec()),
                };
                let bounds_valid = match (&start, &end) {
                    (Bound::Included(s), Bound::Included(e)) => s <= e,
                    (Bound::Included(s), Bound::Excluded(e))
                    | (Bound::Excluded(s), Bound::Included(e))
                    | (Bound::Excluded(s), Bound::Excluded(e)) => s < e,
                    _ => true,
                };
                if bounds_valid {
                    for (k, v) in tx.writes.range((start, end)) {
                        entries.push((k.clone(), v.clone()));
                    }
                }
            }
            Ok(entries)
        })
    }
}

fn merge_step(
    bk: &[u8],
    bv: &[u8],
    tx_entries: &[(Vec<u8>, Option<Vec<u8>>)],
    tx_idx: &mut usize,
    visit: &mut impl FnMut(&[u8], &[u8]) -> RdbResult<ControlFlow<()>>,
) -> RdbResult<ControlFlow<()>> {
    while *tx_idx < tx_entries.len() && tx_entries[*tx_idx].0.as_slice() < bk {
        let (tk, tv) = &tx_entries[*tx_idx];
        *tx_idx += 1;
        if let Some(v) = tv
            && matches!(visit(tk, v)?, ControlFlow::Break(()))
        {
            return Ok(ControlFlow::Break(()));
        }
    }
    if *tx_idx < tx_entries.len() && tx_entries[*tx_idx].0.as_slice() == bk {
        let (_, tv) = &tx_entries[*tx_idx];
        *tx_idx += 1;
        if let Some(v) = tv {
            return visit(bk, v);
        }
        return Ok(ControlFlow::Continue(()));
    }
    visit(bk, bv)
}

fn key_cols_match(key_cols: &[usize], target_indices: &[usize]) -> bool {
    key_cols.len() == target_indices.len() && key_cols.iter().all(|kc| target_indices.contains(kc))
}

fn reorder_vals_for_key(
    key_cols: &[usize],
    target_indices: &[usize],
    vals: &[RdbValue],
) -> Option<Vec<RdbValue>> {
    if key_cols.len() != target_indices.len() {
        return None;
    }
    let mut ordered = Vec::with_capacity(key_cols.len());
    for kc in key_cols {
        let pos = target_indices.iter().position(|ti| ti == kc)?;
        ordered.push(vals[pos].clone());
    }
    Some(ordered)
}
