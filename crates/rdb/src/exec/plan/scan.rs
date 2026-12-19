//! Streaming prefix/range KV iteration with 2-way active-TX write-buffer merge
//! and `O(1)` / `O(log N + 1)` `FOREIGN KEY` parent-key existence checks.

use super::is_order_pushdown_type;
use crate::{
    catalog::{DatabaseMeta, IndexMethod, TableMeta},
    exec::{RdbEngine, transaction::StatementSession},
    expr::cast::cast_value,
    storage::{
        branch_io::{RangeScanSpec, visit_prefix_stream, visit_range_stream},
        keys::{encode_order_key, index_entry_key, index_prefix, table_row_key, table_row_prefix},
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

    /// Check whether a parent row exists in `lookup.target_tbl` matching `(target_indices, vals)`
    /// using `O(1)` PK / unique B-tree index point lookup (0 tuple decodes, 0 TOAST reads!).
    pub(crate) fn check_parent_key_exists(
        &self,
        session: &StatementSession<'_>,
        lookup: &ParentKeyLookup<'_>,
    ) -> RdbResult<bool> {
        session.check_timeout()?;
        let ParentKeyLookup {
            tx_id,
            db,
            root_db_id,
            target_tbl,
            target_indices,
            vals,
        } = *lookup;
        if target_indices.len() != vals.len() || vals.is_empty() {
            return Ok(false);
        }
        let mut casted_vals = Vec::with_capacity(vals.len());
        for (&ti, v) in target_indices.iter().zip(vals.iter()) {
            casted_vals.push(cast_value(v, &target_tbl.columns[ti].col_type)?);
        }
        let all_pushdown = target_indices
            .iter()
            .all(|&ti| is_order_pushdown_type(&target_tbl.columns[ti].col_type));

        if all_pushdown
            && !target_tbl.primary_key_cols.is_empty()
            && target_tbl.primary_key_cols.len() == target_indices.len()
            && let Some(ordered) =
                reorder_vals_for_key(&target_tbl.primary_key_cols, target_indices, &casted_vals)
        {
            let rk = table_row_key(
                root_db_id,
                target_tbl.table_oid,
                &encode_order_key(&ordered),
            );
            return Ok(self
                .read_kv_in_tx(tx_id, db, root_db_id, &rk, None)?
                .is_some());
        }

        if all_pushdown {
            let target_indexes = self
                .catalog
                .list_indexes_for_table(db.db_id, target_tbl.table_oid)?;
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
                let Some(ordered) = reorder_vals_for_key(&ix_cols, target_indices, &casted_vals)
                else {
                    continue;
                };
                let enc = encode_order_key(&ordered);
                if ix.unique {
                    let ik =
                        index_entry_key(root_db_id, target_tbl.table_oid, ix.index_oid, &enc, None);
                    return Ok(self
                        .read_kv_in_tx(tx_id, db, root_db_id, &ik, None)?
                        .is_some());
                }
                let mut pfx = index_prefix(root_db_id, target_tbl.table_oid, ix.index_oid);
                pfx.extend_from_slice(&enc);
                pfx.push(0x00);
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
                return Ok(found);
            }
        }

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

fn reorder_vals_for_key(
    key_cols: &[usize],
    target_indices: &[usize],
    vals: &[RdbValue],
) -> Option<Vec<RdbValue>> {
    let mut ordered = Vec::with_capacity(key_cols.len());
    for kc in key_cols {
        let pos = target_indices.iter().position(|ti| ti == kc)?;
        ordered.push(vals[pos].clone());
    }
    Some(ordered)
}
