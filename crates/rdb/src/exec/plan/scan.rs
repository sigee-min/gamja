//! Streaming prefix/range KV iteration with 2-way active-TX write-buffer merge.
//! `FOREIGN KEY` parent-key lookup and reservation encoding live in [`parent`].

mod parent;
pub(crate) use parent::{ParentKeyLookup, fk_ref_reservation_key, is_pk_or_unique_index_key};

use crate::{
    catalog::{DatabaseMeta, TableMeta},
    exec::{RdbEngine, transaction::StatementSession},
    storage::{
        branch_io::{RangeScanSpec, visit_prefix_stream, visit_range_stream},
        keys::table_row_prefix,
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

enum TxWriteRange<'a> {
    Prefix(&'a [u8]),
    Interval {
        ssi_prefix: &'a [u8],
        start: Bound<&'a [u8]>,
        end: Bound<&'a [u8]>,
    },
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
        let stopped = drive_model_stream(
            |on_entry| stream(&snap, on_entry),
            |bk, bv| merge_step(bk, bv, &tx_entries, &mut tx_idx, &mut visit),
        )?;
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
            TxWriteRange::Prefix(prefix),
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
        let start = if spec.start_inclusive {
            Bound::Included(spec.start_key)
        } else {
            Bound::Excluded(spec.start_key)
        };
        let end = match (spec.end_key, spec.end_inclusive) {
            (None, _) => Bound::Unbounded,
            (Some(e), true) => Bound::Included(e),
            (Some(e), false) => Bound::Excluded(e),
        };
        self.visit_merged_in_tx(
            target,
            TxWriteRange::Interval {
                ssi_prefix,
                start,
                end,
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
            let owned_end;
            let (ssi_prefix, start, end) = match range {
                TxWriteRange::Prefix(prefix) => {
                    owned_end = model::binary::prefix_end(prefix);
                    let end = owned_end
                        .as_deref()
                        .map_or(Bound::Unbounded, Bound::Excluded);
                    (prefix, Bound::Included(prefix), end)
                }
                TxWriteRange::Interval {
                    ssi_prefix,
                    start,
                    end,
                } => (ssi_prefix, start, end),
            };
            tx.record_read_prefix(ssi_prefix);
            let bounds_valid = match (start, end) {
                (Bound::Included(s), Bound::Included(e)) => s <= e,
                (Bound::Included(s), Bound::Excluded(e))
                | (Bound::Excluded(s), Bound::Included(e))
                | (Bound::Excluded(s), Bound::Excluded(e)) => s < e,
                _ => true,
            };
            if !bounds_valid {
                return Ok(Vec::new());
            }
            Ok(tx
                .writes
                .range::<[u8], _>((start, end))
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect())
        })
    }
}

fn drive_model_stream(
    run: impl FnOnce(
        &mut dyn FnMut(&[u8], &[u8]) -> model::Result<ControlFlow<()>>,
    ) -> model::Result<()>,
    mut on_entry: impl FnMut(&[u8], &[u8]) -> RdbResult<ControlFlow<()>>,
) -> RdbResult<bool> {
    let mut stopped = false;
    let mut user_err: Option<RdbError> = None;
    run(&mut |k, v| match on_entry(k, v) {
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
    })
    .map_err(RdbError::from_model_error)?;
    if let Some(err) = user_err {
        return Err(err);
    }
    Ok(stopped)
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
