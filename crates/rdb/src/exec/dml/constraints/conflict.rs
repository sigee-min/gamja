//! `ON CONFLICT` targeting, conflict-row decoding, and unique-key conflict lookup.
//!
//! One-way dependency: uses `keys` encoding helpers and `RdbEngine` storage/reservation
//! primitives; no dependency on `foreign_keys`, `binding`, or row-mutation orchestration.

use super::super::DmlTableCtx;
use super::keys;
use crate::{
    catalog::IndexMeta,
    exec::RdbEngine,
    mvcc::{ReservationMode, UniqueConflictPolicy},
    sql::ast::{OnConflictAction, OnConflictClause},
    storage::{
        keys::{table_row_key, table_row_prefix},
        tuple::decode_tuple,
    },
};
use contracts::rdb::{RdbError, RdbResult, RdbValue};
use std::collections::BTreeSet;

pub(in crate::exec::dml) type ConflictRow = (Vec<u8>, Vec<u8>, Vec<u8>, Vec<RdbValue>);

#[derive(Clone, Copy)]
pub(in crate::exec::dml) enum ConflictTarget<'a> {
    Any,
    PrimaryKey,
    UniqueIndex(&'a IndexMeta),
}

pub(in crate::exec::dml) fn resolve_conflict_target<'a>(
    dctx: &'a DmlTableCtx<'a>,
    on_conflict: &OnConflictClause,
) -> RdbResult<ConflictTarget<'a>> {
    if on_conflict.target_columns.is_empty() {
        return match on_conflict.action {
            OnConflictAction::DoNothing => Ok(ConflictTarget::Any),
            OnConflictAction::DoUpdate(_) => Err(RdbError::syntax(
                "ON CONFLICT DO UPDATE requires a conflict target",
            )),
        };
    }
    let mut target_set = BTreeSet::new();
    for col in &on_conflict.target_columns {
        let idx = dctx.tbl.column_index(col).ok_or_else(|| {
            RdbError::undefined_column(format!("column \"{col}\" does not exist"))
        })?;
        if !target_set.insert(idx) {
            return Err(RdbError::syntax(format!(
                "duplicate column \"{col}\" in ON CONFLICT target"
            )));
        }
    }
    let pk_set: BTreeSet<usize> = dctx.tbl.primary_key_cols.iter().copied().collect();
    if !pk_set.is_empty() && pk_set == target_set {
        return Ok(ConflictTarget::PrimaryKey);
    }
    for ix in keys::unique_btree_indexes(dctx.indexes) {
        let ix_set: BTreeSet<usize> = ix
            .columns
            .iter()
            .filter_map(|c| dctx.tbl.column_index(c))
            .collect();
        if ix_set.len() == ix.columns.len() && ix_set == target_set {
            return Ok(ConflictTarget::UniqueIndex(ix));
        }
    }
    Err(RdbError::syntax(
        "there is no unique or exclusion constraint matching the ON CONFLICT specification",
    ))
}

impl RdbEngine {
    fn read_kv(&self, dctx: &DmlTableCtx<'_>, key: &[u8]) -> RdbResult<Option<Vec<u8>>> {
        self.read_kv_in_tx(Some(dctx.tx_id), dctx.db, dctx.root_db_id, key, None)
    }

    fn load_conflict_row(
        &self,
        dctx: &DmlTableCtx<'_>,
        row_key: Vec<u8>,
        pk: Vec<u8>,
    ) -> RdbResult<Option<ConflictRow>> {
        let Some(existing_bytes) = self.read_kv(dctx, &row_key)? else {
            return Ok(None);
        };
        let existing_vals = decode_tuple(
            &existing_bytes,
            dctx.col_types,
            dctx.missing_values,
            self.slab.as_ref(),
        )
        .map_err(RdbError::from_model_error)?;
        Ok(Some((row_key, pk, existing_bytes, existing_vals)))
    }

    fn find_pk_conflict_row(
        &self,
        dctx: &DmlTableCtx<'_>,
        row_key: &[u8],
    ) -> RdbResult<Option<ConflictRow>> {
        let prefix = table_row_prefix(dctx.root_db_id, dctx.tbl.table_oid);
        self.load_conflict_row(dctx, row_key.to_vec(), row_key[prefix.len()..].to_vec())
    }

    fn find_index_conflict_row(
        &self,
        dctx: &DmlTableCtx<'_>,
        ix: &IndexMeta,
        values: &[RdbValue],
    ) -> RdbResult<Option<ConflictRow>> {
        let Some(ik) = keys::btree_index_key(dctx.root_db_id, dctx.tbl, ix, &[], values)? else {
            return Ok(None);
        };
        let Some(existing_pk) = self.read_kv(dctx, &ik)? else {
            return Ok(None);
        };
        let rk = table_row_key(dctx.root_db_id, dctx.tbl.table_oid, &existing_pk);
        self.load_conflict_row(dctx, rk, existing_pk)
    }

    pub(in crate::exec::dml) fn find_conflict_row(
        &self,
        dctx: &DmlTableCtx<'_>,
        row_key: &[u8],
        values: &[RdbValue],
        target: Option<ConflictTarget<'_>>,
    ) -> RdbResult<Option<ConflictRow>> {
        // Reserve the primary key and all non-null unique B-tree index keys in canonical order
        // BEFORE checking storage so concurrent transactions cannot both observe a key as absent.
        let mut unique_keys = keys::collect_unique_btree_keys(dctx, values, &BTreeSet::new())?;
        unique_keys.push((row_key.to_vec(), format!("{}_pkey", dctx.tbl.name)));
        self.tx_manager.reserve_unique_keys(
            dctx.tx_id,
            &unique_keys,
            ReservationMode::Exclusive,
            UniqueConflictPolicy::UniqueViolation,
        )?;

        let found = match target {
            Some(ConflictTarget::PrimaryKey) => self.find_pk_conflict_row(dctx, row_key)?,
            Some(ConflictTarget::UniqueIndex(ix)) => {
                self.find_index_conflict_row(dctx, ix, values)?
            }
            Some(ConflictTarget::Any) => {
                let mut row = self.find_pk_conflict_row(dctx, row_key)?;
                let mut indexes = keys::unique_btree_indexes(dctx.indexes);
                while row.is_none()
                    && let Some(ix) = indexes.next()
                {
                    row = self.find_index_conflict_row(dctx, ix, values)?;
                }
                return Ok(row);
            }
            None => None,
        };
        if found.is_some() {
            return Ok(found);
        }

        if !matches!(target, Some(ConflictTarget::PrimaryKey))
            && self.read_kv(dctx, row_key)?.is_some()
        {
            return Err(RdbError::unique_violation(format!(
                "duplicate key value violates primary key constraint on table \"{}\"",
                dctx.tbl.name
            )));
        }
        for ix in keys::unique_btree_indexes(dctx.indexes) {
            if matches!(target, Some(ConflictTarget::UniqueIndex(t)) if t.index_oid == ix.index_oid)
            {
                continue;
            }
            if let Some(ik) = keys::btree_index_key(dctx.root_db_id, dctx.tbl, ix, &[], values)?
                && self.read_kv(dctx, &ik)?.is_some()
            {
                return Err(RdbError::unique_violation(format!(
                    "duplicate key value violates unique index \"{}\"",
                    ix.name
                )));
            }
        }
        Ok(None)
    }
}
