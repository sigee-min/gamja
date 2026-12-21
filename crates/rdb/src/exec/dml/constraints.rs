//! DML candidate checks, row mutations, index staging, and constraint submodule re-exports.
//!
//! One-way module dependency direction (no sibling cycles or back edges):
//! - `binding`: FK and CHECK constraint binding (metadata-only validation and catalog lookup)
//! - `keys`: primary-key, B-tree index, and uniqueness key construction
//! - `foreign_keys`: statement-level outgoing, self, and inbound FK state and validation
//! - `conflict`: `ON CONFLICT` targeting, conflict-row decoding, and unique-key lookup
//! - `constraints` (this module): candidate checks, row mutations, and index staging

mod binding;
mod conflict;
mod foreign_keys;
mod keys;

pub(crate) use binding::{
    BoundForeignKey, FkDef, FkErrors, bind_check_constraint, bind_foreign_key,
};
pub(super) use binding::{InboundFkTarget, resolve_inbound_fks};
pub(super) use conflict::resolve_conflict_target;
pub(crate) use foreign_keys::PendingInboundFkChecks;
pub(super) use foreign_keys::PendingSelfFkChecks;
pub(super) use keys::collect_unique_btree_keys;

use super::DmlTableCtx;
use crate::{
    catalog::{IndexMeta, IndexMethod, TableConstraint},
    exec::{RdbEngine, table_eval_columns, transaction::StatementSession},
    expr::{EvalContext, EvalRow, as_bool, eval_expr},
    mvcc::{ReservationMode, UniqueConflictPolicy},
    sql::ast::Expr,
    storage::keys::{
        SEQUENCE_VALUE_LEN, decode_sequence_value, encode_order_key, sequence_key, table_row_key,
    },
};
use contracts::rdb::{RdbError, RdbErrorCode, RdbResult, RdbValue};
use std::collections::BTreeSet;

pub(crate) struct CheckConstraintCtx<'a> {
    pub(crate) table: &'a str,
    pub(crate) name: &'a str,
    pub(crate) subject: &'a str,
}

impl CheckConstraintCtx<'_> {
    /// Evaluate a CHECK expression; returns `Ok(false)` on violation, `Ok(true)` for TRUE or UNKNOWN.
    pub(crate) fn eval(
        session: &StatementSession<'_>,
        expr: &Expr,
        erow: &EvalRow<'_>,
        params: &[RdbValue],
        region: &str,
    ) -> RdbResult<bool> {
        let mut outbox = Vec::new();
        let mut ctx = EvalContext {
            session,
            params,
            region,
            outbox: &mut outbox,
        };
        let val = eval_expr(expr, erow, &mut ctx)?;
        session.check_timeout()?;
        Ok(as_bool(&val)? != Some(false))
    }

    pub(crate) fn violation(&self) -> RdbError {
        RdbError::check_violation(format!(
            "{} for relation \"{}\" violates check constraint \"{}\"",
            self.subject, self.table, self.name
        ))
    }
}

pub(super) struct ExistingRow<'a> {
    pub(super) key: &'a [u8],
    pub(super) pk: &'a [u8],
    pub(super) bytes: &'a [u8],
    pub(super) vals: &'a [RdbValue],
}

impl RdbEngine {
    fn read_row_kv(&self, dctx: &DmlTableCtx<'_>, key: &[u8]) -> RdbResult<Option<Vec<u8>>> {
        self.read_kv_in_tx(Some(dctx.tx_id), dctx.db, dctx.root_db_id, key, None)
    }

    fn ensure_unique(&self, dctx: &DmlTableCtx<'_>, key: &[u8], ix: &IndexMeta) -> RdbResult<()> {
        if self.read_row_kv(dctx, key)?.is_some() {
            return Err(RdbError::unique_violation(format!(
                "duplicate key value violates unique index \"{}\"",
                ix.name
            )));
        }
        Ok(())
    }

    pub(super) fn compute_pk_bytes(
        &self,
        dctx: &DmlTableCtx<'_>,
        values: &[RdbValue],
    ) -> RdbResult<Vec<u8>> {
        if let Some(pk) = keys::encode_pk_values(dctx.tbl, values) {
            return Ok(pk);
        }
        let rowid = self.next_sequence_value(dctx, u16::MAX)?;
        Ok(encode_order_key(&[RdbValue::Int8(rowid)]))
    }

    pub(super) fn next_sequence_value(
        &self,
        dctx: &DmlTableCtx<'_>,
        col_idx: u16,
    ) -> RdbResult<i64> {
        let skey = sequence_key(dctx.root_db_id, dctx.tbl.table_oid, col_idx);
        let cur = match self.read_row_kv(dctx, &skey)? {
            None => 0,
            Some(bytes) => decode_sequence_value(&bytes).ok_or_else(|| {
                RdbError::internal(format!(
                    "corrupt sequence counter value for table \"{}\" slot {col_idx} (expected {SEQUENCE_VALUE_LEN} bytes, got {})",
                    dctx.tbl.name,
                    bytes.len()
                ))
            })?,
        };
        let next = cur.checked_add(1).ok_or_else(|| {
            RdbError::new(
                RdbErrorCode::NumericValueOutOfRange,
                format!(
                    "nextval: reached maximum value of sequence for table \"{}\" slot {col_idx}",
                    dctx.tbl.name
                ),
            )
        })?;
        self.tx_manager.with_tx_mut(dctx.tx_id, |tx| {
            tx.stage_put(skey, next.to_be_bytes().to_vec());
            Ok(())
        })?;
        Ok(next)
    }

    pub(super) fn validate_candidate_constraints(
        &self,
        session: &StatementSession<'_>,
        dctx: &DmlTableCtx<'_>,
        values: &[RdbValue],
        params: &[RdbValue],
    ) -> RdbResult<()> {
        session.check_timeout()?;
        for (col, val) in dctx.tbl.columns.iter().zip(values.iter()) {
            if !col.nullable && val.is_null() {
                return Err(RdbError::not_null_violation(format!(
                    "null value in column \"{}\" of relation \"{}\" violates not-null constraint",
                    col.name, dctx.tbl.name
                )));
            }
        }
        let eval_cols = table_eval_columns(dctx.tbl, Some(&dctx.tbl.name));
        let erow = EvalRow {
            columns: &eval_cols,
            values,
        };
        for con in &dctx.tbl.constraints {
            if let TableConstraint::Check { name, expr_sql } = con {
                session.check_timeout()?;
                let expr = bind_check_constraint(&eval_cols, name, expr_sql)?;
                if !CheckConstraintCtx::eval(session, &expr, &erow, params, &self.config.region)? {
                    return Err(CheckConstraintCtx {
                        table: &dctx.tbl.name,
                        name,
                        subject: "new row",
                    }
                    .violation());
                }
            }
        }
        Ok(())
    }

    pub(super) fn validate_row_constraints(
        &self,
        session: &StatementSession<'_>,
        dctx: &DmlTableCtx<'_>,
        values: &[RdbValue],
        params: &[RdbValue],
    ) -> RdbResult<()> {
        self.validate_candidate_constraints(session, dctx, values, params)?;
        let fks = self.bind_table_foreign_keys(session, dctx)?;
        self.validate_bound_fks(session, dctx, &fks, values)
    }

    /// Reserve `old_row_key` (`Exclusive` or `Shared`) and verify that the authoritative row bytes
    /// still match `expected_bytes` so stale `UPDATE` / `DELETE` scans cannot corrupt rows,
    /// overwrite a replacement row after key reuse, or orphan unique index entries.
    fn reserve_and_revalidate_row(
        &self,
        dctx: &DmlTableCtx<'_>,
        old_row_key: &[u8],
        expected_bytes: &[u8],
        mode: ReservationMode,
    ) -> RdbResult<()> {
        let pkey_name = format!("{}_pkey", dctx.tbl.name);
        self.tx_manager.reserve_unique_keys(
            dctx.tx_id,
            &[(old_row_key.to_vec(), pkey_name)],
            mode,
            UniqueConflictPolicy::SerializationFailure,
        )?;
        if self.read_row_kv(dctx, old_row_key)?.as_deref() != Some(expected_bytes) {
            return Err(RdbError::serialization_failure(
                "could not serialize access due to concurrent update or delete",
            ));
        }
        Ok(())
    }

    pub(super) fn replace_row_in_tx(
        &self,
        dctx: &DmlTableCtx<'_>,
        old: ExistingRow<'_>,
        new_vals: &[RdbValue],
        pending_fks: &mut PendingInboundFkChecks,
    ) -> RdbResult<Vec<u8>> {
        let new_pk = keys::encode_pk_values(dctx.tbl, new_vals).unwrap_or_else(|| old.pk.to_vec());
        let new_row_key = table_row_key(dctx.root_db_id, dctx.tbl.table_oid, &new_pk);
        let pk_changed = new_row_key != old.key;
        // Every full-row UPDATE participates in the shared row-mutation boundary and revalidates
        // the exact scanned row bytes under its held reservation:
        // - Tables with secondary B-tree indexes or PK changes take an Exclusive reservation.
        // - In-place PK-unchanged UPDATEs on PK-only tables take a Shared reservation so they
        //   serialize with PK-changing UPDATEs / DELETEs and reject stale scans (including key
        //   reuse) while allowing concurrent in-place READ COMMITTED updates to serialize at
        //   StoreCommitGuard.
        let row_mode = if pk_changed
            || dctx
                .indexes
                .iter()
                .any(|ix| ix.method == IndexMethod::BTree)
        {
            ReservationMode::Exclusive
        } else {
            ReservationMode::Shared
        };
        self.reserve_and_revalidate_row(dctx, old.key, old.bytes, row_mode)?;

        let mut freed_unique_keys = Vec::new();
        let mut claimed_unique_keys = Vec::new();
        if pk_changed {
            claimed_unique_keys.push((new_row_key.clone(), format!("{}_pkey", dctx.tbl.name)));
        }
        let mut unchanged_unique_oids = BTreeSet::new();
        for ix in keys::unique_btree_indexes(dctx.indexes) {
            let old_ik = keys::btree_index_key(dctx.root_db_id, dctx.tbl, ix, &[], old.vals)?;
            let new_ik = keys::btree_index_key(dctx.root_db_id, dctx.tbl, ix, &[], new_vals)?;
            if !pk_changed && old_ik == new_ik {
                unchanged_unique_oids.insert(ix.index_oid);
                continue;
            }
            if let Some(k) = old_ik {
                freed_unique_keys.push((k, ix.name.clone()));
            }
            if let Some(k) = new_ik {
                claimed_unique_keys.push((k, ix.name.clone()));
            }
        }
        self.tx_manager.reserve_unique_keys(
            dctx.tx_id,
            &freed_unique_keys,
            ReservationMode::Exclusive,
            UniqueConflictPolicy::SerializationFailure,
        )?;
        self.reserve_and_record_removed_fk_refs(dctx, old.vals, Some(new_vals), pending_fks)?;
        self.tx_manager.reserve_unique_keys(
            dctx.tx_id,
            &claimed_unique_keys,
            ReservationMode::Exclusive,
            UniqueConflictPolicy::UniqueViolation,
        )?;
        if pk_changed && self.read_row_kv(dctx, &new_row_key)?.is_some() {
            return Err(RdbError::unique_violation(format!(
                "duplicate key value violates primary key constraint on table \"{}\"",
                dctx.tbl.name
            )));
        }

        self.stage_index_entries(dctx, old.pk, old.vals, &unchanged_unique_oids, false)?;
        self.tx_manager.stage_row(
            dctx.tx_id,
            new_row_key.clone(),
            pk_changed.then_some(old.key),
            dctx.tbl.schema_version,
            dctx.col_types,
            new_vals,
        )?;
        self.stage_index_entries(dctx, &new_pk, new_vals, &unchanged_unique_oids, true)?;
        Ok(new_row_key)
    }

    pub(super) fn delete_row_in_tx(
        &self,
        dctx: &DmlTableCtx<'_>,
        row_key: &[u8],
        pk_bytes: &[u8],
        old_bytes: &[u8],
        old_vals: &[RdbValue],
        pending_fks: &mut PendingInboundFkChecks,
    ) -> RdbResult<()> {
        // Always reserve `row_key` exclusively and revalidate the scanned row bytes so DELETE
        // serializes with concurrent PK-unchanged / PK-changing UPDATEs and never leaves stale
        // secondary unique index entries behind.
        self.reserve_and_revalidate_row(dctx, row_key, old_bytes, ReservationMode::Exclusive)?;
        let unique_keys = collect_unique_btree_keys(dctx, old_vals, &BTreeSet::new())?;
        self.tx_manager.reserve_unique_keys(
            dctx.tx_id,
            &unique_keys,
            ReservationMode::Exclusive,
            UniqueConflictPolicy::SerializationFailure,
        )?;
        self.reserve_and_record_removed_fk_refs(dctx, old_vals, None, pending_fks)?;
        self.tx_manager.with_tx_mut(dctx.tx_id, |tx| {
            tx.stage_delete(row_key.to_vec());
            tx.record_staged_schema_version(
                (dctx.root_db_id, dctx.tbl.table_oid),
                dctx.tbl.schema_version,
            );
            Ok(())
        })?;
        self.stage_index_entries(dctx, pk_bytes, old_vals, &BTreeSet::new(), false)
    }

    pub(super) fn write_index_entries_in_tx(
        &self,
        dctx: &DmlTableCtx<'_>,
        pk_bytes: &[u8],
        values: &[RdbValue],
    ) -> RdbResult<()> {
        self.stage_index_entries(dctx, pk_bytes, values, &BTreeSet::new(), true)
    }

    fn stage_index_entries(
        &self,
        dctx: &DmlTableCtx<'_>,
        pk_bytes: &[u8],
        values: &[RdbValue],
        skip_unique_oids: &BTreeSet<u32>,
        insert: bool,
    ) -> RdbResult<()> {
        if insert {
            let unique_keys = collect_unique_btree_keys(dctx, values, skip_unique_oids)?;
            self.tx_manager.reserve_unique_keys(
                dctx.tx_id,
                &unique_keys,
                ReservationMode::Exclusive,
                UniqueConflictPolicy::UniqueViolation,
            )?;
        }
        for ix in dctx.indexes {
            if ix.unique && skip_unique_oids.contains(&ix.index_oid) {
                continue;
            }
            if matches!(ix.method, IndexMethod::Hnsw | IndexMethod::Spfresh) {
                let vec_val = if insert {
                    let cname = ix.columns.first().ok_or_else(|| {
                        RdbError::internal(format!("vector index \"{}\" has no column", ix.name))
                    })?;
                    let cidx = dctx.tbl.column_index(cname).ok_or_else(|| {
                        RdbError::internal(format!(
                            "index \"{}\" references missing column \"{cname}\" on table \"{}\"",
                            ix.name, dctx.tbl.name
                        ))
                    })?;
                    let RdbValue::Vector(vec) = &values[cidx] else {
                        continue;
                    };
                    Some(vec.clone())
                } else {
                    None
                };
                self.tx_manager.with_tx_mut(dctx.tx_id, |tx| {
                    let key = (dctx.db.db_id, ix.index_oid);
                    match vec_val {
                        Some(vec) => tx.stage_vector_upsert(key, pk_bytes.to_vec(), vec),
                        None => tx.stage_vector_delete(key, pk_bytes.to_vec()),
                    }
                    Ok(())
                })?;
                continue;
            }
            let Some(ik) = keys::btree_index_key(dctx.root_db_id, dctx.tbl, ix, pk_bytes, values)?
            else {
                continue;
            };
            if insert && ix.unique {
                self.ensure_unique(dctx, &ik, ix)?;
            }
            self.tx_manager.with_tx_mut(dctx.tx_id, |tx| {
                if insert {
                    tx.stage_put(ik, pk_bytes.to_vec());
                } else {
                    tx.stage_delete(ik);
                }
                Ok(())
            })?;
        }
        Ok(())
    }
}
