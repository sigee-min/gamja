//! DML constraint validation, conflict detection, sequences, and secondary/vector index maintenance.
//!
//! One-way module dependency direction (no sibling cycles):
//! - `binding`: FK and CHECK constraint binding (metadata-only validation and catalog lookup)
//! - `keys`: primary-key, B-tree index, and uniqueness key construction
//! - `constraints` (this module): transactional reservations, pending inbound FK checks, and writes

mod binding;
mod keys;

pub(crate) use binding::{
    BoundForeignKey, FkDef, FkErrors, bind_check_constraint, bind_foreign_key,
};
pub(super) use binding::{InboundFkTarget, resolve_inbound_fks};
pub(super) use keys::collect_unique_btree_keys;

use super::DmlTableCtx;
use crate::{
    catalog::{DatabaseMeta, IndexMeta, IndexMethod, TableConstraint, TableMeta},
    exec::{
        RdbEngine,
        plan::{ParentKeyLookup, fk_ref_reservation_key},
        table_eval_columns,
        transaction::StatementSession,
    },
    expr::{EvalContext, EvalRow, as_bool, cast::cast_value, eval_expr},
    mvcc::{ReservationMode, UniqueConflictPolicy},
    sql::ast::{Expr, OnConflictAction, OnConflictClause},
    storage::{
        keys::{sequence_key, table_row_key, table_row_prefix},
        tuple::decode_tuple,
    },
};
use contracts::rdb::{RdbError, RdbResult, RdbTxId, RdbValue};
use std::collections::{BTreeMap, BTreeSet};

struct ParentPendingFks {
    parent_tbl: TableMeta,
    targets: Vec<InboundFkTarget>,
    removed: Vec<(usize, Vec<RdbValue>)>,
}

/// Removed or replaced parent reference keys collected during a statement (or branch merge page)
/// and validated against the transaction-visible state before commit/statement completion.
#[derive(Default)]
pub(crate) struct PendingInboundFkChecks {
    by_parent: BTreeMap<u32, ParentPendingFks>,
}

impl PendingInboundFkChecks {
    fn record(
        &mut self,
        parent_tbl: &TableMeta,
        targets: &[InboundFkTarget],
        entries: Vec<(usize, Vec<RdbValue>)>,
    ) {
        if entries.is_empty() {
            return;
        }
        let group = self
            .by_parent
            .entry(parent_tbl.table_oid)
            .or_insert_with(|| ParentPendingFks {
                parent_tbl: parent_tbl.clone(),
                targets: targets.to_vec(),
                removed: Vec::new(),
            });
        for entry in entries {
            if !group.removed.contains(&entry) {
                group.removed.push(entry);
            }
        }
    }
}

#[derive(Default)]
pub(super) struct PendingSelfFkChecks {
    fks: Vec<BoundForeignKey>,
    // Keyed by current row_key so ON CONFLICT DO UPDATE replaces superseded checks
    // instead of validating values overwritten within the same statement.
    rows: BTreeMap<Vec<u8>, Vec<RdbValue>>,
}

impl PendingSelfFkChecks {
    pub(super) fn is_enabled(&self) -> bool {
        !self.fks.is_empty()
    }

    pub(super) fn record_row(&mut self, row_key: Vec<u8>, values: Vec<RdbValue>) {
        if self.is_enabled() {
            self.rows.insert(row_key, values);
        }
    }

    pub(super) fn replace_row(&mut self, old_key: &[u8], new_key: Vec<u8>, values: Vec<RdbValue>) {
        if self.is_enabled() {
            self.rows.remove(old_key);
            self.rows.insert(new_key, values);
        }
    }
}

pub(crate) struct CheckConstraintCtx<'a> {
    pub(crate) table: &'a str,
    pub(crate) name: &'a str,
    pub(crate) subject: &'a str,
}

pub(super) struct ExistingRow<'a> {
    pub(super) key: &'a [u8],
    pub(super) pk: &'a [u8],
    pub(super) bytes: &'a [u8],
    pub(super) vals: &'a [RdbValue],
}

pub(crate) fn eval_check_expr(
    session: &StatementSession<'_>,
    expr: &Expr,
    erow: &EvalRow<'_>,
    params: &[RdbValue],
    region: &str,
    target: CheckConstraintCtx<'_>,
) -> RdbResult<()> {
    let mut outbox = Vec::new();
    let mut ctx = EvalContext {
        session,
        params,
        region,
        outbox: &mut outbox,
    };
    let val = eval_expr(expr, erow, &mut ctx)?;
    session.check_timeout()?;
    if as_bool(&val)? == Some(false) {
        return Err(RdbError::check_violation(format!(
            "{} for relation \"{}\" violates check constraint \"{}\"",
            target.subject, target.table, target.name
        )));
    }
    Ok(())
}

fn cast_ref_vals_for_child(
    parent_tbl: &TableMeta,
    child_tbl: &TableMeta,
    ref_indices: &[usize],
    child_indices: &[usize],
    ref_vals: &[RdbValue],
) -> RdbResult<Option<Vec<RdbValue>>> {
    let mut out = Vec::with_capacity(ref_vals.len());
    for ((&ri, &ci), val) in ref_indices
        .iter()
        .zip(child_indices.iter())
        .zip(ref_vals.iter())
    {
        let ptype = &parent_tbl.columns[ri].col_type;
        let ctype = &child_tbl.columns[ci].col_type;
        if ptype == ctype {
            out.push(val.clone());
            continue;
        }
        let Ok(casted) = cast_value(val, ctype) else {
            return Ok(None);
        };
        let Ok(roundtrip) = cast_value(&casted, ptype) else {
            return Ok(None);
        };
        if roundtrip != *val {
            return Ok(None);
        }
        out.push(casted);
    }
    Ok(Some(out))
}

pub(super) type ConflictRow = (Vec<u8>, Vec<u8>, Vec<u8>, Vec<RdbValue>);

#[derive(Clone, Copy)]
pub(super) enum ConflictTarget<'a> {
    Any,
    PrimaryKey,
    UniqueIndex(&'a IndexMeta),
}

pub(super) fn resolve_conflict_target<'a>(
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
    fn read_row_kv(&self, dctx: &DmlTableCtx<'_>, key: &[u8]) -> RdbResult<Option<Vec<u8>>> {
        self.read_kv_in_tx(Some(dctx.tx_id), dctx.db, dctx.root_db_id, key, None)
    }

    fn decode_conflict_row(
        &self,
        dctx: &DmlTableCtx<'_>,
        row_key: Vec<u8>,
        pk: Vec<u8>,
        existing_bytes: Vec<u8>,
    ) -> RdbResult<ConflictRow> {
        let existing_vals = decode_tuple(
            &existing_bytes,
            dctx.col_types,
            dctx.missing_values,
            self.slab.as_ref(),
        )
        .map_err(RdbError::from_model_error)?;
        Ok((row_key, pk, existing_bytes, existing_vals))
    }

    fn find_pk_conflict_row(
        &self,
        dctx: &DmlTableCtx<'_>,
        row_key: &[u8],
    ) -> RdbResult<Option<ConflictRow>> {
        let Some(existing_bytes) = self.read_row_kv(dctx, row_key)? else {
            return Ok(None);
        };
        let prefix = table_row_prefix(dctx.root_db_id, dctx.tbl.table_oid);
        let pk = row_key[prefix.len()..].to_vec();
        self.decode_conflict_row(dctx, row_key.to_vec(), pk, existing_bytes)
            .map(Some)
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
        let Some(existing_pk) = self.read_row_kv(dctx, &ik)? else {
            return Ok(None);
        };
        let rk = table_row_key(dctx.root_db_id, dctx.tbl.table_oid, &existing_pk);
        let Some(existing_bytes) = self.read_row_kv(dctx, &rk)? else {
            return Ok(None);
        };
        self.decode_conflict_row(dctx, rk, existing_pk, existing_bytes)
            .map(Some)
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
        Ok(crate::storage::keys::encode_order_key(&[RdbValue::Int8(
            rowid,
        )]))
    }

    pub(super) fn next_sequence_value(
        &self,
        dctx: &DmlTableCtx<'_>,
        col_idx: u16,
    ) -> RdbResult<i64> {
        let skey = sequence_key(dctx.root_db_id, dctx.tbl.table_oid, col_idx);
        let cur = self
            .read_row_kv(dctx, &skey)?
            .and_then(|b| b.try_into().ok().map(i64::from_be_bytes))
            .unwrap_or(0);
        let next = cur.saturating_add(1);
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
                eval_check_expr(
                    session,
                    &expr,
                    &erow,
                    params,
                    &self.config.region,
                    CheckConstraintCtx {
                        table: &dctx.tbl.name,
                        name,
                        subject: "new row",
                    },
                )?;
            }
        }
        Ok(())
    }

    fn bind_table_foreign_keys(
        &self,
        session: &StatementSession<'_>,
        dctx: &DmlTableCtx<'_>,
    ) -> RdbResult<Vec<BoundForeignKey>> {
        let mut out = Vec::new();
        for con in &dctx.tbl.constraints {
            let TableConstraint::ForeignKey {
                name,
                columns,
                ref_schema,
                ref_table,
                ref_columns,
            } = con
            else {
                continue;
            };
            session.check_timeout()?;
            out.push(bind_foreign_key(
                &self.catalog,
                dctx.db.db_id,
                dctx.tbl,
                FkDef {
                    name,
                    columns,
                    ref_schema,
                    ref_table,
                    ref_columns,
                },
                FkErrors {
                    missing_parent: RdbError::foreign_key_violation,
                    missing_col: RdbError::foreign_key_violation,
                    invalid_def: RdbError::foreign_key_violation,
                },
            )?);
            session.check_timeout()?;
        }
        Ok(out)
    }

    pub(super) fn split_insert_foreign_keys(
        &self,
        session: &StatementSession<'_>,
        dctx: &DmlTableCtx<'_>,
    ) -> RdbResult<(Vec<BoundForeignKey>, PendingSelfFkChecks)> {
        let mut cross_table = Vec::new();
        let mut self_ref = Vec::new();
        let self_key = dctx.tbl.storage_key();
        for fk in self.bind_table_foreign_keys(session, dctx)? {
            if fk.target_tbl.storage_key() == self_key {
                self_ref.push(fk);
            } else {
                cross_table.push(fk);
            }
        }
        Ok((
            cross_table,
            PendingSelfFkChecks {
                fks: self_ref,
                rows: BTreeMap::new(),
            },
        ))
    }

    pub(super) fn validate_bound_fks(
        &self,
        session: &StatementSession<'_>,
        dctx: &DmlTableCtx<'_>,
        fks: &[BoundForeignKey],
        values: &[RdbValue],
    ) -> RdbResult<()> {
        for fk in fks {
            session.check_timeout()?;
            let vals: Vec<RdbValue> = fk
                .child_indices
                .iter()
                .map(|&i| values[i].clone())
                .collect();
            if vals.iter().any(RdbValue::is_null) {
                continue;
            }
            let found = self.reserve_and_check_parent_key(
                session,
                &ParentKeyLookup {
                    tx_id: Some(dctx.tx_id),
                    db: dctx.db,
                    root_db_id: dctx.root_db_id,
                    target_tbl: &fk.target_tbl,
                    target_indices: &fk.ref_indices,
                    vals: &vals,
                },
                |rkey| {
                    self.tx_manager.reserve_unique_keys(
                        dctx.tx_id,
                        &[(rkey.to_vec(), fk.name.clone())],
                        ReservationMode::Shared,
                        UniqueConflictPolicy::SerializationFailure,
                    )
                },
            )?;
            session.check_timeout()?;
            if !found {
                return Err(RdbError::foreign_key_violation(format!(
                    "insert or update on table \"{}\" violates foreign key constraint referencing \"{}\"",
                    dctx.tbl.name, fk.target_tbl.name
                )));
            }
        }
        Ok(())
    }

    pub(super) fn validate_pending_self_fks(
        &self,
        session: &StatementSession<'_>,
        dctx: &DmlTableCtx<'_>,
        pending: &PendingSelfFkChecks,
    ) -> RdbResult<()> {
        for values in pending.rows.values() {
            self.validate_bound_fks(session, dctx, &pending.fks, values)?;
        }
        Ok(())
    }

    pub(super) fn validate_foreign_keys(
        &self,
        session: &StatementSession<'_>,
        dctx: &DmlTableCtx<'_>,
        values: &[RdbValue],
    ) -> RdbResult<()> {
        let fks = self.bind_table_foreign_keys(session, dctx)?;
        self.validate_bound_fks(session, dctx, &fks, values)
    }

    pub(super) fn validate_row_constraints(
        &self,
        session: &StatementSession<'_>,
        dctx: &DmlTableCtx<'_>,
        values: &[RdbValue],
        params: &[RdbValue],
    ) -> RdbResult<()> {
        self.validate_candidate_constraints(session, dctx, values, params)?;
        self.validate_foreign_keys(session, dctx, values)
    }

    pub(super) fn find_conflict_row(
        &self,
        dctx: &DmlTableCtx<'_>,
        row_key: &[u8],
        values: &[RdbValue],
        target: Option<ConflictTarget<'_>>,
    ) -> RdbResult<Option<ConflictRow>> {
        // Reserve the primary key and all non-null unique B-tree index keys in canonical order
        // BEFORE checking storage so concurrent transactions cannot both observe a key as absent.
        let mut unique_keys = collect_unique_btree_keys(dctx, values, &BTreeSet::new())?;
        unique_keys.push((row_key.to_vec(), format!("{}_pkey", dctx.tbl.name)));
        self.tx_manager.reserve_unique_keys(
            dctx.tx_id,
            &unique_keys,
            ReservationMode::Exclusive,
            UniqueConflictPolicy::UniqueViolation,
        )?;

        match target {
            Some(ConflictTarget::PrimaryKey) => {
                if let Some(row) = self.find_pk_conflict_row(dctx, row_key)? {
                    return Ok(Some(row));
                }
            }
            Some(ConflictTarget::UniqueIndex(target_ix)) => {
                if let Some(row) = self.find_index_conflict_row(dctx, target_ix, values)? {
                    return Ok(Some(row));
                }
            }
            Some(ConflictTarget::Any) => {
                if let Some(row) = self.find_pk_conflict_row(dctx, row_key)? {
                    return Ok(Some(row));
                }
                for ix in keys::unique_btree_indexes(dctx.indexes) {
                    if let Some(row) = self.find_index_conflict_row(dctx, ix, values)? {
                        return Ok(Some(row));
                    }
                }
                return Ok(None);
            }
            None => {}
        }

        if !matches!(target, Some(ConflictTarget::PrimaryKey))
            && self.read_row_kv(dctx, row_key)?.is_some()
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
                && self.read_row_kv(dctx, &ik)?.is_some()
            {
                return Err(RdbError::unique_violation(format!(
                    "duplicate key value violates unique index \"{}\"",
                    ix.name
                )));
            }
        }
        Ok(None)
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

    fn reserve_and_record_removed_fk_refs(
        &self,
        dctx: &DmlTableCtx<'_>,
        old_vals: &[RdbValue],
        new_vals: Option<&[RdbValue]>,
        pending_fks: &mut PendingInboundFkChecks,
    ) -> RdbResult<()> {
        if dctx.inbound_fks.is_empty() {
            return Ok(());
        }
        let mut fallback_keys = Vec::new();
        let mut entries = Vec::new();
        for (fk_idx, target) in dctx.inbound_fks.iter().enumerate() {
            let old_ref_vals: Vec<RdbValue> = target
                .ref_indices
                .iter()
                .map(|&i| old_vals[i].clone())
                .collect();
            if old_ref_vals.iter().any(RdbValue::is_null) {
                continue;
            }
            if let Some(nv) = new_vals {
                let unchanged = target
                    .ref_indices
                    .iter()
                    .zip(old_ref_vals.iter())
                    .all(|(&i, ov)| nv[i] == *ov);
                if unchanged {
                    continue;
                }
            }
            if target.fallback_reservation {
                fallback_keys.push((
                    fk_ref_reservation_key(
                        dctx.root_db_id,
                        dctx.tbl.table_oid,
                        &target.ref_indices,
                        &old_ref_vals,
                    ),
                    target.constraint_name.clone(),
                ));
            }
            entries.push((fk_idx, old_ref_vals));
        }
        if !fallback_keys.is_empty() {
            self.tx_manager.reserve_unique_keys(
                dctx.tx_id,
                &fallback_keys,
                ReservationMode::Exclusive,
                UniqueConflictPolicy::SerializationFailure,
            )?;
        }
        pending_fks.record(dctx.tbl, dctx.inbound_fks, entries);
        Ok(())
    }

    pub(super) fn validate_pending_inbound_fks(
        &self,
        session: &StatementSession<'_>,
        db: &DatabaseMeta,
        root_db_id: u32,
        tx_id: RdbTxId,
        pending_fks: &PendingInboundFkChecks,
    ) -> RdbResult<()> {
        for group in pending_fks.by_parent.values() {
            for (fk_idx, ref_vals) in &group.removed {
                session.check_timeout()?;
                let target = &group.targets[*fk_idx];
                if self.check_parent_key_exists(
                    session,
                    &ParentKeyLookup {
                        tx_id: Some(tx_id),
                        db,
                        root_db_id,
                        target_tbl: &group.parent_tbl,
                        target_indices: &target.ref_indices,
                        vals: ref_vals,
                    },
                )? {
                    continue;
                }
                let Some(child_vals) = cast_ref_vals_for_child(
                    &group.parent_tbl,
                    &target.child_tbl,
                    &target.ref_indices,
                    &target.child_indices,
                    ref_vals,
                )?
                else {
                    continue;
                };
                if self.check_parent_key_exists(
                    session,
                    &ParentKeyLookup {
                        tx_id: Some(tx_id),
                        db,
                        root_db_id,
                        target_tbl: &target.child_tbl,
                        target_indices: &target.child_indices,
                        vals: &child_vals,
                    },
                )? {
                    let msg = if target.constraint_name.is_empty() {
                        format!(
                            "update or delete on table \"{}\" violates foreign key constraint on table \"{}\"",
                            group.parent_tbl.name, target.child_tbl.name
                        )
                    } else {
                        format!(
                            "update or delete on table \"{}\" violates foreign key constraint \"{}\" on table \"{}\"",
                            group.parent_tbl.name, target.constraint_name, target.child_tbl.name
                        )
                    };
                    return Err(RdbError::foreign_key_violation(msg));
                }
            }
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
        let has_btree_index = dctx
            .indexes
            .iter()
            .any(|ix| ix.method == IndexMethod::BTree);

        // Every full-row UPDATE participates in the shared row-mutation boundary and revalidates
        // the exact scanned row bytes under its held reservation:
        // - Tables with secondary B-tree indexes or PK changes take an Exclusive reservation.
        // - In-place PK-unchanged UPDATEs on PK-only tables take a Shared reservation so they
        //   serialize with PK-changing UPDATEs / DELETEs and reject stale scans (including key
        //   reuse) while allowing concurrent in-place READ COMMITTED updates to serialize at
        //   StoreCommitGuard.
        let row_mode = if pk_changed || has_btree_index {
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
            if insert && ix.unique && self.read_row_kv(dctx, &ik)?.is_some() {
                return Err(RdbError::unique_violation(format!(
                    "duplicate key value violates unique index \"{}\"",
                    ix.name
                )));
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
