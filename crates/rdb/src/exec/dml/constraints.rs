//! DML constraint validation, conflict detection, sequences, and secondary/vector index maintenance.

use super::DmlTableCtx;
use crate::{
    catalog::{
        IndexMeta, IndexMethod, RdbCatalog, TableConstraint, TableMeta, types::fk_targets_table,
    },
    exec::{
        RdbEngine,
        plan::{ParentKeyLookup, fk_ref_reservation_key, is_pk_or_unique_index_key},
        table_eval_columns,
        transaction::StatementSession,
    },
    expr::{EvalContext, EvalRow, cast::cast_value, eval_expr, is_truthy},
    mvcc::{ReservationMode, UniqueConflictPolicy},
    sql::{
        ast::{OnConflictAction, OnConflictClause},
        parse_expr_str,
    },
    storage::{
        keys::{encode_order_key, index_entry_key, sequence_key, table_row_key, table_row_prefix},
        tuple::decode_tuple,
    },
};
use contracts::rdb::{RdbError, RdbResult, RdbTxId, RdbValue};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug)]
pub(super) struct InboundFkTarget {
    child_tbl: TableMeta,
    constraint_name: String,
    child_indices: Vec<usize>,
    ref_indices: Vec<usize>,
    fallback_reservation: bool,
}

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

pub(super) fn resolve_inbound_fks(
    catalog: &RdbCatalog,
    db_id: u32,
    tbl: &TableMeta,
    indexes: &[IndexMeta],
) -> RdbResult<Vec<InboundFkTarget>> {
    let mut out = Vec::new();
    for child_tbl in catalog.list_inbound_fk_tables(db_id, &tbl.schema_name, &tbl.name)? {
        for con in &child_tbl.constraints {
            if !fk_targets_table(con, &tbl.schema_name, &tbl.name) {
                continue;
            }
            let TableConstraint::ForeignKey {
                name,
                columns,
                ref_columns,
                ..
            } = con
            else {
                continue;
            };
            let ref_indices: Vec<usize> = if ref_columns.is_empty() {
                tbl.primary_key_cols.clone()
            } else {
                let mut resolved = Vec::with_capacity(ref_columns.len());
                for c in ref_columns {
                    let idx = tbl.column_index(c).ok_or_else(|| {
                        RdbError::foreign_key_violation(format!(
                            "foreign key \"{name}\" on table \"{}\" references missing column \"{c}\" on \"{}\"",
                            child_tbl.name, tbl.name
                        ))
                    })?;
                    resolved.push(idx);
                }
                resolved
            };
            let mut child_indices = Vec::with_capacity(columns.len());
            for c in columns {
                let idx = child_tbl.column_index(c).ok_or_else(|| {
                    RdbError::foreign_key_violation(format!(
                        "foreign key \"{name}\" references missing column \"{c}\" on table \"{}\"",
                        child_tbl.name
                    ))
                })?;
                child_indices.push(idx);
            }
            if ref_indices.is_empty() || ref_indices.len() != child_indices.len() {
                return Err(RdbError::foreign_key_violation(format!(
                    "foreign key \"{name}\" on table \"{}\" has mismatched column count for \"{}\"",
                    child_tbl.name, tbl.name
                )));
            }
            let fallback_reservation = !is_pk_or_unique_index_key(tbl, indexes, &ref_indices);
            out.push(InboundFkTarget {
                child_tbl: child_tbl.clone(),
                constraint_name: name.clone(),
                child_indices,
                ref_indices,
                fallback_reservation,
            });
        }
    }
    Ok(out)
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
    for ix in dctx
        .indexes
        .iter()
        .filter(|i| i.unique && i.method == IndexMethod::BTree)
    {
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

fn unique_btree_entry_key(
    dctx: &DmlTableCtx<'_>,
    ix: &IndexMeta,
    values: &[RdbValue],
) -> RdbResult<Option<Vec<u8>>> {
    if ix.unique && ix.method == IndexMethod::BTree {
        btree_index_key(dctx, ix, &[], values)
    } else {
        Ok(None)
    }
}

pub(super) fn collect_unique_btree_keys(
    dctx: &DmlTableCtx<'_>,
    values: &[RdbValue],
    skip_oids: &BTreeSet<u32>,
) -> RdbResult<Vec<(Vec<u8>, String)>> {
    let mut keys = Vec::new();
    for ix in dctx
        .indexes
        .iter()
        .filter(|ix| !skip_oids.contains(&ix.index_oid))
    {
        if let Some(ik) = unique_btree_entry_key(dctx, ix, values)? {
            keys.push((ik, ix.name.clone()));
        }
    }
    Ok(keys)
}

fn collect_row_unique_keys(
    dctx: &DmlTableCtx<'_>,
    row_key: &[u8],
    values: &[RdbValue],
) -> RdbResult<Vec<(Vec<u8>, String)>> {
    let mut keys = collect_unique_btree_keys(dctx, values, &BTreeSet::new())?;
    keys.push((row_key.to_vec(), format!("{}_pkey", dctx.tbl.name)));
    Ok(keys)
}

impl RdbEngine {
    pub(super) fn compute_pk_bytes(
        &self,
        dctx: &DmlTableCtx<'_>,
        values: &[RdbValue],
    ) -> RdbResult<Vec<u8>> {
        if !dctx.tbl.primary_key_cols.is_empty() {
            let pk_vals: Vec<RdbValue> = dctx
                .tbl
                .primary_key_cols
                .iter()
                .map(|&i| values[i].clone())
                .collect();
            Ok(encode_order_key(&pk_vals))
        } else {
            let rowid = self.next_sequence_value(dctx, u16::MAX)?;
            Ok(encode_order_key(&[RdbValue::Int8(rowid)]))
        }
    }

    pub(super) fn next_sequence_value(
        &self,
        dctx: &DmlTableCtx<'_>,
        col_idx: u16,
    ) -> RdbResult<i64> {
        let skey = sequence_key(dctx.root_db_id, dctx.tbl.table_oid, col_idx);
        let cur =
            match self.read_kv_in_tx(Some(dctx.tx_id), dctx.db, dctx.root_db_id, &skey, None)? {
                Some(bytes) if bytes.len() == 8 => i64::from_be_bytes([
                    bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
                ]),
                _ => 0,
            };
        let next = cur.saturating_add(1);
        self.tx_manager.with_tx_mut(dctx.tx_id, |tx| {
            tx.stage_put(skey, next.to_be_bytes().to_vec());
            Ok(())
        })?;
        Ok(next)
    }

    pub(super) fn validate_row_constraints(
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
        let eval_cols = table_eval_columns(dctx.tbl, None);
        let erow = EvalRow {
            columns: &eval_cols,
            values,
        };
        for con in &dctx.tbl.constraints {
            session.check_timeout()?;
            match con {
                TableConstraint::Check { name, expr_sql } => {
                    let expr = parse_expr_str(expr_sql)?;
                    let mut outbox = Vec::new();
                    let mut ctx = EvalContext {
                        session,
                        params,
                        region: &self.config.region,
                        outbox: &mut outbox,
                    };
                    let val = eval_expr(&expr, &erow, &mut ctx)?;
                    session.check_timeout()?;
                    if !val.is_null() && !is_truthy(&val) {
                        return Err(RdbError::check_violation(format!(
                            "new row for relation \"{}\" violates check constraint \"{name}\"",
                            dctx.tbl.name
                        )));
                    }
                }
                TableConstraint::ForeignKey {
                    name,
                    columns,
                    ref_schema,
                    ref_table,
                    ref_columns,
                } => {
                    let vals: Vec<RdbValue> = columns
                        .iter()
                        .filter_map(|c| dctx.tbl.column_index(c).map(|i| values[i].clone()))
                        .collect();
                    if vals.iter().any(RdbValue::is_null) {
                        continue;
                    }
                    let target_tbl =
                        self.catalog
                            .get_table(dctx.db.db_id, ref_schema, ref_table)?;
                    session.check_timeout()?;
                    let Some(target_tbl) = target_tbl else {
                        return Err(RdbError::foreign_key_violation(format!(
                            "referenced table \"{ref_schema}.{ref_table}\" does not exist"
                        )));
                    };
                    let target_indices: Vec<usize> = if ref_columns.is_empty() {
                        target_tbl.primary_key_cols.clone()
                    } else {
                        ref_columns
                            .iter()
                            .filter_map(|c| target_tbl.column_index(c))
                            .collect()
                    };
                    let found = self.reserve_and_check_parent_key(
                        session,
                        &ParentKeyLookup {
                            tx_id: Some(dctx.tx_id),
                            db: dctx.db,
                            root_db_id: dctx.root_db_id,
                            target_tbl: &target_tbl,
                            target_indices: &target_indices,
                            vals: &vals,
                        },
                        |rkey| {
                            self.tx_manager.reserve_unique_keys(
                                dctx.tx_id,
                                &[(rkey.to_vec(), name.clone())],
                                ReservationMode::Shared,
                                UniqueConflictPolicy::SerializationFailure,
                            )
                        },
                    )?;
                    session.check_timeout()?;
                    if !found {
                        return Err(RdbError::foreign_key_violation(format!(
                            "insert or update on table \"{}\" violates foreign key constraint referencing \"{ref_table}\"",
                            dctx.tbl.name
                        )));
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn find_pk_conflict_row(
        &self,
        dctx: &DmlTableCtx<'_>,
        row_key: &[u8],
    ) -> RdbResult<Option<ConflictRow>> {
        let Some(existing_bytes) =
            self.read_kv_in_tx(Some(dctx.tx_id), dctx.db, dctx.root_db_id, row_key, None)?
        else {
            return Ok(None);
        };
        let prefix = table_row_prefix(dctx.root_db_id, dctx.tbl.table_oid);
        let existing_vals = decode_tuple(
            &existing_bytes,
            dctx.col_types,
            dctx.missing_values,
            self.slab.as_ref(),
        )
        .map_err(RdbError::from_model_error)?;
        let pk = row_key[prefix.len()..].to_vec();
        Ok(Some((row_key.to_vec(), pk, existing_bytes, existing_vals)))
    }

    fn find_index_conflict_row(
        &self,
        dctx: &DmlTableCtx<'_>,
        ix: &IndexMeta,
        values: &[RdbValue],
    ) -> RdbResult<Option<ConflictRow>> {
        let Some(ik) = unique_btree_entry_key(dctx, ix, values)? else {
            return Ok(None);
        };
        let Some(existing_pk) =
            self.read_kv_in_tx(Some(dctx.tx_id), dctx.db, dctx.root_db_id, &ik, None)?
        else {
            return Ok(None);
        };
        let rk = table_row_key(dctx.root_db_id, dctx.tbl.table_oid, &existing_pk);
        let Some(existing_bytes) =
            self.read_kv_in_tx(Some(dctx.tx_id), dctx.db, dctx.root_db_id, &rk, None)?
        else {
            return Ok(None);
        };
        let existing_vals = decode_tuple(
            &existing_bytes,
            dctx.col_types,
            dctx.missing_values,
            self.slab.as_ref(),
        )
        .map_err(RdbError::from_model_error)?;
        Ok(Some((rk, existing_pk, existing_bytes, existing_vals)))
    }

    fn unique_index_entry_exists(
        &self,
        dctx: &DmlTableCtx<'_>,
        ix: &IndexMeta,
        values: &[RdbValue],
    ) -> RdbResult<bool> {
        let Some(ik) = unique_btree_entry_key(dctx, ix, values)? else {
            return Ok(false);
        };
        Ok(self
            .read_kv_in_tx(Some(dctx.tx_id), dctx.db, dctx.root_db_id, &ik, None)?
            .is_some())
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
        let unique_keys = collect_row_unique_keys(dctx, row_key, values)?;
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
                for ix in dctx
                    .indexes
                    .iter()
                    .filter(|i| i.unique && i.method == IndexMethod::BTree)
                {
                    if let Some(row) = self.find_index_conflict_row(dctx, ix, values)? {
                        return Ok(Some(row));
                    }
                }
                return Ok(None);
            }
            None => {}
        }

        if !matches!(target, Some(ConflictTarget::PrimaryKey))
            && self
                .read_kv_in_tx(Some(dctx.tx_id), dctx.db, dctx.root_db_id, row_key, None)?
                .is_some()
        {
            return Err(RdbError::unique_violation(format!(
                "duplicate key value violates primary key constraint on table \"{}\"",
                dctx.tbl.name
            )));
        }
        for ix in dctx
            .indexes
            .iter()
            .filter(|i| i.unique && i.method == IndexMethod::BTree)
        {
            if matches!(target, Some(ConflictTarget::UniqueIndex(t)) if t.index_oid == ix.index_oid)
            {
                continue;
            }
            if self.unique_index_entry_exists(dctx, ix, values)? {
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
        let current = self.read_kv_in_tx(
            Some(dctx.tx_id),
            dctx.db,
            dctx.root_db_id,
            old_row_key,
            None,
        )?;
        if current.as_deref() != Some(expected_bytes) {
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
        db: &crate::catalog::DatabaseMeta,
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
        old_row_key: &[u8],
        old_pk: &[u8],
        old_bytes: &[u8],
        old_vals: &[RdbValue],
        new_vals: &[RdbValue],
        pending_fks: &mut PendingInboundFkChecks,
    ) -> RdbResult<()> {
        let new_pk = if !dctx.tbl.primary_key_cols.is_empty() {
            let pk_vals: Vec<RdbValue> = dctx
                .tbl
                .primary_key_cols
                .iter()
                .map(|&i| new_vals[i].clone())
                .collect();
            encode_order_key(&pk_vals)
        } else {
            old_pk.to_vec()
        };
        let new_row_key = table_row_key(dctx.root_db_id, dctx.tbl.table_oid, &new_pk);
        let pk_changed = new_row_key != old_row_key;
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
        self.reserve_and_revalidate_row(dctx, old_row_key, old_bytes, row_mode)?;

        let mut freed_unique_keys: Vec<(Vec<u8>, String)> = Vec::new();
        let mut claimed_unique_keys: Vec<(Vec<u8>, String)> = Vec::new();
        if pk_changed {
            claimed_unique_keys.push((new_row_key.clone(), format!("{}_pkey", dctx.tbl.name)));
        }
        let mut unchanged_unique_oids = BTreeSet::new();
        for ix in dctx
            .indexes
            .iter()
            .filter(|i| i.unique && i.method == IndexMethod::BTree)
        {
            let old_ik = unique_btree_entry_key(dctx, ix, old_vals)?;
            let new_ik = unique_btree_entry_key(dctx, ix, new_vals)?;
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
        self.reserve_and_record_removed_fk_refs(dctx, old_vals, Some(new_vals), pending_fks)?;
        self.tx_manager.reserve_unique_keys(
            dctx.tx_id,
            &claimed_unique_keys,
            ReservationMode::Exclusive,
            UniqueConflictPolicy::UniqueViolation,
        )?;
        if pk_changed
            && self
                .read_kv_in_tx(
                    Some(dctx.tx_id),
                    dctx.db,
                    dctx.root_db_id,
                    &new_row_key,
                    None,
                )?
                .is_some()
        {
            return Err(RdbError::unique_violation(format!(
                "duplicate key value violates primary key constraint on table \"{}\"",
                dctx.tbl.name
            )));
        }

        self.delete_index_entries_filtered(dctx, old_pk, old_vals, &unchanged_unique_oids)?;
        self.tx_manager.stage_row(
            dctx.tx_id,
            new_row_key,
            pk_changed.then_some(old_row_key),
            dctx.tbl.schema_version,
            dctx.col_types,
            new_vals,
        )?;
        self.write_index_entries_filtered(dctx, &new_pk, new_vals, &unchanged_unique_oids)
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
            Ok(())
        })?;
        self.delete_index_entries_filtered(dctx, pk_bytes, old_vals, &BTreeSet::new())
    }

    pub(super) fn write_index_entries_in_tx(
        &self,
        dctx: &DmlTableCtx<'_>,
        pk_bytes: &[u8],
        values: &[RdbValue],
    ) -> RdbResult<()> {
        self.write_index_entries_filtered(dctx, pk_bytes, values, &BTreeSet::new())
    }

    fn write_index_entries_filtered(
        &self,
        dctx: &DmlTableCtx<'_>,
        pk_bytes: &[u8],
        values: &[RdbValue],
        skip_unique_oids: &BTreeSet<u32>,
    ) -> RdbResult<()> {
        let unique_keys = collect_unique_btree_keys(dctx, values, skip_unique_oids)?;
        self.tx_manager.reserve_unique_keys(
            dctx.tx_id,
            &unique_keys,
            ReservationMode::Exclusive,
            UniqueConflictPolicy::UniqueViolation,
        )?;
        for ix in dctx.indexes {
            if ix.unique && skip_unique_oids.contains(&ix.index_oid) {
                continue;
            }
            if matches!(ix.method, IndexMethod::Hnsw | IndexMethod::Spfresh) {
                let Some(cname) = ix.columns.first() else {
                    return Err(RdbError::internal(format!(
                        "vector index \"{}\" has no column",
                        ix.name
                    )));
                };
                let cidx = dctx.tbl.column_index(cname).ok_or_else(|| {
                    RdbError::internal(format!(
                        "index \"{}\" references missing column \"{cname}\" on table \"{}\"",
                        ix.name, dctx.tbl.name
                    ))
                })?;
                if let RdbValue::Vector(vec) = &values[cidx] {
                    self.tx_manager.with_tx_mut(dctx.tx_id, |tx| {
                        tx.stage_vector_upsert(
                            (dctx.db.db_id, ix.index_oid),
                            pk_bytes.to_vec(),
                            vec.clone(),
                        );
                        Ok(())
                    })?;
                }
                continue;
            }
            let Some(ik) = btree_index_key(dctx, ix, pk_bytes, values)? else {
                continue;
            };
            if ix.unique
                && self
                    .read_kv_in_tx(Some(dctx.tx_id), dctx.db, dctx.root_db_id, &ik, None)?
                    .is_some()
            {
                return Err(RdbError::unique_violation(format!(
                    "duplicate key value violates unique index \"{}\"",
                    ix.name
                )));
            }
            self.tx_manager.with_tx_mut(dctx.tx_id, |tx| {
                tx.stage_put(ik, pk_bytes.to_vec());
                Ok(())
            })?;
        }
        Ok(())
    }

    fn delete_index_entries_filtered(
        &self,
        dctx: &DmlTableCtx<'_>,
        pk_bytes: &[u8],
        old_vals: &[RdbValue],
        skip_unique_oids: &BTreeSet<u32>,
    ) -> RdbResult<()> {
        for ix in dctx.indexes {
            if ix.unique && skip_unique_oids.contains(&ix.index_oid) {
                continue;
            }
            if matches!(ix.method, IndexMethod::Hnsw | IndexMethod::Spfresh) {
                self.tx_manager.with_tx_mut(dctx.tx_id, |tx| {
                    tx.stage_vector_delete((dctx.db.db_id, ix.index_oid), pk_bytes.to_vec());
                    Ok(())
                })?;
                continue;
            }
            let Some(ik) = btree_index_key(dctx, ix, pk_bytes, old_vals)? else {
                continue;
            };
            self.tx_manager.with_tx_mut(dctx.tx_id, |tx| {
                tx.stage_delete(ik);
                Ok(())
            })?;
        }
        Ok(())
    }
}

fn btree_index_key(
    dctx: &DmlTableCtx<'_>,
    ix: &IndexMeta,
    pk_bytes: &[u8],
    values: &[RdbValue],
) -> RdbResult<Option<Vec<u8>>> {
    if ix.columns.is_empty() {
        return Err(RdbError::internal(format!(
            "index \"{}\" on table \"{}\" has no columns",
            ix.name, dctx.tbl.name
        )));
    }
    let mut idx_vals = Vec::with_capacity(ix.columns.len());
    for cname in &ix.columns {
        let cidx = dctx.tbl.column_index(cname).ok_or_else(|| {
            RdbError::internal(format!(
                "index \"{}\" references missing column \"{cname}\" on table \"{}\"",
                ix.name, dctx.tbl.name
            ))
        })?;
        idx_vals.push(values[cidx].clone());
    }
    if ix.unique && idx_vals.iter().any(RdbValue::is_null) {
        return Ok(None);
    }
    Ok(Some(index_entry_key(
        dctx.root_db_id,
        dctx.tbl.table_oid,
        ix.index_oid,
        &encode_order_key(&idx_vals),
        if ix.unique { None } else { Some(pk_bytes) },
    )))
}
