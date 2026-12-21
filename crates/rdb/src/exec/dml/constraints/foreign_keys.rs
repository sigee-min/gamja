//! Statement-level outgoing, self-referencing, and inbound foreign-key state and validation.
//!
//! One-way dependency: uses `binding` metadata helpers and `RdbEngine` storage/reservation
//! primitives; no dependency on `conflict` or row-mutation orchestration.

use super::super::DmlTableCtx;
use super::binding::{BoundForeignKey, FkDef, FkErrors, InboundFkTarget, bind_foreign_key};
use crate::{
    catalog::{DatabaseMeta, TableConstraint, TableMeta},
    exec::{
        RdbEngine,
        plan::{ParentKeyLookup, fk_ref_reservation_key},
        transaction::StatementSession,
    },
    expr::cast::{cast_value, sql_key_eq},
    mvcc::{ReservationMode, UniqueConflictPolicy},
};
use contracts::rdb::{RdbError, RdbResult, RdbTxId, RdbValue};
use std::collections::BTreeMap;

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

#[derive(Default)]
pub(in crate::exec::dml) struct PendingSelfFkChecks {
    fks: Vec<BoundForeignKey>,
    // Keyed by final row_key so UPDATE / ON CONFLICT DO UPDATE replaces superseded checks
    // instead of validating values overwritten within the same statement.
    rows: BTreeMap<Vec<u8>, Vec<RdbValue>>,
}

impl PendingSelfFkChecks {
    pub(in crate::exec::dml) fn is_enabled(&self) -> bool {
        !self.fks.is_empty()
    }

    pub(in crate::exec::dml) fn record_row(&mut self, row_key: Vec<u8>, values: Vec<RdbValue>) {
        if self.is_enabled() {
            self.rows.insert(row_key, values);
        }
    }

    pub(in crate::exec::dml) fn replace_row(
        &mut self,
        old_key: &[u8],
        new_key: Vec<u8>,
        values: Vec<RdbValue>,
    ) {
        if self.is_enabled() {
            if new_key.as_slice() != old_key {
                self.rows.remove(old_key);
            }
            self.rows.insert(new_key, values);
        }
    }
}

fn cast_ref_vals_for_child(
    parent_tbl: &TableMeta,
    child_tbl: &TableMeta,
    ref_indices: &[usize],
    child_indices: &[usize],
    ref_vals: &[RdbValue],
) -> Option<Vec<RdbValue>> {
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
        let casted = cast_value(val, ctype).ok()?;
        if !cast_value(&casted, ptype)
            .ok()
            .is_some_and(|rt| sql_key_eq(&rt, val))
        {
            return None;
        }
        out.push(casted);
    }
    Some(out)
}

impl RdbEngine {
    pub(super) fn bind_table_foreign_keys(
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

    pub(in crate::exec::dml) fn split_statement_foreign_keys(
        &self,
        session: &StatementSession<'_>,
        dctx: &DmlTableCtx<'_>,
    ) -> RdbResult<(Vec<BoundForeignKey>, PendingSelfFkChecks)> {
        let self_key = dctx.tbl.storage_key();
        let (self_ref, cross_table): (Vec<_>, Vec<_>) = self
            .bind_table_foreign_keys(session, dctx)?
            .into_iter()
            .partition(|fk| fk.target_tbl.storage_key() == self_key);
        Ok((
            cross_table,
            PendingSelfFkChecks {
                fks: self_ref,
                rows: BTreeMap::new(),
            },
        ))
    }

    pub(in crate::exec::dml) fn validate_bound_fks(
        &self,
        session: &StatementSession<'_>,
        dctx: &DmlTableCtx<'_>,
        fks: &[BoundForeignKey],
        values: &[RdbValue],
    ) -> RdbResult<()> {
        for fk in fks {
            session.check_timeout()?;
            if fk.child_indices.iter().any(|&i| values[i].is_null()) {
                continue;
            }
            let vals: Vec<RdbValue> = fk
                .child_indices
                .iter()
                .map(|&i| values[i].clone())
                .collect();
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

    pub(in crate::exec::dml) fn validate_pending_self_fks(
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

    pub(super) fn reserve_and_record_removed_fk_refs(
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
            if target.ref_indices.iter().any(|&i| old_vals[i].is_null())
                || new_vals.is_some_and(|nv| {
                    target
                        .ref_indices
                        .iter()
                        .all(|&i| sql_key_eq(&nv[i], &old_vals[i]))
                })
            {
                continue;
            }
            let old_ref_vals: Vec<RdbValue> = target
                .ref_indices
                .iter()
                .map(|&i| old_vals[i].clone())
                .collect();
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
        if !entries.is_empty() {
            let group = pending_fks
                .by_parent
                .entry(dctx.tbl.table_oid)
                .or_insert_with(|| ParentPendingFks {
                    parent_tbl: dctx.tbl.clone(),
                    targets: dctx.inbound_fks.to_vec(),
                    removed: Vec::new(),
                });
            for entry in entries {
                if !group.removed.iter().any(|(i, v)| {
                    *i == entry.0
                        && v.len() == entry.1.len()
                        && v.iter().zip(&entry.1).all(|(a, b)| sql_key_eq(a, b))
                }) {
                    group.removed.push(entry);
                }
            }
        }
        Ok(())
    }

    pub(in crate::exec::dml) fn validate_pending_inbound_fks(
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
                let parent_lookup = ParentKeyLookup {
                    tx_id: Some(tx_id),
                    db,
                    root_db_id,
                    target_tbl: &group.parent_tbl,
                    target_indices: &target.ref_indices,
                    vals: ref_vals,
                };
                if self.check_parent_key_exists(session, &parent_lookup)? {
                    continue;
                }
                let Some(child_vals) = cast_ref_vals_for_child(
                    &group.parent_tbl,
                    &target.child_tbl,
                    &target.ref_indices,
                    &target.child_indices,
                    ref_vals,
                ) else {
                    continue;
                };
                if self.check_parent_key_exists(
                    session,
                    &ParentKeyLookup {
                        target_tbl: &target.child_tbl,
                        target_indices: &target.child_indices,
                        vals: &child_vals,
                        ..parent_lookup
                    },
                )? {
                    let named = if target.constraint_name.is_empty() {
                        String::new()
                    } else {
                        format!(" \"{}\"", target.constraint_name)
                    };
                    return Err(RdbError::foreign_key_violation(format!(
                        "update or delete on table \"{}\" violates foreign key constraint{named} on table \"{}\"",
                        group.parent_tbl.name, target.child_tbl.name
                    )));
                }
            }
        }
        Ok(())
    }
}
