//! Foreign-key target preparation, snapshot lookup, and dependent version ordering.

use crate::{
    catalog::{DatabaseMeta, IndexMeta, TableMeta},
    exec::{RdbEngine, dml::BoundForeignKey, plan::ParentKeyLookup, transaction::StatementSession},
    expr::prepare_missing_defaults,
};
use contracts::rdb::{RdbColumnType, RdbError, RdbResult, RdbValue};
use std::{collections::BTreeMap, sync::Arc};

pub(super) type PreparedFkChecks<'a> = (Vec<ParentFkTarget<'a>>, Vec<(TableMeta, TableMeta)>);

pub(super) struct ParentFkTarget<'a> {
    fk: &'a BoundForeignKey,
    target_tbl: &'a TableMeta,
    indexes: Vec<IndexMeta>,
    col_types: Vec<RdbColumnType>,
    missing: Arc<[RdbValue]>,
}

impl<'a> ParentFkTarget<'a> {
    /// Prepare snapshot FK lookup contexts (when `load_targets`) and deduplicated dependent
    /// parent version bumps in canonical `table_oid` order, excluding self-references.
    pub(super) fn prepare(
        engine: &RdbEngine,
        db_id: u32,
        original: &'a TableMeta,
        fks: &'a [BoundForeignKey],
        load_targets: bool,
    ) -> RdbResult<PreparedFkChecks<'a>> {
        let mut targets = Vec::new();
        let mut by_oid = BTreeMap::new();
        for fk in fks {
            let is_self = fk.target_tbl.table_oid == original.table_oid;
            if load_targets {
                let skip_cache =
                    is_self && fk.ref_indices.iter().any(|&i| i >= original.columns.len());
                let target_tbl = if is_self && !skip_cache {
                    original
                } else {
                    &fk.target_tbl
                };
                targets.push(Self {
                    fk,
                    target_tbl,
                    indexes: engine
                        .catalog
                        .list_indexes_for_table(db_id, target_tbl.table_oid)?,
                    col_types: target_tbl.column_types(),
                    // Bypass `missing_defaults_cache` when a self-FK references an unpublished column.
                    missing: if skip_cache {
                        prepare_missing_defaults(target_tbl).into()
                    } else {
                        engine.missing_defaults(target_tbl)
                    },
                });
            }
            if !is_self {
                by_oid.entry(fk.target_tbl.table_oid).or_insert_with(|| {
                    let mut bumped = fk.target_tbl.clone();
                    bumped.schema_version = bumped.schema_version.saturating_add(1);
                    (fk.target_tbl.clone(), bumped)
                });
            }
        }
        Ok((targets, by_oid.into_values().collect()))
    }

    pub(super) fn check_values(
        &self,
        engine: &RdbEngine,
        session: &StatementSession<'_>,
        snap: &volume::Snapshot,
        db: &DatabaseMeta,
        table: &str,
        vals: &[RdbValue],
    ) -> RdbResult<()> {
        if vals.iter().any(RdbValue::is_null) {
            return Ok(());
        }
        let lookup = ParentKeyLookup {
            tx_id: None,
            db,
            root_db_id: db.parent_db_id.unwrap_or(db.db_id),
            target_tbl: self.target_tbl,
            target_indices: &self.fk.ref_indices,
            vals,
        };
        if engine.check_parent_key_exists_in_snapshot(
            session,
            snap,
            &lookup,
            &self.indexes,
            &self.col_types,
            &self.missing,
        )? {
            return Ok(());
        }
        Err(RdbError::foreign_key_violation(format!(
            "ALTER TABLE on table \"{table}\" violates foreign key constraint \"{}\" referencing \"{}\"",
            self.fk.name, self.fk.target_tbl.name
        )))
    }
}
