//! Binding, fenced snapshot validation, and CAS publication for checked `ADD COLUMN`
//! and `ADD CONSTRAINT` DDL operations.

use super::super::{
    RdbEngine,
    dml::{
        BoundForeignKey, CheckConstraintCtx, FkDef, FkErrors, bind_check_constraint,
        bind_foreign_key, eval_check_expr,
    },
    plan::ParentKeyLookup,
    table_eval_columns,
    transaction::StatementSession,
};
use crate::{
    catalog::{ColumnDef, DatabaseMeta, IndexMeta, RdbCatalog, TableConstraint, TableMeta},
    expr::{EvalRow, eval_immutable_default, prepare_missing_defaults, validate_immutable_expr},
    mvcc::SchemaFenceGuard,
    sql::{ast::Expr, parse_expr_str},
    storage::{
        branch_io::{store_commit_lock, visit_prefix_stream},
        keys::table_row_prefix,
        tuple::decode_tuple,
    },
};
use contracts::rdb::{RdbColumnType, RdbError, RdbResult, RdbValue};
use std::{collections::BTreeMap, ops::ControlFlow, sync::Arc};

type ParentFkMeta = (Vec<IndexMeta>, Vec<RdbColumnType>, Arc<[RdbValue]>);

pub(super) struct AddColumnCheck {
    default_val: RdbValue,
    need_null_check: bool,
    is_seq: bool,
    need_unique_backfill: bool,
    bound_fks: Vec<BoundForeignKey>,
}

pub(super) enum PendingConstraintCheck {
    Check { name: String, expr: Expr },
    ForeignKey(BoundForeignKey),
}

fn fk_violation(table_name: &str, fk: &BoundForeignKey) -> RdbError {
    RdbError::foreign_key_violation(format!(
        "ALTER TABLE on table \"{table_name}\" violates foreign key constraint \"{}\" referencing \"{}\"",
        fk.name, fk.target_tbl.name
    ))
}

fn col_types(tbl: &TableMeta) -> Vec<RdbColumnType> {
    tbl.columns.iter().map(|c| c.col_type.clone()).collect()
}

/// Bind a DDL `CHECK` or `FOREIGN KEY` constraint against `tbl` using the
/// canonical ALTER diagnostics. Returns `None` for `PRIMARY KEY`/`UNIQUE`.
pub(super) fn bind_ddl_constraint(
    catalog: &RdbCatalog,
    db_id: u32,
    tbl: &TableMeta,
    eval_cols: &[(Option<String>, String)],
    con: &TableConstraint,
) -> RdbResult<Option<PendingConstraintCheck>> {
    match con {
        TableConstraint::PrimaryKey { .. } | TableConstraint::Unique { .. } => Ok(None),
        TableConstraint::Check { name, expr_sql } => {
            let expr = bind_check_constraint(eval_cols, name, expr_sql)?;
            Ok(Some(PendingConstraintCheck::Check {
                name: name.clone(),
                expr,
            }))
        }
        TableConstraint::ForeignKey {
            name,
            columns,
            ref_schema,
            ref_table,
            ref_columns,
        } => {
            let bound = bind_foreign_key(
                catalog,
                db_id,
                tbl,
                FkDef {
                    name,
                    columns,
                    ref_schema,
                    ref_table,
                    ref_columns,
                },
                FkErrors {
                    missing_parent: RdbError::undefined_table,
                    missing_col: RdbError::undefined_column,
                    invalid_def: RdbError::syntax,
                },
            )?;
            Ok(Some(PendingConstraintCheck::ForeignKey(bound)))
        }
    }
}

impl RdbEngine {
    pub(super) fn bind_add_column(
        &self,
        session: &StatementSession<'_>,
        db_id: u32,
        tbl: &mut TableMeta,
        column: ColumnDef,
        constraints: Vec<TableConstraint>,
    ) -> RdbResult<Option<AddColumnCheck>> {
        let default_val = eval_immutable_default(&column)?;
        for con in &constraints {
            match con {
                TableConstraint::PrimaryKey { .. } => {
                    return Err(RdbError::feature_not_supported(
                        "ALTER TABLE ADD COLUMN PRIMARY KEY is not supported",
                    ));
                }
                TableConstraint::Check { name, expr_sql } => {
                    let expr = parse_expr_str(expr_sql)?;
                    validate_immutable_expr(&expr, Some(&column.name))?;
                    let eval_cols = [(None, column.name.clone())];
                    let erow = EvalRow {
                        columns: &eval_cols,
                        values: std::slice::from_ref(&default_val),
                    };
                    eval_check_expr(
                        session,
                        &expr,
                        &erow,
                        &[],
                        &self.config.region,
                        CheckConstraintCtx {
                            table: &tbl.name,
                            name,
                            subject: "column default",
                        },
                    )?;
                }
                TableConstraint::ForeignKey { .. } | TableConstraint::Unique { .. } => {}
            }
        }
        let is_seq = column.is_serial || column.is_identity;
        let need_null_check = !column.nullable && default_val.is_null();
        let need_unique_backfill = column.is_unique && !default_val.is_null();
        let first_new_con = tbl.constraints.len();
        tbl.columns.push(column);
        tbl.constraints.extend(constraints);
        tbl.schema_version = tbl.schema_version.saturating_add(1);
        let mut bound_fks = Vec::new();
        let mut eval_cols = None;
        for con in &tbl.constraints[first_new_con..] {
            if !matches!(con, TableConstraint::ForeignKey { .. }) {
                continue;
            }
            let cols = eval_cols.get_or_insert_with(|| table_eval_columns(tbl, Some(&tbl.name)));
            session.check_timeout()?;
            if let Some(PendingConstraintCheck::ForeignKey(bound)) =
                bind_ddl_constraint(&self.catalog, db_id, tbl, cols, con)?
            {
                bound_fks.push(bound);
            }
        }
        if default_val.is_null() {
            bound_fks.clear();
        }
        if !need_null_check && !is_seq && !need_unique_backfill && bound_fks.is_empty() {
            return Ok(None);
        }
        Ok(Some(AddColumnCheck {
            default_val,
            need_null_check,
            is_seq,
            need_unique_backfill,
            bound_fks,
        }))
    }

    fn load_parent_meta(
        &self,
        db_id: u32,
        target_tbl: &TableMeta,
        skip_cache: bool,
    ) -> RdbResult<ParentFkMeta> {
        let indexes = self
            .catalog
            .list_indexes_for_table(db_id, target_tbl.table_oid)?;
        let missing = if skip_cache {
            prepare_missing_defaults(target_tbl).into()
        } else {
            self.missing_defaults(target_tbl)
        };
        Ok((indexes, col_types(target_tbl), missing))
    }

    /// Build deduplicated dependent parent version bumps in canonical `table_oid` order,
    /// excluding self-references already covered by `primary`.
    fn build_fk_dep_tables<'a>(
        original: &TableMeta,
        targets: impl IntoIterator<Item = &'a TableMeta>,
    ) -> Vec<(TableMeta, TableMeta)> {
        let mut by_oid = BTreeMap::new();
        for target in targets {
            if target.table_oid != original.table_oid {
                by_oid.entry(target.table_oid).or_insert_with(|| {
                    let mut bumped = target.clone();
                    bumped.schema_version = bumped.schema_version.saturating_add(1);
                    (target.clone(), bumped)
                });
            }
        }
        by_oid.into_values().collect()
    }

    /// Acquire schema fences for `primary` and distinct `dep_tables` in canonical
    /// `(root_db_id, table_oid)` order, each paired with the version to commit on success.
    fn acquire_schema_fences(
        &self,
        db: &DatabaseMeta,
        root_db_id: u32,
        primary: (&TableMeta, &TableMeta),
        dep_tables: &[(TableMeta, TableMeta)],
    ) -> RdbResult<Vec<(SchemaFenceGuard<'_>, u64)>> {
        let mut targets = BTreeMap::new();
        targets.insert(
            (root_db_id, primary.0.table_oid),
            (primary.0.name.as_str(), primary.1.schema_version),
        );
        for (dep_orig, dep_updated) in dep_tables {
            targets
                .entry((root_db_id, dep_orig.table_oid))
                .or_insert((dep_orig.name.as_str(), dep_updated.schema_version));
        }
        let mut fences = Vec::with_capacity(targets.len());
        for (tkey, (tname, new_ver)) in targets {
            let pfx = table_row_prefix(tkey.0, tkey.1);
            let fence =
                self.tx_manager
                    .begin_schema_fence(tkey, &pfx, db.branch_id.as_deref(), tname)?;
            fences.push((fence, new_ver));
        }
        Ok(fences)
    }

    /// Atomically publish `primary` and `dep_tables` via catalog CAS, committing fences only
    /// after publication succeeds. Never called while holding `store_commit_lock`.
    fn publish_fenced_catalog(
        &self,
        cluster: &str,
        primary: (&TableMeta, &TableMeta),
        dep_tables: &[(TableMeta, TableMeta)],
        new_indexes: &[IndexMeta],
        fences: Vec<(SchemaFenceGuard<'_>, u64)>,
    ) -> RdbResult<()> {
        self.catalog.update_table_with_dependents(
            cluster,
            primary,
            dep_tables,
            &[],
            new_indexes,
        )?;
        for (fence, ver) in fences {
            fence.commit(ver);
        }
        Ok(())
    }

    /// Bind-validated `ADD CONSTRAINT CHECK | FOREIGN KEY`: acquire schema fence(s) on the child
    /// (and distinct parent table for FK), validate all visible rows from one consistent snapshot
    /// under `store_commit_lock`, release the lock, then atomically publish via CAS.
    pub(super) fn publish_checked_add_constraint(
        &self,
        session: &StatementSession<'_>,
        cluster: &str,
        db: &DatabaseMeta,
        primary: (&TableMeta, &TableMeta),
        check: &PendingConstraintCheck,
    ) -> RdbResult<()> {
        let (original, _updated) = primary;
        let root_db_id = db.parent_db_id.unwrap_or(db.db_id);
        let child_prefix = table_row_prefix(root_db_id, original.table_oid);
        let store = self.pin_store_for_database(root_db_id)?;

        // Pre-fetch parent metadata before holding `store_commit_lock`.
        let (parent_meta, dep_tables) = match check {
            PendingConstraintCheck::Check { .. } => (None, Vec::new()),
            PendingConstraintCheck::ForeignKey(fk) => {
                let meta = self.load_parent_meta(db.db_id, &fk.target_tbl, false)?;
                let deps = Self::build_fk_dep_tables(original, std::iter::once(&fk.target_tbl));
                (Some(meta), deps)
            }
        };
        let fences = self.acquire_schema_fences(db, root_db_id, primary, &dep_tables)?;

        let child_col_types = col_types(original);
        let child_missing = self.missing_defaults(original);
        let eval_cols = table_eval_columns(original, Some(&original.name));

        {
            // Wait for any commit that already passed `TxManager::inner` before the fence(s).
            let store_lock = store_commit_lock(&store);
            let _store_guard = store_lock.lock();
            let snap = store.snapshot().map_err(RdbError::from_model_error)?;
            let mut user_err: Option<RdbError> = None;
            visit_prefix_stream(
                &snap,
                db.branch_id.as_deref(),
                None,
                &child_prefix,
                volume::tree::MAX_SCAN,
                |_, raw| {
                    let step = (|| -> RdbResult<()> {
                        session.check_timeout()?;
                        let vals =
                            decode_tuple(raw, &child_col_types, &child_missing, self.slab.as_ref())
                                .map_err(RdbError::from_model_error)?;
                        session.check_timeout()?;
                        match check {
                            PendingConstraintCheck::Check { name, expr } => {
                                let erow = EvalRow {
                                    columns: &eval_cols,
                                    values: &vals,
                                };
                                eval_check_expr(
                                    session,
                                    expr,
                                    &erow,
                                    &[],
                                    &self.config.region,
                                    CheckConstraintCtx {
                                        table: &original.name,
                                        name,
                                        subject: "existing row",
                                    },
                                )
                            }
                            PendingConstraintCheck::ForeignKey(fk) => {
                                let fk_vals: Vec<RdbValue> =
                                    fk.child_indices.iter().map(|&i| vals[i].clone()).collect();
                                if fk_vals.iter().any(RdbValue::is_null) {
                                    return Ok(());
                                }
                                let meta = parent_meta.as_ref().ok_or_else(|| {
                                    RdbError::internal("missing parent context for FK check")
                                })?;
                                let lookup = ParentKeyLookup {
                                    tx_id: None,
                                    db,
                                    root_db_id,
                                    target_tbl: &fk.target_tbl,
                                    target_indices: &fk.ref_indices,
                                    vals: &fk_vals,
                                };
                                let found = self.check_parent_key_exists_in_snapshot(
                                    session, &snap, &lookup, &meta.0, &meta.1, &meta.2,
                                )?;
                                if !found {
                                    return Err(fk_violation(&original.name, fk));
                                }
                                Ok(())
                            }
                        }
                    })();
                    if let Err(e) = step {
                        user_err = Some(e);
                        return Ok(ControlFlow::Break(()));
                    }
                    Ok(ControlFlow::Continue(()))
                },
            )
            .map_err(RdbError::from_model_error)?;
            if let Some(err) = user_err {
                return Err(err);
            }
        }

        session.check_timeout()?;
        self.publish_fenced_catalog(cluster, primary, &dep_tables, &[], fences)
    }

    /// Serialize emptiness/FK checks and atomic catalog publication using the shared `TxManager`
    /// schema-fence path so no concurrent child or parent write can slip between validation and
    /// publication, without holding `store_commit_lock` across `TableEngine::transact_write`
    /// (`frontier` RwLock).
    pub(super) fn publish_checked_add_column(
        &self,
        session: &StatementSession<'_>,
        cluster: &str,
        db: &DatabaseMeta,
        primary: (&TableMeta, &TableMeta),
        new_indexes: &[IndexMeta],
        check: &AddColumnCheck,
    ) -> RdbResult<()> {
        let (original, updated) = primary;
        let root_db_id = db.parent_db_id.unwrap_or(db.db_id);
        let prefix = table_row_prefix(root_db_id, original.table_oid);
        let store = self.pin_store_for_database(root_db_id)?;

        let needs_empty_check = check.need_null_check || check.is_seq || check.need_unique_backfill;

        // Pre-fetch bound parent metadata before holding `store_commit_lock`.
        let mut fk_contexts = Vec::new();
        if !needs_empty_check {
            for fk in &check.bound_fks {
                let is_self = fk.target_tbl.table_oid == original.table_oid;
                let self_has_new_col = is_self
                    && fk
                        .ref_indices
                        .iter()
                        .any(|&idx| idx >= original.columns.len());
                let target_tbl = if is_self && !self_has_new_col {
                    original
                } else {
                    &fk.target_tbl
                };
                // Skip `missing_defaults_cache` when a self-FK references the unpublished column.
                let meta = self.load_parent_meta(db.db_id, target_tbl, self_has_new_col)?;
                fk_contexts.push((fk, target_tbl, meta));
            }
        }
        let dep_tables =
            Self::build_fk_dep_tables(original, check.bound_fks.iter().map(|fk| &fk.target_tbl));
        let fences = self.acquire_schema_fences(db, root_db_id, primary, &dep_tables)?;

        let has_rows = {
            // Wait for any commit that already passed `TxManager::inner` before the fence.
            let store_lock = store_commit_lock(&store);
            let _store_guard = store_lock.lock();
            let snap = store.snapshot().map_err(RdbError::from_model_error)?;
            let mut has_rows = false;
            visit_prefix_stream(&snap, db.branch_id.as_deref(), None, &prefix, 1, |_, _| {
                has_rows = true;
                Ok(ControlFlow::Break(()))
            })
            .map_err(RdbError::from_model_error)?;
            if has_rows {
                for (fk, target_tbl, meta) in &fk_contexts {
                    let lookup = ParentKeyLookup {
                        tx_id: None,
                        db,
                        root_db_id,
                        target_tbl,
                        target_indices: &fk.ref_indices,
                        vals: std::slice::from_ref(&check.default_val),
                    };
                    let found = self.check_parent_key_exists_in_snapshot(
                        session, &snap, &lookup, &meta.0, &meta.1, &meta.2,
                    )?;
                    if !found {
                        return Err(fk_violation(&updated.name, fk));
                    }
                }
            }
            has_rows
        };

        if has_rows {
            if check.is_seq {
                return Err(RdbError::feature_not_supported(
                    "ALTER TABLE ADD COLUMN SERIAL/IDENTITY on a nonempty table is not supported",
                ));
            }
            if check.need_unique_backfill {
                return Err(RdbError::feature_not_supported(
                    "ALTER TABLE ADD COLUMN UNIQUE with a non-null default on a nonempty table requires index backfill and is not supported",
                ));
            }
            if check.need_null_check {
                let col_name = updated.columns.last().map_or("", |c| c.name.as_str());
                return Err(RdbError::not_null_violation(format!(
                    "column \"{col_name}\" of relation \"{}\" contains null values",
                    updated.name
                )));
            }
        }

        session.check_timeout()?;
        self.publish_fenced_catalog(cluster, primary, &dep_tables, new_indexes, fences)
    }
}
