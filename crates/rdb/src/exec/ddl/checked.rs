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
    expr::{
        EvalContext, EvalRow, as_bool, eval_expr, eval_immutable_default, prepare_missing_defaults,
        validate_immutable_expr,
    },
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

struct ParentFkTarget<'a> {
    fk: &'a BoundForeignKey,
    target_tbl: &'a TableMeta,
    indexes: Vec<IndexMeta>,
    col_types: Vec<RdbColumnType>,
    missing: Arc<[RdbValue]>,
}

pub(super) struct AddColumnCheck {
    default_val: RdbValue,
    need_null_check: bool,
    is_seq: bool,
    need_unique_backfill: bool,
    failed_check: Option<String>,
    bound_fks: Vec<BoundForeignKey>,
}

pub(super) enum PendingConstraintCheck {
    Check { name: String, expr: Expr },
    ForeignKey(BoundForeignKey),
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
        let mut failed_check = None;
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
                    let mut outbox = Vec::new();
                    let mut ctx = EvalContext {
                        session,
                        params: &[],
                        region: &self.config.region,
                        outbox: &mut outbox,
                    };
                    let val = eval_expr(&expr, &erow, &mut ctx)?;
                    session.check_timeout()?;
                    if as_bool(&val)? == Some(false) && failed_check.is_none() {
                        failed_check = Some(name.clone());
                    }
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
        if !need_null_check
            && !is_seq
            && !need_unique_backfill
            && failed_check.is_none()
            && bound_fks.is_empty()
        {
            return Ok(None);
        }
        Ok(Some(AddColumnCheck {
            default_val,
            need_null_check,
            is_seq,
            need_unique_backfill,
            failed_check,
            bound_fks,
        }))
    }

    fn load_parent_target<'a>(
        &self,
        db_id: u32,
        fk: &'a BoundForeignKey,
        target_tbl: &'a TableMeta,
        skip_cache: bool,
    ) -> RdbResult<ParentFkTarget<'a>> {
        let indexes = self
            .catalog
            .list_indexes_for_table(db_id, target_tbl.table_oid)?;
        let missing = if skip_cache {
            prepare_missing_defaults(target_tbl).into()
        } else {
            self.missing_defaults(target_tbl)
        };
        Ok(ParentFkTarget {
            fk,
            target_tbl,
            indexes,
            col_types: target_tbl.column_types(),
            missing,
        })
    }

    fn check_fk(
        &self,
        session: &StatementSession<'_>,
        snap: &volume::Snapshot,
        db: &DatabaseMeta,
        table: &str,
        target: &ParentFkTarget<'_>,
        vals: &[RdbValue],
    ) -> RdbResult<()> {
        let lookup = ParentKeyLookup {
            tx_id: None,
            db,
            root_db_id: db.parent_db_id.unwrap_or(db.db_id),
            target_tbl: target.target_tbl,
            target_indices: &target.fk.ref_indices,
            vals,
        };
        if self.check_parent_key_exists_in_snapshot(
            session,
            snap,
            &lookup,
            &target.indexes,
            &target.col_types,
            &target.missing,
        )? {
            return Ok(());
        }
        Err(RdbError::foreign_key_violation(format!(
            "ALTER TABLE on table \"{table}\" violates foreign key constraint \"{}\" referencing \"{}\"",
            target.fk.name, target.fk.target_tbl.name
        )))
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

    /// Acquire schema fences in canonical `(root_db_id, table_oid)` order, hold `store_commit_lock`
    /// while `validate` reads one consistent snapshot, and return the uncommitted fences.
    fn with_fenced_snapshot<T>(
        &self,
        db: &DatabaseMeta,
        primary: (&TableMeta, &TableMeta),
        dep_tables: &[(TableMeta, TableMeta)],
        validate: impl FnOnce(&volume::Snapshot, &[u8]) -> RdbResult<T>,
    ) -> RdbResult<(Vec<(SchemaFenceGuard<'_>, u64)>, T)> {
        let root_db_id = db.parent_db_id.unwrap_or(db.db_id);
        let prefix = table_row_prefix(root_db_id, primary.0.table_oid);
        let store = self.pin_store_for_database(root_db_id)?;
        let mut targets = BTreeMap::from([(
            primary.0.table_oid,
            (primary.0.name.as_str(), primary.1.schema_version),
        )]);
        for (dep_orig, dep_updated) in dep_tables {
            targets
                .entry(dep_orig.table_oid)
                .or_insert((dep_orig.name.as_str(), dep_updated.schema_version));
        }
        let mut fences = Vec::with_capacity(targets.len());
        for (oid, (tname, new_ver)) in targets {
            let pfx = table_row_prefix(root_db_id, oid);
            let fence = self.tx_manager.begin_schema_fence(
                (root_db_id, oid),
                &pfx,
                db.branch_id.as_deref(),
                tname,
            )?;
            fences.push((fence, new_ver));
        }
        // Wait for any commit that already passed `TxManager::inner` before the fence(s).
        let store_lock = store_commit_lock(&store);
        let _store_guard = store_lock.lock();
        let snap = store.snapshot().map_err(RdbError::from_model_error)?;
        Ok((fences, validate(&snap, &prefix)?))
    }

    /// Atomically publish `primary` and `dep_tables` via catalog CAS, committing fences only
    /// after publication succeeds. Never called while holding `store_commit_lock`.
    fn publish_fenced_catalog(
        &self,
        session: &StatementSession<'_>,
        cluster: &str,
        primary: (&TableMeta, &TableMeta),
        dep_tables: &[(TableMeta, TableMeta)],
        new_indexes: &[IndexMeta],
        fences: Vec<(SchemaFenceGuard<'_>, u64)>,
    ) -> RdbResult<()> {
        session.check_timeout()?;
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
        // Pre-fetch parent metadata before holding `store_commit_lock`.
        let (parent_target, dep_tables) = match check {
            PendingConstraintCheck::Check { .. } => (None, Vec::new()),
            PendingConstraintCheck::ForeignKey(fk) => {
                let target = self.load_parent_target(db.db_id, fk, &fk.target_tbl, false)?;
                let deps = Self::build_fk_dep_tables(original, std::iter::once(&fk.target_tbl));
                (Some(target), deps)
            }
        };
        let child_col_types = original.column_types();
        let child_missing = self.missing_defaults(original);
        let eval_cols = table_eval_columns(original, Some(&original.name));
        let mut user_err: Option<RdbError> = None;
        let validate = |snap: &volume::Snapshot, prefix: &[u8]| {
            visit_prefix_stream(
                snap,
                db.branch_id.as_deref(),
                None,
                prefix,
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
                                let target = parent_target.as_ref().ok_or_else(|| {
                                    RdbError::internal("missing parent context for FK check")
                                })?;
                                self.check_fk(session, snap, db, &original.name, target, &fk_vals)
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
            .map_err(RdbError::from_model_error)
        };
        let (fences, ()) = self.with_fenced_snapshot(db, primary, &dep_tables, validate)?;
        if let Some(err) = user_err {
            return Err(err);
        }

        self.publish_fenced_catalog(session, cluster, primary, &dep_tables, &[], fences)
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
        let needs_empty_check = check.need_null_check
            || check.is_seq
            || check.need_unique_backfill
            || check.failed_check.is_some();

        // Pre-fetch bound parent metadata before holding `store_commit_lock`.
        let mut fk_targets = Vec::new();
        if !needs_empty_check {
            for fk in &check.bound_fks {
                let (target_tbl, skip_cache) = if fk.target_tbl.table_oid == original.table_oid {
                    let has_new = fk.ref_indices.iter().any(|&i| i >= original.columns.len());
                    (if has_new { &fk.target_tbl } else { original }, has_new)
                } else {
                    (&fk.target_tbl, false)
                };
                // Skip `missing_defaults_cache` when a self-FK references the unpublished column.
                fk_targets.push(self.load_parent_target(db.db_id, fk, target_tbl, skip_cache)?);
            }
        }
        let dep_tables =
            Self::build_fk_dep_tables(original, check.bound_fks.iter().map(|fk| &fk.target_tbl));
        let default_val = std::slice::from_ref(&check.default_val);
        let validate = |snap: &volume::Snapshot, prefix: &[u8]| {
            let mut has_rows = false;
            visit_prefix_stream(snap, db.branch_id.as_deref(), None, prefix, 1, |_, _| {
                has_rows = true;
                Ok(ControlFlow::Break(()))
            })
            .map_err(RdbError::from_model_error)?;
            if has_rows {
                for target in &fk_targets {
                    self.check_fk(session, snap, db, &updated.name, target, default_val)?;
                }
            }
            Ok(has_rows)
        };
        let (fences, has_rows) = self.with_fenced_snapshot(db, primary, &dep_tables, validate)?;

        if has_rows {
            if let Some(name) = &check.failed_check {
                return Err(RdbError::check_violation(format!(
                    "column default for relation \"{}\" violates check constraint \"{name}\"",
                    updated.name
                )));
            }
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

        self.publish_fenced_catalog(session, cluster, primary, &dep_tables, new_indexes, fences)
    }
}
