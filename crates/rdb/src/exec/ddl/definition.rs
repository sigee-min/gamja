//! Table definition DDL execution (`CREATE TABLE` and `ALTER TABLE`).

use super::{
    checked::bind_ddl_constraint,
    dependencies::{
        plan_rename_column_dependents, plan_rename_table_dependents, rewrite_column_constraints,
    },
    rename,
};
use crate::{
    catalog::{ColumnDef, DatabaseMeta, IndexMeta, TableConstraint, TableMeta},
    exec::{RdbEngine, table_eval_columns, transaction::StatementSession},
    sql::ast::{AlterTableAction, Statement},
};
use contracts::rdb::{RdbCommandTag, RdbError, RdbErrorCode, RdbResult};
use model::time::now_ms;
use std::collections::HashSet;

impl RdbEngine {
    pub(super) fn exec_table_ddl(
        &self,
        session: &StatementSession<'_>,
        db: &DatabaseMeta,
        stmt: Statement,
    ) -> RdbResult<RdbCommandTag> {
        let cluster = &session.cluster;
        let (schema, name, if_not_exists, mut columns, constraints) = match stmt {
            Statement::CreateTable {
                schema,
                name,
                if_not_exists,
                columns,
                constraints,
            } => (schema, name, if_not_exists, columns, constraints),
            Statement::AlterTable {
                schema,
                name,
                action,
            } => {
                self.exec_alter_table(session, db, schema, name, action)?;
                return Ok(RdbCommandTag::AlterTable);
            }
            _ => return Err(RdbError::internal("non-table DDL passed to exec_table_ddl")),
        };
        let s = schema.unwrap_or_else(|| session.schema.clone());
        if self.catalog.get_table(db.db_id, &s, &name)?.is_some() {
            if !if_not_exists {
                return Err(RdbError::new(
                    RdbErrorCode::DuplicateTable,
                    format!("relation \"{s}.{name}\" already exists"),
                ));
            }
            return Ok(RdbCommandTag::CreateTable);
        }

        validate_unique_columns(&columns)?;
        let pk_cols = resolve_primary_key(&name, &mut columns, &constraints)?;
        let mut meta = TableMeta {
            table_oid: 0,
            db_id: db.db_id,
            schema_name: s,
            name,
            owner: session.user.clone(),
            columns,
            constraints,
            primary_key_cols: pk_cols,
            schema_version: 1,
            created_at_ms: now_ms(),
        };
        let mut eval_cols = None;
        for con in &meta.constraints {
            session.check_timeout()?;
            let cols = eval_cols.get_or_insert_with(|| table_eval_columns(&meta, Some(&meta.name)));
            let _ = bind_ddl_constraint(&self.catalog, db.db_id, &meta, cols, con)?;
        }
        meta.table_oid = self.catalog.alloc_oid(cluster)?;
        let indexes = self.synthesize_unique_indexes_for_table(session, db, &meta)?;
        session.check_timeout()?;
        // Publish the table and its empty backing indexes as one
        // non-interruptible DDL section.
        self.catalog.put_table(cluster, &meta)?;
        for ix in indexes {
            self.catalog.put_index(cluster, &ix)?;
        }
        Ok(RdbCommandTag::CreateTable)
    }

    fn load_rename_dependents(
        &self,
        db_id: u32,
        original: &TableMeta,
    ) -> RdbResult<(Vec<TableMeta>, Vec<IndexMeta>)> {
        let inbound = self
            .catalog
            .list_inbound_fk_tables(db_id, &original.schema_name, &original.name)?
            .into_iter()
            .filter(|t| t.table_oid != original.table_oid)
            .collect();
        let indexes = self
            .catalog
            .list_indexes_for_table(db_id, original.table_oid)?;
        Ok((inbound, indexes))
    }

    fn exec_alter_table(
        &self,
        session: &StatementSession<'_>,
        db: &DatabaseMeta,
        schema: Option<String>,
        name: String,
        action: AlterTableAction,
    ) -> RdbResult<()> {
        let cluster = &session.cluster;
        let s = schema.unwrap_or_else(|| session.schema.clone());
        let mut tbl = self
            .catalog
            .get_table(db.db_id, &s, &name)?
            .ok_or_else(|| {
                RdbError::undefined_table(format!("table \"{s}.{name}\" does not exist"))
            })?;
        let original = tbl.clone();
        let mut pending_unique = None;
        let mut pending_dependents = (Vec::new(), Vec::new());
        let mut new_indexes = Vec::new();
        let mut add_col_check = None;
        let mut add_constraint_check = None;
        match action {
            AlterTableAction::AddColumn {
                column,
                constraints,
                if_not_exists,
            } => {
                if column.is_primary_key {
                    return Err(RdbError::feature_not_supported(
                        "ALTER TABLE ADD COLUMN PRIMARY KEY is not supported",
                    ));
                }
                if tbl.column_index(&column.name).is_some() {
                    return if if_not_exists {
                        Ok(())
                    } else {
                        Err(RdbError::duplicate_object(format!(
                            "column \"{}\" already exists",
                            column.name
                        )))
                    };
                }
                let unique_col = column.is_unique.then(|| column.name.clone());
                add_col_check =
                    self.bind_add_column(session, db.db_id, &mut tbl, column, constraints)?;
                if let Some(col_name) = unique_col {
                    let existing = self.catalog.list_indexes(db.db_id)?;
                    new_indexes.extend(self.prepare_backing_unique_index(
                        session,
                        db,
                        &tbl,
                        None,
                        vec![col_name],
                        &existing,
                    )?);
                }
            }
            AlterTableAction::DropColumn {
                name: col_name,
                if_exists,
            } => {
                if tbl.column_index(&col_name).is_some() {
                    return Err(RdbError::feature_not_supported(
                        "ALTER TABLE DROP COLUMN is not supported",
                    ));
                }
                return if if_exists {
                    Ok(())
                } else {
                    Err(RdbError::undefined_column(format!(
                        "column \"{col_name}\" does not exist"
                    )))
                };
            }
            AlterTableAction::RenameColumn { old, new } => {
                let pos = tbl.column_index(&old).ok_or_else(|| {
                    RdbError::undefined_column(format!("column \"{old}\" does not exist"))
                })?;
                if tbl.column_index(&new).is_some() {
                    return Err(RdbError::duplicate_object(format!(
                        "column \"{new}\" already exists"
                    )));
                }
                tbl.columns[pos].name = new.clone();
                rewrite_column_constraints(&mut tbl, &original.name, &old, &new)?;
                let (inbound, indexes) = self.load_rename_dependents(db.db_id, &original)?;
                pending_dependents = plan_rename_column_dependents(
                    &original, &mut tbl, inbound, indexes, &old, &new,
                )?;
            }
            AlterTableAction::RenameTable(new_name) => {
                if self.catalog.get_table(db.db_id, &s, &new_name)?.is_some() {
                    return Err(RdbError::new(
                        RdbErrorCode::DuplicateTable,
                        format!("relation \"{s}.{new_name}\" already exists"),
                    ));
                }
                tbl.name = new_name.clone();
                rename::rewrite_check_constraints(&original, &mut tbl)?;
                let (inbound, indexes) = self.load_rename_dependents(db.db_id, &original)?;
                pending_dependents =
                    plan_rename_table_dependents(&original, &mut tbl, inbound, indexes, &new_name);
            }
            AlterTableAction::AddConstraint(con) => {
                match &con {
                    TableConstraint::PrimaryKey { .. } => {
                        return Err(RdbError::feature_not_supported(
                            "ALTER TABLE ADD CONSTRAINT PRIMARY KEY is not supported",
                        ));
                    }
                    TableConstraint::Unique {
                        name: cname,
                        columns: cols,
                    } => {
                        pending_unique =
                            Some(((!cname.is_empty()).then(|| cname.clone()), cols.clone()));
                    }
                    TableConstraint::Check { .. } | TableConstraint::ForeignKey { .. } => {
                        let eval_cols = table_eval_columns(&original, Some(&original.name));
                        add_constraint_check = bind_ddl_constraint(
                            &self.catalog,
                            db.db_id,
                            &original,
                            &eval_cols,
                            &con,
                        )?;
                    }
                }
                tbl.constraints.push(con);
            }
        }
        session.check_timeout()?;
        if let Some((hint_name, cols)) = pending_unique {
            self.create_backing_unique_index(session, db, &tbl, hint_name.as_deref(), cols)?;
        }
        if tbl.schema_version == original.schema_version {
            tbl.schema_version = tbl.schema_version.saturating_add(1);
        }
        let primary = (&original, &tbl);
        if let Some(check) = add_col_check {
            self.publish_checked_add_column(session, cluster, db, primary, &new_indexes, &check)
        } else if let Some(check) = add_constraint_check {
            self.publish_checked_add_constraint(session, cluster, db, primary, &check)
        } else {
            self.catalog.update_table_with_dependents(
                cluster,
                primary,
                &pending_dependents.0,
                &pending_dependents.1,
                &new_indexes,
            )
        }
    }
}

/// Ensure column names in a `CREATE TABLE` definition are unique under
/// catalog lookup rules before binding constraints, allocating OIDs, or
/// publishing metadata.
fn validate_unique_columns(columns: &[ColumnDef]) -> RdbResult<()> {
    let mut seen = HashSet::with_capacity(columns.len());
    for col in columns {
        if !seen.insert(col.name.to_ascii_lowercase()) {
            return Err(RdbError::new(
                RdbErrorCode::DuplicateColumn,
                format!("column \"{}\" specified more than once", col.name),
            ));
        }
    }
    Ok(())
}

/// Bind the single authoritative primary key declaration for `CREATE TABLE`
/// before OID allocation, index synthesis, and catalog publication.
fn resolve_primary_key(
    table_name: &str,
    columns: &mut [ColumnDef],
    constraints: &[TableConstraint],
) -> RdbResult<Vec<usize>> {
    let mut pk_cols: Option<Vec<usize>> = None;
    let multiple_pk_err = || {
        RdbError::new(
            RdbErrorCode::InvalidTableDefinition,
            format!("multiple primary keys for table \"{table_name}\" are not allowed"),
        )
    };
    for (idx, col) in columns.iter().enumerate() {
        if col.is_primary_key {
            if pk_cols.is_some() {
                return Err(multiple_pk_err());
            }
            pk_cols = Some(vec![idx]);
        }
    }
    for con in constraints {
        if let TableConstraint::PrimaryKey {
            columns: pk_names, ..
        } = con
        {
            if pk_cols.is_some() {
                return Err(multiple_pk_err());
            }
            let mut resolved = Vec::with_capacity(pk_names.len());
            for col_name in pk_names {
                let idx = columns
                    .iter()
                    .position(|c| c.name.eq_ignore_ascii_case(col_name))
                    .ok_or_else(|| {
                        RdbError::undefined_column(format!(
                            "PRIMARY KEY column \"{col_name}\" does not exist"
                        ))
                    })?;
                if resolved.contains(&idx) {
                    return Err(RdbError::new(
                        RdbErrorCode::DuplicateColumn,
                        format!("column \"{col_name}\" appears twice in primary key constraint"),
                    ));
                }
                resolved.push(idx);
            }
            pk_cols = Some(resolved);
        }
    }
    let pk_cols = pk_cols.unwrap_or_default();
    for (idx, col) in columns.iter_mut().enumerate() {
        col.is_primary_key = pk_cols.contains(&idx);
        if col.is_primary_key {
            col.nullable = false;
        }
    }
    Ok(pk_cols)
}
