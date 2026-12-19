//! SQL DDL statement execution: databases (`0ms` COW `TEMPLATE`), schemas, tables,
//! secondary & `pgvector` indexes, extensions (`vector`, `aws_commons`, `aws_sqs`), and roles.

mod index;
mod reclaim;

use super::{
    RdbEngine, empty_result, plan::ParentKeyLookup, table_eval_columns,
    transaction::StatementSession,
};
use crate::{
    catalog::{
        ColumnDef, DatabaseMeta, IndexMeta, RdbCatalog, RoleMeta, SchemaMeta, TableConstraint,
        TableMeta, scram::hash_scram_sha256,
    },
    expr::{EvalContext, EvalRow, cast::cast_value, eval_expr, is_truthy},
    sql::{
        ast::{AggCall, AlterTableAction, Expr, Statement},
        parse_expr_str,
    },
    storage::{
        branch_io::{LogicalMutation, RdbBranchAdapter, store_commit_lock, visit_prefix_stream},
        keys::{encode_order_key, index_entry_key, table_row_prefix},
        tuple::{collect_toast_ptrs_raw, decode_tuple, encode_row},
    },
};
use contracts::{
    branch::{BranchId, BranchPort, BranchScope, CreateBranchReq, DeleteBranchReq},
    rdb::{
        RdbColumnType, RdbCommandTag, RdbError, RdbErrorCode, RdbQueryResult, RdbResult,
        RdbSessionContext, RdbValue,
    },
    slab::ExtentPtr,
};
use index::CreateIndexParams;
use model::time::now_ms;
use std::{collections::BTreeSet, ops::ControlFlow, sync::Arc};

impl RdbEngine {
    pub(super) fn exec_ddl(
        &self,
        session: &StatementSession<'_>,
        stmt: Statement,
    ) -> RdbResult<RdbQueryResult> {
        let cluster = &session.cluster;
        self.catalog.ensure_bootstrap(cluster)?;
        session.check_timeout()?;
        let selected = self.catalog.get_database(cluster, &session.database)?;
        if let Some(tx_id) = session.tx_id {
            let db = selected
                .as_ref()
                .ok_or_else(|| model::Error::conflict("transaction database missing"))?;
            self.check_transaction_database(tx_id, db)?;
        }
        if let Some(db) = &selected {
            RdbBranchAdapter::new(self, session).validate_database_branch(db)?;
        }
        let target = match &stmt {
            Statement::DropDatabase { name, .. } => {
                Some((name, self.catalog.get_database(cluster, name)?))
            }
            Statement::CreateDatabase {
                template: Some(name),
                ..
            } => Some((name, self.catalog.get_database(cluster, name)?)),
            _ => None,
        };
        let _schema = self.schema_guard.lock();
        if let Some((name, previous)) = target
            && self.catalog.get_database(cluster, name)? != previous
        {
            return Err(model::Error::conflict("DDL target changed").into());
        }
        if self.catalog.get_database(cluster, &session.database)? != selected {
            return Err(RdbError::from_model_error(model::Error::conflict(
                "SQL database changed before DDL",
            )));
        }
        match stmt {
            Statement::CreateDatabase {
                name,
                if_not_exists,
                template,
            } => {
                if template.is_some() {
                    drop(_schema);
                }
                self.exec_create_database(session, &name, if_not_exists, template.as_deref())
            }
            Statement::DropDatabase { name, if_exists } => {
                let Some(db) = self.catalog.get_database(cluster, &name)? else {
                    if if_exists {
                        return Ok(empty_result(RdbCommandTag::DropDatabase, session.tx_id));
                    }
                    return Err(RdbError::new(
                        RdbErrorCode::InvalidCatalogName,
                        format!("database \"{name}\" does not exist"),
                    ));
                };
                if let Some(id) = &db.branch_id {
                    drop(_schema);
                    RdbBranchAdapter::new(self, session).delete_selected(
                        &DeleteBranchReq {
                            branch_id: BranchId::parse(id)?,
                        },
                        Some(&db),
                    )?;
                    return Ok(empty_result(RdbCommandTag::DropDatabase, session.tx_id));
                }
                {
                    let active_child = self
                        .catalog
                        .list_databases(cluster)?
                        .into_iter()
                        .find(|d| d.db_id != db.db_id && d.parent_db_id == Some(db.db_id));
                    if let Some(child) = active_child {
                        return Err(RdbError::new(
                            RdbErrorCode::InvalidCatalogName,
                            format!(
                                "cannot drop database \"{name}\" while COW child database \"{}\" exists",
                                child.name
                            ),
                        ));
                    }
                }
                let store = self.store_for_database(db.db_id)?;
                let lock = crate::storage::branch_io::store_commit_lock(&store);
                let indexes = self.reclaim_database_storage(&lock.lock(), &db)?;
                self.delete_database_catalog(cluster, &db, &indexes)?;
                Ok(empty_result(RdbCommandTag::DropDatabase, session.tx_id))
            }
            Statement::CreateSchema {
                name,
                if_not_exists,
            } => {
                let db = self.catalog.require_database(cluster, &session.database)?;
                if self.catalog.get_schema(db.db_id, &name)?.is_some() {
                    if if_not_exists {
                        return Ok(empty_result(RdbCommandTag::CreateSchema, session.tx_id));
                    }
                    return Err(RdbError::new(
                        RdbErrorCode::DuplicateSchema,
                        format!("schema \"{name}\" already exists"),
                    ));
                }
                let oid = self.catalog.alloc_oid(cluster)?;
                self.catalog.put_schema(&SchemaMeta {
                    schema_oid: oid,
                    db_id: db.db_id,
                    name,
                    owner: session.user.clone(),
                })?;
                Ok(empty_result(RdbCommandTag::CreateSchema, session.tx_id))
            }
            Statement::DropSchema {
                name,
                if_exists,
                cascade,
            } => {
                let db = self.catalog.require_database(cluster, &session.database)?;
                if self.catalog.get_schema(db.db_id, &name)?.is_none() {
                    if if_exists {
                        return Ok(empty_result(RdbCommandTag::DropSchema, session.tx_id));
                    }
                    return Err(RdbError::new(
                        RdbErrorCode::InvalidSchemaName,
                        format!("schema \"{name}\" does not exist"),
                    ));
                }
                let tables: Vec<_> = self
                    .catalog
                    .list_tables(db.db_id)?
                    .into_iter()
                    .filter(|t| t.schema_name.eq_ignore_ascii_case(&name))
                    .collect();
                if cascade {
                    if !tables.is_empty() {
                        self.reclaim_table_storage(&db, &tables, true, false)?;
                        for t in tables {
                            for ix in self.catalog.list_indexes_for_table(db.db_id, t.table_oid)? {
                                self.catalog.delete_index(
                                    cluster,
                                    db.db_id,
                                    &ix.schema_name,
                                    &ix.name,
                                )?;
                            }
                            self.catalog.delete_table(
                                cluster,
                                db.db_id,
                                &t.schema_name,
                                &t.name,
                            )?;
                        }
                    }
                } else if !tables.is_empty()
                    || self
                        .catalog
                        .list_indexes(db.db_id)?
                        .iter()
                        .any(|ix| ix.schema_name.eq_ignore_ascii_case(&name))
                {
                    return Err(RdbError::new(
                        RdbErrorCode::DependentObjectsStillExist,
                        format!("cannot drop schema \"{name}\" because other objects depend on it"),
                    ));
                }
                self.catalog.delete_schema(db.db_id, &name)?;
                Ok(empty_result(RdbCommandTag::DropSchema, session.tx_id))
            }
            Statement::CreateTable {
                schema,
                name,
                if_not_exists,
                columns,
                constraints,
            } => self.exec_create_table(session, schema, name, if_not_exists, columns, constraints),
            Statement::AlterTable {
                schema,
                name,
                action,
            } => self.exec_alter_table(session, schema, name, action),
            Statement::DropTable {
                schema,
                name,
                if_exists,
            } => {
                let db = self.catalog.require_database(cluster, &session.database)?;
                let s = schema.unwrap_or_else(|| session.schema.clone());
                let Some(tbl) = self.catalog.get_table(db.db_id, &s, &name)? else {
                    if if_exists {
                        return Ok(empty_result(RdbCommandTag::DropTable, session.tx_id));
                    }
                    return Err(RdbError::undefined_table(format!(
                        "table \"{s}.{name}\" does not exist"
                    )));
                };
                self.reclaim_table_storage(&db, std::slice::from_ref(&tbl), true, false)?;
                for ix in self
                    .catalog
                    .list_indexes_for_table(db.db_id, tbl.table_oid)?
                {
                    self.catalog
                        .delete_index(cluster, db.db_id, &ix.schema_name, &ix.name)?;
                }
                self.catalog.delete_table(cluster, db.db_id, &s, &name)?;
                Ok(empty_result(RdbCommandTag::DropTable, session.tx_id))
            }
            Statement::TruncateTable {
                schema,
                name,
                restart_identity,
            } => {
                let db = self.catalog.require_database(cluster, &session.database)?;
                let s = schema.unwrap_or_else(|| session.schema.clone());
                let tbl = self
                    .catalog
                    .get_table(db.db_id, &s, &name)?
                    .ok_or_else(|| {
                        RdbError::undefined_table(format!("table \"{s}.{name}\" does not exist"))
                    })?;
                self.reclaim_table_storage(
                    &db,
                    std::slice::from_ref(&tbl),
                    restart_identity,
                    true,
                )?;
                Ok(empty_result(RdbCommandTag::TruncateTable, session.tx_id))
            }
            Statement::CreateIndex {
                name,
                if_not_exists,
                unique,
                schema,
                table,
                method,
                columns,
                vector_op_class,
                ..
            } => self.exec_create_index(
                session,
                CreateIndexParams {
                    name,
                    if_not_exists,
                    unique,
                    schema,
                    table,
                    method,
                    columns,
                    vector_op_class,
                },
            ),
            Statement::DropIndex {
                schema,
                name,
                if_exists,
            } => {
                let db = self.catalog.require_database(cluster, &session.database)?;
                let s = schema.unwrap_or_else(|| session.schema.clone());
                let existing = self.catalog.list_indexes(db.db_id)?.into_iter().find(|ix| {
                    ix.schema_name.eq_ignore_ascii_case(&s) && ix.name.eq_ignore_ascii_case(&name)
                });
                match existing {
                    Some(ix) => {
                        let root_db_id = db.parent_db_id.unwrap_or(db.db_id);
                        let store = self.store_for_database(root_db_id)?;
                        if matches!(
                            ix.method,
                            crate::catalog::IndexMethod::Hnsw
                                | crate::catalog::IndexMethod::Spfresh
                        ) {
                            self.vector_indexes.drop_index(
                                (db.db_id, ix.index_oid),
                                &store,
                                self.slab.as_ref(),
                            )?;
                        } else {
                            self.reclaim_btree_index_storage(&db, ix.table_oid, ix.index_oid)?;
                        }
                        self.catalog.delete_index(cluster, db.db_id, &s, &name)?;
                        Ok(empty_result(RdbCommandTag::DropIndex, session.tx_id))
                    }
                    None if if_exists => Ok(empty_result(RdbCommandTag::DropIndex, session.tx_id)),
                    None => Err(RdbError::undefined_object(format!(
                        "index \"{name}\" does not exist"
                    ))),
                }
            }
            Statement::CreateExtension {
                name,
                if_not_exists,
            } => self.exec_create_extension(session, &name, if_not_exists),
            Statement::DropExtension { name, if_exists } => {
                let mut db = self.catalog.require_database(cluster, &session.database)?;
                let before = db.extensions.len();
                db.extensions
                    .retain(|e| !e.name.eq_ignore_ascii_case(&name));
                if db.extensions.len() == before && !if_exists {
                    return Err(RdbError::undefined_object(format!(
                        "extension \"{name}\" does not exist"
                    )));
                }
                self.catalog.put_database(&db)?;
                Ok(empty_result(RdbCommandTag::DropExtension, session.tx_id))
            }
            Statement::CreateRole {
                name,
                can_login,
                is_superuser,
                password,
            } => {
                if self.catalog.get_role(cluster, &name)?.is_some() {
                    return Err(RdbError::duplicate_object(format!(
                        "role \"{name}\" already exists"
                    )));
                }
                let verifier = password.as_deref().map(hash_scram_sha256).transpose()?;
                let oid = self.catalog.alloc_oid(cluster)?;
                self.catalog.put_role(&RoleMeta {
                    role_oid: oid,
                    cluster_id: cluster.clone(),
                    name,
                    can_login,
                    is_superuser,
                    scram_verifier: verifier,
                    member_of: Vec::new(),
                    created_at_ms: now_ms(),
                })?;
                Ok(empty_result(RdbCommandTag::CreateRole, session.tx_id))
            }
            Statement::AlterRole {
                name,
                can_login,
                is_superuser,
                password,
            } => {
                let mut role = self.catalog.get_role(cluster, &name)?.ok_or_else(|| {
                    RdbError::undefined_object(format!("role \"{name}\" does not exist"))
                })?;
                if let Some(v) = can_login {
                    role.can_login = v;
                }
                if let Some(v) = is_superuser {
                    role.is_superuser = v;
                }
                if let Some(pw) = password {
                    role.scram_verifier = Some(hash_scram_sha256(&pw)?);
                }
                self.catalog.put_role(&role)?;
                Ok(empty_result(RdbCommandTag::AlterRole, session.tx_id))
            }
            Statement::DropRole { name, if_exists } => {
                if self.catalog.get_role(cluster, &name)?.is_none() {
                    if if_exists {
                        return Ok(empty_result(RdbCommandTag::DropRole, session.tx_id));
                    }
                    return Err(RdbError::undefined_object(format!(
                        "role \"{name}\" does not exist"
                    )));
                }
                self.catalog.delete_role(cluster, &name)?;
                Ok(empty_result(RdbCommandTag::DropRole, session.tx_id))
            }
            Statement::GrantRole { role, member } => {
                if self.catalog.get_role(cluster, &role)?.is_none() {
                    return Err(RdbError::undefined_object(format!(
                        "role \"{role}\" does not exist"
                    )));
                }
                let mut target = self.catalog.get_role(cluster, &member)?.ok_or_else(|| {
                    RdbError::undefined_object(format!("role \"{member}\" does not exist"))
                })?;
                if !target
                    .member_of
                    .iter()
                    .any(|r| r.eq_ignore_ascii_case(&role))
                {
                    target.member_of.push(role.to_ascii_lowercase());
                    self.catalog.put_role(&target)?;
                }
                Ok(empty_result(RdbCommandTag::GrantRole, session.tx_id))
            }
            Statement::RevokeRole { role, member } => {
                let mut target = self.catalog.get_role(cluster, &member)?.ok_or_else(|| {
                    RdbError::undefined_object(format!("role \"{member}\" does not exist"))
                })?;
                target.member_of.retain(|r| !r.eq_ignore_ascii_case(&role));
                self.catalog.put_role(&target)?;
                Ok(empty_result(RdbCommandTag::RevokeRole, session.tx_id))
            }
            _ => Err(RdbError::internal("non-DDL statement passed to exec_ddl")),
        }
    }

    fn exec_create_database(
        &self,
        session: &RdbSessionContext,
        name: &str,
        if_not_exists: bool,
        template: Option<&str>,
    ) -> RdbResult<RdbQueryResult> {
        let cluster = &session.cluster;
        if let Some(existing) = self.catalog.get_database(cluster, name)?
            && !(template.is_some()
                && existing.branch_id.as_deref() == Some(&format!("rdb/{name}"))
                && RdbBranchAdapter::new(self, session)
                    .pending_clone(&BranchId::parse(format!("rdb/{name}"))?)?)
        {
            if if_not_exists {
                return Ok(empty_result(RdbCommandTag::CreateDatabase, session.tx_id));
            }
            return Err(RdbError::new(
                RdbErrorCode::DuplicateDatabase,
                format!("database \"{name}\" already exists"),
            ));
        }

        if let Some(src_name) = template {
            let src = self.catalog.require_database(cluster, src_name)?;
            RdbBranchAdapter::new(self, session).create_branch(&CreateBranchReq {
                branch_id: BranchId::parse(format!("rdb/{name}"))?,
                parent_branch: src.branch_id.as_deref().map(BranchId::parse).transpose()?,
                scope: BranchScope::Database(src.name),
                as_of: session.as_of,
                owner: None,
            })?;
        } else {
            let db_id = self.catalog.alloc_oid(cluster)?;
            let db = DatabaseMeta {
                db_id,
                cluster_id: cluster.clone(),
                name: name.to_owned(),
                owner: session.user.clone(),
                parent_db_id: None,
                branch_id: None,
                base_snapshot_seq: 0,
                extensions: Vec::new(),
                created_at_ms: now_ms(),
            };
            self.catalog.put_database(&db)?;
            let schema_oid = self.catalog.alloc_oid(cluster)?;
            self.catalog.put_schema(&SchemaMeta {
                schema_oid,
                db_id,
                name: "public".into(),
                owner: session.user.clone(),
            })?;
        }
        Ok(empty_result(RdbCommandTag::CreateDatabase, session.tx_id))
    }

    fn exec_create_table(
        &self,
        session: &StatementSession<'_>,
        schema: Option<String>,
        name: String,
        if_not_exists: bool,
        mut columns: Vec<ColumnDef>,
        constraints: Vec<TableConstraint>,
    ) -> RdbResult<RdbQueryResult> {
        let cluster = &session.cluster;
        let db = self.catalog.require_database(cluster, &session.database)?;
        let s = schema.unwrap_or_else(|| session.schema.clone());
        if self.catalog.get_table(db.db_id, &s, &name)?.is_some() {
            if if_not_exists {
                return Ok(empty_result(RdbCommandTag::CreateTable, session.tx_id));
            }
            return Err(RdbError::new(
                RdbErrorCode::DuplicateTable,
                format!("relation \"{s}.{name}\" already exists"),
            ));
        }

        let mut pk_cols = Vec::new();
        for (idx, c) in columns.iter().enumerate() {
            if c.is_primary_key {
                pk_cols.push(idx);
            }
        }
        for con in &constraints {
            if let TableConstraint::PrimaryKey {
                columns: pk_names, ..
            } = con
            {
                pk_cols.clear();
                for col_name in pk_names {
                    let idx = columns
                        .iter()
                        .position(|c| c.name.eq_ignore_ascii_case(col_name))
                        .ok_or_else(|| {
                            RdbError::undefined_column(format!(
                                "PRIMARY KEY column \"{col_name}\" does not exist"
                            ))
                        })?;
                    columns[idx].nullable = false;
                    columns[idx].is_primary_key = true;
                    pk_cols.push(idx);
                }
            }
        }
        let table_oid = self.catalog.alloc_oid(cluster)?;
        let meta = TableMeta {
            table_oid,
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
        let indexes = self.synthesize_unique_indexes_for_table(session, &db, &meta)?;
        session.check_timeout()?;
        // Publish the table and its empty backing indexes as one
        // non-interruptible DDL section.
        self.catalog.put_table(cluster, &meta)?;
        for ix in indexes {
            self.catalog.put_index(cluster, &ix)?;
        }
        Ok(empty_result(RdbCommandTag::CreateTable, session.tx_id))
    }

    fn exec_alter_table(
        &self,
        session: &StatementSession<'_>,
        schema: Option<String>,
        name: String,
        action: AlterTableAction,
    ) -> RdbResult<RdbQueryResult> {
        let cluster = &session.cluster;
        let db = self.catalog.require_database(cluster, &session.database)?;
        let s = schema.unwrap_or_else(|| session.schema.clone());
        let mut tbl = self
            .catalog
            .get_table(db.db_id, &s, &name)?
            .ok_or_else(|| {
                RdbError::undefined_table(format!("table \"{s}.{name}\" does not exist"))
            })?;
        let original = tbl.clone();
        let mut pending_unique: Option<(Option<String>, Vec<String>)> = None;
        let mut pending_dependents = DependentUpdates::default();
        let mut new_indexes: Vec<IndexMeta> = Vec::new();
        let mut add_col_rollback: Option<AddColumnRollback> = None;
        let mut retired_toast: Vec<ExtentPtr> = Vec::new();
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
                    if if_not_exists {
                        return Ok(empty_result(RdbCommandTag::AlterTable, session.tx_id));
                    }
                    return Err(RdbError::duplicate_object(format!(
                        "column \"{}\" already exists",
                        column.name
                    )));
                }
                let default_val = eval_add_column_default(&column, session, &self.config.region)?;
                let mut check_exprs = Vec::new();
                let mut fk_constraints = Vec::new();
                for con in &constraints {
                    match con {
                        TableConstraint::PrimaryKey { .. } => {
                            return Err(RdbError::feature_not_supported(
                                "ALTER TABLE ADD COLUMN PRIMARY KEY is not supported",
                            ));
                        }
                        TableConstraint::Check { name, expr_sql } => {
                            check_exprs.push((name.clone(), parse_expr_str(expr_sql)?));
                        }
                        TableConstraint::ForeignKey { .. } => fk_constraints.push(con.clone()),
                        TableConstraint::Unique { .. } => {}
                    }
                }
                let is_unique = column.is_unique;
                let col_name = column.name.clone();
                let nullable = column.nullable;
                let is_seq = column.is_serial || column.is_identity;
                tbl.columns.push(column);
                tbl.constraints.extend(constraints);
                tbl.schema_version = tbl.schema_version.saturating_add(1);
                let unique_index = if is_unique {
                    let existing = self.catalog.list_indexes(db.db_id)?;
                    self.prepare_backing_unique_index(
                        session,
                        &db,
                        &tbl,
                        None,
                        vec![col_name.clone()],
                        &existing,
                    )?
                } else {
                    None
                };
                if let Some(rb) = self.apply_add_column_rows(
                    session,
                    &db,
                    &original,
                    &tbl,
                    &default_val,
                    nullable,
                    is_seq,
                    &check_exprs,
                    &fk_constraints,
                    unique_index.as_ref(),
                )? {
                    retired_toast = rb.retired_toast.clone();
                    add_col_rollback = Some(rb);
                }
                if let Some(ix) = unique_index {
                    new_indexes.push(ix);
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
                if if_exists {
                    return Ok(empty_result(RdbCommandTag::AlterTable, session.tx_id));
                }
                return Err(RdbError::undefined_column(format!(
                    "column \"{col_name}\" does not exist"
                )));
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
                let old_schema = tbl.schema_name.clone();
                let old_table = tbl.name.clone();
                tbl.columns[pos].name = new.clone();
                for con in &mut tbl.constraints {
                    match con {
                        TableConstraint::PrimaryKey { columns, .. }
                        | TableConstraint::Unique { columns, .. }
                        | TableConstraint::ForeignKey { columns, .. } => {
                            rewrite_col_names(columns, &old, &new);
                        }
                        TableConstraint::Check { name, expr_sql } => {
                            let expr = parse_expr_str(expr_sql)?;
                            if expr_references_column(&expr, &old_table, &old) {
                                return Err(RdbError::feature_not_supported(format!(
                                    "cannot rename column \"{old}\" because check constraint \"{name}\" references it"
                                )));
                            }
                        }
                    }
                }
                let dep_tables = rewrite_inbound_fk_targets(
                    &self.catalog,
                    db.db_id,
                    &mut tbl,
                    &old_schema,
                    &old_table,
                    |con| match con {
                        TableConstraint::ForeignKey { ref_columns, .. } => {
                            rewrite_col_names(ref_columns, &old, &new)
                        }
                        _ => false,
                    },
                )?;
                let mut dep_indexes = Vec::new();
                for ix in self
                    .catalog
                    .list_indexes_for_table(db.db_id, tbl.table_oid)?
                {
                    let mut updated = ix.clone();
                    let changed = rewrite_col_names(&mut updated.columns, &old, &new);
                    if updated.columns.is_empty() {
                        return Err(RdbError::feature_not_supported(format!(
                            "cannot rename column \"{old}\" because index \"{}\" has no columns",
                            ix.name
                        )));
                    }
                    for cname in &updated.columns {
                        if tbl.column_index(cname).is_none() {
                            return Err(RdbError::feature_not_supported(format!(
                                "cannot rename column \"{old}\" because index \"{}\" references missing column \"{cname}\"",
                                ix.name
                            )));
                        }
                    }
                    if changed {
                        dep_indexes.push((ix, updated));
                    }
                }
                pending_dependents = DependentUpdates {
                    tables: dep_tables,
                    indexes: dep_indexes,
                };
            }
            AlterTableAction::RenameTable(new_name) => {
                if self.catalog.get_table(db.db_id, &s, &new_name)?.is_some() {
                    return Err(RdbError::new(
                        RdbErrorCode::DuplicateTable,
                        format!("relation \"{s}.{new_name}\" already exists"),
                    ));
                }
                let old_schema = tbl.schema_name.clone();
                let old_table = tbl.name.clone();
                tbl.name = new_name.clone();
                let dep_tables = rewrite_inbound_fk_targets(
                    &self.catalog,
                    db.db_id,
                    &mut tbl,
                    &old_schema,
                    &old_table,
                    |con| {
                        if let TableConstraint::ForeignKey { ref_table, .. } = con
                            && !ref_table.eq_ignore_ascii_case(&new_name)
                        {
                            *ref_table = new_name.clone();
                            true
                        } else {
                            false
                        }
                    },
                )?;
                pending_dependents = DependentUpdates {
                    tables: dep_tables,
                    indexes: Vec::new(),
                };
            }
            AlterTableAction::AddConstraint(con) => {
                if matches!(con, TableConstraint::PrimaryKey { .. }) {
                    return Err(RdbError::feature_not_supported(
                        "ALTER TABLE ADD CONSTRAINT PRIMARY KEY is not supported",
                    ));
                }
                if let TableConstraint::Unique {
                    name: cname,
                    columns: cols,
                } = &con
                {
                    let hint = (!cname.is_empty()).then(|| cname.clone());
                    pending_unique = Some((hint, cols.clone()));
                }
                tbl.constraints.push(con);
            }
        }
        session.check_timeout()?;
        if let Some((hint_name, cols)) = pending_unique {
            self.create_backing_unique_index(session, &db, &tbl, hint_name.as_deref(), cols)?;
        }
        if tbl.schema_version == original.schema_version {
            tbl.schema_version = tbl.schema_version.saturating_add(1);
        }
        let pub_res = self.catalog.update_table_with_dependents(
            cluster,
            (&original, &tbl),
            &pending_dependents.tables,
            &pending_dependents.indexes,
            &new_indexes,
        );
        if let Err(err) = pub_res {
            if let Some(rb) = add_col_rollback {
                let _ = self.rollback_add_column_rows(&db, &original, rb);
            }
            return Err(err);
        }
        if !retired_toast.is_empty() {
            let _ = self.slab.release_batch(&retired_toast);
        }
        Ok(empty_result(RdbCommandTag::AlterTable, session.tx_id))
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_add_column_rows(
        &self,
        session: &StatementSession<'_>,
        db: &DatabaseMeta,
        original: &TableMeta,
        updated: &TableMeta,
        default_val: &RdbValue,
        nullable: bool,
        is_seq: bool,
        check_exprs: &[(String, Expr)],
        fk_constraints: &[TableConstraint],
        unique_index: Option<&IndexMeta>,
    ) -> RdbResult<Option<AddColumnRollback>> {
        let need_null_check = !nullable && default_val.is_null();
        let need_rewrite = !default_val.is_null();
        if !need_null_check && !is_seq && !need_rewrite {
            return Ok(None);
        }
        let root_db_id = db.parent_db_id.unwrap_or(db.db_id);
        let prefix = table_row_prefix(root_db_id, original.table_oid);
        let store = self.pin_store_for_database(root_db_id)?;
        let durability = self
            .store_router
            .durability_for_store(&store)
            .map_err(RdbError::from_model_error)?;

        if need_rewrite && !fk_constraints.is_empty() {
            let snap = store.snapshot().map_err(RdbError::from_model_error)?;
            let mut has_rows = false;
            visit_prefix_stream(&snap, db.branch_id.as_deref(), None, &prefix, 1, |_, _| {
                has_rows = true;
                Ok(ControlFlow::Break(()))
            })
            .map_err(RdbError::from_model_error)?;
            drop(snap);
            if has_rows {
                for con in fk_constraints {
                    if let TableConstraint::ForeignKey {
                        ref_schema,
                        ref_table,
                        ref_columns,
                        ..
                    } = con
                    {
                        let target_tbl = if ref_schema.eq_ignore_ascii_case(&updated.schema_name)
                            && ref_table.eq_ignore_ascii_case(&updated.name)
                        {
                            original.clone()
                        } else {
                            self.catalog
                                .get_table(db.db_id, ref_schema, ref_table)?
                                .ok_or_else(|| {
                                    RdbError::foreign_key_violation(format!(
                                        "referenced table \"{ref_schema}.{ref_table}\" does not exist"
                                    ))
                                })?
                        };
                        let target_indices: Vec<usize> = if ref_columns.is_empty() {
                            target_tbl.primary_key_cols.clone()
                        } else {
                            ref_columns
                                .iter()
                                .filter_map(|c| target_tbl.column_index(c))
                                .collect()
                        };
                        let found = self.check_parent_key_exists(
                            session,
                            &ParentKeyLookup {
                                tx_id: None,
                                db,
                                root_db_id,
                                target_tbl: &target_tbl,
                                target_indices: &target_indices,
                                vals: std::slice::from_ref(default_val),
                            },
                        )?;
                        if !found {
                            return Err(RdbError::foreign_key_violation(format!(
                                "ALTER TABLE on table \"{}\" violates foreign key constraint referencing \"{ref_table}\"",
                                updated.name
                            )));
                        }
                    }
                }
            }
        }

        let old_col_types: Vec<RdbColumnType> = original
            .columns
            .iter()
            .map(|c| c.col_type.clone())
            .collect();
        let new_col_types: Vec<RdbColumnType> =
            updated.columns.iter().map(|c| c.col_type.clone()).collect();
        let eval_cols = table_eval_columns(updated, None);
        let new_col_name = updated
            .columns
            .last()
            .map(|c| c.name.as_str())
            .unwrap_or("");
        let mut mutations = Vec::new();
        let mut rollback_rows = Vec::new();
        let mut rollback_index_deletes = Vec::new();
        let mut pending_toast = Vec::new();
        let mut seen_unique = BTreeSet::new();

        let store_lock = store_commit_lock(&store);
        let store_guard = store_lock.lock();
        let snap = store.snapshot().map_err(RdbError::from_model_error)?;
        let mut scan_err: Option<RdbError> = None;
        let scan_res = visit_prefix_stream(
            &snap,
            db.branch_id.as_deref(),
            None,
            &prefix,
            volume::tree::MAX_SCAN,
            |k, raw| {
                if let Err(err) = session.check_timeout() {
                    scan_err = Some(err);
                    return Ok(ControlFlow::Break(()));
                }
                if is_seq {
                    scan_err = Some(RdbError::feature_not_supported(
                        "ALTER TABLE ADD COLUMN SERIAL/IDENTITY is not supported on a nonempty table",
                    ));
                    return Ok(ControlFlow::Break(()));
                }
                if need_null_check {
                    scan_err = Some(RdbError::not_null_violation(format!(
                        "column \"{new_col_name}\" of relation \"{}\" contains null values",
                        updated.name
                    )));
                    return Ok(ControlFlow::Break(()));
                }
                let mut vals = decode_tuple(raw, &old_col_types, self.slab.as_ref())?;
                let has_toast = !collect_toast_ptrs_raw(raw)?.is_empty();
                if has_toast {
                    rollback_rows.push(RollbackRow::Values(k.to_vec(), vals.clone()));
                } else {
                    rollback_rows.push(RollbackRow::Raw(k.to_vec(), raw.to_vec()));
                }
                vals.push(default_val.clone());
                if !check_exprs.is_empty() {
                    let erow = EvalRow {
                        columns: &eval_cols,
                        values: &vals,
                    };
                    for (cname, expr) in check_exprs {
                        let mut outbox = Vec::new();
                        let mut ctx = EvalContext {
                            session,
                            params: &[],
                            region: &self.config.region,
                            outbox: &mut outbox,
                        };
                        let val = match eval_expr(expr, &erow, &mut ctx) {
                            Ok(v) => v,
                            Err(e) => {
                                scan_err = Some(e);
                                return Ok(ControlFlow::Break(()));
                            }
                        };
                        if !val.is_null() && !is_truthy(&val) {
                            scan_err = Some(RdbError::check_violation(format!(
                                "new row for relation \"{}\" violates check constraint \"{cname}\"",
                                updated.name
                            )));
                            return Ok(ControlFlow::Break(()));
                        }
                    }
                }
                if let Some(ix) = unique_index {
                    let enc_idx = encode_order_key(std::slice::from_ref(default_val));
                    if !seen_unique.insert(enc_idx.clone()) {
                        scan_err = Some(RdbError::unique_violation(format!(
                            "could not create unique index \"{}\": duplicate key",
                            ix.name
                        )));
                        return Ok(ControlFlow::Break(()));
                    }
                    let pk_bytes = &k[prefix.len()..];
                    let ik = index_entry_key(
                        root_db_id,
                        updated.table_oid,
                        ix.index_oid,
                        &enc_idx,
                        None,
                    );
                    rollback_index_deletes.push(ik.clone());
                    mutations.push(LogicalMutation::Put(ik, pk_bytes.to_vec()));
                }
                let (encoded, pending) = encode_row(
                    updated.schema_version,
                    &new_col_types,
                    &vals,
                    self.slab.as_ref(),
                    Some((Arc::clone(&durability), k)),
                )?;
                if let Some(p) = pending {
                    pending_toast.push(p);
                }
                mutations.push(LogicalMutation::Put(k.to_vec(), encoded.bytes));
                Ok(ControlFlow::Continue(()))
            },
        );
        drop(snap);
        scan_res.map_err(RdbError::from_model_error)?;
        if let Some(err) = scan_err {
            return Err(err);
        }
        if mutations.is_empty() {
            return Ok(None);
        }
        session.check_timeout()?;
        let outcome = self.tx_manager.commit_ddl_mutations_locked(
            &store_guard,
            &store,
            durability.as_ref(),
            Some(u64::from(updated.table_oid)),
            db.branch_id.as_deref(),
            &mutations,
        )?;
        for p in &mut pending_toast {
            p.published(&outcome.published);
        }
        Ok(Some(AddColumnRollback {
            rows: rollback_rows,
            index_deletes: rollback_index_deletes,
            retired_toast: outcome.retired_toast_to_release,
        }))
    }

    fn rollback_add_column_rows(
        &self,
        db: &DatabaseMeta,
        original: &TableMeta,
        rb: AddColumnRollback,
    ) -> RdbResult<()> {
        let root_db_id = db.parent_db_id.unwrap_or(db.db_id);
        let store = self.pin_store_for_database(root_db_id)?;
        let durability = self
            .store_router
            .durability_for_store(&store)
            .map_err(RdbError::from_model_error)?;
        let old_col_types: Vec<RdbColumnType> = original
            .columns
            .iter()
            .map(|c| c.col_type.clone())
            .collect();
        let mut comp = Vec::with_capacity(rb.rows.len() + rb.index_deletes.len());
        let mut pending_toast = Vec::new();
        for ik in rb.index_deletes {
            comp.push(LogicalMutation::Delete(ik));
        }
        for row in rb.rows {
            match row {
                RollbackRow::Raw(k, raw) => comp.push(LogicalMutation::Put(k, raw)),
                RollbackRow::Values(k, vals) => {
                    let (encoded, pending) = encode_row(
                        original.schema_version,
                        &old_col_types,
                        &vals,
                        self.slab.as_ref(),
                        Some((Arc::clone(&durability), &k)),
                    )
                    .map_err(RdbError::from_model_error)?;
                    if let Some(p) = pending {
                        pending_toast.push(p);
                    }
                    comp.push(LogicalMutation::Put(k, encoded.bytes));
                }
            }
        }
        let outcome = self.tx_manager.commit_ddl_mutations(
            &store,
            durability.as_ref(),
            Some(u64::from(original.table_oid)),
            db.branch_id.as_deref(),
            &comp,
        )?;
        for p in &mut pending_toast {
            p.published(&outcome.published);
        }
        if !outcome.retired_toast_to_release.is_empty() {
            let _ = self.slab.release_batch(&outcome.retired_toast_to_release);
        }
        Ok(())
    }
}

enum RollbackRow {
    Raw(Vec<u8>, Vec<u8>),
    Values(Vec<u8>, Vec<RdbValue>),
}

struct AddColumnRollback {
    rows: Vec<RollbackRow>,
    index_deletes: Vec<Vec<u8>>,
    retired_toast: Vec<ExtentPtr>,
}

#[derive(Default)]
struct DependentUpdates {
    tables: Vec<(TableMeta, TableMeta)>,
    indexes: Vec<(IndexMeta, IndexMeta)>,
}

fn fk_targets_table(con: &TableConstraint, schema: &str, table: &str) -> bool {
    matches!(
        con,
        TableConstraint::ForeignKey {
            ref_schema,
            ref_table,
            ..
        } if ref_schema.eq_ignore_ascii_case(schema) && ref_table.eq_ignore_ascii_case(table)
    )
}

fn rewrite_inbound_fk_targets(
    catalog: &RdbCatalog,
    db_id: u32,
    tbl: &mut TableMeta,
    old_schema: &str,
    old_table: &str,
    mut rewrite: impl FnMut(&mut TableConstraint) -> bool,
) -> RdbResult<Vec<(TableMeta, TableMeta)>> {
    for con in &mut tbl.constraints {
        if fk_targets_table(con, old_schema, old_table) {
            rewrite(con);
        }
    }
    let mut dep_tables = Vec::new();
    for other in catalog.list_tables(db_id)? {
        if other.table_oid == tbl.table_oid {
            continue;
        }
        let mut updated = other.clone();
        let mut changed = false;
        for con in &mut updated.constraints {
            if fk_targets_table(con, old_schema, old_table) {
                changed |= rewrite(con);
            }
        }
        if changed {
            updated.schema_version = updated.schema_version.saturating_add(1);
            dep_tables.push((other, updated));
        }
    }
    Ok(dep_tables)
}

fn rewrite_col_names(cols: &mut [String], old: &str, new: &str) -> bool {
    let mut changed = false;
    for col in cols {
        if col.eq_ignore_ascii_case(old) {
            *col = new.to_owned();
            changed = true;
        }
    }
    changed
}

fn expr_references_column(expr: &Expr, table_name: &str, col_name: &str) -> bool {
    let has = |e: &Expr| expr_references_column(e, table_name, col_name);
    match expr {
        Expr::Literal(_) | Expr::Param(_) => false,
        Expr::Column { table, name } => {
            name.eq_ignore_ascii_case(col_name)
                && table
                    .as_deref()
                    .is_none_or(|t| t.eq_ignore_ascii_case(table_name))
        }
        Expr::Unary { expr, .. }
        | Expr::IsNull { expr, .. }
        | Expr::Cast { expr, .. }
        | Expr::Aggregate(AggCall::Expr { expr, .. }) => has(expr),
        Expr::Aggregate(AggCall::CountStar) => false,
        Expr::Binary { left, right, .. } => has(left) || has(right),
        Expr::InList { expr, list, .. } => has(expr) || list.iter().any(has),
        Expr::Between {
            expr, low, high, ..
        } => has(expr) || has(low) || has(high),
        Expr::Case {
            operand,
            when_then,
            else_expr,
        } => {
            operand.as_deref().is_some_and(has)
                || when_then.iter().any(|(w, t)| has(w) || has(t))
                || else_expr.as_deref().is_some_and(has)
        }
        Expr::Function { args, .. } | Expr::Array(args) | Expr::Row(args) => args.iter().any(has),
    }
}

fn eval_add_column_default(
    col: &ColumnDef,
    session: &StatementSession<'_>,
    region: &str,
) -> RdbResult<RdbValue> {
    let Some(def_sql) = &col.default_sql else {
        return Ok(RdbValue::Null);
    };
    let expr = parse_expr_str(def_sql)?;
    validate_immutable_default(&expr)?;
    let mut outbox = Vec::new();
    let mut ctx = EvalContext {
        session,
        params: &[],
        region,
        outbox: &mut outbox,
    };
    let val = eval_expr(&expr, &EvalRow::empty(), &mut ctx)?;
    cast_value(&val, &col.col_type)
}

fn validate_immutable_default(expr: &Expr) -> RdbResult<()> {
    match expr {
        Expr::Literal(_) => Ok(()),
        Expr::Param(_) => Err(RdbError::feature_not_supported(
            "ALTER TABLE ADD COLUMN DEFAULT cannot contain parameters",
        )),
        Expr::Column { .. } => Err(RdbError::feature_not_supported(
            "ALTER TABLE ADD COLUMN DEFAULT cannot reference columns",
        )),
        Expr::Aggregate(_) => Err(RdbError::feature_not_supported(
            "ALTER TABLE ADD COLUMN DEFAULT cannot contain aggregate functions",
        )),
        Expr::Unary { expr, .. } | Expr::IsNull { expr, .. } | Expr::Cast { expr, .. } => {
            validate_immutable_default(expr)
        }
        Expr::Binary { left, right, .. } => {
            validate_immutable_default(left)?;
            validate_immutable_default(right)
        }
        Expr::InList { expr, list, .. } => {
            validate_immutable_default(expr)?;
            list.iter().try_for_each(validate_immutable_default)
        }
        Expr::Between {
            expr, low, high, ..
        } => {
            validate_immutable_default(expr)?;
            validate_immutable_default(low)?;
            validate_immutable_default(high)
        }
        Expr::Case {
            operand,
            when_then,
            else_expr,
        } => {
            if let Some(op) = operand {
                validate_immutable_default(op)?;
            }
            for (w, t) in when_then {
                validate_immutable_default(w)?;
                validate_immutable_default(t)?;
            }
            if let Some(el) = else_expr {
                validate_immutable_default(el)?;
            }
            Ok(())
        }
        Expr::Array(args) | Expr::Row(args) => args.iter().try_for_each(validate_immutable_default),
        Expr::Function {
            schema, name, args, ..
        } => {
            let lname = name.to_ascii_lowercase();
            let allowed = schema.is_none()
                && matches!(
                    lname.as_str(),
                    "coalesce"
                        | "nullif"
                        | "lower"
                        | "upper"
                        | "length"
                        | "char_length"
                        | "character_length"
                        | "octet_length"
                        | "trim"
                        | "btrim"
                        | "abs"
                );
            if !allowed {
                return Err(RdbError::feature_not_supported(format!(
                    "ALTER TABLE ADD COLUMN DEFAULT uses non-immutable or unsupported function \"{name}\""
                )));
            }
            args.iter().try_for_each(validate_immutable_default)
        }
    }
}
