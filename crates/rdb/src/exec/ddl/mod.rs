//! SQL DDL statement execution: databases (`0ms` COW `TEMPLATE`), schemas, tables,
//! secondary & `pgvector` indexes, extensions (`vector`, `aws_commons`, `aws_sqs`), and roles.

mod index;
mod reclaim;
mod rename;

use super::{
    RdbEngine,
    dml::{BoundForeignKey, bind_check_constraint, bind_foreign_key, eval_check_expr},
    empty_result,
    plan::ParentKeyLookup,
    table_eval_columns,
    transaction::StatementSession,
};
use crate::{
    catalog::{
        ColumnDef, DatabaseMeta, IndexMeta, RdbCatalog, RoleMeta, SchemaMeta, TableConstraint,
        TableMeta, scram::hash_scram_sha256, types::fk_targets_table,
    },
    expr::{
        EvalContext, EvalRow, eval_expr, eval_immutable_default, is_truthy, validate_immutable_expr,
    },
    sql::{
        ast::{AggCall, AlterTableAction, Expr, Statement},
        parse_expr_str,
    },
    storage::{
        branch_io::{RdbBranchAdapter, store_commit_lock, visit_prefix_stream},
        keys::table_row_prefix,
        tuple::decode_tuple,
    },
};
use contracts::{
    branch::{BranchId, BranchPort, BranchScope, CreateBranchReq, DeleteBranchReq},
    rdb::{
        RdbCommandTag, RdbError, RdbErrorCode, RdbQueryResult, RdbResult, RdbSessionContext,
        RdbValue,
    },
};
use index::CreateIndexParams;
use model::time::now_ms;
use std::{collections::HashSet, ops::ControlFlow};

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
                let Some(schema_meta) = self.catalog.get_schema(db.db_id, &name)? else {
                    if if_exists {
                        return Ok(empty_result(RdbCommandTag::DropSchema, session.tx_id));
                    }
                    return Err(RdbError::new(
                        RdbErrorCode::InvalidSchemaName,
                        format!("schema \"{name}\" does not exist"),
                    ));
                };
                let all_tables = self.catalog.list_tables(db.db_id)?;
                let dropped_tables: Vec<_> = all_tables
                    .iter()
                    .filter(|t| t.schema_name.eq_ignore_ascii_case(&name))
                    .cloned()
                    .collect();
                let all_indexes = self.catalog.list_indexes(db.db_id)?;
                if cascade {
                    let dropped_oids: HashSet<u32> =
                        dropped_tables.iter().map(|t| t.table_oid).collect();
                    let indexes: Vec<_> = all_indexes
                        .into_iter()
                        .filter(|ix| dropped_oids.contains(&ix.table_oid))
                        .collect();
                    let dependent_updates = plan_drop_fk_dependents(all_tables, &dropped_tables);
                    self.drop_tables_and_reclaim(
                        cluster,
                        &db,
                        &dropped_tables,
                        &dependent_updates,
                        &indexes,
                        Some(&schema_meta),
                    )?;
                } else {
                    if !dropped_tables.is_empty()
                        || all_indexes
                            .iter()
                            .any(|ix| ix.schema_name.eq_ignore_ascii_case(&name))
                    {
                        return Err(RdbError::new(
                            RdbErrorCode::DependentObjectsStillExist,
                            format!(
                                "cannot drop schema \"{name}\" because other objects depend on it"
                            ),
                        ));
                    }
                    self.drop_tables_and_reclaim(cluster, &db, &[], &[], &[], Some(&schema_meta))?;
                }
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
                cascade,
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
                let dependents = self.inbound_fk_dependents(db.db_id, &tbl)?;
                if !dependents.is_empty() && !cascade {
                    return Err(RdbError::new(
                        RdbErrorCode::DependentObjectsStillExist,
                        format!(
                            "cannot drop table \"{s}.{name}\" because other objects depend on it: {}",
                            format_table_list(&dependents)
                        ),
                    ));
                }
                let dependent_updates =
                    plan_drop_fk_dependents(dependents, std::slice::from_ref(&tbl));
                let indexes = self
                    .catalog
                    .list_indexes_for_table(db.db_id, tbl.table_oid)?;
                self.drop_tables_and_reclaim(
                    cluster,
                    &db,
                    std::slice::from_ref(&tbl),
                    &dependent_updates,
                    &indexes,
                    None,
                )?;
                Ok(empty_result(RdbCommandTag::DropTable, session.tx_id))
            }
            Statement::TruncateTable {
                schema,
                name,
                restart_identity,
                cascade,
            } => {
                let db = self.catalog.require_database(cluster, &session.database)?;
                let s = schema.unwrap_or_else(|| session.schema.clone());
                let tbl = self
                    .catalog
                    .get_table(db.db_id, &s, &name)?
                    .ok_or_else(|| {
                        RdbError::undefined_table(format!("table \"{s}.{name}\" does not exist"))
                    })?;
                let dependents = self.inbound_fk_dependents(db.db_id, &tbl)?;
                if !dependents.is_empty() {
                    let refs = format_table_list(&dependents);
                    return Err(RdbError::feature_not_supported(if cascade {
                        format!(
                            "TRUNCATE ... CASCADE for table \"{s}.{name}\" is not supported because referencing tables ({refs}) cannot be truncated atomically"
                        )
                    } else {
                        format!(
                            "cannot truncate a table referenced in a foreign key constraint: table \"{s}.{name}\" is referenced by {refs}"
                        )
                    }));
                }
                self.reclaim_table_storage(
                    &db,
                    std::slice::from_ref(&tbl),
                    restart_identity,
                    true,
                    None,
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
                let all_indexes = self.catalog.list_indexes(db.db_id)?;
                let existing = all_indexes.iter().find(|ix| {
                    ix.schema_name.eq_ignore_ascii_case(&s) && ix.name.eq_ignore_ascii_case(&name)
                });
                match existing {
                    Some(ix) => {
                        self.ensure_index_not_last_unique_backing(db.db_id, ix, &all_indexes)?;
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

    fn inbound_fk_dependents(&self, db_id: u32, tbl: &TableMeta) -> RdbResult<Vec<TableMeta>> {
        Ok(self
            .catalog
            .list_inbound_fk_tables(db_id, &tbl.schema_name, &tbl.name)?
            .into_iter()
            .filter(|t| t.table_oid != tbl.table_oid)
            .collect())
    }

    fn drop_tables_and_reclaim(
        &self,
        cluster: &str,
        db: &DatabaseMeta,
        targets: &[TableMeta],
        dependent_updates: &[(TableMeta, TableMeta)],
        indexes: &[IndexMeta],
        schema: Option<&SchemaMeta>,
    ) -> RdbResult<()> {
        let total_writes =
            targets.len() + dependent_updates.len() + indexes.len() + usize::from(schema.is_some());
        if total_writes > contracts::table::MAX_TRANSACT_WRITE_ITEMS {
            return Err(RdbError::feature_not_supported(format!(
                "too many dependent catalog objects ({total_writes} > {})",
                contracts::table::MAX_TRANSACT_WRITE_ITEMS
            )));
        }
        // Validate storage before publishing the atomic catalog deletion so a storage
        // preflight error never leaves catalog metadata mutated, and release the store
        // commit lock before `transact_write`.
        if !targets.is_empty() {
            self.preflight_table_storage(db, targets)?;
        }
        self.catalog.drop_tables_with_dependents(
            cluster,
            targets,
            dependent_updates,
            indexes,
            schema,
        )?;
        if !targets.is_empty() {
            self.reclaim_table_storage(db, targets, true, false, Some(indexes))?;
        }
        Ok(())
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
        if !meta.constraints.is_empty() {
            let eval_cols = table_eval_columns(&meta, Some(&meta.name));
            for con in &meta.constraints {
                session.check_timeout()?;
                let _ = self.bind_ddl_constraint(db.db_id, &meta, &eval_cols, con)?;
            }
        }
        meta.table_oid = self.catalog.alloc_oid(cluster)?;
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
        let mut add_col_check: Option<AddColumnCheck> = None;
        let mut add_constraint_check: Option<PendingConstraintCheck> = None;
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
                            let mut outbox = Vec::new();
                            let mut ctx = EvalContext {
                                session,
                                params: &[],
                                region: &self.config.region,
                                outbox: &mut outbox,
                            };
                            let val = eval_expr(&expr, &erow, &mut ctx)?;
                            if !val.is_null() && !is_truthy(&val) {
                                return Err(RdbError::check_violation(format!(
                                    "column default for relation \"{}\" violates check constraint \"{name}\"",
                                    tbl.name
                                )));
                            }
                        }
                        TableConstraint::ForeignKey { .. } | TableConstraint::Unique { .. } => {}
                    }
                }
                let is_unique = column.is_unique;
                let is_seq = column.is_serial || column.is_identity;
                let need_null_check = !column.nullable && default_val.is_null();
                let need_unique_backfill = is_unique && !default_val.is_null();
                let col_name = column.name.clone();
                let first_new_con = tbl.constraints.len();
                tbl.columns.push(column);
                tbl.constraints.extend(constraints);
                tbl.schema_version = tbl.schema_version.saturating_add(1);
                let mut bound_fks = Vec::new();
                let new_constraints = &tbl.constraints[first_new_con..];
                if new_constraints
                    .iter()
                    .any(|c| matches!(c, TableConstraint::ForeignKey { .. }))
                {
                    let eval_cols = table_eval_columns(&tbl, Some(&tbl.name));
                    for con in new_constraints {
                        if matches!(con, TableConstraint::ForeignKey { .. }) {
                            session.check_timeout()?;
                            if let Some(PendingConstraintCheck::ForeignKey(bound)) =
                                self.bind_ddl_constraint(db.db_id, &tbl, &eval_cols, con)?
                            {
                                bound_fks.push(bound);
                            }
                        }
                    }
                }
                if is_unique {
                    let existing = self.catalog.list_indexes(db.db_id)?;
                    if let Some(ix) = self.prepare_backing_unique_index(
                        session,
                        &db,
                        &tbl,
                        None,
                        vec![col_name],
                        &existing,
                    )? {
                        new_indexes.push(ix);
                    }
                }
                let need_fk_check = !bound_fks.is_empty() && !default_val.is_null();
                if need_null_check || is_seq || need_unique_backfill || need_fk_check {
                    add_col_check = Some(AddColumnCheck {
                        default_val,
                        need_null_check,
                        is_seq,
                        need_unique_backfill,
                        bound_fks: if need_fk_check { bound_fks } else { Vec::new() },
                    });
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
                rename::rewrite_check_constraints(&original, &mut tbl)?;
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
                let mut dep_indexes = Vec::new();
                for ix in self
                    .catalog
                    .list_indexes_for_table(db.db_id, tbl.table_oid)?
                {
                    if ix.table_name != new_name {
                        let mut updated = ix.clone();
                        updated.table_name = new_name.clone();
                        dep_indexes.push((ix, updated));
                    }
                }
                pending_dependents = DependentUpdates {
                    tables: dep_tables,
                    indexes: dep_indexes,
                };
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
                        let hint = (!cname.is_empty()).then(|| cname.clone());
                        pending_unique = Some((hint, cols.clone()));
                    }
                    TableConstraint::Check { .. } | TableConstraint::ForeignKey { .. } => {
                        let eval_cols = table_eval_columns(&original, Some(&original.name));
                        add_constraint_check =
                            self.bind_ddl_constraint(db.db_id, &original, &eval_cols, &con)?;
                    }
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
        if let Some(check) = add_col_check {
            self.publish_checked_add_column(
                session,
                cluster,
                &db,
                (&original, &tbl),
                &new_indexes,
                &check,
            )?;
        } else if let Some(check) = add_constraint_check {
            self.publish_checked_add_constraint(session, cluster, &db, (&original, &tbl), &check)?;
        } else {
            self.catalog.update_table_with_dependents(
                cluster,
                (&original, &tbl),
                &pending_dependents.tables,
                &pending_dependents.indexes,
                &new_indexes,
            )?;
        }
        Ok(empty_result(RdbCommandTag::AlterTable, session.tx_id))
    }

    /// Bind-validated `ADD CONSTRAINT CHECK | FOREIGN KEY`: acquire schema fence(s) on the child
    /// (and distinct parent table for FK), validate all visible rows from one consistent snapshot
    /// under `store_commit_lock`, release the lock, then atomically publish via CAS.
    fn publish_checked_add_constraint(
        &self,
        session: &StatementSession<'_>,
        cluster: &str,
        db: &DatabaseMeta,
        primary: (&TableMeta, &TableMeta),
        check: &PendingConstraintCheck,
    ) -> RdbResult<()> {
        let (original, updated) = primary;
        let root_db_id = db.parent_db_id.unwrap_or(db.db_id);
        let child_key = (root_db_id, original.table_oid);
        let child_prefix = table_row_prefix(root_db_id, original.table_oid);
        let store = self.pin_store_for_database(root_db_id)?;

        // Pre-fetch parent metadata before holding `store_commit_lock`.
        let parent_ctx = match check {
            PendingConstraintCheck::Check { .. } => None,
            PendingConstraintCheck::ForeignKey(fk) => {
                let target_indexes = self
                    .catalog
                    .list_indexes_for_table(db.db_id, fk.target_tbl.table_oid)?;
                let target_col_types: Vec<_> = fk
                    .target_tbl
                    .columns
                    .iter()
                    .map(|c| c.col_type.clone())
                    .collect();
                let target_missing = self.missing_defaults(&fk.target_tbl);
                let dep_parent = (fk.target_tbl.table_oid != original.table_oid).then(|| {
                    let mut bumped = fk.target_tbl.clone();
                    bumped.schema_version = bumped.schema_version.saturating_add(1);
                    (fk.target_tbl.clone(), bumped)
                });
                Some((target_indexes, target_col_types, target_missing, dep_parent))
            }
        };

        // Acquire fences in canonical `(root_db_id, table_oid)` order so concurrent child
        // INSERT/UPDATE and parent DELETE/UPDATE cannot invalidate the scan before publication.
        let mut fence_targets = vec![(child_key, child_prefix.as_slice(), original.name.as_str())];
        let parent_prefix;
        if let Some((_, _, _, Some((parent_orig, _)))) = &parent_ctx {
            parent_prefix = table_row_prefix(root_db_id, parent_orig.table_oid);
            fence_targets.push((
                (root_db_id, parent_orig.table_oid),
                parent_prefix.as_slice(),
                parent_orig.name.as_str(),
            ));
        }
        fence_targets.sort_by_key(|(k, _, _)| *k);
        let mut fences = Vec::with_capacity(fence_targets.len());
        for (tkey, pfx, tname) in fence_targets {
            fences.push((
                tkey,
                self.tx_manager
                    .begin_schema_fence(tkey, pfx, db.branch_id.as_deref(), tname)?,
            ));
        }

        let child_col_types: Vec<_> = original
            .columns
            .iter()
            .map(|c| c.col_type.clone())
            .collect();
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
                                    &original.name,
                                    name,
                                    "existing row",
                                )
                            }
                            PendingConstraintCheck::ForeignKey(fk) => {
                                let fk_vals: Vec<RdbValue> =
                                    fk.child_indices.iter().map(|&i| vals[i].clone()).collect();
                                if fk_vals.iter().any(RdbValue::is_null) {
                                    return Ok(());
                                }
                                let (target_indexes, target_col_types, target_missing, _) =
                                    parent_ctx.as_ref().ok_or_else(|| {
                                        RdbError::internal("missing parent context for FK check")
                                    })?;
                                let found = self.check_parent_key_exists_in_snapshot(
                                    session,
                                    &snap,
                                    &ParentKeyLookup {
                                        tx_id: None,
                                        db,
                                        root_db_id,
                                        target_tbl: &fk.target_tbl,
                                        target_indices: &fk.ref_indices,
                                        vals: &fk_vals,
                                    },
                                    target_indexes,
                                    target_col_types,
                                    target_missing,
                                )?;
                                if !found {
                                    return Err(RdbError::foreign_key_violation(format!(
                                        "ALTER TABLE on table \"{}\" violates foreign key constraint \"{}\" referencing \"{}\"",
                                        original.name, fk.name, fk.target_tbl.name
                                    )));
                                }
                                Ok(())
                            }
                        }
                    })();
                    match step {
                        Ok(()) => Ok(ControlFlow::Continue(())),
                        Err(e) => {
                            user_err = Some(e);
                            Ok(ControlFlow::Break(()))
                        }
                    }
                },
            )
            .map_err(RdbError::from_model_error)?;
            if let Some(err) = user_err {
                return Err(err);
            }
        }

        session.check_timeout()?;
        let dep_tables: Vec<(TableMeta, TableMeta)> = parent_ctx
            .and_then(|(_, _, _, dep)| dep)
            .into_iter()
            .collect();
        self.catalog
            .update_table_with_dependents(cluster, primary, &dep_tables, &[], &[])?;
        for (tkey, fence) in fences {
            let ver = if tkey == child_key {
                updated.schema_version
            } else {
                dep_tables[0].1.schema_version
            };
            fence.commit(ver);
        }
        Ok(())
    }

    /// Serialize emptiness/FK checks and atomic catalog publication using a `TxManager` schema
    /// fence so no concurrent write can slip a row in between validation and publication, without
    /// holding `store_commit_lock` across `TableEngine::transact_write` (`frontier` RwLock).
    fn publish_checked_add_column(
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
        let table_key = (root_db_id, original.table_oid);
        let prefix = table_row_prefix(root_db_id, original.table_oid);
        let store = self.pin_store_for_database(root_db_id)?;

        let needs_empty_check = check.need_null_check || check.is_seq || check.need_unique_backfill;
        let fence = if needs_empty_check {
            Some(self.tx_manager.begin_schema_fence(
                table_key,
                &prefix,
                db.branch_id.as_deref(),
                &original.name,
            )?)
        } else {
            None
        };

        // Pre-fetch bound parent metadata before holding `store_commit_lock`.
        let mut fk_contexts = Vec::new();
        if !check.is_seq && !check.need_unique_backfill && !check.need_null_check {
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
                let target_indexes = self
                    .catalog
                    .list_indexes_for_table(db.db_id, target_tbl.table_oid)?;
                let target_col_types: Vec<_> = target_tbl
                    .columns
                    .iter()
                    .map(|c| c.col_type.clone())
                    .collect();
                let target_missing = if self_has_new_col {
                    // Avoid poisoning `missing_defaults_cache` for `updated.schema_version`
                    // before `updated` is published.
                    crate::expr::prepare_missing_defaults(target_tbl).into()
                } else {
                    self.missing_defaults(target_tbl)
                };
                fk_contexts.push((
                    fk,
                    target_tbl,
                    target_indexes,
                    target_col_types,
                    target_missing,
                ));
            }
        }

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
            if has_rows && !fk_contexts.is_empty() {
                for (fk, target_tbl, target_indexes, target_col_types, target_missing) in
                    &fk_contexts
                {
                    let found = self.check_parent_key_exists_in_snapshot(
                        session,
                        &snap,
                        &ParentKeyLookup {
                            tx_id: None,
                            db,
                            root_db_id,
                            target_tbl,
                            target_indices: &fk.ref_indices,
                            vals: std::slice::from_ref(&check.default_val),
                        },
                        target_indexes,
                        target_col_types,
                        target_missing,
                    )?;
                    if !found {
                        return Err(RdbError::foreign_key_violation(format!(
                            "ALTER TABLE on table \"{}\" violates foreign key constraint \"{}\" referencing \"{}\"",
                            updated.name, fk.name, fk.target_tbl.name
                        )));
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

        self.catalog
            .update_table_with_dependents(cluster, primary, &[], &[], new_indexes)?;
        if let Some(fence) = fence {
            fence.commit(updated.schema_version);
        }
        Ok(())
    }
    /// Bind a DDL `CHECK` or `FOREIGN KEY` constraint against `tbl` using the
    /// canonical ALTER diagnostics. Returns `None` for `PRIMARY KEY`/`UNIQUE`.
    fn bind_ddl_constraint(
        &self,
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
                    &self.catalog,
                    db_id,
                    tbl,
                    name,
                    columns,
                    ref_schema,
                    ref_table,
                    ref_columns,
                    RdbError::undefined_table,
                    RdbError::undefined_column,
                    RdbError::syntax,
                )?;
                Ok(Some(PendingConstraintCheck::ForeignKey(bound)))
            }
        }
    }
}

struct AddColumnCheck {
    default_val: RdbValue,
    need_null_check: bool,
    is_seq: bool,
    need_unique_backfill: bool,
    bound_fks: Vec<BoundForeignKey>,
}

enum PendingConstraintCheck {
    Check { name: String, expr: Expr },
    ForeignKey(BoundForeignKey),
}

#[derive(Default)]
struct DependentUpdates {
    tables: Vec<(TableMeta, TableMeta)>,
    indexes: Vec<(IndexMeta, IndexMeta)>,
}

fn plan_drop_fk_dependents(
    all_tables: Vec<TableMeta>,
    dropped_tables: &[TableMeta],
) -> Vec<(TableMeta, TableMeta)> {
    if dropped_tables.is_empty() {
        return Vec::new();
    }
    let dropped_oids: HashSet<u32> = dropped_tables.iter().map(|t| t.table_oid).collect();
    let mut updates = Vec::new();
    for other in all_tables {
        if dropped_oids.contains(&other.table_oid) {
            continue;
        }
        let mut updated = other.clone();
        let before = updated.constraints.len();
        updated.constraints.retain(|con| {
            !dropped_tables
                .iter()
                .any(|t| fk_targets_table(con, &t.schema_name, &t.name))
        });
        if updated.constraints.len() != before {
            updated.schema_version = updated.schema_version.saturating_add(1);
            updates.push((other, updated));
        }
    }
    updates
}

fn format_table_list(tables: &[TableMeta]) -> String {
    tables
        .iter()
        .map(|t| format!("\"{}.{}\"", t.schema_name, t.name))
        .collect::<Vec<_>>()
        .join(", ")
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
    for other in catalog.list_inbound_fk_tables(db_id, old_schema, old_table)? {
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
