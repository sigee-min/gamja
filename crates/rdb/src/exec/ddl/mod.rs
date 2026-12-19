//! SQL DDL statement execution: databases (`0ms` COW `TEMPLATE`), schemas, tables,
//! secondary & `pgvector` indexes, extensions (`vector`, `aws_commons`, `aws_sqs`), and roles.

mod checked;
mod dependencies;
mod index;
mod reclaim;
mod rename;

use super::{RdbEngine, empty_result, table_eval_columns, transaction::StatementSession};
use crate::{
    catalog::{
        ColumnDef, DatabaseMeta, IndexMeta, RoleMeta, SchemaMeta, TableConstraint, TableMeta,
        scram::hash_scram_sha256,
    },
    sql::ast::{AlterTableAction, Statement},
    storage::branch_io::RdbBranchAdapter,
};
use checked::bind_ddl_constraint;
use contracts::{
    branch::{BranchId, BranchPort, BranchScope, CreateBranchReq, DeleteBranchReq},
    rdb::{RdbCommandTag, RdbError, RdbErrorCode, RdbQueryResult, RdbResult, RdbSessionContext},
};
use dependencies::{
    format_table_list, plan_drop_fk_dependents, plan_rename_column_dependents,
    plan_rename_table_dependents, rewrite_column_constraints,
};
use index::CreateIndexParams;
use model::time::now_ms;
use std::collections::HashSet;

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
            Statement::DropDatabase { name, .. }
            | Statement::CreateDatabase {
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
                if let Some(child) = self
                    .catalog
                    .list_databases(cluster)?
                    .into_iter()
                    .find(|d| d.db_id != db.db_id && d.parent_db_id == Some(db.db_id))
                {
                    return Err(RdbError::new(
                        RdbErrorCode::InvalidCatalogName,
                        format!(
                            "cannot drop database \"{name}\" while COW child database \"{}\" exists",
                            child.name
                        ),
                    ));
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
                let (dropped_tables, dependent_updates, indexes) = if cascade {
                    let dropped_oids: HashSet<u32> =
                        dropped_tables.iter().map(|t| t.table_oid).collect();
                    let indexes: Vec<_> = all_indexes
                        .into_iter()
                        .filter(|ix| dropped_oids.contains(&ix.table_oid))
                        .collect();
                    let dependent_updates = plan_drop_fk_dependents(all_tables, &dropped_tables);
                    (dropped_tables, dependent_updates, indexes)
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
                    (Vec::new(), Vec::new(), Vec::new())
                };
                self.drop_tables_and_reclaim(
                    cluster,
                    &db,
                    &dropped_tables,
                    &dependent_updates,
                    &indexes,
                    Some(&schema_meta),
                )?;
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
                let tbl = self.require_table(db.db_id, &s, &name)?;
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
                let Some(ix) = all_indexes.iter().find(|ix| {
                    ix.schema_name.eq_ignore_ascii_case(&s) && ix.name.eq_ignore_ascii_case(&name)
                }) else {
                    return if if_exists {
                        Ok(empty_result(RdbCommandTag::DropIndex, session.tx_id))
                    } else {
                        Err(RdbError::undefined_object(format!(
                            "index \"{name}\" does not exist"
                        )))
                    };
                };
                self.ensure_index_not_last_unique_backing(db.db_id, ix, &all_indexes)?;
                let root_db_id = db.parent_db_id.unwrap_or(db.db_id);
                let store = self.store_for_database(root_db_id)?;
                if matches!(
                    ix.method,
                    crate::catalog::IndexMethod::Hnsw | crate::catalog::IndexMethod::Spfresh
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
                let mut role = self.require_role(cluster, &name)?;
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
                self.require_role(cluster, &role)?;
                let mut target = self.require_role(cluster, &member)?;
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
                let mut target = self.require_role(cluster, &member)?;
                target.member_of.retain(|r| !r.eq_ignore_ascii_case(&role));
                self.catalog.put_role(&target)?;
                Ok(empty_result(RdbCommandTag::RevokeRole, session.tx_id))
            }
            _ => Err(RdbError::internal("non-DDL statement passed to exec_ddl")),
        }
    }

    fn require_table(&self, db_id: u32, schema: &str, name: &str) -> RdbResult<TableMeta> {
        self.catalog.get_table(db_id, schema, name)?.ok_or_else(|| {
            RdbError::undefined_table(format!("table \"{schema}.{name}\" does not exist"))
        })
    }

    fn require_role(&self, cluster: &str, name: &str) -> RdbResult<RoleMeta> {
        self.catalog
            .get_role(cluster, name)?
            .ok_or_else(|| RdbError::undefined_object(format!("role \"{name}\" does not exist")))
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

        let mut pk_cols: Vec<usize> = columns
            .iter()
            .enumerate()
            .filter_map(|(idx, c)| c.is_primary_key.then_some(idx))
            .collect();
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
        let mut eval_cols = None;
        for con in &meta.constraints {
            session.check_timeout()?;
            let cols = eval_cols.get_or_insert_with(|| table_eval_columns(&meta, Some(&meta.name)));
            let _ = bind_ddl_constraint(&self.catalog, db.db_id, &meta, cols, con)?;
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
        let mut tbl = self.require_table(db.db_id, &s, &name)?;
        let original = tbl.clone();
        let mut pending_unique: Option<(Option<String>, Vec<String>)> = None;
        let mut pending_dependents = (Vec::new(), Vec::new());
        let mut new_indexes: Vec<IndexMeta> = Vec::new();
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
                    if if_not_exists {
                        return Ok(empty_result(RdbCommandTag::AlterTable, session.tx_id));
                    }
                    return Err(RdbError::duplicate_object(format!(
                        "column \"{}\" already exists",
                        column.name
                    )));
                }
                let unique_col = column.is_unique.then(|| column.name.clone());
                add_col_check =
                    self.bind_add_column(session, db.db_id, &mut tbl, column, constraints)?;
                if let Some(col_name) = unique_col {
                    let existing = self.catalog.list_indexes(db.db_id)?;
                    new_indexes.extend(self.prepare_backing_unique_index(
                        session,
                        &db,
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
                tbl.columns[pos].name = new.clone();
                rewrite_column_constraints(&mut tbl, &original.name, &old, &new)?;
                let inbound = self.inbound_fk_dependents(db.db_id, &original)?;
                let indexes = self
                    .catalog
                    .list_indexes_for_table(db.db_id, tbl.table_oid)?;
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
                let inbound = self.inbound_fk_dependents(db.db_id, &original)?;
                let indexes = self
                    .catalog
                    .list_indexes_for_table(db.db_id, tbl.table_oid)?;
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
                        let hint = (!cname.is_empty()).then(|| cname.clone());
                        pending_unique = Some((hint, cols.clone()));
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
                &pending_dependents.0,
                &pending_dependents.1,
                &new_indexes,
            )?;
        }
        Ok(empty_result(RdbCommandTag::AlterTable, session.tx_id))
    }
}
