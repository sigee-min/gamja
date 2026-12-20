//! SQL DDL statement execution: databases (`0ms` COW `TEMPLATE`), schemas, tables,
//! secondary & `pgvector` indexes, extensions (`vector`, `aws_commons`, `aws_sqs`), and roles.

mod checked;
mod definition;
mod dependencies;
mod index;
mod reclaim;
mod rename;

use super::{RdbEngine, empty_result, transaction::StatementSession};
use crate::{
    catalog::{DatabaseMeta, RoleMeta, SchemaMeta, scram::hash_scram_sha256},
    sql::ast::Statement,
    storage::branch_io::RdbBranchAdapter,
};
use contracts::{
    branch::{BranchId, BranchPort, BranchScope, CreateBranchReq, DeleteBranchReq},
    rdb::{RdbCommandTag, RdbError, RdbErrorCode, RdbQueryResult, RdbResult, RdbSessionContext},
};
use index::CreateIndexParams;
use model::time::now_ms;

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
            return Err(model::Error::conflict("SQL database changed before DDL").into());
        }
        let require_db = || {
            selected.as_ref().ok_or_else(|| {
                RdbError::new(
                    RdbErrorCode::InvalidCatalogName,
                    format!("database \"{}\" does not exist", session.database),
                )
            })
        };
        let tag = match stmt {
            Statement::CreateDatabase {
                name,
                if_not_exists,
                template,
            } => {
                if template.is_some() {
                    drop(_schema);
                }
                self.exec_create_database(session, &name, if_not_exists, template.as_deref())?;
                RdbCommandTag::CreateDatabase
            }
            Statement::DropDatabase { name, if_exists } => {
                if let Some(db) = self.catalog.get_database(cluster, &name)? {
                    if let Some(id) = &db.branch_id {
                        drop(_schema);
                        RdbBranchAdapter::new(self, session).delete_selected(
                            &DeleteBranchReq {
                                branch_id: BranchId::parse(id)?,
                            },
                            Some(&db),
                        )?;
                    } else {
                        self.drop_root_database(cluster, &db)?;
                    }
                } else if !if_exists {
                    return Err(RdbError::new(
                        RdbErrorCode::InvalidCatalogName,
                        format!("database \"{name}\" does not exist"),
                    ));
                }
                RdbCommandTag::DropDatabase
            }
            Statement::CreateSchema {
                name,
                if_not_exists,
            } => {
                let db = require_db()?;
                if self.catalog.get_schema(db.db_id, &name)?.is_none() {
                    let oid = self.catalog.alloc_oid(cluster)?;
                    self.catalog.put_schema(&SchemaMeta {
                        schema_oid: oid,
                        db_id: db.db_id,
                        name,
                        owner: session.user.clone(),
                    })?;
                } else if !if_not_exists {
                    return Err(RdbError::new(
                        RdbErrorCode::DuplicateSchema,
                        format!("schema \"{name}\" already exists"),
                    ));
                }
                RdbCommandTag::CreateSchema
            }
            stmt @ (Statement::CreateTable { .. } | Statement::AlterTable { .. }) => {
                self.exec_table_ddl(session, require_db()?, stmt)?
            }
            stmt @ (Statement::DropSchema { .. }
            | Statement::DropTable { .. }
            | Statement::TruncateTable { .. }) => {
                self.exec_drop_ddl(session, require_db()?, stmt)?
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
            } => {
                return self.exec_create_index(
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
                );
            }
            Statement::DropIndex {
                schema,
                name,
                if_exists,
            } => {
                let db = require_db()?;
                let s = schema.unwrap_or_else(|| session.schema.clone());
                let all_indexes = self.catalog.list_indexes(db.db_id)?;
                if let Some(ix) = all_indexes.iter().find(|ix| {
                    ix.schema_name.eq_ignore_ascii_case(&s) && ix.name.eq_ignore_ascii_case(&name)
                }) {
                    self.ensure_index_not_last_unique_backing(db.db_id, ix, &all_indexes)?;
                    self.reclaim_index_storage(db, ix)?;
                    self.catalog.delete_index(cluster, db.db_id, &s, &name)?;
                } else if !if_exists {
                    return Err(RdbError::undefined_object(format!(
                        "index \"{name}\" does not exist"
                    )));
                }
                RdbCommandTag::DropIndex
            }
            Statement::CreateExtension {
                name,
                if_not_exists,
            } => return self.exec_create_extension(session, &name, if_not_exists),
            Statement::DropExtension { name, if_exists } => {
                let mut db = require_db()?.clone();
                let before = db.extensions.len();
                db.extensions
                    .retain(|e| !e.name.eq_ignore_ascii_case(&name));
                if db.extensions.len() == before && !if_exists {
                    return Err(RdbError::undefined_object(format!(
                        "extension \"{name}\" does not exist"
                    )));
                }
                self.catalog.put_database(&db)?;
                RdbCommandTag::DropExtension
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
                RdbCommandTag::CreateRole
            }
            Statement::AlterRole {
                name,
                can_login,
                is_superuser,
                password,
            } => {
                let mut role = self.require_role(cluster, &name)?;
                role.can_login = can_login.unwrap_or(role.can_login);
                role.is_superuser = is_superuser.unwrap_or(role.is_superuser);
                if let Some(pw) = password {
                    role.scram_verifier = Some(hash_scram_sha256(&pw)?);
                }
                self.catalog.put_role(&role)?;
                RdbCommandTag::AlterRole
            }
            Statement::DropRole { name, if_exists } => {
                if self.catalog.get_role(cluster, &name)?.is_some() {
                    self.catalog.delete_role(cluster, &name)?;
                } else if !if_exists {
                    return Err(RdbError::undefined_object(format!(
                        "role \"{name}\" does not exist"
                    )));
                }
                RdbCommandTag::DropRole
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
                RdbCommandTag::GrantRole
            }
            Statement::RevokeRole { role, member } => {
                let mut target = self.require_role(cluster, &member)?;
                target.member_of.retain(|r| !r.eq_ignore_ascii_case(&role));
                self.catalog.put_role(&target)?;
                RdbCommandTag::RevokeRole
            }
            _ => return Err(RdbError::internal("non-DDL statement passed to exec_ddl")),
        };
        Ok(empty_result(tag, session.tx_id))
    }

    fn require_role(&self, cluster: &str, name: &str) -> RdbResult<RoleMeta> {
        self.catalog
            .get_role(cluster, name)?
            .ok_or_else(|| RdbError::undefined_object(format!("role \"{name}\" does not exist")))
    }

    fn exec_create_database(
        &self,
        session: &RdbSessionContext,
        name: &str,
        if_not_exists: bool,
        template: Option<&str>,
    ) -> RdbResult<()> {
        let cluster = &session.cluster;
        if let Some(existing) = self.catalog.get_database(cluster, name)?
            && !(template.is_some()
                && existing.branch_id.as_deref() == Some(&format!("rdb/{name}"))
                && RdbBranchAdapter::new(self, session)
                    .pending_clone(&BranchId::parse(format!("rdb/{name}"))?)?)
        {
            return if if_not_exists {
                Ok(())
            } else {
                Err(RdbError::new(
                    RdbErrorCode::DuplicateDatabase,
                    format!("database \"{name}\" already exists"),
                ))
            };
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
            self.catalog.put_database(&DatabaseMeta {
                db_id,
                cluster_id: cluster.clone(),
                name: name.to_owned(),
                owner: session.user.clone(),
                parent_db_id: None,
                branch_id: None,
                base_snapshot_seq: 0,
                extensions: Vec::new(),
                created_at_ms: now_ms(),
            })?;
            let schema_oid = self.catalog.alloc_oid(cluster)?;
            self.catalog.put_schema(&SchemaMeta {
                schema_oid,
                db_id,
                name: "public".into(),
                owner: session.user.clone(),
            })?;
        }
        Ok(())
    }
}
