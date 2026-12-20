//! DROP DDL orchestration and dependency planning for `DROP TABLE`, `TRUNCATE TABLE`,
//! `DROP SCHEMA`, and `DROP DATABASE`.

mod database;
mod storage;

use super::dependencies::{format_table_list, plan_drop_fk_dependents};
use crate::{
    catalog::{DatabaseMeta, IndexMeta, SchemaMeta, TableMeta},
    exec::{RdbEngine, transaction::StatementSession},
    sql::ast::Statement,
    storage::branch_io::store_commit_lock,
};
use contracts::rdb::{RdbCommandTag as Tag, RdbError, RdbErrorCode, RdbResult};
use std::{collections::HashSet, slice};

impl RdbEngine {
    pub(super) fn exec_drop_ddl(
        &self,
        session: &StatementSession<'_>,
        db: &DatabaseMeta,
        stmt: Statement,
    ) -> RdbResult<Tag> {
        let cluster = &session.cluster;
        let (is_truncate, schema, name, if_exists, restart_identity, cascade) = match stmt {
            Statement::DropSchema {
                name,
                if_exists,
                cascade,
            } => {
                self.drop_schema(cluster, db, &name, if_exists, cascade)?;
                return Ok(Tag::DropSchema);
            }
            Statement::DropTable {
                schema,
                name,
                if_exists,
                cascade,
            } => (false, schema, name, if_exists, true, cascade),
            Statement::TruncateTable {
                schema,
                name,
                restart_identity,
                cascade,
            } => (true, schema, name, false, restart_identity, cascade),
            _ => return Err(RdbError::internal("non-drop DDL passed to exec_drop_ddl")),
        };
        let s = schema.unwrap_or_else(|| session.schema.clone());
        let tag = if is_truncate {
            Tag::TruncateTable
        } else {
            Tag::DropTable
        };
        let Some(tbl) = self
            .catalog
            .get_table(db.db_id, &s, &name)?
            .filter(|t| t.schema_name == s && t.name == name)
        else {
            if !if_exists {
                return Err(RdbError::undefined_table(format!(
                    "table \"{s}.{name}\" does not exist"
                )));
            }
            return Ok(tag);
        };
        let dependents: Vec<_> = self
            .catalog
            .list_inbound_fk_tables(db.db_id, &tbl.schema_name, &tbl.name)?
            .into_iter()
            .filter(|t| t.table_oid != tbl.table_oid)
            .collect();
        let targets = slice::from_ref(&tbl);
        if !dependents.is_empty() && (is_truncate || !cascade) {
            let refs = format_table_list(&dependents);
            return Err(match (is_truncate, cascade) {
                (true, true) => RdbError::feature_not_supported(format!(
                    "TRUNCATE ... CASCADE for table \"{s}.{name}\" is not supported because referencing tables ({refs}) cannot be truncated atomically"
                )),
                (true, false) => RdbError::feature_not_supported(format!(
                    "cannot truncate a table referenced in a foreign key constraint: table \"{s}.{name}\" is referenced by {refs}"
                )),
                (false, _) => RdbError::new(
                    RdbErrorCode::DependentObjectsStillExist,
                    format!(
                        "cannot drop table \"{s}.{name}\" because other objects depend on it: {refs}"
                    ),
                ),
            });
        }
        if is_truncate {
            self.reclaim_table_storage(db, targets, restart_identity, true, None)?;
        } else {
            let dependent_updates = plan_drop_fk_dependents(dependents, targets);
            let indexes = self
                .catalog
                .list_indexes_for_table(db.db_id, tbl.table_oid)?;
            self.drop_tables_and_reclaim(cluster, db, targets, &dependent_updates, &indexes, None)?;
        }
        Ok(tag)
    }

    fn drop_schema(
        &self,
        cluster: &str,
        db: &DatabaseMeta,
        name: &str,
        if_exists: bool,
        cascade: bool,
    ) -> RdbResult<()> {
        let Some(schema_meta) = self
            .catalog
            .get_schema(db.db_id, name)?
            .filter(|s| s.name == name)
        else {
            if !if_exists {
                return Err(RdbError::new(
                    RdbErrorCode::InvalidSchemaName,
                    format!("schema \"{name}\" does not exist"),
                ));
            }
            return Ok(());
        };
        let all_tables = self.catalog.list_tables(db.db_id)?;
        let all_indexes = self.catalog.list_indexes(db.db_id)?;
        let mut dropped_tables = Vec::new();
        for tbl in &all_tables {
            if check_exact_schema_member("table", &tbl.schema_name, &tbl.name, &schema_meta.name)? {
                dropped_tables.push(tbl.clone());
            }
        }
        let mut has_schema_index = false;
        for ix in &all_indexes {
            has_schema_index |=
                check_exact_schema_member("index", &ix.schema_name, &ix.name, &schema_meta.name)?;
        }
        if !cascade {
            if !dropped_tables.is_empty() || has_schema_index {
                return Err(RdbError::new(
                    RdbErrorCode::DependentObjectsStillExist,
                    format!("cannot drop schema \"{name}\" because other objects depend on it"),
                ));
            }
            return self.drop_tables_and_reclaim(cluster, db, &[], &[], &[], Some(&schema_meta));
        }
        let dropped_oids: HashSet<u32> = dropped_tables.iter().map(|t| t.table_oid).collect();
        if let Some(ix) = all_indexes
            .iter()
            .find(|ix| ix.schema_name == schema_meta.name && !dropped_oids.contains(&ix.table_oid))
        {
            return Err(RdbError::internal(format!(
                "inconsistent catalog membership: index \"{}.{}\" references table outside schema \"{}\"",
                ix.schema_name, ix.name, schema_meta.name
            )));
        }
        let indexes: Vec<_> = all_indexes
            .into_iter()
            .filter(|ix| dropped_oids.contains(&ix.table_oid))
            .collect();
        let dependent_updates = plan_drop_fk_dependents(all_tables, &dropped_tables);
        self.drop_tables_and_reclaim(
            cluster,
            db,
            &dropped_tables,
            &dependent_updates,
            &indexes,
            Some(&schema_meta),
        )
    }

    pub(super) fn drop_root_database(&self, cluster: &str, db: &DatabaseMeta) -> RdbResult<()> {
        if let Some(child) = self
            .catalog
            .list_databases(cluster)?
            .into_iter()
            .find(|d| d.db_id != db.db_id && d.parent_db_id == Some(db.db_id))
        {
            return Err(RdbError::new(
                RdbErrorCode::InvalidCatalogName,
                format!(
                    "cannot drop database \"{}\" while COW child database \"{}\" exists",
                    db.name, child.name
                ),
            ));
        }
        let store = self.store_for_database(db.db_id)?;
        let lock = store_commit_lock(&store);
        let indexes = self.reclaim_database_storage(&lock.lock(), db)?;
        self.delete_database_catalog(cluster, db, &indexes)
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
            let (root_db_id, store) = self.database_store(db)?;
            let lock = store_commit_lock(&store);
            let _guard = lock.lock();
            storage::preflight_tables(&store, root_db_id, db.branch_id.as_deref(), targets)?;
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
}

fn check_exact_schema_member(
    kind: &str,
    member_schema: &str,
    member_name: &str,
    target_schema: &str,
) -> RdbResult<bool> {
    if !member_schema.eq_ignore_ascii_case(target_schema) {
        return Ok(false);
    }
    if member_schema != target_schema {
        return Err(RdbError::internal(format!(
            "inconsistent catalog membership: {kind} \"{member_schema}.{member_name}\" conflicts with schema \"{target_schema}\""
        )));
    }
    Ok(true)
}
