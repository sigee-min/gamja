//! SQL statement dispatch and transaction entry for [`RdbEngine`].

use super::*;
use crate::{
    mvcc::BeginTxParams,
    sql::{Statement, parser::parse_sql_with_set_values},
};
use contracts::rdb::{
    RdbBeginTxResp, RdbCommandTag, RdbIsolationLevel, RdbQueryResult, RdbResultCap,
};

fn require_tx(session: &RdbSessionContext, stmt: &str) -> RdbResult<RdbTxId> {
    session
        .tx_id
        .ok_or_else(|| RdbError::syntax(format!("{stmt} can only be used in transaction blocks")))
}

impl RdbEngine {
    pub(super) async fn exec_statement_inner(
        &self,
        session: &RdbSessionContext,
        sql: &str,
        params: &[RdbValue],
        param_oids: &[u32],
        result_cap: Option<RdbResultCap>,
    ) -> RdbResult<RdbQueryResult> {
        let _ = self.reap_idle_transactions();
        if let Some(cap) = result_cap {
            cap.validate()?;
        }
        let schema = self.effective_schema_for_parse(session);
        let (stmt, set_values) = parse_sql_with_set_values(sql, &schema)?;
        match stmt {
            Statement::Empty => Ok(empty_result(RdbCommandTag::Empty, session.tx_id)),
            Statement::Begin {
                isolation,
                read_only,
            } => {
                let tx_id = if let Some(tx_id) = session.tx_id {
                    self.tx_manager.with_tx_mut(tx_id, |_| Ok(()))?;
                    tx_id
                } else {
                    let iso = isolation.unwrap_or(session.isolation);
                    self.begin_tx_sync(session, iso, read_only)?.tx_id
                };
                Ok(empty_result(RdbCommandTag::Begin, Some(tx_id)))
            }
            Statement::Commit => {
                let mut tag = RdbCommandTag::Commit;
                if let Some(tx_id) = session.tx_id {
                    let pending = self
                        .tx_manager
                        .with_tx_mut(tx_id, |tx| Ok(tx.pending_session_settings.clone()))?;
                    self.commit_write(tx_id).await?;
                    if !pending.is_empty() {
                        tag = RdbCommandTag::CommitWithSettings(pending);
                    }
                }
                Ok(empty_result(tag, None))
            }
            Statement::Rollback => {
                if let Some(tx_id) = session.tx_id {
                    self.tx_manager.rollback(tx_id)?;
                }
                Ok(empty_result(RdbCommandTag::Rollback, None))
            }
            Statement::Savepoint(name) => {
                let tx_id = require_tx(session, "SAVEPOINT")?;
                self.tx_manager.with_tx_mut(tx_id, |tx| {
                    tx.create_savepoint(&name);
                    Ok(())
                })?;
                Ok(empty_result(RdbCommandTag::Savepoint, Some(tx_id)))
            }
            Statement::ReleaseSavepoint(name) => {
                let tx_id = require_tx(session, "RELEASE SAVEPOINT")?;
                self.tx_manager
                    .with_tx_mut(tx_id, |tx| tx.release_savepoint(&name))?;
                Ok(empty_result(RdbCommandTag::Release, Some(tx_id)))
            }
            Statement::RollbackToSavepoint(name) => {
                let tx_id = require_tx(session, "ROLLBACK TO SAVEPOINT")?;
                self.tx_manager.rollback_to_savepoint(tx_id, &name)?;
                Ok(empty_result(RdbCommandTag::Rollback, Some(tx_id)))
            }
            Statement::SetTransactionReadOnly(read_only) => {
                self.set_transaction_mode(session, read_only)
            }
            Statement::Set { name, value, local } => {
                let values = set_values.unwrap_or_else(|| vec![value]);
                self.set_parameter(session, &name, values, local)
            }
            stmt => {
                self.execute_data_statement(session, stmt, params, param_oids, result_cap)
                    .await
            }
        }
    }

    pub(super) fn begin_tx_sync(
        &self,
        session: &RdbSessionContext,
        isolation: RdbIsolationLevel,
        read_only: bool,
    ) -> RdbResult<RdbBeginTxResp> {
        let _live = self.database_lifecycle.read();
        self.catalog.ensure_bootstrap(&session.cluster)?;
        let db = self
            .catalog
            .require_database(&session.cluster, &session.database)?;
        let root_db_id = db.parent_db_id.unwrap_or(db.db_id);
        let read_only = read_only || session.read_only;
        let store = if read_only {
            self.store_for_database(root_db_id)?
        } else {
            self.pin_store_for_database(root_db_id)?
        };
        let durability = self
            .store_router
            .durability_for_store(&store)
            .map_err(RdbError::from_model_error)?;
        let tx_id = self.tx_manager.begin(BeginTxParams {
            database: db.name,
            branch: db.branch_id,
            isolation,
            read_only,
            store,
            slab: Arc::clone(&self.slab),
            durability,
        })?;
        self.tx_manager.with_tx_mut(tx_id, |tx| {
            tx.database_identity = Some((db.cluster_id, db.db_id));
            Ok(())
        })?;
        Ok(RdbBeginTxResp { tx_id })
    }
}
