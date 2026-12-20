//! Transaction-scoped SQL mode, route pinning, and durable write execution.

mod session;

use super::{RdbEngine, empty_result};
use crate::sql::Statement;
use contracts::{
    branch::AsOfPoint,
    rdb::{
        RdbColumnMeta, RdbColumnType, RdbCommandTag, RdbError, RdbErrorCode, RdbQueryResult,
        RdbResult, RdbResultCap, RdbRow, RdbSessionContext, RdbTxId, RdbValue,
        apply_rdb_result_cap,
    },
};
use session::{STATEMENT_TIMEOUT, parse_timeout_ms};
pub(crate) use session::{StatementSession, check_statement_deadline};
use std::borrow::Cow;

impl RdbEngine {
    /// Resolve the active `search_path[0]` schema for parsing before a statement runs.
    /// Falls back to `session.schema` if `tx_id` is absent or already aborted so statement
    /// handlers (such as idempotent `ROLLBACK`) retain their exact lifecycle errors.
    pub(super) fn effective_schema_for_parse<'a>(
        &self,
        session: &'a RdbSessionContext,
    ) -> Cow<'a, str> {
        let Some(tx_id) = session.tx_id else {
            return Cow::Borrowed(&session.schema);
        };
        self.tx_manager
            .with_tx_mut(tx_id, |tx| {
                Ok(tx
                    .effective_settings
                    .get("search_path")
                    .and_then(|v| v.first())
                    .cloned())
            })
            .ok()
            .flatten()
            .map_or(Cow::Borrowed(&session.schema), Cow::Owned)
    }

    pub(super) fn statement_session<'a>(
        &self,
        session: &'a RdbSessionContext,
        write: bool,
        starts_query: bool,
    ) -> RdbResult<StatementSession<'a>> {
        let (isolation, read_only, settings) = if let Some(tx_id) = session.tx_id {
            self.tx_manager.with_tx_mut(tx_id, |tx| {
                let read_only = session.read_only || tx.read_only;
                if write && read_only {
                    return Err(RdbError::read_only_transaction());
                }
                tx.statement_started |= starts_query;
                let settings =
                    (!tx.effective_settings.is_empty()).then(|| tx.effective_settings.clone());
                Ok((tx.isolation, read_only, settings))
            })?
        } else {
            (session.isolation, session.read_only, None)
        };
        if write && read_only {
            return Err(RdbError::read_only_transaction());
        }
        let context = match settings {
            None if isolation == session.isolation && read_only == session.read_only => {
                Cow::Borrowed(session)
            }
            _ => {
                let mut context = session.clone();
                context.isolation = isolation;
                context.read_only = read_only;
                for (name, values) in settings.iter().flatten() {
                    context.apply_set_assignment(name, values);
                }
                Cow::Owned(context)
            }
        };
        StatementSession::new(context)
    }

    pub(super) fn set_transaction_mode(
        &self,
        session: &RdbSessionContext,
        read_only: bool,
    ) -> RdbResult<RdbQueryResult> {
        let Some(tx_id) = session.tx_id else {
            return Ok(empty_result(RdbCommandTag::SetTransaction, None));
        };
        if !read_only && session.read_only {
            return Err(RdbError::read_only_transaction());
        }
        let check_unstarted = |started| {
            if started {
                return Err(RdbError::new(
                    RdbErrorCode::ActiveSqlTransaction,
                    "transaction read-write mode must be set before any query",
                ));
            }
            Ok(())
        };
        let requires_pin = self.tx_manager.with_tx_mut(tx_id, |tx| {
            if read_only || !tx.read_only {
                tx.read_only = read_only;
                return Ok(false);
            }
            check_unstarted(tx.statement_started)?;
            Ok(true)
        })?;
        if requires_pin {
            // An initially read-only transaction did not pin its database route.
            // Resolve the canonical write route outside the transaction-manager lock.
            let db = self
                .catalog
                .require_database(&session.cluster, &session.database)?;
            let store = self.pin_store_for_database(db.parent_db_id.unwrap_or(db.db_id))?;
            self.tx_manager.with_tx_mut(tx_id, |tx| {
                if tx.store.id() != store.id() {
                    return Err(RdbError::serialization_failure(
                        "database shard route changed while enabling read-write transaction",
                    ));
                }
                check_unstarted(tx.statement_started)?;
                tx.read_only = false;
                Ok(())
            })?;
        }
        Ok(empty_result(RdbCommandTag::SetTransaction, Some(tx_id)))
    }

    pub(super) fn set_parameter(
        &self,
        session: &RdbSessionContext,
        name: &str,
        values: Vec<String>,
        local: bool,
    ) -> RdbResult<RdbQueryResult> {
        let lower = name.to_ascii_lowercase();
        let normalized = match (lower.as_str(), values.as_slice()) {
            (STATEMENT_TIMEOUT, [raw]) => vec![parse_timeout_ms(raw)?.to_string()],
            (STATEMENT_TIMEOUT, _) => {
                return Err(RdbError::invalid_text_rep(
                    "statement_timeout requires a single value",
                ));
            }
            ("as_of", [raw]) => {
                let seq = raw.parse::<u64>().map_err(|_| {
                    RdbError::invalid_text_rep(format!("invalid as_of generation: \"{raw}\""))
                })?;
                vec![seq.to_string()]
            }
            ("as_of", _) => {
                return Err(RdbError::invalid_text_rep(
                    "as_of requires a single non-negative generation integer",
                ));
            }
            ("search_path", _) => {
                let paths: Vec<String> = values.into_iter().filter(|s| !s.is_empty()).collect();
                if paths.is_empty() {
                    return Err(RdbError::feature_not_supported(
                        "empty search_path is not supported",
                    ));
                }
                paths
            }
            _ => values,
        };
        if let Some(tx_id) = session.tx_id {
            self.tx_manager.with_tx_mut(tx_id, |tx| {
                tx.effective_settings
                    .insert(lower.clone(), normalized.clone());
                if !local {
                    tx.pending_session_settings
                        .insert(lower.clone(), normalized.clone());
                }
                Ok(())
            })?;
        }
        Ok(empty_result(
            RdbCommandTag::Set {
                name: lower,
                values: normalized,
                local,
            },
            session.tx_id,
        ))
    }

    pub(super) fn abort_on_timeout<T>(
        &self,
        tx_id: Option<RdbTxId>,
        result: RdbResult<T>,
    ) -> RdbResult<T> {
        if let (Some(tx_id), Err(e)) = (tx_id, &result)
            && e.code == RdbErrorCode::QueryCanceled
        {
            self.tx_manager.rollback(tx_id)?;
        }
        result
    }

    pub(super) async fn execute_data_statement(
        &self,
        session: &RdbSessionContext,
        stmt: Statement,
        params: &[RdbValue],
        param_oids: &[u32],
        result_cap: Option<RdbResultCap>,
    ) -> RdbResult<RdbQueryResult> {
        let write = !matches!(
            stmt,
            Statement::Select(_)
                | Statement::Show(_)
                | Statement::Explain(_)
                | Statement::Copy {
                    from_stdin: false,
                    ..
                }
        );
        let ctx = self
            .statement_session(session, write, !matches!(stmt, Statement::Show(_)))?
            .with_param_oids(param_oids);
        let result = self
            .execute_with_deadline(&ctx, stmt, params, result_cap)
            .await;
        self.abort_on_timeout(session.tx_id, result)
    }

    async fn execute_with_deadline(
        &self,
        session: &StatementSession<'_>,
        stmt: Statement,
        params: &[RdbValue],
        result_cap: Option<RdbResultCap>,
    ) -> RdbResult<RdbQueryResult> {
        session.check_timeout()?;
        let (column, value, command_tag) = match stmt {
            Statement::Select(sel) => {
                return self.exec_select(session, *sel, params, result_cap).await;
            }
            Statement::Explain(inner) => (
                Cow::Borrowed("QUERY PLAN"),
                self.explain_statement(session, &inner, params)?,
                RdbCommandTag::Explain,
            ),
            Statement::Show(name) => {
                let val = match name.to_ascii_lowercase().as_str() {
                    "server_version" => "16.4".into(),
                    "server_encoding" | "client_encoding" => "UTF8".into(),
                    "standard_conforming_strings" => "on".into(),
                    "timezone" => "UTC".into(),
                    "transaction_isolation" => session.isolation.as_str().to_owned(),
                    "search_path" => session.search_path.join(", "),
                    STATEMENT_TIMEOUT => session.timeout_ms().to_string(),
                    "transaction_read_only" => if session.read_only { "on" } else { "off" }.into(),
                    "as_of" => match session.as_of {
                        Some(AsOfPoint::Generation(seq)) => seq.to_string(),
                        Some(AsOfPoint::TimestampMs(ms)) => ms.to_string(),
                        Some(AsOfPoint::Latest) | None => "default".into(),
                    },
                    "branch" => session.branch.clone().unwrap_or_else(|| "default".into()),
                    other => session
                        .params
                        .get(other)
                        .cloned()
                        .unwrap_or_else(|| "default".into()),
                };
                (Cow::Owned(name), val, RdbCommandTag::Show)
            }
            Statement::Copy { .. } => {
                return Err(RdbError::feature_not_supported(
                    "use RdbPort::copy_in or copy_out for COPY statements",
                ));
            }
            stmt => return self.exec_write(session, stmt, params).await,
        };
        let mut res = RdbQueryResult {
            columns: vec![RdbColumnMeta::simple(column, RdbColumnType::Text, false)],
            rows: vec![RdbRow {
                values: vec![RdbValue::Text(value)],
            }],
            command_tag,
            rows_affected: 1,
            tx_id: session.tx_id,
            truncated: false,
        };
        if let Some(cap) = result_cap {
            apply_rdb_result_cap(&mut res, cap)?;
        }
        Ok(res)
    }

    pub(super) fn check_transaction_database(
        &self,
        tx_id: RdbTxId,
        db: &crate::catalog::DatabaseMeta,
    ) -> RdbResult<()> {
        self.tx_manager.with_tx_mut(tx_id, |tx| {
            if let Some((cluster, id)) = &tx.database_identity
                && cluster == &db.cluster_id
                && *id == db.db_id
            {
                return Ok(());
            }
            Err(model::Error::conflict("transaction database changed").into())
        })
    }

    pub(super) fn commit_durable(&self, tx_id: RdbTxId) -> RdbResult<crate::mvcc::Committed> {
        self.tx_manager.commit_durable(
            tx_id,
            self.slab.as_ref(),
            self.outbox.as_deref(),
            &self.vector_indexes,
        )
    }

    pub(super) async fn commit_write(&self, tx_id: RdbTxId) -> RdbResult<()> {
        let engine = self.clone();
        let commit = run_write(move || {
            let _live = engine.database_lifecycle.read();
            let (identity, name) = engine.tx_manager.with_tx_mut(tx_id, |tx| {
                Ok((tx.database_identity.clone(), tx.database.clone()))
            })?;
            if let Some((cluster, id)) = identity {
                let live = engine.catalog.get_database(&cluster, &name);
                if !matches!(&live, Ok(Some(db)) if db.db_id == id) {
                    engine.tx_manager.rollback(tx_id)?;
                    live?;
                    return Err(model::Error::conflict("transaction database changed").into());
                }
            }
            engine.commit_durable(tx_id)
        })
        .await?;
        commit.dispatch(self.outbox.as_deref()).await;
        Ok(())
    }

    pub(super) async fn exec_write(
        &self,
        session: &StatementSession<'_>,
        stmt: Statement,
        params: &[RdbValue],
    ) -> RdbResult<RdbQueryResult> {
        let engine = self.clone();
        let session = session.clone_owned();
        let params = params.to_vec();
        let (result, commit) = run_write(move || {
            session.check_timeout()?;
            // Cover the full statement, including template creation while the
            // schema mutex is temporarily released to reserve a branch.
            let _live = engine.database_lifecycle.read();
            match stmt {
                Statement::Insert(ins) => engine.exec_insert(&session, ins, &params),
                Statement::Update(upd) => engine.exec_update(&session, upd, &params),
                Statement::Delete(del) => engine.exec_delete(&session, del, &params),
                ddl => engine.exec_ddl(&session, ddl).map(|result| (result, None)),
            }
        })
        .await?;
        if let Some(commit) = commit {
            commit.dispatch(self.outbox.as_deref()).await;
        }
        Ok(result)
    }
}

// Catalog bootstrap, TOAST preparation and publication wait synchronously for shard approval.
pub(super) async fn run_write<T: Send + 'static>(
    write: impl FnOnce() -> RdbResult<T> + Send + 'static,
) -> RdbResult<T> {
    tokio::task::spawn_blocking(write).await.map_err(|_| {
        RdbError::from_model_error(model::Error::OutcomeUnknown(
            "RDB write worker failed".into(),
        ))
    })?
}
