//! Transaction-scoped SQL mode and per-statement cooperative cancellation.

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
use std::{
    borrow::Cow,
    ops::Deref,
    time::{Duration, Instant},
};

const STATEMENT_TIMEOUT: &str = "statement_timeout";

/// One deadline shared by all executor loops, including CTEs and nested joins.
/// An unset timeout never reads the clock or allocates a timer.
pub(crate) struct StatementSession<'a> {
    context: Cow<'a, RdbSessionContext>,
    param_oids: Cow<'a, [u32]>,
    timeout_ms: u64,
    deadline: Option<Instant>,
}

impl Deref for StatementSession<'_> {
    type Target = RdbSessionContext;

    fn deref(&self) -> &Self::Target {
        &self.context
    }
}

#[inline]
pub(crate) fn check_statement_deadline(deadline: Option<Instant>) -> RdbResult<()> {
    if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
        return Err(RdbError::new(
            RdbErrorCode::QueryCanceled,
            "canceling statement due to statement timeout",
        ));
    }
    Ok(())
}

impl<'a> StatementSession<'a> {
    #[inline]
    pub(crate) fn param_oids(&self) -> &[u32] {
        self.param_oids.as_ref()
    }

    pub(super) fn with_param_oids(mut self, param_oids: &'a [u32]) -> Self {
        self.param_oids = Cow::Borrowed(param_oids);
        self
    }

    #[inline]
    pub(crate) fn deadline(&self) -> Option<Instant> {
        self.deadline
    }

    #[inline]
    pub(crate) fn check_timeout(&self) -> RdbResult<()> {
        check_statement_deadline(self.deadline)
    }

    fn timeout_ms(&self) -> u64 {
        self.timeout_ms
    }
}

/// PostgreSQL accepts milliseconds by default or a time-unit string.
fn parse_timeout_ms(value: &str) -> RdbResult<u64> {
    let value = value.trim();
    if value.eq_ignore_ascii_case("default") {
        return Ok(0);
    }
    let split = value
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(value.len());
    let (number, unit) = value.split_at(split);
    let factor = match unit.trim() {
        "" | "ms" => 1.0,
        "us" => 0.001,
        "s" => 1000.0,
        "min" => 60_000.0,
        "h" => 3_600_000.0,
        "d" => 86_400_000.0,
        _ => return Err(RdbError::invalid_text_rep("invalid statement_timeout unit")),
    };
    let ms = number
        .parse::<f64>()
        .map_err(|_| RdbError::invalid_text_rep("invalid statement_timeout value"))?
        * factor;
    let ms = ms.round();
    if !(0.0..=f64::from(i32::MAX)).contains(&ms) {
        return Err(RdbError::invalid_text_rep(
            "statement_timeout is outside the supported range",
        ));
    }
    Ok(ms as u64)
}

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
        let context = if isolation == session.isolation
            && read_only == session.read_only
            && settings.is_none()
        {
            Cow::Borrowed(session)
        } else {
            let mut context = session.clone();
            context.isolation = isolation;
            context.read_only = read_only;
            if let Some(settings) = settings {
                for (name, values) in &settings {
                    context.apply_set_assignment(name, values);
                }
            }
            Cow::Owned(context)
        };
        let timeout_ms = context
            .params
            .get(STATEMENT_TIMEOUT)
            .map(|v| parse_timeout_ms(v))
            .transpose()?
            .unwrap_or(0);
        let deadline =
            (timeout_ms != 0).then(|| Instant::now() + Duration::from_millis(timeout_ms));
        Ok(StatementSession {
            context,
            param_oids: Cow::Borrowed(&[]),
            timeout_ms,
            deadline,
        })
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
        let requires_pin = self.tx_manager.with_tx_mut(tx_id, |tx| {
            if read_only || !tx.read_only {
                tx.read_only = read_only;
                return Ok(false);
            }
            if tx.statement_started {
                return Err(RdbError::new(
                    RdbErrorCode::ActiveSqlTransaction,
                    "transaction read-write mode must be set before any query",
                ));
            }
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
                if tx.statement_started {
                    return Err(RdbError::new(
                        RdbErrorCode::ActiveSqlTransaction,
                        "transaction read-write mode must be set before any query",
                    ));
                }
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
        let normalized = match lower.as_str() {
            STATEMENT_TIMEOUT => {
                let [raw] = values.as_slice() else {
                    return Err(RdbError::invalid_text_rep(
                        "statement_timeout requires a single value",
                    ));
                };
                vec![parse_timeout_ms(raw)?.to_string()]
            }
            "as_of" => {
                let [raw] = values.as_slice() else {
                    return Err(RdbError::invalid_text_rep(
                        "as_of requires a single non-negative generation integer",
                    ));
                };
                let seq = raw.parse::<u64>().map_err(|_| {
                    RdbError::invalid_text_rep(format!("invalid as_of generation: \"{raw}\""))
                })?;
                vec![seq.to_string()]
            }
            "search_path" => {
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
        if result
            .as_ref()
            .is_err_and(|e| e.code == RdbErrorCode::QueryCanceled)
            && let Some(tx_id) = tx_id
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
        match stmt {
            Statement::Select(sel) => self.exec_select(session, *sel, params, result_cap).await,
            Statement::Explain(inner) => {
                let plan_line = self.explain_statement(session, &inner, params)?;
                let mut res = RdbQueryResult {
                    columns: vec![RdbColumnMeta::simple(
                        "QUERY PLAN",
                        RdbColumnType::Text,
                        false,
                    )],
                    rows: vec![RdbRow {
                        values: vec![RdbValue::Text(plan_line)],
                    }],
                    command_tag: RdbCommandTag::Explain,
                    rows_affected: 1,
                    tx_id: session.tx_id,
                    truncated: false,
                };
                if let Some(cap) = result_cap {
                    apply_rdb_result_cap(&mut res, cap)?;
                }
                Ok(res)
            }
            Statement::Show(name) => {
                let val = match name.to_ascii_lowercase().as_str() {
                    "server_version" => "16.4".into(),
                    "server_encoding" | "client_encoding" => "UTF8".into(),
                    "standard_conforming_strings" => "on".into(),
                    "timezone" => "UTC".into(),
                    "transaction_isolation" => session.isolation.as_str().to_owned(),
                    "search_path" => session.search_path.join(", "),
                    "statement_timeout" => session.timeout_ms().to_string(),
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
                let mut res = RdbQueryResult {
                    columns: vec![RdbColumnMeta::simple(&name, RdbColumnType::Text, false)],
                    rows: vec![RdbRow {
                        values: vec![RdbValue::Text(val)],
                    }],
                    command_tag: RdbCommandTag::Show,
                    rows_affected: 1,
                    tx_id: session.tx_id,
                    truncated: false,
                };
                if let Some(cap) = result_cap {
                    apply_rdb_result_cap(&mut res, cap)?;
                }
                Ok(res)
            }
            Statement::Copy { .. } => Err(RdbError::feature_not_supported(
                "use RdbPort::copy_in or copy_out for COPY statements",
            )),
            stmt => self.exec_write(session, stmt, params).await,
        }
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
        let session = StatementSession {
            context: Cow::Owned(session.context.as_ref().clone()),
            param_oids: Cow::Owned(session.param_oids.as_ref().to_vec()),
            timeout_ms: session.timeout_ms,
            deadline: session.deadline,
        };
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
