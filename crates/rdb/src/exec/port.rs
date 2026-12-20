//! [`RdbPort`] adapter forwarding external requests to [`RdbEngine`] dispatch and services.

use super::*;
use crate::sql::{Statement, parse_sql_in_schema};
use contracts::rdb::{
    RdbBatchExecuteResp, RdbBeginTxResp, RdbCopyOutResp, RdbDescribeResp, RdbErrorCode, RdbFuture,
    RdbIsolationLevel, RdbPort, RdbQueryResult, RdbResultCap, RdbRoleAuthInfo,
};

fn prepare_copy<'a>(
    engine: &'a RdbEngine,
    session: &'a RdbSessionContext,
    sql: &str,
    from_stdin: bool,
) -> RdbResult<(transaction::StatementSession<'a>, dml::CopyRequest)> {
    let schema = engine.effective_schema_for_parse(session);
    match parse_sql_in_schema(sql, &schema)? {
        Statement::Copy {
            schema,
            table,
            columns,
            from_stdin: actual,
            format,
            delimiter,
            header,
        } if actual == from_stdin => Ok((
            engine.statement_session(session, from_stdin, true)?,
            dml::CopyRequest {
                schema,
                table,
                columns,
                format,
                delimiter,
                header,
            },
        )),
        _ => Err(RdbError::syntax(if from_stdin {
            "expected COPY ... FROM STDIN"
        } else {
            "expected COPY ... TO STDOUT"
        })),
    }
}

impl RdbPort for RdbEngine {
    fn describe_statement<'a>(
        &'a self,
        session: &'a RdbSessionContext,
        sql: &'a str,
        param_oids: &'a [u32],
    ) -> RdbFuture<'a, RdbDescribeResp> {
        Box::pin(async move { self.describe_statement_inner(session, sql, param_oids) })
    }

    fn execute_statement_typed<'a>(
        &'a self,
        session: &'a RdbSessionContext,
        sql: &'a str,
        params: &'a [RdbValue],
        param_oids: &'a [u32],
        result_cap: Option<RdbResultCap>,
    ) -> RdbFuture<'a, RdbQueryResult> {
        Box::pin(self.exec_statement_inner(session, sql, params, param_oids, result_cap))
    }

    fn batch_execute<'a>(
        &'a self,
        session: &'a RdbSessionContext,
        sql: &'a str,
        param_sets: &'a [Vec<RdbValue>],
    ) -> RdbFuture<'a, RdbBatchExecuteResp> {
        Box::pin(async move {
            let mut results = Vec::with_capacity(param_sets.len());
            for params in param_sets {
                results.push(
                    self.exec_statement_inner(session, sql, params, &[], None)
                        .await?,
                );
            }
            Ok(RdbBatchExecuteResp { results })
        })
    }

    fn begin_tx<'a>(
        &'a self,
        session: &'a RdbSessionContext,
        isolation: RdbIsolationLevel,
        read_only: bool,
    ) -> RdbFuture<'a, RdbBeginTxResp> {
        Box::pin(async move { self.begin_tx_sync(session, isolation, read_only) })
    }

    fn commit_tx<'a>(
        &'a self,
        _session: &'a RdbSessionContext,
        tx_id: RdbTxId,
    ) -> RdbFuture<'a, ()> {
        Box::pin(async move {
            let _ = self.reap_idle_transactions();
            self.commit_write(tx_id).await
        })
    }

    fn rollback_tx<'a>(
        &'a self,
        _session: &'a RdbSessionContext,
        tx_id: RdbTxId,
    ) -> RdbFuture<'a, ()> {
        Box::pin(async move {
            let _ = self.reap_idle_transactions();
            self.tx_manager.rollback(tx_id)
        })
    }

    fn copy_in<'a>(
        &'a self,
        session: &'a RdbSessionContext,
        sql: &'a str,
        payload: &'a [u8],
    ) -> RdbFuture<'a, RdbQueryResult> {
        Box::pin(async move {
            let (stmt_session, req) = prepare_copy(self, session, sql, true)?;
            let result = self.exec_copy_in(&stmt_session, req, payload).await;
            self.abort_on_timeout(session.tx_id, result)
        })
    }

    fn copy_out<'a>(
        &'a self,
        session: &'a RdbSessionContext,
        sql: &'a str,
    ) -> RdbFuture<'a, RdbCopyOutResp> {
        Box::pin(async move {
            let (stmt_session, req) = prepare_copy(self, session, sql, false)?;
            let result = self.exec_copy_out(&stmt_session, req);
            self.abort_on_timeout(session.tx_id, result)
        })
    }

    fn get_role_auth_info<'a>(
        &'a self,
        cluster: &'a str,
        role_name: &'a str,
    ) -> RdbFuture<'a, RdbRoleAuthInfo> {
        let catalog = Arc::clone(&self.catalog);
        let cluster = cluster.to_owned();
        let role_name = role_name.to_owned();
        Box::pin(transaction::run_write(move || {
            catalog.ensure_bootstrap(&cluster)?;
            let role = catalog.get_role(&cluster, &role_name)?.ok_or_else(|| {
                RdbError::new(
                    RdbErrorCode::InvalidPassword,
                    format!("role \"{role_name}\" does not exist"),
                )
            })?;
            Ok(RdbRoleAuthInfo {
                role_name: role.name.clone(),
                can_login: role.can_login,
                is_superuser: role.is_superuser,
                has_rds_iam: role.has_rds_iam(),
                scram_verifier: role.scram_verifier,
            })
        }))
    }
}
