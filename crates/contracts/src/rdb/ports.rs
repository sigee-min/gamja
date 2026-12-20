//! Hexagonal asynchronous `RdbPort` trait bridging stateless gateways (`apps/gw-rdb`)
//! and the storage-side `crates/rdb` engine over `:7000` `/v1/rdb/*`.

use super::{
    error::RdbResult,
    types::{
        RdbBatchExecuteResp, RdbBeginTxResp, RdbCopyOutResp, RdbDescribeResp, RdbIsolationLevel,
        RdbQueryResult, RdbResultCap, RdbRoleAuthInfo, RdbSessionContext, RdbTxId, RdbValue,
    },
};
use std::{future::Future, pin::Pin};

/// Boxed async future returned by [`RdbPort`] methods.
pub type RdbFuture<'a, T> = Pin<Box<dyn Future<Output = RdbResult<T>> + Send + 'a>>;

/// Asynchronous RDB service port implemented by `crates/rdb::RdbEngine` and `transport::RdbPeerClient`.
pub trait RdbPort: Send + Sync {
    /// Parse, bind, and return statement parameter/column metadata without executing the query.
    fn describe_statement<'a>(
        &'a self,
        session: &'a RdbSessionContext,
        sql: &'a str,
        param_oids: &'a [u32],
    ) -> RdbFuture<'a, RdbDescribeResp>;

    /// Execute a SQL statement with declared parameter OIDs and an optional per-statement
    /// result cap (`SELECT`/`SHOW`/`EXPLAIN`).
    fn execute_statement_typed<'a>(
        &'a self,
        session: &'a RdbSessionContext,
        sql: &'a str,
        params: &'a [RdbValue],
        param_oids: &'a [u32],
        result_cap: Option<RdbResultCap>,
    ) -> RdbFuture<'a, RdbQueryResult>;

    /// Execute a SQL statement with an optional per-statement result cap (`SELECT`/`SHOW`/`EXPLAIN`).
    fn execute_statement_capped<'a>(
        &'a self,
        session: &'a RdbSessionContext,
        sql: &'a str,
        params: &'a [RdbValue],
        result_cap: Option<RdbResultCap>,
    ) -> RdbFuture<'a, RdbQueryResult> {
        self.execute_statement_typed(session, sql, params, &[], result_cap)
    }

    /// Execute a SQL statement without a result cap.
    fn execute_statement<'a>(
        &'a self,
        session: &'a RdbSessionContext,
        sql: &'a str,
        params: &'a [RdbValue],
    ) -> RdbFuture<'a, RdbQueryResult> {
        self.execute_statement_capped(session, sql, params, None)
    }

    fn batch_execute<'a>(
        &'a self,
        session: &'a RdbSessionContext,
        sql: &'a str,
        param_sets: &'a [Vec<RdbValue>],
    ) -> RdbFuture<'a, RdbBatchExecuteResp>;

    fn begin_tx<'a>(
        &'a self,
        session: &'a RdbSessionContext,
        isolation: RdbIsolationLevel,
        read_only: bool,
    ) -> RdbFuture<'a, RdbBeginTxResp>;

    fn commit_tx<'a>(&'a self, session: &'a RdbSessionContext, tx_id: RdbTxId)
    -> RdbFuture<'a, ()>;

    fn rollback_tx<'a>(
        &'a self,
        session: &'a RdbSessionContext,
        tx_id: RdbTxId,
    ) -> RdbFuture<'a, ()>;

    fn copy_in<'a>(
        &'a self,
        session: &'a RdbSessionContext,
        sql: &'a str,
        payload: &'a [u8],
    ) -> RdbFuture<'a, RdbQueryResult>;

    fn copy_out<'a>(
        &'a self,
        session: &'a RdbSessionContext,
        sql: &'a str,
    ) -> RdbFuture<'a, RdbCopyOutResp>;

    fn get_role_auth_info<'a>(
        &'a self,
        cluster: &'a str,
        role_name: &'a str,
    ) -> RdbFuture<'a, RdbRoleAuthInfo>;
}
