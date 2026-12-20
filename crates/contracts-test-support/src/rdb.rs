use contracts::rdb::*;

pub struct NoopRdbPort;

impl RdbPort for NoopRdbPort {
    fn describe_statement<'a>(
        &'a self,
        _session: &'a RdbSessionContext,
        _sql: &'a str,
        _param_oids: &'a [u32],
    ) -> RdbFuture<'a, RdbDescribeResp> {
        Box::pin(async { Err(RdbError::internal("unexpected backend call")) })
    }

    fn execute_statement_typed<'a>(
        &'a self,
        _session: &'a RdbSessionContext,
        _sql: &'a str,
        _params: &'a [RdbValue],
        _param_oids: &'a [u32],
        _result_cap: Option<RdbResultCap>,
    ) -> RdbFuture<'a, RdbQueryResult> {
        Box::pin(async { Err(RdbError::internal("unexpected backend call")) })
    }

    fn batch_execute<'a>(
        &'a self,
        _session: &'a RdbSessionContext,
        _sql: &'a str,
        _param_sets: &'a [Vec<RdbValue>],
    ) -> RdbFuture<'a, RdbBatchExecuteResp> {
        Box::pin(async { Err(RdbError::internal("unexpected backend call")) })
    }

    fn begin_tx<'a>(
        &'a self,
        _session: &'a RdbSessionContext,
        _isolation: RdbIsolationLevel,
        _read_only: bool,
    ) -> RdbFuture<'a, RdbBeginTxResp> {
        Box::pin(async { Err(RdbError::internal("unexpected backend call")) })
    }

    fn commit_tx<'a>(
        &'a self,
        _session: &'a RdbSessionContext,
        _tx_id: RdbTxId,
    ) -> RdbFuture<'a, ()> {
        Box::pin(async { Err(RdbError::internal("unexpected backend call")) })
    }

    fn rollback_tx<'a>(
        &'a self,
        _session: &'a RdbSessionContext,
        _tx_id: RdbTxId,
    ) -> RdbFuture<'a, ()> {
        Box::pin(async { Err(RdbError::internal("unexpected backend call")) })
    }

    fn copy_in<'a>(
        &'a self,
        _session: &'a RdbSessionContext,
        _sql: &'a str,
        _payload: &'a [u8],
    ) -> RdbFuture<'a, RdbQueryResult> {
        Box::pin(async { Err(RdbError::internal("unexpected backend call")) })
    }

    fn copy_out<'a>(
        &'a self,
        _session: &'a RdbSessionContext,
        _sql: &'a str,
    ) -> RdbFuture<'a, RdbCopyOutResp> {
        Box::pin(async { Err(RdbError::internal("unexpected backend call")) })
    }

    fn get_role_auth_info<'a>(
        &'a self,
        _cluster: &'a str,
        _role_name: &'a str,
    ) -> RdbFuture<'a, RdbRoleAuthInfo> {
        Box::pin(async { Err(RdbError::internal("unexpected backend call")) })
    }
}
