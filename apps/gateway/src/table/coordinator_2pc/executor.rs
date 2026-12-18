//! Partition execution port and canonical [`transport::table_2pc::Tx2pcResolver`] adapter.

use crate::table::error::{DynamoError, DynamoErrorCode};
use contracts::table::decision::{DecisionPort, DecisionReply, DecisionRequest};
use contracts::table::{
    PartitionDirectorySnapshot, PartitionId, PartitionRange, StreamConsumerPort,
    TableBranchContext, TableId, TablePort, TableScanPort, TableSchema, TransactWriteReq,
};
use parking_lot::Mutex;
use std::{collections::BTreeSet, sync::Arc};
use transport::table_2pc::{
    ResolvedTxAction, Tx2pcError, Tx2pcResolver, extract_transact_action_key,
};

/// Abstraction over live `PooledTableClient` / `AgentPool` and mock unit-test `TablePort`s.
pub trait PartitionExecutor: Send + Sync {
    fn decisions(&self) -> model::Result<&dyn DecisionPort> {
        Err(model::Error::OutcomeUnknown(
            "transaction authority is not mounted".into(),
        ))
    }
    fn resolve_schema(
        &self,
        table_name: &str,
    ) -> std::result::Result<Arc<TableSchema>, DynamoError>;
    fn resolve_schema_by_id(
        &self,
        table_id: TableId,
    ) -> std::result::Result<Arc<TableSchema>, DynamoError>;
    fn directory(
        &self,
        table_id: TableId,
    ) -> std::result::Result<Arc<PartitionDirectorySnapshot>, DynamoError>;
    fn refresh_directory(
        &self,
        table_id: TableId,
    ) -> std::result::Result<Arc<PartitionDirectorySnapshot>, DynamoError>;
    fn route_key(
        &self,
        table_id: TableId,
        pk_bytes: &[u8],
    ) -> std::result::Result<PartitionRange, DynamoError>;
    fn port_for_partition(
        &self,
        table_id: TableId,
        partition_id: PartitionId,
    ) -> std::result::Result<Arc<dyn TablePort>, DynamoError>;
    fn primary_port(&self) -> std::result::Result<Arc<dyn TablePort>, DynamoError>;
    fn scan_port_for_partition(
        &self,
        _table_id: TableId,
        _partition_id: PartitionId,
    ) -> std::result::Result<Arc<dyn TableScanPort>, DynamoError> {
        Err(DynamoError::new(
            DynamoErrorCode::InternalServerError,
            "table scan port is not mounted",
        ))
    }
    fn primary_scan_port(&self) -> std::result::Result<Arc<dyn TableScanPort>, DynamoError> {
        Err(DynamoError::new(
            DynamoErrorCode::InternalServerError,
            "table scan port is not mounted",
        ))
    }
    fn stream_port_for_partition(
        &self,
        _table_id: TableId,
        _partition_id: PartitionId,
    ) -> std::result::Result<Arc<dyn StreamConsumerPort>, DynamoError> {
        Err(DynamoError::new(
            DynamoErrorCode::InternalServerError,
            "table stream port is not mounted",
        ))
    }
    fn branch_port(&self) -> Option<&dyn crate::table::branch::TableBranchPort> {
        None
    }
    fn resolve_branch_schema(
        &self,
        table_name: &str,
        ctx: &TableBranchContext,
    ) -> std::result::Result<Arc<TableSchema>, DynamoError> {
        crate::table::branch::ensure_branch_port(self.branch_port())?
            .describe_table_branch(table_name, ctx)
    }

    fn invalidate_table(&self, _table_id: TableId) {}
    fn try_refresh_schema_on_mismatch(
        &self,
        _table_name: &str,
    ) -> std::result::Result<Option<Arc<TableSchema>>, DynamoError> {
        Ok(None)
    }
    /// Pin `schema` for `table_name` as authorization-locked for the remainder of the request.
    fn lock_authz_schema(&self, _table_name: &str, _schema: Arc<TableSchema>) {}
    /// Pin `table_name` as confirmed-absent during authorization for the remainder of the request.
    fn lock_authz_absent(&self, _table_name: &str) {}
}

pub(super) struct GatewayTx2pcResolver<'a> {
    executor: &'a dyn PartitionExecutor,
    last_error: Mutex<Option<DynamoError>>,
}

impl<'a> GatewayTx2pcResolver<'a> {
    pub(super) fn new(executor: &'a dyn PartitionExecutor) -> Self {
        Self {
            executor,
            last_error: Mutex::new(None),
        }
    }

    pub(super) fn take_error(&self) -> Option<DynamoError> {
        self.last_error.lock().take()
    }

    fn record_error(&self, err: DynamoError) -> Tx2pcError {
        let msg = err.message.clone();
        *self.last_error.lock() = Some(err);
        Tx2pcError::Request(model::Error::backend_message(msg))
    }
}

impl DecisionPort for GatewayTx2pcResolver<'_> {
    fn decision(&self, request: &DecisionRequest) -> model::Result<DecisionReply> {
        self.executor.decisions()?.decision(request)
    }
}

impl Tx2pcResolver for GatewayTx2pcResolver<'_> {
    fn resolve_actions(
        &self,
        req: &TransactWriteReq,
    ) -> std::result::Result<Vec<ResolvedTxAction>, Tx2pcError> {
        let mut seen_keys: BTreeSet<(TableId, Vec<u8>)> = BTreeSet::new();
        let mut out = Vec::with_capacity(req.items.len());

        for (index, action) in req.items.iter().enumerate() {
            let table_id = action.table_id();
            let schema = self
                .executor
                .resolve_schema_by_id(table_id)
                .map_err(|e| self.record_error(e))?;
            let key = extract_transact_action_key(action, &schema)
                .map_err(|e| Tx2pcError::Validation(e.to_string()))?;
            let composite = key
                .encode_composite_key()
                .map_err(|e| Tx2pcError::Validation(e.to_string()))?;
            if !seen_keys.insert((table_id, composite)) {
                return Err(Tx2pcError::Validation(
                    "Transaction request cannot include multiple operations on one item".into(),
                ));
            }
            let pk_bytes = key
                .encode_partition_key()
                .map_err(|e| Tx2pcError::Validation(e.to_string()))?;
            let range = self
                .executor
                .route_key(table_id, &pk_bytes)
                .map_err(|e| self.record_error(e))?;
            let port = self
                .executor
                .port_for_partition(table_id, range.id)
                .map_err(|e| self.record_error(e))?;
            out.push(ResolvedTxAction {
                group: Some(range.group_id),
                index,
                table_id,
                partition_id: range.id,
                participant_key: (table_id.get(), range.id.get()),
                port,
            });
        }
        Ok(out)
    }

    fn delivery_port(
        &self,
        p: contracts::table::decision::Participant,
        group: contracts::replication::ReplicaGroupId,
    ) -> Option<Arc<dyn TablePort>> {
        let directory = self.executor.directory(p.table).ok()?;
        let range = directory.partitions.iter().find(|r| r.id == p.partition)?;
        if range.group_id != group {
            return None;
        }
        self.executor.port_for_partition(p.table, p.partition).ok()
    }

    fn refresh_directory(&self, table_id: TableId) {
        let _ = self.executor.refresh_directory(table_id);
    }
}
