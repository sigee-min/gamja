//! Request-scoped schema pinning wrapper enforcing a single authz-to-execution schema boundary.
//!
//! Wraps a shared [`PartitionExecutor`] for the duration of a single DynamoDB request so that
//! `authorize_tables` (`leading_keys::extract_for_table`), `dispatch_target` mappers, and
//! `GatewayTx2pcResolver` all observe the exact same pinned `Arc<TableSchema>` by both
//! `table_name` and `TableId`.

use crate::table::{
    branch::TableBranchPort,
    coordinator_2pc::PartitionExecutor,
    error::{DynamoError, DynamoErrorCode},
};
use contracts::table::{
    PartitionDirectorySnapshot, PartitionId, PartitionRange, StreamConsumerPort,
    TableBranchContext, TableId, TablePort, TableScanPort, TableSchema,
};
use parking_lot::Mutex;
use std::{collections::BTreeMap, sync::Arc};

type PinnedEntry = (Option<Arc<TableSchema>>, bool);
type BranchSchemaKey = (Option<String>, Option<u64>, String);

fn resolve_target(
    target: &Option<Arc<TableSchema>>,
    table_name: &str,
) -> Result<Arc<TableSchema>, DynamoError> {
    target
        .clone()
        .ok_or_else(|| DynamoError::not_found(format!("table '{table_name}' not found")))
}

/// Request-scoped [`PartitionExecutor`] that pins resolved table schemas per request.
pub(crate) struct PinnedSchemaExecutor {
    inner: Arc<dyn PartitionExecutor>,
    pinned: Mutex<BTreeMap<String, PinnedEntry>>,
    pinned_branch: Mutex<BTreeMap<BranchSchemaKey, Arc<TableSchema>>>,
    max_entries: usize,
}

impl PinnedSchemaExecutor {
    pub(crate) fn new(inner: Arc<dyn PartitionExecutor>, max_entries: usize) -> Self {
        Self {
            inner,
            pinned: Mutex::new(BTreeMap::new()),
            pinned_branch: Mutex::new(BTreeMap::new()),
            max_entries,
        }
    }

    fn apply_fences<P>(
        &self,
        port: P,
        apply: impl FnOnce(P, &[(TableId, u64)]) -> Option<P>,
        label: &str,
    ) -> Result<P, DynamoError> {
        let fences: Vec<(TableId, u64)> = self
            .pinned
            .lock()
            .values()
            .filter_map(|(schema, _)| schema.as_ref().map(|s| (s.id, s.incarnation_fingerprint())))
            .collect();
        if fences.is_empty() {
            return Ok(port);
        }
        apply(port, &fences).ok_or_else(|| {
            DynamoError::new(
                DynamoErrorCode::InternalServerError,
                format!("{label} does not support required schema incarnation fencing"),
            )
        })
    }

    fn lock_target(&self, table_name: &str, target: Option<Arc<TableSchema>>) {
        let mut pinned = self.pinned.lock();
        if let Some(entry) = pinned.get_mut(table_name) {
            *entry = (target, true);
        } else if pinned.len() < self.max_entries {
            pinned.insert(table_name.to_owned(), (target, true));
        }
    }
}

impl PartitionExecutor for PinnedSchemaExecutor {
    fn decisions(&self) -> model::Result<&dyn contracts::table::decision::DecisionPort> {
        self.inner.decisions()
    }
    fn resolve_schema(
        &self,
        table_name: &str,
    ) -> std::result::Result<Arc<TableSchema>, DynamoError> {
        if let Some((target, _)) = self.pinned.lock().get(table_name) {
            return resolve_target(target, table_name);
        }
        let schema = self.inner.resolve_schema(table_name)?;
        let mut pinned = self.pinned.lock();
        if let Some((target, _)) = pinned.get(table_name) {
            return resolve_target(target, table_name);
        }
        if pinned.len() < self.max_entries {
            pinned.insert(table_name.to_owned(), (Some(Arc::clone(&schema)), false));
        }
        Ok(schema)
    }

    fn resolve_schema_by_id(
        &self,
        table_id: TableId,
    ) -> std::result::Result<Arc<TableSchema>, DynamoError> {
        if let Some(schema) = self
            .pinned
            .lock()
            .values()
            .find_map(|(s, _)| s.as_ref().filter(|s| s.id == table_id).cloned())
        {
            return Ok(schema);
        }
        self.inner.resolve_schema_by_id(table_id)
    }

    fn directory(
        &self,
        table_id: TableId,
    ) -> std::result::Result<Arc<PartitionDirectorySnapshot>, DynamoError> {
        self.inner.directory(table_id)
    }

    fn refresh_directory(
        &self,
        table_id: TableId,
    ) -> std::result::Result<Arc<PartitionDirectorySnapshot>, DynamoError> {
        self.inner.refresh_directory(table_id)
    }

    fn route_key(
        &self,
        table_id: TableId,
        pk_bytes: &[u8],
    ) -> std::result::Result<PartitionRange, DynamoError> {
        self.inner.route_key(table_id, pk_bytes)
    }

    fn port_for_partition(
        &self,
        table_id: TableId,
        partition_id: PartitionId,
    ) -> std::result::Result<Arc<dyn TablePort>, DynamoError> {
        let port = self.inner.port_for_partition(table_id, partition_id)?;
        self.apply_fences(port, |p, f| p.with_schema_fences(f), "table port")
    }

    fn primary_port(&self) -> std::result::Result<Arc<dyn TablePort>, DynamoError> {
        let port = self.inner.primary_port()?;
        self.apply_fences(port, |p, f| p.with_schema_fences(f), "table port")
    }

    fn scan_port_for_partition(
        &self,
        table_id: TableId,
        partition_id: PartitionId,
    ) -> std::result::Result<Arc<dyn TableScanPort>, DynamoError> {
        let port = self.inner.scan_port_for_partition(table_id, partition_id)?;
        self.apply_fences(port, |p, f| p.with_schema_fences(f), "table scan port")
    }

    fn primary_scan_port(&self) -> std::result::Result<Arc<dyn TableScanPort>, DynamoError> {
        let port = self.inner.primary_scan_port()?;
        self.apply_fences(port, |p, f| p.with_schema_fences(f), "table scan port")
    }

    fn stream_port_for_partition(
        &self,
        table_id: TableId,
        partition_id: PartitionId,
    ) -> std::result::Result<Arc<dyn StreamConsumerPort>, DynamoError> {
        self.inner.stream_port_for_partition(table_id, partition_id)
    }

    fn branch_port(&self) -> Option<&dyn TableBranchPort> {
        self.inner.branch_port()
    }

    fn resolve_branch_schema(
        &self,
        table_name: &str,
        ctx: &TableBranchContext,
    ) -> Result<Arc<TableSchema>, DynamoError> {
        let locked_target = self
            .pinned
            .lock()
            .get(table_name)
            .and_then(|(target, locked)| locked.then(|| target.clone()));
        if matches!(locked_target, Some(None)) {
            return resolve_target(&None, table_name);
        }
        let key = (ctx.branch_name.clone(), ctx.as_of_ms, table_name.to_owned());
        if let Some(schema) = self.pinned_branch.lock().get(&key).cloned() {
            return Ok(schema);
        }
        let schema = self.inner.resolve_branch_schema(table_name, ctx)?;
        if let Some(Some(locked)) = locked_target
            && schema.ownership != locked.ownership
        {
            return Err(DynamoError::access_denied(
                "table owner changed after authorization",
            ));
        }
        let mut pinned = self.pinned_branch.lock();
        if let Some(existing) = pinned.get(&key) {
            return Ok(Arc::clone(existing));
        }
        if pinned.len() < self.max_entries {
            pinned.insert(key, Arc::clone(&schema));
        }
        Ok(schema)
    }

    fn invalidate_table(&self, table_id: TableId) {
        self.inner.invalidate_table(table_id);
    }

    fn try_refresh_schema_on_mismatch(
        &self,
        table_name: &str,
    ) -> std::result::Result<Option<Arc<TableSchema>>, DynamoError> {
        let Some(fresh) = self.inner.try_refresh_schema_on_mismatch(table_name)? else {
            return Ok(None);
        };
        let mut pinned = self.pinned.lock();
        if let Some((target, authz_locked)) = pinned.get_mut(table_name) {
            if *authz_locked {
                if let Some(existing) = target
                    && fresh.ownership == existing.ownership
                    && fresh.id == existing.id
                    && fresh.incarnation == existing.incarnation
                    && fresh.key_schema.partition_key == existing.key_schema.partition_key
                {
                    *target = Some(Arc::clone(&fresh));
                    return Ok(Some(fresh));
                }
                // Fail closed: owner, table id, incarnation, or partition key changed after authz.
                return Ok(None);
            }
            *target = Some(Arc::clone(&fresh));
            return Ok(Some(fresh));
        }
        if pinned.len() < self.max_entries {
            pinned.insert(table_name.to_owned(), (Some(Arc::clone(&fresh)), false));
        }
        Ok(Some(fresh))
    }

    fn lock_authz_schema(&self, table_name: &str, schema: Arc<TableSchema>) {
        self.lock_target(table_name, Some(schema));
    }

    fn lock_authz_absent(&self, table_name: &str) {
        self.lock_target(table_name, None);
    }
}
