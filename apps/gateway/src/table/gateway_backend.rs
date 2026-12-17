//! Live cluster backend wiring `ControllerClient` + `AgentPool` + `PooledTableClient`
//! with an explicit O(1) bounded on-demand CLOCK cache for table schemas and directories.

use crate::table::{
    branch::BranchSchemaCache,
    coordinator_2pc::PartitionExecutor,
    error::{DynamoError, DynamoErrorMapper},
    mapper::TableControlPlane,
    schema_refresh::{RefreshResult, SCHEMA_MISMATCH_REFRESH_COOLDOWN, SchemaRefreshCoalescer},
    vector::VectorGatewayBackend,
};
use contracts::table::{
    CompactVectorsReq, CompactVectorsResp, PartitionDirectoryPort, PartitionDirectorySnapshot,
    PartitionId, PartitionRange, StreamConsumerPort, TableDdlPort, TableId, TableName, TablePort,
    TableScanPort, TableSchema, VectorSearchPort,
};
use model::Error;
use std::sync::Arc;
use transport::{
    AgentPool, ControllerClient, CreateTableReply, CreateTableRequest, DeleteTableReply,
    DeleteTableRequest, DescribeTableReply, DescribeTableRequest, ListTablesReply,
    ListTablesRequest, PooledTableClient,
};

/// Default bounded cache capacity for on-demand table directories and schemas.
pub const DEFAULT_LRU_CAP: usize = 4096;

/// Live cluster backend wiring `ControllerClient` + `AgentPool` + `PooledTableClient`
/// with bounded on-demand CLOCK directory and schema caching.
pub struct LiveTableBackend {
    pub(crate) pool: AgentPool,
    controller: Option<ControllerClient>,
    pub(crate) pooled: PooledTableClient,
    schema_refresh: SchemaRefreshCoalescer,
    pub(crate) branch_schemas: BranchSchemaCache,
    region: String,
}

impl LiveTableBackend {
    pub fn with_cache_capacity(
        pool: AgentPool,
        controller: Option<ControllerClient>,
        cache_capacity: usize,
        region: String,
    ) -> Self {
        let cap = cache_capacity.max(1);
        let pooled = match &controller {
            Some(ctrl) => pool.pooled_table_with_controller(ctrl.clone()),
            None => pool.pooled_table(),
        }
        .with_cache_capacity(cap);
        Self {
            pool,
            controller,
            pooled,
            region,
            branch_schemas: BranchSchemaCache::new(cap.min(DEFAULT_LRU_CAP)),
            schema_refresh: SchemaRefreshCoalescer::new(
                cap.min(DEFAULT_LRU_CAP),
                SCHEMA_MISMATCH_REFRESH_COOLDOWN,
            ),
        }
    }
}

impl TableControlPlane for LiveTableBackend {
    fn region(&self) -> &str {
        &self.region
    }

    fn update_table_schema(
        &self,
        table_name: &str,
        update: &contracts::table::TableSchemaUpdate,
    ) -> Result<DescribeTableReply, DynamoError> {
        let existing = self.describe_table(table_name)?;
        let reply = if let Some(ctrl) = &self.controller {
            ctrl.update_table_schema(&transport::control::UpdateTableSchemaRequest {
                table_id: existing.schema.id,
                expected_schema_version: existing.schema.schema_version,
                update: update.clone(),
            })
            .map_err(DynamoErrorMapper::from_model_error)?
        } else {
            let client = self
                .pool
                .table_client()
                .map_err(DynamoErrorMapper::from_model_error)?;
            let schema = client
                .update_table_schema(existing.schema.id, existing.schema.schema_version, update)
                .map_err(DynamoErrorMapper::from_model_error)?;
            DescribeTableReply {
                schema,
                directory: existing.directory,
            }
        };
        self.schema_refresh.invalidate(&reply.schema.name);
        self.pooled.invalidate_schema_by_name(&reply.schema.name);
        self.pooled.invalidate_table(reply.schema.id);
        let _ = self.pooled.put_cached_schema(reply.schema.clone());
        let _ = self.pooled.put_cached_directory(reply.directory.clone());
        Ok(reply)
    }

    fn create_table(
        &self,
        req: &CreateTableRequest,
    ) -> std::result::Result<CreateTableReply, DynamoError> {
        req.validate()
            .map_err(DynamoErrorMapper::from_model_error)?;
        if req.spec.is_platform_managed()
            || contracts::table::is_platform_table_name(&req.spec.name)
        {
            return Err(DynamoError::access_denied(format!(
                "access to platform-managed table '{}' is forbidden",
                req.spec.name
            )));
        }
        let reply = if let Some(ctrl) = &self.controller {
            let reply = ctrl
                .create_table(req)
                .map_err(DynamoErrorMapper::from_model_error)?;
            let _ = self.pooled.refresh_topology();
            reply
        } else {
            let client = self
                .pool
                .table_client()
                .map_err(DynamoErrorMapper::from_model_error)?;
            // Direct mode: the agent's table catalog assigns the id (#889).
            let schema = client
                .create_table(&req.spec)
                .map_err(DynamoErrorMapper::from_model_error)?;
            let directory = client
                .get_directory(schema.id)
                .map_err(DynamoErrorMapper::from_model_error)?;
            CreateTableReply { schema, directory }
        };
        self.schema_refresh.invalidate(&reply.schema.name);
        self.pooled.invalidate_schema_by_name(&reply.schema.name);
        self.pooled.invalidate_table(reply.schema.id);
        let _ = self.pooled.put_cached_schema(reply.schema.clone());
        let _ = self.pooled.put_cached_directory(reply.directory.clone());
        Ok(reply)
    }

    fn describe_table(
        &self,
        table_name: &str,
    ) -> std::result::Result<DescribeTableReply, DynamoError> {
        if contracts::table::is_platform_table_name(table_name) {
            return Err(DynamoError::access_denied(format!(
                "access to platform-managed table '{table_name}' is forbidden"
            )));
        }
        let reply = if let Some(ctrl) = &self.controller {
            ctrl.describe_table(&DescribeTableRequest::by_name(table_name))
                .map_err(DynamoErrorMapper::from_model_error)?
        } else {
            let parsed =
                TableName::parse(table_name).map_err(|e| DynamoError::validation(e.to_string()))?;
            let schema = self
                .pooled
                .refresh_schema_by_name(&parsed)
                .map_err(DynamoErrorMapper::from_model_error)?;
            let directory = self
                .pooled
                .refresh_directory(schema.id)
                .map_err(DynamoErrorMapper::from_model_error)?;
            DescribeTableReply {
                schema: (*schema).clone(),
                directory: (*directory).clone(),
            }
        };
        if reply.schema.is_platform_managed() {
            return Err(DynamoError::access_denied(format!(
                "access to platform-managed table '{table_name}' is forbidden"
            )));
        }
        let _ = self.pooled.ensure_directory_topology(&reply.directory);
        let _ = self.pooled.put_cached_schema(reply.schema.clone());
        let _ = self.pooled.put_cached_directory(reply.directory.clone());
        Ok(reply)
    }

    fn list_tables(
        &self,
        req: &ListTablesRequest,
    ) -> std::result::Result<ListTablesReply, DynamoError> {
        req.validate()
            .map_err(DynamoErrorMapper::from_model_error)?;
        if let Some(ctrl) = &self.controller {
            let mut scoped = req.clone();
            scoped.scope = transport::ListTablesScope::UserOnly;
            let mut reply = ctrl
                .list_tables(&scoped)
                .map_err(DynamoErrorMapper::from_model_error)?;
            reply.tables.retain(|s| !s.is_platform_managed());
            return Ok(reply);
        }
        let client = self
            .pool
            .table_client()
            .map_err(DynamoErrorMapper::from_model_error)?;
        let mut all = client
            .list_tables()
            .map_err(DynamoErrorMapper::from_model_error)?;
        all.retain(|s| !s.is_platform_managed());
        all.sort_unstable_by(|a, b| a.name.cmp(&b.name));
        let filtered: Vec<TableSchema> = match req.exclusive_start_table_name.as_deref() {
            Some(start) => all
                .into_iter()
                .filter(|s| s.name.as_str() > start)
                .collect(),
            None => all,
        };
        let limit = req.limit.max(1);
        let has_more = filtered.len() > limit;
        let tables: Vec<TableSchema> = filtered.into_iter().take(limit).collect();
        let last_evaluated_table_name = if has_more {
            tables.last().map(|s| s.name.clone())
        } else {
            None
        };
        Ok(ListTablesReply {
            tables,
            last_evaluated_table_name,
        })
    }

    fn delete_table(&self, table_name: &str) -> std::result::Result<DeleteTableReply, DynamoError> {
        if contracts::table::is_platform_table_name(table_name) {
            return Err(DynamoError::access_denied(format!(
                "access to platform-managed table '{table_name}' is forbidden"
            )));
        }
        let reply = if let Some(ctrl) = &self.controller {
            ctrl.delete_table(&DeleteTableRequest::by_name(table_name))
                .map_err(DynamoErrorMapper::from_model_error)?
        } else {
            let parsed =
                TableName::parse(table_name).map_err(|e| DynamoError::validation(e.to_string()))?;
            let schema = self
                .pooled
                .refresh_schema_by_name(&parsed)
                .map_err(DynamoErrorMapper::from_model_error)?;
            if schema.is_platform_managed() {
                return Err(DynamoError::access_denied(format!(
                    "access to platform-managed table '{table_name}' is forbidden"
                )));
            }
            let client = self
                .pool
                .table_client()
                .map_err(DynamoErrorMapper::from_model_error)?;
            client
                .delete_table(schema.id)
                .map_err(DynamoErrorMapper::from_model_error)?;
            DeleteTableReply {
                table_id: schema.id,
                table_name: schema.name.clone(),
                deleted: true,
            }
        };
        self.schema_refresh.invalidate(table_name);
        self.pooled.invalidate_schema_by_name(table_name);
        self.pooled.invalidate_table(reply.table_id);
        Ok(reply)
    }
}

impl PartitionExecutor for LiveTableBackend {
    fn decisions(&self) -> model::Result<&dyn contracts::table::decision::DecisionPort> {
        Ok(&self.pooled)
    }
    fn resolve_schema(
        &self,
        table_name: &str,
    ) -> std::result::Result<Arc<TableSchema>, DynamoError> {
        if contracts::table::is_platform_table_name(table_name) {
            return Err(DynamoError::access_denied(format!(
                "access to platform-managed table '{table_name}' is forbidden"
            )));
        }
        let parsed =
            TableName::parse(table_name).map_err(|e| DynamoError::validation(e.to_string()))?;
        let schema = if let Some(cached) = self.pooled.cached_schema_by_name(parsed.as_str()) {
            if cached.vector_indexes.is_empty()
                && cached.sparse_indexes.is_empty()
                && cached.multi_vector_indexes.is_empty()
            {
                cached
            } else {
                // A retired index remains readable during the drain. Resolve the live name
                // without consulting the cache before the request can pin its schema.
                let fresh = if let Some(ctrl) = &self.controller {
                    ctrl.describe_table(&DescribeTableRequest::by_name(parsed.as_str()))
                        .map(|reply| {
                            let _ = self.pooled.ensure_directory_topology(&reply.directory);
                            let _ = self.pooled.put_cached_directory(reply.directory);
                            reply.schema
                        })
                } else {
                    self.pool
                        .table_client()
                        .and_then(|client| client.get_table_schema_by_name(&parsed))
                }
                .map_err(DynamoErrorMapper::from_model_error)?;
                let fresh = Arc::new(fresh);
                self.pooled
                    .put_cached_schema_arc(Arc::clone(&fresh))
                    .map_err(DynamoErrorMapper::from_model_error)?;
                fresh
            }
        } else {
            match self.schema_refresh.coalesce_miss(parsed.as_str(), || {
                self.pooled
                    .schema_by_name(&parsed)
                    .map_err(DynamoErrorMapper::from_model_error)
            })? {
                RefreshResult::Refreshed(schema) => schema,
                RefreshResult::Fenced => {
                    self.pooled.invalidate_schema_by_name(parsed.as_str());
                    self.pooled
                        .schema_by_name(&parsed)
                        .map_err(DynamoErrorMapper::from_model_error)?
                }
                RefreshResult::NotFoundCooldown | RefreshResult::Bypassed => self
                    .pooled
                    .schema_by_name(&parsed)
                    .map_err(DynamoErrorMapper::from_model_error)?,
            }
        };
        if schema.is_platform_managed() {
            return Err(DynamoError::access_denied(format!(
                "access to platform-managed table '{table_name}' is forbidden"
            )));
        }
        Ok(schema)
    }

    fn resolve_schema_by_id(
        &self,
        table_id: TableId,
    ) -> std::result::Result<Arc<TableSchema>, DynamoError> {
        self.pooled
            .schema_by_id(table_id)
            .map_err(DynamoErrorMapper::from_model_error)
    }

    fn directory(
        &self,
        table_id: TableId,
    ) -> std::result::Result<Arc<PartitionDirectorySnapshot>, DynamoError> {
        self.pooled
            .directory_for(table_id)
            .map_err(DynamoErrorMapper::from_model_error)
    }

    fn refresh_directory(
        &self,
        table_id: TableId,
    ) -> std::result::Result<Arc<PartitionDirectorySnapshot>, DynamoError> {
        self.pooled
            .refresh_directory(table_id)
            .map_err(DynamoErrorMapper::from_model_error)
    }

    fn route_key(
        &self,
        table_id: TableId,
        pk_bytes: &[u8],
    ) -> std::result::Result<PartitionRange, DynamoError> {
        self.pooled
            .route_key(table_id, pk_bytes)
            .map_err(DynamoErrorMapper::from_model_error)
    }

    fn port_for_partition(
        &self,
        table_id: TableId,
        partition_id: PartitionId,
    ) -> std::result::Result<Arc<dyn TablePort>, DynamoError> {
        let client = self
            .pooled
            .table_client_for_partition(table_id, partition_id)
            .map_err(DynamoErrorMapper::from_model_error)?;
        Ok(client)
    }

    fn primary_port(&self) -> std::result::Result<Arc<dyn TablePort>, DynamoError> {
        Ok(Arc::new(self.pooled.clone()))
    }

    fn scan_port_for_partition(
        &self,
        table_id: TableId,
        partition_id: PartitionId,
    ) -> std::result::Result<Arc<dyn TableScanPort>, DynamoError> {
        let client = self
            .pooled
            .table_client_for_partition(table_id, partition_id)
            .map_err(DynamoErrorMapper::from_model_error)?;
        Ok(client)
    }

    fn primary_scan_port(&self) -> std::result::Result<Arc<dyn TableScanPort>, DynamoError> {
        Ok(Arc::new(self.pooled.clone()))
    }

    fn stream_port_for_partition(
        &self,
        table_id: TableId,
        partition_id: PartitionId,
    ) -> std::result::Result<Arc<dyn StreamConsumerPort>, DynamoError> {
        let client = self
            .pooled
            .table_client_for_partition(table_id, partition_id)
            .map_err(DynamoErrorMapper::from_model_error)?;
        Ok(client)
    }

    fn branch_port(&self) -> Option<&dyn crate::table::branch::TableBranchPort> {
        Some(self)
    }

    fn invalidate_table(&self, table_id: TableId) {
        if let Some(cached) = self.pooled.cached_schema(table_id) {
            self.schema_refresh.invalidate(&cached.name);
        }
        self.pooled.invalidate_table(table_id);
    }

    fn try_refresh_schema_on_mismatch(
        &self,
        table_name: &str,
    ) -> std::result::Result<Option<Arc<TableSchema>>, DynamoError> {
        let Ok(name_key) = TableName::parse(table_name) else {
            return Ok(None);
        };
        match self.schema_refresh.refresh_outcome(table_name, || {
            self.pooled
                .refresh_schema_by_name(&name_key)
                .map_err(DynamoErrorMapper::from_model_error)
        })? {
            RefreshResult::Refreshed(schema) => Ok(Some(schema)),
            RefreshResult::Fenced => {
                self.pooled.invalidate_schema_by_name(table_name);
                Ok(None)
            }
            RefreshResult::NotFoundCooldown | RefreshResult::Bypassed => Ok(None),
        }
    }
}

impl VectorGatewayBackend for LiveTableBackend {
    fn vector_port_for_partition(
        &self,
        table_id: TableId,
        partition_id: PartitionId,
    ) -> std::result::Result<Arc<dyn VectorSearchPort>, DynamoError> {
        let client = self
            .pooled
            .table_client_for_partition(table_id, partition_id)
            .map_err(DynamoErrorMapper::from_model_error)?;
        Ok(client)
    }

    fn primary_vector_port(&self) -> std::result::Result<Arc<dyn VectorSearchPort>, DynamoError> {
        Ok(Arc::new(self.pooled.clone()))
    }

    fn compact_vectors_cluster(
        &self,
        req: &CompactVectorsReq,
    ) -> std::result::Result<CompactVectorsResp, DynamoError> {
        if req.partition_id.is_some() {
            match self.pooled.compact_vectors(req) {
                Ok(resp) => return Ok(resp),
                Err(Error::Unauthorized) if self.controller.is_some() => {}
                Err(err) => return Err(DynamoErrorMapper::from_model_error(err)),
            }
        }
        if let Some(ctrl) = &self.controller {
            return ctrl
                .compact_table_vectors(req)
                .map_err(DynamoErrorMapper::from_model_error);
        }
        self.pooled
            .compact_vectors(req)
            .map_err(DynamoErrorMapper::from_model_error)
    }

    fn branch_vector_port(&self) -> Option<&dyn crate::table::branch::TableBranchPort> {
        Some(self)
    }
}
