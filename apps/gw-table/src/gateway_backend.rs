//! Live cluster backend wiring `ControllerClient` + `AgentPool` + `PooledTableClient`
//! with an explicit O(1) bounded on-demand CLOCK cache for table schemas and directories.

use crate::{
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
#[cfg(test)]
use transport::DirectoryFetcher;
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

    #[cfg(test)]
    pub fn with_directory_fetcher(mut self, fetcher: Arc<DirectoryFetcher>) -> Self {
        self.pooled = self.pooled.with_directory_fetcher(fetcher);
        self
    }

    #[cfg(test)]
    pub fn cache_capacity(&self) -> usize {
        self.pooled.cache_capacity()
    }

    #[cfg(test)]
    pub fn directory_cache_len(&self) -> usize {
        self.pooled.directory_cache_len()
    }

    #[cfg(test)]
    pub fn schema_cache_len(&self) -> usize {
        self.pooled.schema_cache_len()
    }

    #[cfg(test)]
    pub fn cached_directory(&self, table_id: TableId) -> Option<Arc<PartitionDirectorySnapshot>> {
        self.pooled.cached_directory(table_id)
    }

    #[cfg(test)]
    pub fn put_cached_schema(&self, schema: TableSchema) -> Arc<TableSchema> {
        let arc = Arc::new(schema);
        let _ = self.pooled.put_cached_schema_arc(Arc::clone(&arc));
        arc
    }

    #[cfg(test)]
    pub fn invalidate_table(&self, table_id: TableId) {
        self.pooled.invalidate_table(table_id);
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

    fn branch_port(&self) -> Option<&dyn crate::branch::TableBranchPort> {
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

    fn branch_vector_port(&self) -> Option<&dyn crate::branch::TableBranchPort> {
        Some(self)
    }
}

#[cfg(test)]
#[path = "gateway_backend_branch_tests.rs"]
mod branch_schema_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{TestTablePort, impl_table_port, make_schema, split_dir};
    use contracts::table::{
        PollCdcReq, PollCdcResp, StreamConsumerPort, TableIdCatalog, TableSpec, VectorQueryReq,
        VectorQueryResp,
    };
    use std::sync::atomic::{AtomicU16, AtomicU64, AtomicUsize, Ordering};
    use transport::{
        AgentEndpoint, AgentPoolConfig, MultiplexServices, ServerConfig, TableServices,
        start_multiplex_tls,
    };

    type TestMtlsPems = (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>);

    fn test_mtls_pems() -> TestMtlsPems {
        let now = pki::now_secs();
        let (mat, ca) = pki::CaAuthority::generate("gw-table-backend-test", now).unwrap();
        let dns = ["localhost".to_owned()];
        let ips = [std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)];
        let issue = |serial: u64, role: pki::PeerRole, node_id: &str| {
            let kp = pki::generate_keypair_and_pop(|_| b"pop".to_vec()).unwrap();
            let signed = ca
                .sign_leaf(&pki::LeafCertSpec {
                    serial,
                    role,
                    node_id,
                    dns_names: &dns,
                    ip_addrs: &ips,
                    pubkey_sec1: &kp.pubkey_sec1,
                    now_unix_secs: now,
                    ttl_secs: 3600,
                })
                .unwrap();
            (signed.cert_pem.into_bytes(), kp.key_pem.as_bytes().to_vec())
        };
        let (sc, sk) = issue(10, pki::PeerRole::Agent, "agent-1");
        let (cc, ck) = issue(11, pki::PeerRole::GatewayTable, "gw-table-1");
        (mat.cert_pem.into_bytes(), sc, sk, cc, ck)
    }

    pub(super) struct SchemaProbePort {
        pub(super) next_id: AtomicU64,
        pub(super) by_id_calls: AtomicUsize,
        pub(super) by_name_calls: AtomicUsize,
        pub(super) vector_dimension: AtomicU16,
        pub(super) last_vector_query: AtomicU64,
    }

    impl TestTablePort for SchemaProbePort {}
    impl_table_port!(SchemaProbePort, scan);

    impl VectorSearchPort for SchemaProbePort {
        fn vector_query(&self, req: &VectorQueryReq) -> model::Result<VectorQueryResp> {
            self.last_vector_query
                .store(req.table_id.get(), Ordering::Release);
            Ok(VectorQueryResp {
                hits: Vec::new(),
                probed_lists: 0,
            })
        }
        fn compact_vectors(&self, _: &CompactVectorsReq) -> model::Result<CompactVectorsResp> {
            Err(Error::NotFound)
        }
    }

    impl StreamConsumerPort for SchemaProbePort {
        fn poll_cdc(&self, _: &PollCdcReq) -> model::Result<PollCdcResp> {
            Err(Error::NotFound)
        }
    }

    impl PartitionDirectoryPort for SchemaProbePort {
        fn get_table_schema(&self, id: TableId) -> model::Result<TableSchema> {
            self.by_id_calls.fetch_add(1, Ordering::AcqRel);
            Ok(make_schema(id.0, "orders", false, 10, 10))
        }
        fn get_table_schema_by_name(&self, name: &TableName) -> model::Result<TableSchema> {
            self.by_name_calls.fetch_add(1, Ordering::AcqRel);
            let id = self.next_id.load(Ordering::Acquire);
            let mut schema = make_schema(id, name.as_str(), false, 10, 10);
            let dimension = self.vector_dimension.load(Ordering::Acquire);
            if dimension > 0 {
                use contracts::table::{DistanceMetric, QuantizationKind, VectorIndexSpec};
                schema.vector_indexes.push(VectorIndexSpec {
                    name: "emb".into(),
                    vector_attr: "vec".into(),
                    dimension,
                    metric: DistanceMetric::Cosine,
                    quantization: QuantizationKind::Float32,
                    nlist: 4,
                });
            }
            Ok(schema)
        }
        fn get_directory(&self, id: TableId) -> model::Result<PartitionDirectorySnapshot> {
            Ok(split_dir(id, 1, &[]))
        }
        fn route_key(&self, id: TableId, pk: &[u8]) -> model::Result<PartitionRange> {
            self.get_directory(id)?.locate(pk).cloned()
        }
    }

    fn live_probe_backend(
        port: &Arc<SchemaProbePort>,
    ) -> (LiveTableBackend, transport::ServerHandle) {
        live_probe_backend_with_services(port, MultiplexServices::default())
    }

    pub(super) fn live_probe_backend_with_services(
        port: &Arc<SchemaProbePort>,
        services: MultiplexServices,
    ) -> (LiveTableBackend, transport::ServerHandle) {
        let (ca, sc, sk, cc, ck) = test_mtls_pems();
        let srv = start_multiplex_tls(
            ServerConfig::mtls(std::net::SocketAddr::from((
                std::net::Ipv4Addr::LOCALHOST,
                0,
            ))),
            services.with_table(
                TableServices::from_ports(port.clone(), port.clone(), port.clone())
                    .with_directory(port.clone()),
            ),
            &sc,
            &sk,
            &ca,
        )
        .unwrap();
        let pool = AgentPool::direct(
            AgentEndpoint::direct(srv.address()),
            AgentPoolConfig::mtls(&ca, &cc, &ck).unwrap(),
        )
        .unwrap();
        (
            LiveTableBackend::with_cache_capacity(pool, None, 8, "us-east-1".into()),
            srv,
        )
    }

    #[test]
    fn live_backend_delegates_schema_cache_to_pooled_table_client_and_invalidates_cleanly() {
        let port = Arc::new(SchemaProbePort {
            next_id: AtomicU64::new(11),
            by_id_calls: AtomicUsize::new(0),
            by_name_calls: AtomicUsize::new(0),
            vector_dimension: AtomicU16::new(0),
            last_vector_query: AtomicU64::new(0),
        });
        let (backend, srv) = live_probe_backend(&port);
        assert_eq!(backend.schema_cache_len(), 0);

        // Miss populates PooledTableClient cache; repeat by name and by id hit with 0 RPCs.
        assert_eq!(backend.resolve_schema("orders").unwrap().id, TableId(11));
        assert_eq!(backend.schema_cache_len(), 1);
        for _ in 0..4 {
            assert_eq!(backend.resolve_schema("orders").unwrap().id, TableId(11));
            assert_eq!(
                backend.resolve_schema_by_id(TableId(11)).unwrap().name,
                "orders"
            );
        }
        assert_eq!(
            (
                port.by_name_calls.load(Ordering::Acquire),
                port.by_id_calls.load(Ordering::Acquire)
            ),
            (1, 0)
        );

        // Invalidation clears PooledTableClient cache so recreated table resolves new TableId.
        backend.invalidate_table(TableId(11));
        assert_eq!(backend.schema_cache_len(), 0);
        port.next_id.store(22, Ordering::Release);
        assert_eq!(backend.resolve_schema("orders").unwrap().id, TableId(22));
        assert_eq!(backend.schema_cache_len(), 1);
        assert_eq!(
            backend.resolve_schema_by_id(TableId(22)).unwrap().name,
            "orders"
        );
        assert_eq!(
            (
                port.by_name_calls.load(Ordering::Acquire),
                port.by_id_calls.load(Ordering::Acquire)
            ),
            (2, 0)
        );

        srv.shutdown().unwrap();
    }

    #[test]
    fn warm_gateway_vector_query_uses_the_current_generation() {
        use crate::{admission::TableAdmissionController, vector::handle_target_query_vectors};

        let port = Arc::new(SchemaProbePort {
            next_id: AtomicU64::new(11),
            by_id_calls: AtomicUsize::new(0),
            by_name_calls: AtomicUsize::new(0),
            vector_dimension: AtomicU16::new(2),
            last_vector_query: AtomicU64::new(0),
        });
        let (backend, srv) = live_probe_backend(&port);
        let body = serde_json::json!({
            "TableName": "orders",
            "IndexName": "emb",
            "Vector": [1.0, 0.0],
            "TopK": 5,
            "IncludeItem": false
        });
        let admission = TableAdmissionController::new(16 * 1024 * 1024, 1000, 1000, 10).unwrap();
        assert!(handle_target_query_vectors(&body, &backend, &backend, &admission).is_ok());
        assert_eq!(port.last_vector_query.load(Ordering::Acquire), 11);

        // Both generations accept a query with this dimension while the old one drains.
        port.next_id.store(22, Ordering::Release);
        assert!(handle_target_query_vectors(&body, &backend, &backend, &admission).is_ok());
        assert_eq!(port.last_vector_query.load(Ordering::Acquire), 22);
        assert_eq!(port.by_name_calls.load(Ordering::Acquire), 2);
        srv.shutdown().unwrap();
    }

    #[test]
    fn a51_delete_and_recreate_with_changed_key_schema_invalidates_cached_schema() {
        use crate::admission::TableAdmissionController;
        use crate::coordinator_2pc::TransactCoordinator;
        use crate::mapper::dispatch_target;
        use serde_json::json;

        type RowStore =
            Arc<parking_lot::Mutex<BTreeMap<(TableId, Vec<u8>), contracts::table::Item>>>;

        struct RecreatingCluster {
            backend: LiveTableBackend,
            schemas: Arc<parking_lot::RwLock<BTreeMap<String, TableSchema>>>,
            rows: RowStore,
            srv: transport::ServerHandle,
        }

        struct ClusterPort {
            schemas: Arc<parking_lot::RwLock<BTreeMap<String, TableSchema>>>,
            rows: RowStore,
        }

        impl TestTablePort for ClusterPort {
            fn put_item(&self, req: &PutItemReq) -> model::Result<contracts::table::PutItemResp> {
                let guard = self.schemas.read();
                let schema = guard
                    .values()
                    .find(|s| s.id == req.table_id)
                    .ok_or(Error::NotFound)?;
                let key = contracts::table::TableKey::from_item(&req.item, &schema.key_schema)?;
                let comp = key.encode_composite_key()?;
                self.rows
                    .lock()
                    .insert((req.table_id, comp), req.item.clone());
                Ok(contracts::table::PutItemResp { attributes: None })
            }
            fn get_item(&self, req: &GetItemReq) -> model::Result<contracts::table::GetItemResp> {
                let guard = self.schemas.read();
                let schema = guard
                    .values()
                    .find(|s| s.id == req.table_id)
                    .ok_or(Error::NotFound)?;
                if req.key.pk.kind() != schema.key_schema.partition_key.kind
                    || req.key.sk.is_some() != schema.key_schema.sort_key.is_some()
                {
                    return Err(Error::InvalidArgument(
                        "partition key scalar type does not match table schema".into(),
                    ));
                }
                let comp = req.key.encode_composite_key()?;
                Ok(contracts::table::GetItemResp {
                    item: self.rows.lock().get(&(req.table_id, comp)).cloned(),
                })
            }
        }
        impl_table_port!(ClusterPort, scan);

        impl VectorSearchPort for ClusterPort {
            fn vector_query(&self, _: &VectorQueryReq) -> model::Result<VectorQueryResp> {
                Err(Error::NotFound)
            }
            fn compact_vectors(&self, _: &CompactVectorsReq) -> model::Result<CompactVectorsResp> {
                Err(Error::NotFound)
            }
        }

        impl StreamConsumerPort for ClusterPort {
            fn poll_cdc(&self, _: &PollCdcReq) -> model::Result<PollCdcResp> {
                Err(Error::NotFound)
            }
        }

        impl PartitionDirectoryPort for ClusterPort {
            fn get_table_schema(&self, id: TableId) -> model::Result<TableSchema> {
                self.schemas
                    .read()
                    .values()
                    .find(|s| s.id == id)
                    .cloned()
                    .ok_or(Error::NotFound)
            }
            fn get_table_schema_by_name(&self, name: &TableName) -> model::Result<TableSchema> {
                self.schemas
                    .read()
                    .get(name.as_str())
                    .cloned()
                    .ok_or(Error::NotFound)
            }
            fn get_directory(&self, id: TableId) -> model::Result<PartitionDirectorySnapshot> {
                if !self.schemas.read().values().any(|s| s.id == id) {
                    return Err(Error::NotFound);
                }
                Ok(split_dir(id, 1, &[]))
            }
            fn route_key(&self, id: TableId, pk: &[u8]) -> model::Result<PartitionRange> {
                self.get_directory(id)?.locate(pk).cloned()
            }
        }

        struct LocalControl {
            schemas: Arc<parking_lot::RwLock<BTreeMap<String, TableSchema>>>,
            rows: RowStore,
            pooled: PooledTableClient,
        }

        impl TableControlPlane for LocalControl {
            fn region(&self) -> &str {
                "us-east-1"
            }
            fn update_table_schema(
                &self,
                _: &str,
                _: &contracts::table::TableSchemaUpdate,
            ) -> Result<DescribeTableReply, DynamoError> {
                Err(DynamoError::validation("unexpected test schema update"))
            }

            fn create_table(
                &self,
                req: &CreateTableRequest,
            ) -> std::result::Result<CreateTableReply, DynamoError> {
                let mut guard = self.schemas.write();
                if guard.contains_key(&req.spec.name) {
                    return Err(DynamoError::validation("table already exists"));
                }
                let max_assigned = guard.values().map(|s| s.id.get()).max().unwrap_or(0);
                let id = TableIdCatalog::next_id(0, max_assigned)
                    .map_err(DynamoErrorMapper::from_model_error)?;
                let schema = req.spec.clone().into_schema(id);
                guard.insert(schema.name.clone(), schema.clone());
                let dir = split_dir(schema.id, 1, &[]);
                let _ = self.pooled.put_cached_schema(schema.clone());
                let _ = self.pooled.put_cached_directory(dir.clone());
                Ok(CreateTableReply {
                    schema,
                    directory: dir,
                })
            }
            fn describe_table(
                &self,
                table_name: &str,
            ) -> std::result::Result<DescribeTableReply, DynamoError> {
                let schema = self
                    .schemas
                    .read()
                    .get(table_name)
                    .cloned()
                    .ok_or_else(|| DynamoError::not_found("table not found"))?;
                let dir = split_dir(schema.id, 1, &[]);
                Ok(DescribeTableReply {
                    schema,
                    directory: dir,
                })
            }
            fn list_tables(
                &self,
                _: &ListTablesRequest,
            ) -> std::result::Result<ListTablesReply, DynamoError> {
                Ok(ListTablesReply {
                    tables: self.schemas.read().values().cloned().collect(),
                    last_evaluated_table_name: None,
                })
            }
            fn delete_table(
                &self,
                table_name: &str,
            ) -> std::result::Result<DeleteTableReply, DynamoError> {
                let removed = self
                    .schemas
                    .write()
                    .remove(table_name)
                    .ok_or_else(|| DynamoError::not_found("table not found"))?;
                self.rows.lock().retain(|(tid, _), _| *tid != removed.id);
                self.pooled.invalidate_schema_by_name(table_name);
                self.pooled.invalidate_table(removed.id);
                Ok(DeleteTableReply {
                    table_id: removed.id,
                    table_name: removed.name,
                    deleted: true,
                })
            }
        }

        use crate::mapper::TableControlPlane;
        use contracts::table::{
            AttributeType, GetItemReq, KeyAttribute, KeySchema, PartitionDirectoryPort,
            PartitionDirectorySnapshot, PartitionRange, ProvisionedThroughput, PutItemReq,
            VectorSearchPort,
        };
        use std::collections::BTreeMap;

        let schemas = Arc::new(parking_lot::RwLock::new(BTreeMap::new()));
        let rows = Arc::new(parking_lot::Mutex::new(BTreeMap::new()));
        let port = Arc::new(ClusterPort {
            schemas: Arc::clone(&schemas),
            rows: Arc::clone(&rows),
        });
        let (ca, sc, sk, cc, ck) = test_mtls_pems();
        let srv = start_multiplex_tls(
            ServerConfig::mtls(std::net::SocketAddr::from((
                std::net::Ipv4Addr::LOCALHOST,
                0,
            ))),
            MultiplexServices::default().with_table(
                TableServices::from_ports(port.clone(), port.clone(), port.clone())
                    .with_directory(port.clone()),
            ),
            &sc,
            &sk,
            &ca,
        )
        .unwrap();
        let pool = AgentPool::direct(
            AgentEndpoint::direct(srv.address()),
            AgentPoolConfig::mtls(&ca, &cc, &ck).unwrap(),
        )
        .unwrap();
        let backend = Arc::new(LiveTableBackend::with_cache_capacity(
            pool,
            None,
            8,
            "us-east-1".into(),
        ));
        let control = LocalControl {
            schemas: Arc::clone(&schemas),
            rows: Arc::clone(&rows),
            pooled: backend.pooled.clone(),
        };
        let cluster = RecreatingCluster {
            backend: LiveTableBackend::with_cache_capacity(
                backend.pool.clone(),
                None,
                8,
                "us-east-1".into(),
            ),
            schemas: Arc::clone(&schemas),
            rows: Arc::clone(&rows),
            srv,
        };
        let coord = TransactCoordinator::new(Arc::clone(&backend) as Arc<dyn PartitionExecutor>);
        let adm = TableAdmissionController::new(64 * 1024 * 1024, 100, 100, 1).unwrap();

        // 1. Create table "orders" with pk: String and populate cache via PutItem + GetItem.
        dispatch_target(
            "DynamoDB_20120810.CreateTable",
            &json!({
                "TableName": "orders",
                "AttributeDefinitions": [{ "AttributeName": "pk", "AttributeType": "S" }],
                "KeySchema": [{ "AttributeName": "pk", "KeyType": "HASH" }]
            }),
            &control,
            backend.as_ref(),
            backend.as_ref(),
            &coord,
            &adm,
        )
        .unwrap();
        dispatch_target(
            "DynamoDB_20120810.PutItem",
            &json!({ "TableName": "orders", "Item": { "pk": { "S": "old-1" } } }),
            &control,
            backend.as_ref(),
            backend.as_ref(),
            &coord,
            &adm,
        )
        .unwrap();
        let old_id = backend.resolve_schema("orders").unwrap().id;
        assert_eq!(backend.schema_cache_len(), 1);

        // Also warm the secondary replica backend's cache to verify stale-error invalidation.
        assert_eq!(cluster.backend.resolve_schema("orders").unwrap().id, old_id);

        // 2. DeleteTable invalidates cache cleanly.
        dispatch_target(
            "DynamoDB_20120810.DeleteTable",
            &json!({ "TableName": "orders" }),
            &control,
            backend.as_ref(),
            backend.as_ref(),
            &coord,
            &adm,
        )
        .unwrap();
        assert_eq!(backend.schema_cache_len(), 0);
        assert!(backend.pooled.cached_directory(old_id).is_none());

        // 3. Recreate "orders" with changed KeySchema (pk: Number + sk: String, same deterministic TableId).
        dispatch_target(
            "DynamoDB_20120810.CreateTable",
            &json!({
                "TableName": "orders",
                "AttributeDefinitions": [
                    { "AttributeName": "pk", "AttributeType": "N" },
                    { "AttributeName": "sk", "AttributeType": "S" }
                ],
                "KeySchema": [
                    { "AttributeName": "pk", "KeyType": "HASH" },
                    { "AttributeName": "sk", "KeyType": "RANGE" }
                ]
            }),
            &control,
            backend.as_ref(),
            backend.as_ref(),
            &coord,
            &adm,
        )
        .unwrap();

        // 4. Primary gateway serves the new key schema cleanly; old String key is rejected.
        dispatch_target(
            "DynamoDB_20120810.PutItem",
            &json!({ "TableName": "orders", "Item": { "pk": { "N": "42" }, "sk": { "S": "item-1" } } }),
            &control,
            backend.as_ref(),
            backend.as_ref(),
            &coord,
            &adm,
        )
        .unwrap();
        let got = dispatch_target(
            "DynamoDB_20120810.GetItem",
            &json!({ "TableName": "orders", "Key": { "pk": { "N": "42" }, "sk": { "S": "item-1" } } }),
            &control,
            backend.as_ref(),
            backend.as_ref(),
            &coord,
            &adm,
        )
        .unwrap();
        assert_eq!(got["Item"]["pk"]["N"].as_str(), Some("42"));
        assert_eq!(got["Item"]["sk"]["S"].as_str(), Some("item-1"));
        assert!(
            dispatch_target(
                "DynamoDB_20120810.GetItem",
                &json!({ "TableName": "orders", "Key": { "pk": { "S": "old-1" } } }),
                &control,
                backend.as_ref(),
                backend.as_ref(),
                &coord,
                &adm,
            )
            .is_err()
        );

        // 5. Secondary replica whose cache still held old schema invalidates on schema-mismatch RPC error.
        let stale_err = dispatch_target(
            "DynamoDB_20120810.GetItem",
            &json!({ "TableName": "orders", "Key": { "pk": { "S": "old-1" } } }),
            &control,
            &cluster.backend,
            &cluster.backend,
            &coord,
            &adm,
        )
        .unwrap_err();
        assert_eq!(
            stale_err.code,
            crate::error::DynamoErrorCode::ValidationException
        );
        assert_eq!(
            cluster.backend.schema_cache_len(),
            0,
            "schema-mismatch RPC error must purge stale cached schema"
        );
        let fresh_got = dispatch_target(
            "DynamoDB_20120810.GetItem",
            &json!({ "TableName": "orders", "Key": { "pk": { "N": "42" }, "sk": { "S": "item-1" } } }),
            &control,
            &cluster.backend,
            &cluster.backend,
            &coord,
            &adm,
        )
        .unwrap();
        assert_eq!(fresh_got["Item"]["pk"]["N"].as_str(), Some("42"));

        let _ = (cluster.schemas.read().len(), cluster.rows.lock().len());
        let _ = (
            AttributeType::String,
            KeyAttribute {
                name: String::new(),
                kind: AttributeType::String,
            },
            KeySchema {
                partition_key: KeyAttribute {
                    name: String::new(),
                    kind: AttributeType::String,
                },
                sort_key: None,
            },
            ProvisionedThroughput {
                read_capacity_units: 1,
                write_capacity_units: 1,
            },
        );
        cluster.srv.shutdown().unwrap();
    }

    #[test]
    fn direct_agent_ddl_create_describe_list_delete_works_end_to_end() {
        use std::collections::BTreeMap;

        struct DirectDdlPort {
            schemas: Arc<parking_lot::RwLock<BTreeMap<String, TableSchema>>>,
        }

        impl TestTablePort for DirectDdlPort {}
        impl_table_port!(DirectDdlPort, scan);

        impl VectorSearchPort for DirectDdlPort {
            fn vector_query(&self, _: &VectorQueryReq) -> model::Result<VectorQueryResp> {
                Err(Error::NotFound)
            }
            fn compact_vectors(&self, _: &CompactVectorsReq) -> model::Result<CompactVectorsResp> {
                Err(Error::NotFound)
            }
        }

        impl StreamConsumerPort for DirectDdlPort {
            fn poll_cdc(&self, _: &PollCdcReq) -> model::Result<PollCdcResp> {
                Err(Error::NotFound)
            }
        }

        impl PartitionDirectoryPort for DirectDdlPort {
            fn get_table_schema(&self, id: TableId) -> model::Result<TableSchema> {
                self.schemas
                    .read()
                    .values()
                    .find(|s| s.id == id)
                    .cloned()
                    .ok_or(Error::NotFound)
            }
            fn get_table_schema_by_name(&self, name: &TableName) -> model::Result<TableSchema> {
                self.schemas
                    .read()
                    .get(name.as_str())
                    .cloned()
                    .ok_or(Error::NotFound)
            }
            fn get_directory(&self, id: TableId) -> model::Result<PartitionDirectorySnapshot> {
                if !self.schemas.read().values().any(|s| s.id == id) {
                    return Err(Error::NotFound);
                }
                Ok(split_dir(id, 1, &[]))
            }
            fn route_key(&self, id: TableId, pk: &[u8]) -> model::Result<PartitionRange> {
                self.get_directory(id)?.locate(pk).cloned()
            }
            fn is_platform_managed_table(&self, id: TableId) -> Option<bool> {
                self.schemas
                    .read()
                    .values()
                    .find(|s| s.id == id)
                    .map(TableSchema::is_platform_managed)
            }
        }

        impl TableDdlPort for DirectDdlPort {
            fn update_table_schema(
                &self,
                _: TableId,
                _: u64,
                _: &contracts::table::TableSchemaUpdate,
            ) -> model::Result<TableSchema> {
                Err(model::Error::InvalidArgument(
                    "unexpected test schema update".into(),
                ))
            }

            fn create_table(&self, spec: &TableSpec) -> model::Result<TableSchema> {
                let mut guard = self.schemas.write();
                if guard.contains_key(&spec.name) {
                    return Err(Error::Conflict("table already exists".into()));
                }
                let max_assigned = guard.values().map(|s| s.id.get()).max().unwrap_or(0);
                let schema = spec
                    .clone()
                    .into_schema(TableIdCatalog::next_id(0, max_assigned)?);
                guard.insert(schema.name.clone(), schema.clone());
                Ok(schema)
            }
            fn list_tables(&self) -> model::Result<Vec<TableSchema>> {
                Ok(self.schemas.read().values().cloned().collect())
            }
            fn delete_table(&self, table_id: TableId) -> model::Result<()> {
                let mut guard = self.schemas.write();
                let name = guard
                    .values()
                    .find(|s| s.id == table_id)
                    .map(|s| s.name.clone())
                    .ok_or(Error::NotFound)?;
                guard.remove(&name);
                Ok(())
            }
        }

        let schemas = Arc::new(parking_lot::RwLock::new(BTreeMap::new()));
        // Seed a platform-managed table to confirm DirectAgent DDL filters/rejects it cleanly.
        let platform_schema = contracts::table::platform_specs::csi_volumes_spec()
            .to_table_schema(TableId(999), 1)
            .unwrap();
        schemas
            .write()
            .insert(platform_schema.name.clone(), platform_schema);

        let port = Arc::new(DirectDdlPort {
            schemas: Arc::clone(&schemas),
        });
        let (ca, sc, sk, cc, ck) = test_mtls_pems();
        let srv = start_multiplex_tls(
            ServerConfig::mtls(std::net::SocketAddr::from((
                std::net::Ipv4Addr::LOCALHOST,
                0,
            ))),
            MultiplexServices::default().with_table(
                TableServices::from_ports(port.clone(), port.clone(), port.clone())
                    .with_directory(port.clone())
                    .with_ddl(port.clone()),
            ),
            &sc,
            &sk,
            &ca,
        )
        .unwrap();
        let pool = AgentPool::direct(
            AgentEndpoint::direct(srv.address()),
            AgentPoolConfig::mtls(&ca, &cc, &ck).unwrap(),
        )
        .unwrap();
        let backend = LiveTableBackend::with_cache_capacity(pool, None, 8, "us-east-1".into());

        // 1. CreateTable (alpha, beta) in DirectAgent mode (controller == None).
        let alpha = make_schema(101, "alpha", false, 5, 5);
        let beta = make_schema(102, "beta", false, 5, 5);
        let created_a = backend
            .create_table(&CreateTableRequest {
                spec: alpha.clone().into(),
                initial_partitions: 1,
            })
            .unwrap();
        assert_eq!(created_a.schema.name, "alpha");
        backend
            .create_table(&CreateTableRequest {
                spec: beta.clone().into(),
                initial_partitions: 1,
            })
            .unwrap();

        // Duplicate create fails with conflict.
        assert!(
            backend
                .create_table(&CreateTableRequest {
                    spec: alpha.into(),
                    initial_partitions: 1,
                })
                .is_err()
        );

        // 2. DescribeTable returns schema + directory and populates cache.
        let described = backend.describe_table("alpha").unwrap();
        // Ids come from the DDL port's catalog (#889): above the seeded platform table 999.
        assert_eq!(described.schema.id, created_a.schema.id);
        assert_eq!(created_a.schema.id, TableId(1000));
        assert_eq!(described.directory.table_id, created_a.schema.id);

        // 3. ListTables paginates sorted user tables and excludes `_gamja.*`.
        let page1 = backend
            .list_tables(&ListTablesRequest {
                exclusive_start_table_name: None,
                limit: 1,
                scope: transport::ListTablesScope::UserOnly,
            })
            .unwrap();
        assert_eq!(page1.tables.len(), 1);
        assert_eq!(page1.tables[0].name, "alpha");
        assert_eq!(page1.last_evaluated_table_name.as_deref(), Some("alpha"));
        let page2 = backend
            .list_tables(&ListTablesRequest {
                exclusive_start_table_name: page1.last_evaluated_table_name,
                limit: 10,
                scope: transport::ListTablesScope::UserOnly,
            })
            .unwrap();
        assert_eq!(page2.tables.len(), 1);
        assert_eq!(page2.tables[0].name, "beta");
        assert!(page2.last_evaluated_table_name.is_none());

        // 4. Platform-managed table access/deletion is rejected cleanly.
        assert!(backend.describe_table("_gamja.csi.volumes").is_err());
        assert!(backend.delete_table("_gamja.csi.volumes").is_err());

        // 5. DeleteTable removes table and invalidates cache.
        let deleted = backend.delete_table("alpha").unwrap();
        assert_eq!(deleted.table_id, created_a.schema.id);
        assert!(deleted.deleted);
        assert!(backend.describe_table("alpha").is_err());

        srv.shutdown().unwrap();
    }

    #[test]
    fn create_table_refreshes_agent_pool_group_leaders_before_immediate_put_item() {
        use contracts::{
            agent::NodeState,
            controller::{AgentRecord, ReplicaGroupRecord},
            replication::{AuthorityTerm, ReplicaGroupId, ReplicaId, ReplicaRole},
            table::{PutItemReq, PutItemResp, ReturnValues, TablePort},
        };
        use std::sync::atomic::AtomicBool;
        use transport::{
            ControllerClient, ControllerHandler, ControllerHttpResponse, start_controller_tls,
        };

        struct GroupScopedPort {
            owns_table: bool,
            puts: Arc<AtomicUsize>,
        }
        impl TestTablePort for GroupScopedPort {
            fn put_item(&self, _req: &PutItemReq) -> model::Result<PutItemResp> {
                self.puts.fetch_add(1, Ordering::AcqRel);
                if self.owns_table {
                    Ok(PutItemResp { attributes: None })
                } else {
                    Err(Error::NotFound)
                }
            }
        }
        impl_table_port!(GroupScopedPort, scan);
        impl VectorSearchPort for GroupScopedPort {
            fn vector_query(&self, _: &VectorQueryReq) -> model::Result<VectorQueryResp> {
                Err(Error::NotFound)
            }
            fn compact_vectors(&self, _: &CompactVectorsReq) -> model::Result<CompactVectorsResp> {
                Err(Error::NotFound)
            }
        }
        impl StreamConsumerPort for GroupScopedPort {
            fn poll_cdc(&self, _: &PollCdcReq) -> model::Result<PollCdcResp> {
                Err(Error::NotFound)
            }
        }

        let (ca, sc, sk, cc, ck) = test_mtls_pems();
        let puts_a = Arc::new(AtomicUsize::new(0));
        let puts_b = Arc::new(AtomicUsize::new(0));
        // Primary agent-a does NOT host the newly created table; non-primary agent-b does.
        let port_a = Arc::new(GroupScopedPort {
            owns_table: false,
            puts: Arc::clone(&puts_a),
        });
        let port_b = Arc::new(GroupScopedPort {
            owns_table: true,
            puts: Arc::clone(&puts_b),
        });
        let bind_zero = std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 0));
        let srv_a = start_multiplex_tls(
            ServerConfig::mtls(bind_zero),
            MultiplexServices::default().with_table(TableServices::from_ports(
                port_a.clone(),
                port_a.clone(),
                port_a,
            )),
            &sc,
            &sk,
            &ca,
        )
        .unwrap();
        let srv_b = start_multiplex_tls(
            ServerConfig::mtls(bind_zero),
            MultiplexServices::default().with_table(TableServices::from_ports(
                port_b.clone(),
                port_b.clone(),
                port_b,
            )),
            &sc,
            &sk,
            &ca,
        )
        .unwrap();

        let rep_a = ReplicaId([1; 16]);
        let rep_b = ReplicaId([2; 16]);
        let g1 = ReplicaGroupId([10; 16]);
        let g2 = ReplicaGroupId([20; 16]);
        let g1_rec = ReplicaGroupRecord {
            group_id: g1,
            leader_replica: rep_a,
            term: AuthorityTerm(1),
            members: vec![rep_a],
            erasure: None,
            last_promotion_ms: 1,
            sub_quorum_fail_closed: false,
        };
        let g2_rec = ReplicaGroupRecord {
            group_id: g2,
            leader_replica: rep_b,
            term: AuthorityTerm(1),
            members: vec![rep_b],
            erasure: None,
            last_promotion_ms: 2,
            sub_quorum_fail_closed: false,
        };

        let created = Arc::new(AtomicBool::new(false));
        let discover_calls = Arc::new(AtomicUsize::new(0));
        let created_h = Arc::clone(&created);
        let discover_h = Arc::clone(&discover_calls);
        let addr_a_str = srv_a.address().to_string();
        let addr_b_str = srv_b.address().to_string();
        let g1_h = g1_rec.clone();
        let g2_h = g2_rec.clone();
        let handler: Arc<ControllerHandler> = Arc::new(move |req| {
            let created = Arc::clone(&created_h);
            let discover = Arc::clone(&discover_h);
            let addr_a = addr_a_str.clone();
            let addr_b = addr_b_str.clone();
            let g1 = g1_h.clone();
            let g2 = g2_h.clone();
            Box::pin(async move {
                match req.path.as_str() {
                    "/v1/ctrl/tables/create" => {
                        let body: CreateTableRequest = serde_json::from_slice(&req.body).unwrap();
                        created.store(true, Ordering::Release);
                        let schema = body.spec.into_schema(TableId(783));
                        let reply = CreateTableReply {
                            directory: PartitionDirectorySnapshot {
                                table_id: schema.id,
                                epoch: 1,
                                partitions: vec![PartitionRange {
                                    id: PartitionId(1),
                                    table_id: schema.id,
                                    start_key: vec![],
                                    end_key: None,
                                    group_id: g2.group_id,
                                    epoch: 1,
                                }],
                            },
                            schema,
                        };
                        ControllerHttpResponse::json(200, serde_json::to_vec(&reply).unwrap())
                    }
                    "/v1/ctrl/watch-delta" => {
                        discover.fetch_add(1, Ordering::AcqRel);
                        let has_g2 = created.load(Ordering::Acquire);
                        let groups = if has_g2 { vec![g1, g2] } else { vec![g1] };
                        let agents = [
                            AgentRecord {
                                replica_id: rep_a,
                                node_id: "agent-a".into(),
                                pool_id: "01".repeat(16),
                                rack: "rack-1".into(),
                                rpc_addr: addr_a,
                                metrics_addr: None,
                                role: ReplicaRole::Primary,
                                node_state: NodeState::Active,
                                last_heartbeat_ms: 1000,
                                last_status: None,
                                zone: None,
                                media_class: None,
                                tier_role: None,
                                labels: Default::default(),
                                primary_affinity: None,
                            },
                            AgentRecord {
                                replica_id: rep_b,
                                node_id: "agent-b".into(),
                                pool_id: "01".repeat(16),
                                rack: "rack-2".into(),
                                rpc_addr: addr_b,
                                metrics_addr: None,
                                role: ReplicaRole::Follower,
                                node_state: NodeState::Active,
                                last_heartbeat_ms: 1000,
                                last_status: None,
                                zone: None,
                                media_class: None,
                                tier_role: None,
                                labels: Default::default(),
                                primary_affinity: None,
                            },
                        ];
                        let body = contracts::test_support::watch_delta_snapshot_body(
                            &req.body,
                            if has_g2 { 2 } else { 1 },
                            &agents,
                            &groups,
                        )
                        .unwrap();
                        ControllerHttpResponse::binary(200, body)
                    }
                    _ => ControllerHttpResponse::json(404, b"{}".to_vec()),
                }
            })
        });
        let ctrl_srv = start_controller_tls(
            ServerConfig::mtls(bind_zero),
            MultiplexServices::default().with_controller_api(handler),
            &sc,
            &sk,
            &ca,
        )
        .unwrap();
        let ctrl = ControllerClient::connect_mtls(
            vec![format!("https://{}", ctrl_srv.address())],
            &ca,
            &cc,
            &ck,
        )
        .unwrap();

        let ep_a = AgentEndpoint {
            node_id: "agent-a".into(),
            replica_id: Some(rep_a),
            address: srv_a.address(),
            is_primary: true,
            ready: true,
        };
        let ep_b = AgentEndpoint {
            node_id: "agent-b".into(),
            replica_id: Some(rep_b),
            address: srv_b.address(),
            is_primary: false,
            ready: true,
        };
        let pool = AgentPool::new(
            vec![ep_a.clone(), ep_b.clone()],
            AgentPoolConfig::mtls(&ca, &cc, &ck).unwrap(),
        )
        .unwrap();
        pool.replace_topology(1, vec![ep_a, ep_b], &[g1_rec])
            .unwrap();
        assert!(pool.group_endpoint(g2).is_err());

        let backend =
            LiveTableBackend::with_cache_capacity(pool.clone(), Some(ctrl), 8, "us-east-1".into());
        let schema = make_schema(783, "split_tbl", false, 5, 5);
        backend
            .create_table(&CreateTableRequest {
                spec: schema.clone().into(),
                initial_partitions: 1,
            })
            .unwrap();

        // CreateTable MUST have refreshed AgentPool.group_leaders immediately without background polling.
        assert_eq!(discover_calls.load(Ordering::Acquire), 1);
        assert_eq!(pool.group_endpoint(g2).unwrap().node_id, "agent-b");

        // Immediate PutItem deterministically routes to agent-b (0 calls to wrong primary agent-a).
        let mut item = contracts::table::Item::new();
        item.insert(
            "pk".into(),
            contracts::table::AttributeValue::S("k-000".into()),
        );
        backend
            .pooled
            .put_item(&PutItemReq {
                table_id: schema.id,
                item,
                condition: None,
                return_values: ReturnValues::None,
            })
            .unwrap();
        assert_eq!(puts_a.load(Ordering::Acquire), 0);
        assert_eq!(puts_b.load(Ordering::Acquire), 1);

        ctrl_srv.shutdown().unwrap();
        srv_a.shutdown().unwrap();
        srv_b.shutdown().unwrap();
    }

    /// Finding 4: While a leader `try_refresh_schema_on_mismatch` is in flight (having evicted
    /// `PooledTableClient`'s cached name entry before `DescribeTable`), a concurrent
    /// `resolve_schema` cache miss joins the same singleflight coalescer so controller RPC count == 1.
    #[test]
    fn live_backend_coalesces_resolve_schema_miss_with_inflight_refresh() {
        use std::sync::Barrier;
        use transport::{
            ControllerHandler, ControllerHttpResponse, DescribeTableReply, start_controller_tls,
        };

        let next_id = Arc::new(AtomicU64::new(11));
        let describe_calls = Arc::new(AtomicUsize::new(0));
        let entered = Arc::new(Barrier::new(2));
        let release = Arc::new(Barrier::new(2));

        let next_id_c = Arc::clone(&next_id);
        let calls_c = Arc::clone(&describe_calls);
        let entered_c = Arc::clone(&entered);
        let release_c = Arc::clone(&release);
        let handler: Arc<ControllerHandler> = Arc::new(move |req| {
            let next_id = Arc::clone(&next_id_c);
            let calls = Arc::clone(&calls_c);
            let entered = Arc::clone(&entered_c);
            let release = Arc::clone(&release_c);
            Box::pin(async move {
                if !req.path.contains("describe") {
                    return ControllerHttpResponse::json(404, b"{}".to_vec());
                }
                let call = calls.fetch_add(1, Ordering::AcqRel) + 1;
                if call == 2 {
                    tokio::task::spawn_blocking(move || {
                        entered.wait();
                        release.wait();
                    })
                    .await
                    .unwrap();
                }
                let id = next_id.load(Ordering::Acquire);
                let schema = make_schema(id, "orders", false, 10, 10);
                let directory = split_dir(schema.id, 1, &[]);
                let reply = DescribeTableReply { schema, directory };
                ControllerHttpResponse::json(200, serde_json::to_vec(&reply).unwrap())
            })
        });

        let (ca, sc, sk, cc, ck) = test_mtls_pems();
        let bind_zero = std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 0));
        let ctrl_srv = start_controller_tls(
            ServerConfig::mtls(bind_zero),
            MultiplexServices::default().with_controller_api(handler),
            &sc,
            &sk,
            &ca,
        )
        .unwrap();
        let ctrl = ControllerClient::connect_mtls(
            vec![format!("https://{}", ctrl_srv.address())],
            &ca,
            &cc,
            &ck,
        )
        .unwrap();
        let pool = AgentPool::direct(
            AgentEndpoint::direct(ctrl_srv.address()),
            AgentPoolConfig::mtls(&ca, &cc, &ck).unwrap(),
        )
        .unwrap();
        let backend = Arc::new(LiveTableBackend::with_cache_capacity(
            pool,
            Some(ctrl),
            8,
            "us-east-1".into(),
        ));

        // Warm cache with TableId(11) (call #1).
        assert_eq!(backend.resolve_schema("orders").unwrap().id, TableId(11));
        assert_eq!(describe_calls.load(Ordering::Acquire), 1);

        // Simulate table recreate to TableId(22); call #2 pauses inside DescribeTable.
        next_id.store(22, Ordering::Release);
        let leader = {
            let b = Arc::clone(&backend);
            std::thread::spawn(move || b.try_refresh_schema_on_mismatch("orders"))
        };
        entered.wait();

        // Pooled name cache was evicted by refresh_schema_by_name; concurrent resolve_schema
        // misses pooled cache and MUST join the in-flight leader instead of firing a 2nd RPC.
        assert!(backend.pooled.cached_schema_by_name("orders").is_none());
        let follower = {
            let b = Arc::clone(&backend);
            std::thread::spawn(move || b.resolve_schema("orders"))
        };
        backend.schema_refresh.wait_for_waiters("orders", 1);

        release.wait();
        let leader_schema = leader.join().unwrap().unwrap().unwrap();
        let follower_schema = follower.join().unwrap().unwrap();
        assert_eq!(leader_schema.id, TableId(22));
        assert_eq!(follower_schema.id, TableId(22));
        assert_eq!(
            describe_calls.load(Ordering::Acquire),
            2,
            "refresh + concurrent resolve_schema miss must issue exactly 1 refresh RPC"
        );

        ctrl_srv.shutdown().unwrap();
    }
}
