//! Partition-aware hot-swapping [`PooledTableClient`] backed by [`AgentPool`] with
//! bounded O(1) on-demand LRU `PartitionDirectorySnapshot` + `TableSchema` caching and
//! transparent 1-hop split-fence (`PARTITION_OUT_OF_SPLIT_RANGE`) retry.

mod cache;
mod fanout;
#[cfg(test)]
mod fanout_tests;
mod platform;
mod ports;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod topology_fail_closed_tests;

pub use self::cache::{DEFAULT_LRU_CAP, DirectoryFetcher};

use self::cache::TableDirectoryCache;
use super::{AgentEndpoint, AgentPool, TableClient};
use crate::{
    bootstrap::SharedClusterMap,
    control::{ControllerClient, DescribeTableReply, DescribeTableRequest, TableDirectoryRequest},
};
use contracts::{
    replication::ReplicaGroupId,
    table::{
        EnsurePlatformTablesReply, EnsurePlatformTablesRequest, Item, MAX_ITEM_BYTES,
        MAX_PLATFORM_ITEM_BYTES, PartitionDirectoryPort, PartitionDirectorySnapshot, PartitionId,
        PartitionRange, PlatformTableEnsurePort, TableId, TableName, TableSchema,
        is_partition_moved_error,
    },
};
use model::{Error, Result};
use std::{net::SocketAddr, sync::Arc};

/// Live hot-swapping, partition-routed [`contracts::table::TablePort`] +
/// [`contracts::table::VectorSearchPort`] + [`contracts::table::StreamConsumerPort`] +
/// [`PartitionDirectoryPort`] + [`crate::TableSplitPort`] backed by
/// an explicit O(1) bounded on-demand LRU cache.
#[derive(Clone)]
pub struct PooledTableClient {
    pool: AgentPool,
    controller: Option<ControllerClient>,
    cluster_map: SharedClusterMap,
    directory_fetcher: Option<Arc<DirectoryFetcher>>,
    cache: Arc<TableDirectoryCache>,
    is_platform: bool,
}

impl PooledTableClient {
    pub(crate) fn new(pool: AgentPool, controller: Option<ControllerClient>) -> Self {
        Self::with_capacity(pool, controller, DEFAULT_LRU_CAP)
    }

    /// Build a partition-routed `QosTier::P0` platform [`PooledTableClient`] bound exclusively
    /// to `/v1/platform-table/{rpc,ensure}` with `16 MiB` item limit.
    pub fn for_platform(pool: AgentPool, controller: Option<ControllerClient>) -> Self {
        let mut client = Self::with_capacity(pool, controller, DEFAULT_LRU_CAP);
        client.is_platform = true;
        client
    }

    pub fn with_capacity(
        pool: AgentPool,
        controller: Option<ControllerClient>,
        lru_capacity: usize,
    ) -> Self {
        let cap = lru_capacity.max(1);
        Self {
            pool,
            controller,
            cluster_map: SharedClusterMap::default(),
            directory_fetcher: None,
            cache: Arc::new(TableDirectoryCache::new(cap)),
            is_platform: false,
        }
    }

    pub const fn is_platform(&self) -> bool {
        self.is_platform
    }

    pub(super) const fn max_item_bytes(&self) -> usize {
        if self.is_platform {
            MAX_PLATFORM_ITEM_BYTES
        } else {
            MAX_ITEM_BYTES
        }
    }

    pub fn with_cache_capacity(mut self, lru_capacity: usize) -> Self {
        self.cache = Arc::new(TableDirectoryCache::new(lru_capacity.max(1)));
        self
    }

    pub fn with_controller(mut self, controller: ControllerClient) -> Self {
        self.controller = Some(controller);
        self
    }

    pub fn with_directory_fetcher(mut self, fetcher: Arc<DirectoryFetcher>) -> Self {
        self.directory_fetcher = Some(fetcher);
        self
    }

    pub fn cache_capacity(&self) -> usize {
        self.cache.capacity()
    }

    pub fn directory_cache_len(&self) -> usize {
        self.cache.directory_len()
    }

    pub fn schema_cache_len(&self) -> usize {
        self.cache.schema_len()
    }

    #[cfg(test)]
    pub(super) fn schema_name_cache_len(&self) -> usize {
        self.cache.schema_name_len()
    }

    pub fn cached_directory(&self, table_id: TableId) -> Option<Arc<PartitionDirectorySnapshot>> {
        self.cache.get_directory(table_id)
    }

    pub fn cached_schema(&self, table_id: TableId) -> Option<Arc<TableSchema>> {
        self.cache.get_schema(table_id)
    }

    pub fn cached_schema_by_name(&self, name: &str) -> Option<Arc<TableSchema>> {
        self.cache.get_schema_by_name(name)
    }

    pub fn put_cached_directory(&self, directory: PartitionDirectorySnapshot) -> Result<()> {
        directory.validate()?;
        self.cache.put_directory(directory);
        Ok(())
    }

    pub fn put_cached_schema(&self, schema: TableSchema) -> Result<()> {
        schema.validate()?;
        self.cache.put_schema(Arc::new(schema));
        Ok(())
    }

    pub fn put_cached_schema_arc(&self, schema: Arc<TableSchema>) -> Result<()> {
        schema.validate()?;
        self.cache.put_schema(schema);
        Ok(())
    }

    pub fn invalidate_directory(&self, table_id: TableId) {
        self.cache.invalidate_directory(table_id);
    }

    pub fn invalidate_schema(&self, table_id: TableId) {
        self.cache.invalidate_schema(table_id);
    }

    pub fn invalidate_schema_by_name(&self, name: &str) {
        self.cache.invalidate_by_name(name);
    }

    pub fn invalidate_table(&self, table_id: TableId) {
        self.cache.invalidate_table(table_id);
    }

    pub fn clear_cache(&self) {
        self.cache.clear();
    }

    /// Refresh `AgentPool` endpoints and `group_leaders` via one non-blocking incremental
    /// `/v1/ctrl/watch-delta` sync of the local [`SharedClusterMap`].
    ///
    /// Returns `Ok(true)` when a controller is configured and topology was synced, or
    /// `Ok(false)` in direct (controller-less) mode. Never holds any lock across network I/O.
    pub fn refresh_topology(&self) -> Result<bool> {
        let Some(ctrl) = &self.controller else {
            return Ok(false);
        };
        self.cluster_map.sync(ctrl, 0)?;
        self.cluster_map.read(|state| {
            if state.agents().len() > 0 {
                state.publish_to_pool(&self.pool)?;
            }
            Ok(true)
        })
    }

    /// Ensure `AgentPool` has a ready leader mapping for every `ReplicaGroupId` referenced by
    /// `directory`, refreshing cluster topology once from the controller if any group is missing.
    pub fn ensure_directory_topology(&self, directory: &PartitionDirectorySnapshot) -> Result<()> {
        if self.controller.is_none() {
            return Ok(());
        }
        if directory
            .partitions
            .iter()
            .any(|part| self.pool.try_group_endpoint(part.group_id).is_none())
        {
            let _ = self.refresh_topology()?;
        }
        Ok(())
    }

    /// Resolve the leader endpoint for `group_id`, refreshing `AgentPool` topology from the
    /// controller on demand when `group_id` is missing or its leader is not yet ready.
    pub fn resolve_group_endpoint(&self, group_id: ReplicaGroupId) -> Result<AgentEndpoint> {
        if self.is_platform {
            if self.controller.is_some() {
                self.refresh_topology()?;
                return self.pool.require_group_endpoint(group_id);
            }
            return self.pool.platform_endpoint(group_id);
        }
        if let Some(ep) = self.pool.try_group_endpoint(group_id) {
            return Ok(ep);
        }
        if self.controller.is_some() {
            self.refresh_topology()?;
            return self.pool.require_group_endpoint(group_id);
        }
        if self.directory_fetcher.is_none() {
            // Direct controller-less mode (`get_directory` came from `primary_client()`, which may
            // report an agent-local default group_id even on a shared controller-populated pool).
            return self.pool.primary_endpoint();
        }
        self.pool.group_endpoint(group_id)
    }

    /// Resolve a [`TableClient`] for `group_id`, refreshing cluster topology on demand if needed.
    pub fn table_client_for_group(&self, group_id: ReplicaGroupId) -> Result<TableClient> {
        let ep = self.resolve_group_endpoint(group_id)?;
        if self.is_platform {
            self.pool.platform_table_client_at(ep.address)
        } else {
            self.pool.table_client_at(ep.address)
        }
    }

    /// Refresh ONLY `table_id`'s cached [`PartitionDirectorySnapshot`] on demand from the
    /// fetcher, controller, or peer, replacing its LRU entry in O(1).
    pub fn refresh_directory(&self, table_id: TableId) -> Result<Arc<PartitionDirectorySnapshot>> {
        table_id.validate()?;
        let preferred = self
            .cached_directory(table_id)
            .and_then(|dir| dir.partitions.first().map(|p| p.group_id));
        self.invalidate_directory(table_id);
        let fresh = if self.is_platform {
            // The agent authorizes the service before resolving the internal controller view.
            self.platform_lookup(preferred, |client| client.get_directory(table_id))?
        } else if let Some(fetcher) = &self.directory_fetcher {
            fetcher(table_id)?
        } else if let Some(ctrl) = &self.controller {
            let _ = self.refresh_topology();
            ctrl.table_directory(&TableDirectoryRequest::by_id(table_id))?
        } else {
            self.primary_client()?.get_directory(table_id)?
        };
        fresh.validate()?;
        if fresh.table_id != table_id {
            return Err(Error::corruption("directory table mismatch"));
        }
        let arc = Arc::new(fresh);
        self.cache.put_directory((*arc).clone());
        Ok(arc)
    }

    pub fn directory_for(&self, table_id: TableId) -> Result<Arc<PartitionDirectorySnapshot>> {
        if !self.is_platform
            && let Some(cached) = self.cached_directory(table_id)
        {
            return Ok(cached);
        }
        self.refresh_directory(table_id)
    }

    fn fetch_and_cache_schema(
        &self,
        id: Option<TableId>,
        via_ctrl: impl FnOnce(&ControllerClient) -> Result<DescribeTableReply>,
        via_primary: impl Fn(&TableClient) -> Result<TableSchema>,
    ) -> Result<Arc<TableSchema>> {
        let fetched = if self.is_platform {
            self.platform_schema(id, via_primary)?
        } else if let Some(ctrl) = &self.controller {
            let desc = via_ctrl(ctrl)?;
            let _ = self.ensure_directory_topology(&desc.directory);
            let _ = self.put_cached_directory(desc.directory);
            desc.schema
        } else {
            via_primary(self.primary_client()?.as_ref())?
        };
        let arc = Arc::new(fetched);
        self.cache.put_schema(Arc::clone(&arc));
        Ok(arc)
    }

    pub fn schema_by_id(&self, table_id: TableId) -> Result<Arc<TableSchema>> {
        if let Some(cached) = self.cached_schema(table_id) {
            return Ok(cached);
        }
        self.fetch_and_cache_schema(
            Some(table_id),
            |ctrl| ctrl.describe_table(&DescribeTableRequest::by_id(table_id)),
            |primary| primary.get_table_schema(table_id),
        )
    }

    pub fn schema_by_name(&self, name: &TableName) -> Result<Arc<TableSchema>> {
        if let Some(cached) = self.cached_schema_by_name(name.as_str()) {
            return Ok(cached);
        }
        self.fetch_and_cache_schema(
            None,
            |ctrl| ctrl.describe_table(&DescribeTableRequest::by_name(name.as_str())),
            |primary| primary.get_table_schema_by_name(name),
        )
    }

    pub(super) fn schema_for(&self, table_id: TableId) -> Result<Arc<TableSchema>> {
        self.schema_by_id(table_id)
    }

    pub(super) fn partition_key_for_item(&self, table_id: TableId, item: &Item) -> Result<Vec<u8>> {
        let schema = self.schema_for(table_id)?;
        let val = item
            .get(&schema.key_schema.partition_key.name)
            .ok_or(Error::InvalidArgument("item missing partition key".into()))?;
        let scalar = val.as_key_scalar(schema.key_schema.partition_key.kind)?;
        scalar.encode_order_key()
    }

    fn primary_client_with_addr(&self) -> Result<(SocketAddr, Arc<TableClient>)> {
        let ep = if self.is_platform {
            self.refresh_topology()?;
            // An untargeted operation has no proof of which group to use.
            let candidates = self.pool.platform_metadata_candidates()?;
            let [only] = candidates.as_slice() else {
                return Err(Error::resource_exhausted(
                    "platform operation requires a target group",
                ));
            };
            only.clone()
        } else {
            self.pool.primary_endpoint()?
        };
        Ok((ep.address, self.client_at(ep.address)?))
    }

    pub(super) fn primary_client(&self) -> Result<Arc<TableClient>> {
        Ok(self.primary_client_with_addr()?.1)
    }

    fn client_at(&self, addr: SocketAddr) -> Result<Arc<TableClient>> {
        let client = if self.is_platform {
            self.pool.platform_table_client_at(addr)?
        } else {
            self.pool.table_client_at(addr)?
        };
        Ok(Arc::new(client))
    }

    fn client_for_range_with_addr(
        &self,
        range: &PartitionRange,
    ) -> Result<(SocketAddr, Arc<TableClient>)> {
        let ep = self.resolve_group_endpoint(range.group_id)?;
        Ok((ep.address, self.client_at(ep.address)?))
    }

    pub(super) fn client_for_range(&self, range: &PartitionRange) -> Result<Arc<TableClient>> {
        Ok(self.client_for_range_with_addr(range)?.1)
    }

    fn resolve_key_client_with_addr(
        &self,
        table_id: TableId,
        pk_bytes: &[u8],
    ) -> Result<(SocketAddr, Arc<TableClient>)> {
        let dir = self.directory_for(table_id)?;
        let range = dir.locate(pk_bytes)?;
        self.client_for_range_with_addr(range)
    }

    fn resolve_partition_client_in_dir(
        &self,
        dir: &PartitionDirectorySnapshot,
        partition_id: PartitionId,
    ) -> Result<(SocketAddr, Arc<TableClient>)> {
        let range = dir
            .partitions
            .iter()
            .find(|p| p.id == partition_id)
            .ok_or_else(|| {
                if self.is_platform {
                    Error::resource_exhausted("platform partition unavailable")
                } else {
                    Error::NotFound
                }
            })?;
        self.client_for_range_with_addr(range)
    }

    fn resolve_partition_client_with_addr(
        &self,
        table_id: TableId,
        partition_id: PartitionId,
    ) -> Result<(SocketAddr, Arc<TableClient>)> {
        if self.is_platform {
            return self.resolve_partition_client_in_dir(
                self.directory_for(table_id)?.as_ref(),
                partition_id,
            );
        }
        let (dir, was_cached) = match self.cached_directory(table_id) {
            Some(cached) => (cached, true),
            None => (self.refresh_directory(table_id)?, false),
        };
        if let Some(range) = dir.partitions.iter().find(|p| p.id == partition_id) {
            return self.client_for_range_with_addr(range);
        }
        if !was_cached {
            return Err(Error::NotFound);
        }
        let fresh = self.refresh_directory(table_id)?;
        self.resolve_partition_client_in_dir(&fresh, partition_id)
    }

    /// Resolve the owning [`TableClient`] for `partition_id`, refreshing the table's cached
    /// directory once on demand if the partition is absent from a cached snapshot.
    pub fn table_client_for_partition(
        &self,
        table_id: TableId,
        partition_id: PartitionId,
    ) -> Result<Arc<TableClient>> {
        Ok(self
            .resolve_partition_client_with_addr(table_id, partition_id)?
            .1)
    }

    /// Returns `true` when `err` indicates the caller's cached table schema or directory
    /// is stale (table deleted/recreated, key schema changed, or index missing).
    pub fn is_schema_stale_error(err: &Error) -> bool {
        match err {
            Error::NotFound => true,
            Error::InvalidArgument(msg) => {
                msg.contains("does not match table schema")
                    || msg.contains("sort key provided for table without sort key")
                    || msg.contains("missing sort key for table with sort key schema")
                    || msg.contains("item missing partition key")
                    || msg.contains("item missing sort key")
                    || msg.contains("index not found in table")
                    || (msg.contains("schema") && msg.contains("mismatch"))
            }
            Error::Conflict(msg) => msg.contains("schema") && msg.contains("mismatch"),
            _ => false,
        }
    }

    pub fn refresh_schema_by_id(&self, table_id: TableId) -> Result<Arc<TableSchema>> {
        self.invalidate_table(table_id);
        self.schema_by_id(table_id)
    }

    pub fn refresh_schema_by_name(&self, name: &TableName) -> Result<Arc<TableSchema>> {
        self.invalidate_schema_by_name(name.as_str());
        self.schema_by_name(name)
    }

    fn call_with_evict<T>(
        &self,
        table_id: Option<TableId>,
        addr: SocketAddr,
        client: &TableClient,
        op: impl FnOnce(&TableClient) -> Result<T>,
    ) -> Result<T> {
        let res = op(client);
        if let Err(ref err) = res {
            if matches!(err, Error::OutcomeUnknown(_) | Error::Io(_)) {
                self.pool.evict_peer_connection(addr);
            }
            if let Some(tid) = table_id
                && Self::is_schema_stale_error(err)
            {
                self.invalidate_table(tid);
            }
        }
        res
    }

    /// Maximum 1-hop directory-refresh retries on stale-partition redirects.
    pub const MAX_MOVED_RETRIES: usize = 1;

    /// Execute `op` against `initial` state and, if it fails with a stale-partition redirect
    /// (`is_partition_moved_error`), refresh routing state via `refresh` and retry up to
    /// `max_retries` hops.
    ///
    /// Strictly preserves write safety: [`Error::OutcomeUnknown`] (and any non-redirect error)
    /// is returned immediately without refreshing or retrying.
    pub fn with_partition_moved_retry<S, T>(
        max_retries: usize,
        initial: S,
        mut refresh: impl FnMut() -> Result<S>,
        mut op: impl FnMut(&S, usize) -> Result<T>,
    ) -> Result<T> {
        let mut state = initial;
        let mut attempt = 0usize;
        loop {
            match op(&state, attempt) {
                Ok(val) => return Ok(val),
                Err(err)
                    if attempt < max_retries
                        && !matches!(err, Error::OutcomeUnknown(_))
                        && is_partition_moved_error(&err) =>
                {
                    state = refresh()?;
                    attempt += 1;
                }
                Err(err) => return Err(err),
            }
        }
    }

    fn execute_client_with_moved_retry<T>(
        &self,
        table_id: TableId,
        initial: (SocketAddr, Arc<TableClient>),
        mut retry_resolve: impl FnMut(
            &PartitionDirectorySnapshot,
        ) -> Result<(SocketAddr, Arc<TableClient>)>,
        op: impl Fn(&TableClient) -> Result<T>,
    ) -> Result<T> {
        Self::with_partition_moved_retry(
            Self::MAX_MOVED_RETRIES,
            initial,
            || {
                let fresh = self.refresh_directory(table_id)?;
                retry_resolve(&fresh)
            },
            |&(addr, ref client), _| self.call_with_evict(Some(table_id), addr, client, &op),
        )
    }

    pub(super) fn execute_for_key<T>(
        &self,
        table_id: TableId,
        pk_bytes: &[u8],
        op: impl Fn(&TableClient) -> Result<T>,
    ) -> Result<T> {
        let initial = self.resolve_key_client_with_addr(table_id, pk_bytes)?;
        self.execute_client_with_moved_retry(
            table_id,
            initial,
            |fresh| self.client_for_range_with_addr(fresh.locate(pk_bytes)?),
            op,
        )
    }

    pub(super) fn execute_for_partition<T>(
        &self,
        table_id: TableId,
        partition_id: PartitionId,
        op: impl Fn(&TableClient) -> Result<T>,
    ) -> Result<T> {
        let initial = self.resolve_partition_client_with_addr(table_id, partition_id)?;
        self.execute_client_with_moved_retry(
            table_id,
            initial,
            |fresh| self.resolve_partition_client_in_dir(fresh, partition_id),
            op,
        )
    }

    pub(super) fn execute_primary_with_retry<T>(
        &self,
        table_id: TableId,
        op: impl Fn(&TableClient) -> Result<T>,
    ) -> Result<T> {
        let initial = self.primary_client_with_addr()?;
        self.execute_client_with_moved_retry(
            table_id,
            initial,
            |_| self.primary_client_with_addr(),
            op,
        )
    }
}

#[cfg(test)]
mod sharded_cache_tests {
    use super::*;
    use crate::{AgentEndpoint, AgentPoolConfig};
    use std::{net::Ipv4Addr, sync::Barrier, thread};

    #[test]
    fn pooled_table_client_delegates_to_agent_pool_peer_connections_across_generations()
    -> Result<()> {
        let addr1 = SocketAddr::from((Ipv4Addr::LOCALHOST, 17001));
        let addr2 = SocketAddr::from((Ipv4Addr::LOCALHOST, 17002));
        let pair = crate::tests::mtls_pair(
            "table-pooled-cache",
            pki::PeerRole::Agent,
            pki::PeerRole::GatewayTable,
        )?;
        let pool = AgentPool::direct(
            AgentEndpoint::direct(addr1),
            AgentPoolConfig::mtls(&pair.ca_pem, &pair.cli_cert, &pair.cli_key)?,
        )?;
        let table = pool.pooled_table();

        let initial = table.client_at(addr1)?;
        assert_eq!(pool.peer_connection_cache_len(), 1);
        assert!(initial.shares_connection(&*table.client_at(addr1)?));
        assert!(initial.shares_connection(&pool.table_client_at(addr1)?));

        let barrier = Arc::new(Barrier::new(5));
        thread::scope(|scope| {
            for _ in 0..4 {
                let table_c = table.clone();
                let addr = addr1;
                let b = Arc::clone(&barrier);
                scope.spawn(move || {
                    b.wait();
                    for _ in 0..64 {
                        let c = table_c.client_at(addr).unwrap();
                        assert!(Arc::strong_count(&c) >= 1);
                    }
                });
            }
            barrier.wait();
            pool.replace_endpoints(1, vec![AgentEndpoint::direct(addr2)])
                .unwrap();
        });

        let rotated = table.client_at(addr1)?;
        assert!(!initial.shares_connection(&rotated));
        assert!(rotated.shares_connection(&*table.client_at(addr1)?));
        Ok(())
    }
}
