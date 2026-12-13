use super::{
    AgentEndpoint, AgentPool, PooledAgentClient, PooledCatalogClient, PooledFilesClient,
    PooledObjectClient,
};
use crate::{
    client::{
        AgentClient, CatalogClient, FilesClient, ObjectClient, PooledTableClient, RdbPeerClient,
        SqsRpcClient, TableClient,
    },
    control::ControllerClient,
    server::rbac,
};
use arc_swap::ArcSwapOption;
use contracts::replication::ReplicaGroupId;
use model::{DatasetId, Result};
use std::{net::SocketAddr, num::NonZeroU64, sync::Arc};

impl super::PoolState {
    fn ready_leader(&self, group: ReplicaGroupId) -> Option<&AgentEndpoint> {
        let &leader = self.group_leaders.get(&group)?;
        self.endpoints
            .iter()
            .find(|ep| ep.replica_id == Some(leader) && ep.ready)
    }
}

impl AgentPool {
    /// Contact an existing primary for authorization and directory metadata.
    /// This endpoint never confers ownership of a requested range.
    pub(crate) fn platform_metadata_endpoint(&self) -> Result<AgentEndpoint> {
        let state = self.inner.state.load();
        if !state.group_topology_active {
            return super::select_primary(&state.endpoints).cloned();
        }
        state
            .group_leaders
            .keys()
            .find_map(|id| state.ready_leader(*id))
            .cloned()
            .ok_or_else(|| model::Error::resource_exhausted("platform metadata unavailable"))
    }

    /// Resolve only an explicitly mapped, ready leader.
    pub(crate) fn platform_endpoint(&self, group: ReplicaGroupId) -> Result<AgentEndpoint> {
        let state = self.inner.state.load();
        if !state.group_topology_active && state.endpoints.len() == 1 {
            return super::select_primary(&state.endpoints).cloned();
        }
        state
            .ready_leader(group)
            .cloned()
            .ok_or_else(|| model::Error::resource_exhausted("platform group leader unavailable"))
    }

    pub fn try_group_endpoint(&self, group_id: ReplicaGroupId) -> Option<AgentEndpoint> {
        self.inner.state.load().ready_leader(group_id).cloned()
    }

    /// Use the primary only before group discovery. An unavailable mapped
    /// group must never redirect traffic to an arbitrary primary.
    pub fn group_endpoint(&self, group_id: ReplicaGroupId) -> Result<AgentEndpoint> {
        let state = self.inner.state.load();
        if !state.group_topology_active && state.group_leaders.is_empty() {
            return super::select_primary(&state.endpoints).cloned();
        }
        state.ready_leader(group_id).cloned().ok_or_else(|| {
            model::Error::ResourceExhausted(
                format!("replica group leader unavailable for group {group_id}").into(),
            )
        })
    }

    /// Pin the pool to a single `GAMJA_AGENT` endpoint (no controller discovery required).
    pub fn direct(endpoint: AgentEndpoint, config: super::AgentPoolConfig) -> Result<Self> {
        Self::new(vec![endpoint], config)
    }

    /// Stable across leader changes and unavailable groups. Never elect a
    /// different decision store just because the current leader is down.
    pub(crate) fn decision_endpoint(&self, group: Option<ReplicaGroupId>) -> Result<AgentEndpoint> {
        let state = self.inner.state.load();
        if !state.group_topology_active && state.endpoints.len() == 1 {
            return super::select_primary(&state.endpoints).cloned();
        }
        let home = group
            .or(state.decision_group)
            .ok_or_else(|| model::Error::outcome_unknown("no decision group"))?;
        state
            .ready_leader(home)
            .cloned()
            .ok_or_else(|| model::Error::outcome_unknown("decision group unavailable"))
    }

    pub fn object_client(
        &self,
        epoch: Option<NonZeroU64>,
        scope: Option<&str>,
    ) -> Result<ObjectClient> {
        ObjectClient::from_connection(self.primary_connection()?, epoch, scope)
    }

    /// Build an [`ObjectClient`] deterministically routed to the `ReplicaGroup` leader owning `dataset`.
    pub fn object_client_for_dataset(
        &self,
        dataset: DatasetId,
        epoch: Option<NonZeroU64>,
        scope: Option<&str>,
    ) -> Result<ObjectClient> {
        let conn = self.connection_for_key(&dataset.0.to_be_bytes())?;
        ObjectClient::from_connection(conn, epoch, scope)
    }

    pub fn files_client(&self, dataset: Option<DatasetId>) -> Result<FilesClient> {
        let conn = match dataset {
            Some(ds) => self.connection_for_key(&ds.0.to_be_bytes())?,
            None => self.primary_connection()?,
        };
        Ok(FilesClient::from_connection(conn, dataset))
    }

    pub fn catalog_client(&self) -> Result<CatalogClient> {
        Ok(CatalogClient::from_connection(self.primary_connection()?))
    }

    pub fn agent_client(&self) -> Result<AgentClient> {
        Ok(AgentClient::from_connection(self.primary_connection()?))
    }

    pub fn agent_client_for(&self, node_id: &str) -> Result<AgentClient> {
        let addr = self.node_address(node_id)?;
        Ok(AgentClient::from_connection(self.peer_connection(addr)?))
    }

    pub fn branch_client(&self) -> Result<crate::BranchClient> {
        let _ = self.primary_endpoint()?;
        Ok(crate::BranchClient::from_pool(self.clone()))
    }

    pub fn branch_table_client(&self) -> Result<crate::BranchTableClient> {
        let _ = self.primary_endpoint()?;
        Ok(crate::BranchTableClient::from_pool(self.clone()))
    }

    pub fn branch_table_client_for_group(
        &self,
        group_id: ReplicaGroupId,
    ) -> Result<crate::BranchTableClient> {
        let ep = self.group_endpoint(group_id)?;
        Ok(crate::BranchTableClient::from_connection(
            self.peer_connection(ep.address)?,
        ))
    }

    pub fn projection_client(&self) -> Result<crate::ProjectionClient> {
        let _ = self.primary_endpoint()?;
        Ok(crate::ProjectionClient::from_pool(self.clone()))
    }

    pub fn autorag_client(&self) -> Result<crate::AutoRagClient> {
        let _ = self.primary_endpoint()?;
        Ok(crate::AutoRagClient::from_pool(self.clone()))
    }

    pub fn shield_client(&self) -> Result<crate::ShieldClient> {
        let _ = self.primary_endpoint()?;
        Ok(crate::ShieldClient::from_pool(self.clone()))
    }

    pub fn live_events_client(&self) -> Result<crate::LiveEventsClient> {
        let _ = self.primary_endpoint()?;
        Ok(crate::LiveEventsClient::from_pool(self.clone()))
    }

    /// Return keep-alive peer connections for every ready endpoint in the pool, keyed by `node_id`.
    pub(crate) fn all_ready_node_connections(
        &self,
    ) -> Result<Vec<(String, crate::client::Connection)>> {
        let endpoints = self.endpoints();
        let mut ready: Vec<_> = endpoints.iter().filter(|ep| ep.ready).collect();
        if ready.is_empty() {
            ready = endpoints.iter().collect();
        }
        let mut out = Vec::with_capacity(ready.len());
        let mut seen = Vec::with_capacity(ready.len());
        for ep in ready {
            if seen.contains(&ep.address) {
                continue;
            }
            seen.push(ep.address);
            out.push((ep.node_id.clone(), self.peer_connection(ep.address)?));
        }
        Ok(out)
    }

    pub fn table_client(&self) -> Result<TableClient> {
        Ok(TableClient::from_connection(self.primary_connection()?))
    }

    pub fn table_client_for_group(&self, group_id: ReplicaGroupId) -> Result<TableClient> {
        let ep = self.group_endpoint(group_id)?;
        self.table_client_at(ep.address)
    }

    /// Resolve the ready leader endpoint for `group_id`, always failing closed when unmapped
    /// or not ready (never falling back to the primary endpoint, even when `group_leaders` is empty).
    pub fn require_group_endpoint(&self, group_id: ReplicaGroupId) -> Result<AgentEndpoint> {
        self.try_group_endpoint(group_id).ok_or_else(|| {
            model::Error::ResourceExhausted(
                format!("replica group leader unavailable for group {group_id}").into(),
            )
        })
    }

    /// Resolve a [`TableClient`] for an authoritative partition `group_id`.
    ///
    /// Uses the lock-free `try_group_endpoint` fast path first; on a miss, refreshes cluster
    /// topology via `controller` when present (failing closed if still unavailable) or falls
    /// back to [`Self::table_client_for_group`] in direct/controller-less mode.
    pub fn resolve_group_table_client(
        &self,
        controller: Option<&crate::control::ControllerClient>,
        group_id: ReplicaGroupId,
    ) -> Result<TableClient> {
        if let Some(ep) = self.try_group_endpoint(group_id) {
            return self.table_client_at(ep.address);
        }
        if let Some(ctrl) = controller {
            return self
                .pooled_table_with_controller(ctrl.clone())
                .table_client_for_group(group_id);
        }
        self.table_client_for_group(group_id)
    }

    pub fn table_client_at(&self, address: SocketAddr) -> Result<TableClient> {
        Ok(TableClient::from_connection(self.peer_connection(address)?))
    }

    pub fn platform_table_client(&self) -> Result<TableClient> {
        Ok(self.table_client()?.with_platform())
    }

    pub fn platform_table_client_at(&self, address: SocketAddr) -> Result<TableClient> {
        Ok(self.table_client_at(address)?.with_platform())
    }

    pub fn sqs_client(&self) -> Result<SqsRpcClient> {
        let _ = self.primary_endpoint()?;
        Ok(SqsRpcClient::from_pool(self.clone()))
    }

    pub fn sqs_client_at(&self, address: SocketAddr) -> Result<SqsRpcClient> {
        Ok(SqsRpcClient::from_connection(
            self.peer_connection(address)?,
        ))
    }

    pub fn rdb_client(&self) -> Result<RdbPeerClient> {
        let _ = self.primary_endpoint()?;
        Ok(RdbPeerClient::from_pool(self.clone()))
    }

    pub fn rdb_client_at(&self, address: SocketAddr) -> Result<RdbPeerClient> {
        Ok(RdbPeerClient::from_connection(
            self.peer_connection(address)?,
        ))
    }

    /// Build a pooled keep-alive [`crate::BlockAdminClient`] targeting `address` for `(shard, pool)`.
    pub fn block_admin_client_at(
        &self,
        address: SocketAddr,
        shard: contracts::routing::ShardId,
        pool: [u8; 16],
    ) -> Result<crate::BlockAdminClient> {
        Ok(crate::BlockAdminClient::from_connection(
            self.peer_connection(address)?,
            shard,
            pool,
        ))
    }

    /// Build a live hot-swapping [`PooledObjectClient`] bound to this pool.
    pub fn pooled_objects(
        &self,
        epoch: Option<NonZeroU64>,
        scope: Option<&str>,
    ) -> Result<PooledObjectClient> {
        if let Some(s) = scope {
            rbac::validate_object_scope(s)?;
        }
        Ok(PooledObjectClient {
            pool: self.clone(),
            epoch,
            scope: scope.map(str::to_owned),
            cached: Arc::new(ArcSwapOption::empty()),
        })
    }

    /// Build a live hot-swapping [`PooledFilesClient`] scoped to `dataset`.
    pub fn pooled_files(&self, dataset: Option<DatasetId>) -> PooledFilesClient {
        PooledFilesClient {
            pool: self.clone(),
            dataset,
            cached: Arc::new(ArcSwapOption::empty()),
        }
    }

    /// Build a live hot-swapping [`PooledCatalogClient`] bound to this pool.
    pub fn pooled_catalog(&self) -> PooledCatalogClient {
        PooledCatalogClient {
            pool: self.clone(),
            cached: Arc::new(ArcSwapOption::empty()),
        }
    }

    /// Build a live hot-swapping [`PooledAgentClient`] bound to this pool.
    pub fn pooled_agent(&self) -> PooledAgentClient {
        PooledAgentClient {
            pool: self.clone(),
            cached: Arc::new(ArcSwapOption::empty()),
        }
    }

    /// Build a partition-routed, directory-caching [`PooledTableClient`] bound to this pool.
    pub fn pooled_table(&self) -> PooledTableClient {
        PooledTableClient::new(self.clone(), None)
    }

    /// Build a partition-routed [`PooledTableClient`] backed by [`ControllerClient`] directory refreshes.
    pub fn pooled_table_with_controller(&self, controller: ControllerClient) -> PooledTableClient {
        PooledTableClient::new(self.clone(), Some(controller))
    }

    /// Build a partition-routed `QosTier::P0` platform [`PooledTableClient`] bound to `/v1/platform-table/rpc`.
    pub fn pooled_platform_table(&self) -> PooledTableClient {
        PooledTableClient::for_platform(self.clone(), None)
    }

    /// Build a cached [`contracts::table::PlatformTableClient`] over `/v1/platform-table/{rpc,ensure}`.
    pub fn platform_tables(&self) -> contracts::table::PlatformTableClient {
        contracts::table::PlatformTableClient::from_unified(Arc::new(self.pooled_platform_table()))
    }
}
