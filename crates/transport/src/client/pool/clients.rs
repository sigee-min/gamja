use super::{AgentEndpoint, AgentPool};
use crate::{
    client::{
        AgentClient, CatalogClient, FilesClient, ObjectClient, PooledTableClient, RdbPeerClient,
        SqsRpcClient, TableClient,
    },
    control::ControllerClient,
};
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
    /// Discovery contacts only. A ready leader may never have hosted the table.
    pub(crate) fn platform_metadata_candidates(&self) -> Result<Vec<AgentEndpoint>> {
        let state = self.inner.state.load();
        if !state.group_topology_active {
            return Ok(vec![super::select_primary(&state.endpoints)?.clone()]);
        }
        let candidates = super::collect_group_leader_endpoints(&state);
        if candidates.is_empty() {
            return Err(model::Error::resource_exhausted(
                "platform metadata unavailable",
            ));
        }
        Ok(candidates)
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

    pub fn files_client(&self, dataset: Option<DatasetId>) -> Result<FilesClient> {
        let conn = match dataset {
            Some(ds) => self.connection_for_key(&ds.0.to_be_bytes())?,
            None => self.primary_connection()?,
        };
        Ok(FilesClient::from_connection(conn, dataset))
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

    pub fn agent_client_for(&self, node_id: &str) -> Result<AgentClient> {
        let addr = self.node_address(node_id)?;
        Ok(AgentClient::from_connection(self.peer_connection(addr)?))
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

    pub fn platform_table_client(&self) -> Result<TableClient> {
        Ok(self.table_client()?.with_platform())
    }

    pub fn platform_table_client_at(&self, address: SocketAddr) -> Result<TableClient> {
        Ok(self.table_client_at(address)?.with_platform())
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

    /// Build a live hot-swapping [`ObjectClient`] bound to this pool.
    pub fn pooled_objects(
        &self,
        epoch: Option<NonZeroU64>,
        scope: Option<&str>,
    ) -> Result<ObjectClient> {
        ObjectClient::from_pool(self.clone(), epoch, scope)
    }

    /// Build a live hot-swapping [`FilesClient`] scoped to `dataset`.
    pub fn pooled_files(&self, dataset: Option<DatasetId>) -> FilesClient {
        FilesClient::from_pool(self.clone(), dataset)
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

macro_rules! pool_client_accessors {
    (
        primary { $(pub fn $pri_fn:ident -> $pri_ty:path;)* }
        pooled_checked { $(pub fn $pc_fn:ident -> $pc_ty:path;)* }
        at { $(pub fn $at_fn:ident -> $at_ty:path;)* }
        pooled { $(pub fn $p_fn:ident -> $p_ty:path;)* }
    ) => {
        impl AgentPool {
            $(pub fn $pri_fn(&self) -> Result<$pri_ty> { Ok(<$pri_ty>::from_connection(self.primary_connection()?)) })*
            $(pub fn $pc_fn(&self) -> Result<$pc_ty> {
                let _ = self.primary_endpoint()?;
                Ok(<$pc_ty>::from_pool(self.clone()))
            })*
            $(pub fn $at_fn(&self, address: SocketAddr) -> Result<$at_ty> {
                Ok(<$at_ty>::from_connection(self.peer_connection(address)?))
            })*
            $(pub fn $p_fn(&self) -> $p_ty { <$p_ty>::from_pool(self.clone()) })*
        }
    };
}

pool_client_accessors! {
    primary {
        pub fn catalog_client -> CatalogClient;
        pub fn agent_client -> AgentClient;
        pub fn table_client -> TableClient;
    }
    pooled_checked {
        pub fn branch_client -> crate::BranchClient;
        pub fn branch_table_client -> crate::BranchTableClient;
        pub fn projection_client -> crate::ProjectionClient;
        pub fn autorag_client -> crate::AutoRagClient;
        pub fn shield_client -> crate::ShieldClient;
        pub fn live_events_client -> crate::LiveEventsClient;
        pub fn sqs_client -> SqsRpcClient;
        pub fn rdb_client -> RdbPeerClient;
    }
    at {
        pub fn table_client_at -> TableClient;
        pub fn sqs_client_at -> SqsRpcClient;
        pub fn rdb_client_at -> RdbPeerClient;
    }
    pooled {
        pub fn pooled_catalog -> CatalogClient;
        pub fn pooled_agent -> AgentClient;
    }
}
