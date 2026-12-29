mod bootstrap;
mod role;
pub(in crate::lifecycle) use role::Standing;

use crate::{
    config::{EcSettings, ReplicationConfig, ReplicationPeer, ReplicationRole},
    runtime::{ActiveMaintenanceTracker, AgentQuotaRuntime},
};
use arc_swap::{ArcSwap, ArcSwapOption};
use contracts::{
    agent::MaintenanceKind,
    replication::{AutoSealStats, QuorumReplica, ReplicaGroupId},
};
use gateway_kit::ShutdownSignal;
use parking_lot::Mutex;
use pool::{MicroStoreRouter, approval::Runtime};
use replication::{
    Clock, MultiShardQuorumReplica, QuorumCoordinator, ReplState, ReplicaApplier, SelfHealer,
    ShardTransport, SlabFabric,
};
use std::{
    collections::BTreeMap,
    sync::{Arc, OnceLock, atomic::AtomicU32},
    time::Duration,
};
use transport::{DirectPeerPool, ReplicationClient, SharedClusterMap};

#[derive(Clone)]
pub(super) struct PeerEndpoint {
    pub(super) config: ReplicationPeer,
    pub(super) client: Arc<ReplicationClient>,
}

/// Independent per-shard Tier-1 Raft consensus lane owning its own `ReplState`,
/// `CatchupLog` (via `ReplicaApplier`), `ReplicaApplier`, and shard `Runtime`.
pub(super) struct ShardConsensusLane {
    pub(super) shard_id: u32,
    pub(super) group_id: ReplicaGroupId,
    pub(super) runtime: Arc<Runtime>,
    pub(super) state: Arc<ReplState>,
    pub(super) applier: Arc<ReplicaApplier>,
}

#[derive(Clone)]
pub(super) struct ActiveRoleState {
    pub(super) role: ReplicationRole,
    pub(super) coordinators: BTreeMap<u32, Arc<QuorumCoordinator>>,
    pub(super) peers: Vec<PeerEndpoint>,
}

/// Static cluster identity and replication/EC policies.
pub(super) struct ClusterMeta {
    pub(super) config: ReplicationConfig,
    pub(super) ec: EcSettings,
    pub(super) node_id: String,
}

/// Core multi-shard consensus, log, slab fabric, and per-shard applier runtime engines.
pub(super) struct ReplicationEngines {
    pub(super) microstore_router: Arc<MicroStoreRouter>,
    pub(super) lanes: Vec<ShardConsensusLane>,
    pub(super) quorum_router: Arc<MultiShardQuorumReplica>,
    pub(super) clock: Arc<dyn Clock>,
    pub(super) slab_fabric: Arc<SlabFabric>,
    pub(super) local_shards: Arc<dyn ShardTransport>,
}

/// Background healing, sealing, and orphan-shard garbage collection engines.
pub(super) struct RepairEngines {
    pub(super) healer: Arc<SelfHealer>,
    pub(super) auto_seal_stats: Mutex<AutoSealStats>,
}

/// Active quorum role state, serialized transition lock, and retired coordinators.
#[derive(Default)]
pub(super) struct ElectionTimer {
    immediate: bool,
    pub(super) campaign_error: Option<String>,
    clock: replication::ElectionTimer,
}
pub(super) struct RoleCoordinatorState {
    pub(super) election: Mutex<ElectionTimer>,
    /// The member's one record of its leader, shared with every lane.
    pub(super) presence: OnceLock<Arc<replication::LeaderPresence>>,
    pub(super) role_state: ArcSwap<ActiveRoleState>,
    pub(super) role_state_lock: Mutex<()>,
    pub(super) retired_coordinators: Mutex<Vec<Arc<QuorumCoordinator>>>,
}

/// Peer pool, heartbeat wakeup, and maintenance tracker handles.
pub(super) struct ClusterControlState {
    pub(super) peer_pool: ArcSwapOption<DirectPeerPool>,
    pub(super) heartbeat_wake: ShutdownSignal,
    pub(super) retirement_wake: ShutdownSignal,
    pub(super) maintenance: ArcSwapOption<ActiveMaintenanceTracker>,
    pub(super) quota: ArcSwapOption<AgentQuotaRuntime>,
    pub(super) catalog: ArcSwapOption<crate::catalog::Catalog>,
    cluster_map: OnceLock<SharedClusterMap>,
}

/// Serialization locks guarding promotion, reconciliation, sealing, and reclaim.
pub(super) struct ClusterOpLocks {
    placement: Mutex<std::collections::BTreeSet<contracts::replication::ReplicaId>>,
    pub(super) promote_lock: Mutex<()>,
    pub(super) reconcile_lock: Mutex<()>,
    pub(super) auto_seal_lock: Mutex<()>,
    pub(super) reclaim_lock: Mutex<()>,
}

pub struct ReplicationCluster {
    pub(super) meta: ClusterMeta,
    pub(super) engines: ReplicationEngines,
    pub(super) repair: RepairEngines,
    pub(super) role: RoleCoordinatorState,
    pub(super) control: ClusterControlState,
    pub(super) locks: ClusterOpLocks,
}

pub struct ReplicationOpenParams<'a> {
    pub node_id: &'a str,
    pub config: &'a ReplicationConfig,
    pub ec: &'a EcSettings,
    pub microstore_router: Arc<MicroStoreRouter>,
    pub tls: Option<(&'a [u8], &'a [u8], &'a [u8])>,
    pub heartbeat_wake: ShutdownSignal,
    pub rebalance_throttle_mbps: Arc<AtomicU32>,
    pub slab_fabric: Arc<SlabFabric>,
    pub local_shards: Arc<dyn ShardTransport>,
}

impl ReplicationCluster {
    pub(super) fn primary_lane(&self) -> &ShardConsensusLane {
        &self.engines.lanes[0]
    }

    pub fn lane_count(&self) -> usize {
        self.engines.lanes.len()
    }

    /// Attach the shared node-wide [`DirectPeerPool`] SSOT so replication peer clients
    /// reuse pre-parsed mTLS credentials and keep-alive connections across the agent.
    pub fn attach_peer_pool(&self, pool: Arc<DirectPeerPool>) -> model::Result<()> {
        self.control.peer_pool.store(Some(Arc::clone(&pool)));
        let _write = self.role.role_state_lock.lock();
        let current = self.role.role_state.load();
        if current.coordinators.is_empty() && !current.peers.is_empty() {
            let timeout = self.meta.config.rpc_timeout();
            let mut next = (**current).clone();
            let mut rebuilt = Vec::with_capacity(current.peers.len());
            for peer in &current.peers {
                let client = Arc::new(pool.replication_client(
                    peer.config.replica_id,
                    peer.config.address,
                    timeout,
                )?);
                rebuilt.push(PeerEndpoint {
                    config: peer.config.clone(),
                    client,
                });
            }
            next.peers = rebuilt;
            self.role.role_state.store(Arc::new(next));
        }
        Ok(())
    }

    /// Return the attached node-wide [`DirectPeerPool`] SSOT, if bound.
    pub fn peer_pool(&self) -> Option<Arc<DirectPeerPool>> {
        self.control.peer_pool.load_full()
    }

    /// The controller view that every campaign consults.
    pub fn attach_cluster_map(&self, map: SharedClusterMap) {
        let _ = self.control.cluster_map.set(map);
    }

    pub fn set_maintenance_tracker(&self, tracker: Arc<ActiveMaintenanceTracker>) {
        self.control.maintenance.store(Some(tracker));
    }

    pub(crate) fn attach_services(
        &self,
        catalog: Arc<crate::catalog::Catalog>,
        quota: Arc<AgentQuotaRuntime>,
    ) {
        self.control.catalog.store(Some(catalog));
        self.control.quota.store(Some(quota));
    }

    pub(super) fn enter_maintenance(
        &self,
        kind: MaintenanceKind,
    ) -> Option<crate::runtime::MaintenanceGuard> {
        self.control
            .maintenance
            .load()
            .as_ref()
            .map(|m| m.enter(kind))
    }

    pub fn runtime(&self) -> &Arc<Runtime> {
        &self.primary_lane().runtime
    }

    pub(crate) fn retirement_signal(&self) -> ShutdownSignal {
        self.control.retirement_wake.clone()
    }

    pub(super) fn wake_heartbeat(&self) {
        self.control.heartbeat_wake.wake();
    }

    pub fn quorum_service(&self) -> Arc<dyn QuorumReplica> {
        self.engines.quorum_router.clone()
    }

    pub fn role(&self) -> ReplicationRole {
        self.reconcile_deposed();
        self.role.role_state.load().role
    }

    pub fn sweep_interval(&self) -> Option<Duration> {
        (self.meta.config.reconcile.sweep_interval_ms > 0)
            .then(|| Duration::from_millis(self.meta.config.reconcile.sweep_interval_ms))
    }

    pub fn auto_seal_interval(&self) -> Option<Duration> {
        (self.meta.ec.auto_seal_enabled && self.meta.ec.auto_seal_interval_secs > 0)
            .then(|| Duration::from_secs(self.meta.ec.auto_seal_interval_secs))
    }

    pub fn reclaim_interval(&self) -> Duration {
        Duration::from_secs(self.meta.ec.reclaim_interval_secs)
    }

    pub fn auto_seal_stats(&self) -> AutoSealStats {
        *self.repair.auto_seal_stats.lock()
    }

    pub fn slab_fabric(&self) -> &Arc<SlabFabric> {
        &self.engines.slab_fabric
    }
}
