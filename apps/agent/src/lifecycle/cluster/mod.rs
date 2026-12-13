mod bootstrap;
mod role;

use crate::{
    config::{EcSettings, ReplicationConfig, ReplicationPeer, ReplicationRole},
    runtime::{ActiveMaintenanceTracker, AgentQuotaRuntime},
};
use arc_swap::{ArcSwap, ArcSwapOption};
use contracts::{
    agent::MaintenanceKind,
    replication::{AutoSealStats, OrphanShardGcStats, QuorumReplica, ReplicaGroupId},
};
use gateway_kit::ShutdownSignal;
use parking_lot::Mutex;
use pool::{MicroStoreRouter, approval::Runtime};
use replication::{
    Clock, MultiShardQuorumReplica, OrphanShardGc, QuorumCoordinator, ReplState, ReplicaApplier,
    SelfHealer, ShardTransport, SlabFabric,
};
use std::{
    collections::BTreeMap,
    sync::{Arc, atomic::AtomicU32},
    time::Duration,
};
use transport::{DirectPeerPool, ReplicationClient};
use zeroize::Zeroizing;

#[derive(Clone)]
pub(super) struct PeerEndpoint {
    pub(super) config: ReplicationPeer,
    pub(super) client: Arc<ReplicationClient>,
}

#[derive(Clone)]
pub(super) struct PeerTls {
    pub(super) ca: Vec<u8>,
    pub(super) cert: Vec<u8>,
    pub(super) key: Zeroizing<Vec<u8>>,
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
    pub(super) orphan_gc: Arc<OrphanShardGc>,
    pub(super) auto_seal_stats: Mutex<AutoSealStats>,
}

/// Active quorum role state, serialized transition lock, and retired coordinators.
pub(super) struct RoleCoordinatorState {
    pub(super) role_state: ArcSwap<ActiveRoleState>,
    pub(super) role_state_lock: Mutex<()>,
    pub(super) retired_coordinators: Mutex<Vec<Arc<QuorumCoordinator>>>,
}

/// Peer transport credentials, heartbeat wakeup, and maintenance tracker handles.
pub(super) struct ClusterControlState {
    pub(super) peer_pool: ArcSwapOption<DirectPeerPool>,
    pub(super) tls: ArcSwapOption<PeerTls>,
    pub(super) bearer: Option<Zeroizing<String>>,
    pub(super) heartbeat_wake: ShutdownSignal,
    pub(super) retirement_wake: ShutdownSignal,
    pub(super) maintenance: ArcSwapOption<ActiveMaintenanceTracker>,
    pub(super) quota: ArcSwapOption<AgentQuotaRuntime>,
}

/// Serialization locks guarding promotion, reconciliation, sealing, and orphan GC.
pub(super) struct ClusterOpLocks {
    pub(super) promote_lock: Mutex<()>,
    pub(super) reconcile_lock: Mutex<()>,
    pub(super) auto_seal_lock: Mutex<()>,
    pub(super) orphan_gc_lock: Mutex<()>,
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
    pub bearer: Option<&'a str>,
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

    pub fn shard_group_id(&self, shard_id: u32) -> ReplicaGroupId {
        replication::derive_shard_group_id(self.meta.config.group_id, shard_id)
    }

    pub fn update_tls(&self, ca: &[u8], cert: &[u8], key: &[u8]) {
        self.control.tls.store(Some(Arc::new(PeerTls {
            ca: ca.to_vec(),
            cert: cert.to_vec(),
            key: Zeroizing::new(key.to_vec()),
        })));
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

    pub fn set_maintenance_tracker(&self, tracker: Arc<ActiveMaintenanceTracker>) {
        self.control.maintenance.store(Some(tracker));
    }

    pub fn set_quota_runtime(&self, quota: Arc<AgentQuotaRuntime>) {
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

    pub fn orphan_scrub_interval(&self) -> Option<Duration> {
        (self.meta.ec.orphan_scrub_interval_secs > 0)
            .then(|| Duration::from_secs(self.meta.ec.orphan_scrub_interval_secs))
    }

    pub fn auto_seal_stats(&self) -> AutoSealStats {
        *self.repair.auto_seal_stats.lock()
    }

    pub fn orphan_gc_stats(&self) -> OrphanShardGcStats {
        self.repair.orphan_gc.stats_snapshot()
    }

    pub fn slab_fabric(&self) -> &Arc<SlabFabric> {
        &self.engines.slab_fabric
    }

    pub fn local_transport(&self) -> &Arc<dyn ShardTransport> {
        &self.engines.local_shards
    }
}
