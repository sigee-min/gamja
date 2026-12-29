mod cluster;
mod ops;
mod storage;

pub(in crate::runtime) use ops::TableTelemetryAgentAdmin;

use super::{housekeeping::NodeHousekeeping, maintenance::ActiveMaintenanceTracker};
use crate::lifecycle::ReplicationCluster;
use arc_swap::{ArcSwap, ArcSwapOption};
use contracts::{
    agent::{
        AgentAdmin, AgentStatus, AgentTelemetry, CapacityAnalysisDto, DeviceOpOutcome,
        DeviceOpRequest, IoCounterEpoch, NodeState, NodeStateRequest, OnlineGcReport,
        OnlineGcRequest, PromoteTermReply, PromoteTermRequest, SealSegmentReport,
        SealSegmentRequest, StepDownReply, StepDownRequest,
    },
    replication::{ReconcileReport, ReplicaId, ReplicationStatus},
};
use gateway_kit::ShutdownSignal;
use model::Result;
use parking_lot::Mutex;
use placement::PlacementPolicy;
use std::{
    collections::BTreeMap,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicU32, Ordering},
    },
    time::Instant,
};

/// Live implementation of [`AgentAdmin`] backed by [`pool::MicroStoreRouter`].
pub struct AgentAdminService {
    pub(in crate::runtime) node_id: String,
    pub(in crate::runtime) rack: String,
    pub(in crate::runtime) replica_id: ReplicaId,
    pub(in crate::runtime) pool_id_hex: String,
    pub(in crate::runtime) zone: Option<String>,
    pub(in crate::runtime) media_class: Option<String>,
    pub(in crate::runtime) tier_role: Option<String>,
    pub(in crate::runtime) labels: BTreeMap<String, String>,
    pub(in crate::runtime) primary_affinity: Option<u8>,
    pub(in crate::runtime) disk_metadata: BTreeMap<String, crate::config::DiskTopologyMetadata>,
    pub(in crate::runtime) microstore_router: Arc<pool::MicroStoreRouter>,
    pub(in crate::runtime) housekeeping: Arc<NodeHousekeeping>,
    pub(in crate::runtime) replication: Option<Arc<ReplicationCluster>>,
    pub(in crate::runtime) maintenance: Arc<ActiveMaintenanceTracker>,
    pub(in crate::runtime) join_candidates: Vec<PathBuf>,
    pub(in crate::runtime) started: Instant,
    pub(in crate::runtime) io_counter_epoch: IoCounterEpoch,
    pub(in crate::runtime) node_state: ArcSwap<NodeState>,
    pub(in crate::runtime) node_state_lock: Mutex<()>,
    pub(in crate::runtime) rpc_addr: ArcSwap<String>,
    pub(in crate::runtime) metrics_addr: ArcSwapOption<String>,
    pub(in crate::runtime) heartbeat_wake: ShutdownSignal,
    pub(in crate::runtime) scrub_iops_limit: Arc<AtomicU32>,
    pub(in crate::runtime) rebalance_throttle_mbps: Arc<AtomicU32>,
    pub(in crate::runtime) placement_policy: Arc<ArcSwap<PlacementPolicy>>,
    pub(in crate::runtime) slab_fabric: Arc<replication::SlabFabric>,
}

impl AgentAdminService {
    pub(in crate::runtime) fn set_rpc_addr(&self, addr: String) {
        self.rpc_addr.store(Arc::new(addr));
    }

    pub(in crate::runtime) fn set_metrics_addr(&self, addr: Option<String>) {
        self.metrics_addr.store(addr.map(Arc::new));
    }

    pub(in crate::runtime) fn node_id(&self) -> &str {
        &self.node_id
    }

    pub(in crate::runtime) fn wake_heartbeat(&self) {
        self.heartbeat_wake.wake();
    }

    pub fn current_node_state(&self) -> NodeState {
        **self.node_state.load()
    }

    pub fn set_state_local(&self, state: NodeState) {
        {
            let _guard = self.node_state_lock.lock();
            self.node_state.store(Arc::new(state));
        }
        self.wake_heartbeat();
    }

    pub(in crate::runtime) fn sync_desired_state(&self, desired: NodeState) {
        if self.microstore_router.all_shards_fenced() && desired != NodeState::Fenced {
            return;
        }
        if **self.node_state.load() == desired {
            return;
        }
        let _guard = self.node_state_lock.lock();
        if **self.node_state.load() != desired {
            self.node_state.store(Arc::new(desired));
        }
    }

    pub(in crate::runtime) fn set_scrub_iops_limit(&self, limit: Option<u32>) {
        self.scrub_iops_limit
            .store(limit.unwrap_or(0), Ordering::Release);
    }

    pub fn rebalance_throttle_mbps(&self) -> Arc<AtomicU32> {
        Arc::clone(&self.rebalance_throttle_mbps)
    }

    pub(in crate::runtime) fn set_rebalance_throttle_mbps(&self, mbps: Option<u32>) {
        self.rebalance_throttle_mbps
            .store(mbps.unwrap_or(0), Ordering::Release);
    }

    pub(in crate::runtime) fn set_placement_policy(&self, policy: PlacementPolicy) -> Result<()> {
        apply_placement_policy(&self.placement_policy, policy, |policy| {
            self.slab_fabric.update_placement_policy(policy)
        })
    }

    pub(in crate::runtime) fn build_heartbeat_request(
        &self,
        status: AgentStatus,
    ) -> contracts::controller::HeartbeatRequest {
        let disks = self.build_disk_inventory();
        contracts::controller::HeartbeatRequest {
            election: self.replication.as_ref().and_then(|r| r.election_report()),
            in_flight_maintenance: status.in_flight_maintenance.clone(),
            status,
            zone: self.zone.clone(),
            media_class: self.media_class.clone(),
            tier_role: self.tier_role.clone(),
            labels: self.labels.clone(),
            primary_affinity: self.primary_affinity,
            disks,
        }
    }

    fn build_disk_inventory(&self) -> Vec<contracts::controller::DiskInventoryRecord> {
        let mut by_disk: BTreeMap<String, contracts::controller::DiskInventoryRecord> =
            BTreeMap::new();
        for shard in self.microstore_router.shards().iter() {
            if by_disk.contains_key(&shard.disk_id) {
                continue;
            }
            let stats = shard.block_container().superblock();
            let meta = self.disk_metadata.get(&shard.disk_id);
            let mut labels = meta.map(|m| m.labels.clone()).unwrap_or_default();
            let disk_class = meta.and_then(|m| m.disk_class.clone());
            if let Some(class) = &disk_class {
                labels.insert(
                    contracts::controller::DISK_CLASS_LABEL_KEY.to_owned(),
                    class.clone(),
                );
            }
            let tier_role = meta
                .and_then(|m| m.tier_role)
                .map(|r| r.as_str().to_owned());
            // Report local physical disk health only; SlabFabric::unhealthy_replicas
            // also tracks derived draining/Cordoned exclusions and echoed topology.
            let healthy =
                !shard.is_fenced() && self.slab_fabric.transport().is_healthy(shard.replica_id);
            let capacity_bytes = stats.capacity.max(1);
            let unavailable_bytes = shard
                .stats()
                .ok()
                .map(|st| {
                    st.devices
                        .iter()
                        .map(|d| d.committed_tail)
                        .fold(0u64, u64::saturating_add)
                })
                .unwrap_or(0)
                .min(capacity_bytes);
            by_disk.insert(
                shard.disk_id.clone(),
                contracts::controller::DiskInventoryRecord {
                    disk_id: shard.disk_id.clone(),
                    replica_id: shard.replica_id,
                    pool_id: model::hex::encode(&shard.store_id()),
                    media_class: meta.map_or(shard.media_class, |m| m.media_class),
                    disk_class,
                    tier_role,
                    labels,
                    backing_devices: meta.map(|m| m.backing_devices.clone()).unwrap_or_default(),
                    capacity_bytes,
                    unavailable_bytes,
                    healthy,
                    generation: u64::from_be_bytes(
                        self.io_counter_epoch.0[..8].try_into().unwrap_or([0; 8]),
                    )
                    .max(1),
                },
            );
        }
        by_disk.into_values().collect()
    }
}

fn apply_placement_policy(
    applied: &ArcSwap<PlacementPolicy>,
    desired: PlacementPolicy,
    update_fabric: impl FnOnce(PlacementPolicy) -> Result<()>,
) -> Result<()> {
    if **applied.load() == desired {
        return Ok(());
    }
    // SlabFabric owns publication to the shared policy handle after a successful rotation.
    update_fabric(desired)
}

impl AgentAdmin for AgentAdminService {
    fn status(&self) -> Result<AgentStatus> {
        Ok(self.build_telemetry()?.status)
    }

    fn telemetry(&self) -> Result<AgentTelemetry> {
        self.build_telemetry()
    }

    fn replication_status(&self) -> Result<Option<ReplicationStatus>> {
        self.replication_status_inner()
    }

    fn trigger_online_gc(&self, request: OnlineGcRequest) -> Result<OnlineGcReport> {
        self.trigger_online_gc_inner(request)
    }

    fn trigger_reconcile(&self) -> Result<ReconcileReport> {
        self.trigger_reconcile_inner()
    }

    fn set_node_state(&self, request: NodeStateRequest) -> Result<NodeState> {
        self.set_node_state_inner(request)
    }

    fn planned_step_down(&self, request: StepDownRequest) -> Result<StepDownReply> {
        self.planned_step_down_inner(request)
    }

    fn promote_term(&self, request: PromoteTermRequest) -> Result<PromoteTermReply> {
        self.promote_term_inner(request)
    }

    fn seal_segment(&self, request: SealSegmentRequest) -> Result<SealSegmentReport> {
        self.seal_segment_inner(request)
    }

    fn analyze_capacity(&self) -> Result<CapacityAnalysisDto> {
        self.analyze_capacity_inner()
    }

    fn device_op(&self, request: DeviceOpRequest) -> Result<DeviceOpOutcome> {
        self.device_op_inner(request)
    }
}
