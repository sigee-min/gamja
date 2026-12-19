//! Minimal stateless `AgentAdmin` read-only telemetry fixture for crates whose
//! DAG layer cannot depend on `gamja-agent`. All mutating admin operations fail
//! closed with `Error::FeatureNotActive`.

use contracts::{
    agent::{
        AgentAdmin, AgentStatus, AgentTelemetry, CapacityAnalysisDto, DeviceOpOutcome,
        DeviceOpRequest, DiskGcStats, ElasticMemoryStats, IoCounterEpoch, IoTelemetryCounters,
        NodeState, NodeStateRequest, OnlineGcReport, OnlineGcRequest, PromoteTermReply,
        PromoteTermRequest, SealSegmentReport, SealSegmentRequest, StepDownReply, StepDownRequest,
        StoreActivity,
    },
    replication::{AuthorityTerm, ReconcileReport, ReplicaId, ReplicaRole, ReplicationStatus},
};
use model::{Error, Result};

/// Stateless read-only `AgentAdmin` fixture returning a fixed telemetry sample
/// and rejecting every mutating RPC.
pub struct StaticAgentTelemetry {
    telemetry: AgentTelemetry,
}

impl StaticAgentTelemetry {
    pub fn new(node_id: impl Into<String>, rpc_addr: impl Into<String>) -> Self {
        Self {
            telemetry: AgentTelemetry {
                io_counter_epoch: IoCounterEpoch([1; 16]),
                status: AgentStatus {
                    replica_id: ReplicaId([1; 16]),
                    pool_id: "01".repeat(16),
                    node_id: node_id.into(),
                    rack: "rack-a".into(),
                    node_state: NodeState::Active,
                    role: ReplicaRole::Standalone,
                    group_id: None,
                    last_term: AuthorityTerm(0),
                    last_order: 0,
                    committed_order: 0,
                    applied_order: 0,
                    generation: 1,
                    uptime_secs: 1,
                    version: env!("CARGO_PKG_VERSION").into(),
                    disk: DiskGcStats::default(),
                    memory: ElasticMemoryStats::default(),
                    replication: None,
                    activity: StoreActivity::default(),
                    rpc_addr: rpc_addr.into(),
                    metrics_addr: None,
                    in_flight_maintenance: Vec::new(),
                },
                io: IoTelemetryCounters::default(),
                devices: Vec::new(),
                table: None,
            },
        }
    }
}

impl AgentAdmin for StaticAgentTelemetry {
    fn status(&self) -> Result<AgentStatus> {
        Ok(self.telemetry.status.clone())
    }
    fn telemetry(&self) -> Result<AgentTelemetry> {
        Ok(self.telemetry.clone())
    }
    fn replication_status(&self) -> Result<Option<ReplicationStatus>> {
        Ok(None)
    }
    fn trigger_online_gc(&self, _: OnlineGcRequest) -> Result<OnlineGcReport> {
        Err(Error::FeatureNotActive)
    }
    fn trigger_reconcile(&self) -> Result<ReconcileReport> {
        Err(Error::FeatureNotActive)
    }
    fn set_node_state(&self, _: NodeStateRequest) -> Result<NodeState> {
        Err(Error::FeatureNotActive)
    }
    fn planned_step_down(&self, _: StepDownRequest) -> Result<StepDownReply> {
        Err(Error::FeatureNotActive)
    }
    fn promote_term(&self, _: PromoteTermRequest) -> Result<PromoteTermReply> {
        Err(Error::FeatureNotActive)
    }
    fn seal_segment(&self, _: SealSegmentRequest) -> Result<SealSegmentReport> {
        Err(Error::FeatureNotActive)
    }
    fn analyze_capacity(&self) -> Result<CapacityAnalysisDto> {
        Err(Error::FeatureNotActive)
    }
    fn device_op(&self, _: DeviceOpRequest) -> Result<DeviceOpOutcome> {
        Err(Error::FeatureNotActive)
    }
}
