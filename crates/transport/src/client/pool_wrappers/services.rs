use crate::client::{
    AgentClient, AgentPool, CatalogClient,
    catalog::{RemoteCatalogLease, SharedDatasetLease},
    pool::{CachedClient, resolve_cached},
};
use contracts::{
    agent::{
        AgentAdmin, AgentStatus, AgentTelemetry, CapacityAnalysisDto, DeviceOpOutcome,
        DeviceOpRequest, NodeState, NodeStateRequest, OnlineGcReport, OnlineGcRequest,
        PromoteTermReply, PromoteTermRequest, SealSegmentReport, SealSegmentRequest, StepDownReply,
        StepDownRequest,
    },
    containers::{Container, Create, Directory, Kind as ContainerKind, UploadActivity},
    replication::{ReconcileReport, ReplicationStatus},
};
use model::{DatasetId, Result};
use std::sync::Arc;

/// Live hot-swapping [`Directory`] + [`UploadActivity`] backed by [`AgentPool`].
#[derive(Clone)]
pub struct PooledCatalogClient {
    pub(in crate::client) pool: AgentPool,
    pub(in crate::client) cached: CachedClient<CatalogClient>,
}

impl PooledCatalogClient {
    fn current(&self) -> Result<Arc<CatalogClient>> {
        resolve_cached(&self.pool, &self.cached, || self.pool.catalog_client())
    }

    delegate_pooled! {
        pub fn release_cached_admission(&self, kind: ContainerKind, name: &str) -> Result<()>;
        pub fn resolve(&self, kind: ContainerKind, name: &str) -> Result<DatasetId>;
        pub fn enter_with_ttl(&self, dataset: DatasetId, ttl_ms: u32) -> Result<RemoteCatalogLease>;
        pub fn enter_shared(&self, dataset: DatasetId) -> Result<SharedDatasetLease>;
    }
}

impl Directory for PooledCatalogClient {
    delegate_pooled! {
        fn bucket_lifecycle(&self, name: &str) -> Result<contracts::containers::BucketLifecycle>;
        fn containers(&self, kind: ContainerKind) -> Result<Vec<Container>>;
        fn create(&self, request: Create) -> Result<Container>;
        fn delete(&self, kind: ContainerKind, name: &str, revision: u64) -> Result<()>;
        fn bucket(&self, name: &str) -> Result<DatasetId>;
        fn admit_bucket(&self, name: &str) -> Result<contracts::containers::BucketAdmission>;
        fn bucket_instance(&self, name: &str) -> Result<contracts::containers::BucketInstance>;
    }

    fn enter(&self, dataset: DatasetId) -> Result<Box<dyn Send + Sync>> {
        Ok(Box::new(self.current()?.enter_shared(dataset)?))
    }
}

impl UploadActivity for PooledCatalogClient {
    delegate_pooled! {
        fn has_pending(&self, dataset: DatasetId) -> Result<bool>;
    }
}

/// Live hot-swapping [`AgentAdmin`] backed by [`AgentPool`].
#[derive(Clone)]
pub struct PooledAgentClient {
    pub(in crate::client) pool: AgentPool,
    pub(in crate::client) cached: CachedClient<AgentClient>,
}

impl PooledAgentClient {
    fn current(&self) -> Result<Arc<AgentClient>> {
        resolve_cached(&self.pool, &self.cached, || self.pool.agent_client())
    }
}

impl AgentAdmin for PooledAgentClient {
    delegate_pooled! {
        fn status(&self) -> Result<AgentStatus>;
        fn telemetry(&self) -> Result<AgentTelemetry>;
        fn replication_status(&self) -> Result<Option<ReplicationStatus>>;
        fn trigger_online_gc(&self, request: OnlineGcRequest) -> Result<OnlineGcReport>;
        fn trigger_reconcile(&self) -> Result<ReconcileReport>;
        fn set_node_state(&self, request: NodeStateRequest) -> Result<NodeState>;
        fn planned_step_down(&self, request: StepDownRequest) -> Result<StepDownReply>;
        fn promote_term(&self, request: PromoteTermRequest) -> Result<PromoteTermReply>;
        fn seal_segment(&self, request: SealSegmentRequest) -> Result<SealSegmentReport>;
        fn analyze_capacity(&self) -> Result<CapacityAnalysisDto>;
        fn device_op(&self, request: DeviceOpRequest) -> Result<DeviceOpOutcome>;
    }
}
