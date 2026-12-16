#![forbid(unsafe_code)]
//! Console API proxies for Events/SSE, Native Hooks + DLQ, Telemetry rollups,
//! Doctor/Preflight, Quotas, ILM, Backup Schedules, and `ErasurePolicy::Auto` summary.

pub mod backend;
pub mod ports;
mod telemetry;

pub use backend::{ControllerOpsBackend, UnavailableOpsBackend};
pub use ports::{OpsBackend, OpsPolicyBackend};

use crate::{provider::ClusterProvider, shared::hooks_client::HooksClient};
use contracts::{
    ops::{IlmPolicy, SnapshotSchedule, TenantQuota},
    replication::{AutoSchemeResolution, ErasurePolicy},
};
use model::Result;
use serde::Serialize;
use std::sync::Arc;
use transport::ControllerClient;

#[derive(Clone, Debug, Serialize)]
pub struct ErasureSummaryReply {
    pub policy: ErasurePolicy,
    pub healthy_nodes: usize,
    pub resolution: AutoSchemeResolution,
    pub active_policy_id: String,
    pub parity_layout: String,
    pub node_tolerance: usize,
}

/// Proxy service delegating control-plane operations to an injected [`OpsBackend`]
/// (`ControllerOpsBackend` in cluster mode, fail-closed `UnavailableOpsBackend` without a controller).
pub struct OpsProxyService {
    pub(super) provider: Arc<ClusterProvider>,
    pub(super) hooks: Arc<HooksClient>,
    pub(super) backend: Arc<dyn OpsBackend>,
}

impl OpsProxyService {
    pub fn new(
        provider: Arc<ClusterProvider>,
        controller: Option<ControllerClient>,
        hooks: Arc<HooksClient>,
    ) -> Self {
        let backend: Arc<dyn OpsBackend> = match controller {
            Some(ctrl) => Arc::new(ControllerOpsBackend::new(ctrl)),
            None => Arc::new(UnavailableOpsBackend),
        };
        Self::with_backend(provider, hooks, backend)
    }

    pub fn with_backend(
        provider: Arc<ClusterProvider>,
        hooks: Arc<HooksClient>,
        backend: Arc<dyn OpsBackend>,
    ) -> Self {
        Self {
            provider,
            hooks,
            backend,
        }
    }

    /// Shared webhook + DLQ owner (same instance the user console binary would build).
    pub(crate) fn hooks(&self) -> &HooksClient {
        &self.hooks
    }

    pub(crate) fn provider(&self) -> &Arc<ClusterProvider> {
        &self.provider
    }

    pub fn list_quotas(&self) -> Result<Vec<TenantQuota>> {
        self.backend.list_quotas()
    }

    pub fn upsert_quota(&self, quota: TenantQuota) -> Result<TenantQuota> {
        quota.validate()?;
        self.backend.upsert_quota(quota)
    }

    pub fn list_ilm(&self) -> Result<Vec<IlmPolicy>> {
        self.backend.list_ilm()
    }

    pub fn upsert_ilm(&self, policy: IlmPolicy) -> Result<IlmPolicy> {
        policy.validate()?;
        self.backend.upsert_ilm(policy)
    }

    pub fn list_backup_schedules(&self) -> Result<Vec<SnapshotSchedule>> {
        self.backend.list_backup_schedules()
    }

    pub fn upsert_backup_schedule(&self, schedule: SnapshotSchedule) -> Result<SnapshotSchedule> {
        schedule.validate()?;
        self.backend.upsert_backup_schedule(schedule)
    }

    pub fn list_outbox(
        &self,
        since_seq: u64,
        limit: usize,
    ) -> Result<Vec<contracts::events::OutboxEventRecord>> {
        self.backend.list_outbox(since_seq, limit.clamp(1, 512))
    }
}

impl ports::OpsEventsBackend for OpsProxyService {
    fn list_outbox(
        &self,
        since_seq: u64,
        limit: usize,
    ) -> Result<Vec<contracts::events::OutboxEventRecord>> {
        OpsProxyService::list_outbox(self, since_seq, limit)
    }
}
