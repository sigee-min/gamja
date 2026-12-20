#![forbid(unsafe_code)]
//! Console API proxies for Events/SSE, Native Hooks + DLQ, Telemetry rollups,
//! Doctor/Preflight, Quotas, ILM, Backup Schedules, and `ErasurePolicy::Auto` summary.

mod telemetry;

use crate::{
    provider::ClusterProvider,
    shared::{controller_unavailable, hooks_client::HooksClient},
};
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

/// Proxy service forwarding control-plane ops to `Option<ControllerClient>`
/// (fail-closed when no controller is configured).
pub struct OpsProxyService {
    pub(super) provider: Arc<ClusterProvider>,
    pub(super) hooks: Arc<HooksClient>,
    controller: Option<ControllerClient>,
}

impl OpsProxyService {
    pub fn new(
        provider: Arc<ClusterProvider>,
        controller: Option<ControllerClient>,
        hooks: Arc<HooksClient>,
    ) -> Self {
        Self {
            provider,
            hooks,
            controller,
        }
    }

    pub(super) fn controller(&self) -> Result<&ControllerClient> {
        self.controller.as_ref().ok_or_else(controller_unavailable)
    }

    /// Shared webhook + DLQ owner (same instance the user console binary would build).
    pub(crate) fn hooks(&self) -> &HooksClient {
        &self.hooks
    }

    pub(crate) fn provider(&self) -> &Arc<ClusterProvider> {
        &self.provider
    }

    pub fn list_quotas(&self) -> Result<Vec<TenantQuota>> {
        self.controller()?.list_tenant_quotas()
    }

    pub fn upsert_quota(&self, quota: TenantQuota) -> Result<TenantQuota> {
        quota.validate()?;
        self.controller()?.upsert_tenant_quota(&quota)
    }

    pub fn list_ilm(&self) -> Result<Vec<IlmPolicy>> {
        self.controller()?.list_ilm_policies()
    }

    pub fn upsert_ilm(&self, policy: IlmPolicy) -> Result<IlmPolicy> {
        policy.validate()?;
        self.controller()?.upsert_ilm_policy(&policy)
    }

    pub fn list_storage_profiles(&self) -> Result<Vec<contracts::ops::StorageProfile>> {
        self.controller()?.list_storage_profiles()
    }

    pub fn list_bucket_profile_bindings(
        &self,
    ) -> Result<Vec<contracts::ops::BucketProfileBinding>> {
        self.controller()?.list_bucket_profile_bindings()
    }

    pub fn list_backup_schedules(&self) -> Result<Vec<SnapshotSchedule>> {
        self.controller()?.list_snapshot_schedules()
    }

    pub fn upsert_backup_schedule(&self, schedule: SnapshotSchedule) -> Result<SnapshotSchedule> {
        schedule.validate()?;
        self.controller()?.upsert_snapshot_schedule(&schedule)
    }

    pub fn list_outbox(
        &self,
        since_seq: u64,
        limit: usize,
    ) -> Result<Vec<contracts::events::OutboxEventRecord>> {
        self.controller()?
            .list_outbox_events(since_seq, limit.clamp(1, 512))
    }
}
