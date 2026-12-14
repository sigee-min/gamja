//! Controller and fail-closed unavailable implementations of the segregated [`OpsBackend`] sub-traits.

use super::ports::{OpsEventsBackend, OpsPolicyBackend, OpsTelemetryBackend};

use super::{
    ErasureSummaryReply,
    telemetry::{
        build_erasure_reply, derive_doctor_from_provider, derive_erasure_from_provider,
        derive_preflight_from_provider, derive_telemetry_from_provider,
    },
};
use crate::{provider::ClusterProvider, shared::controller_unavailable};
use contracts::{
    events::OutboxEventRecord,
    ops::{
        ClusterTelemetrySummary, DoctorReport, IlmPolicy, PreflightReport, RollupWindow,
        SnapshotSchedule, TenantQuota,
    },
};
use model::Result;
use std::sync::Arc;
use transport::ControllerClient;

/// Controller-backed ops strategy forwarding control-plane ops to `ControllerClient`.
pub struct ControllerOpsBackend {
    controller: ControllerClient,
    provider: Arc<ClusterProvider>,
}

impl ControllerOpsBackend {
    pub fn new(controller: ControllerClient, provider: Arc<ClusterProvider>) -> Self {
        Self {
            controller,
            provider,
        }
    }
}

impl OpsPolicyBackend for ControllerOpsBackend {
    fn list_quotas(&self) -> Result<Vec<TenantQuota>> {
        self.controller.list_tenant_quotas()
    }

    fn upsert_quota(&self, quota: TenantQuota) -> Result<TenantQuota> {
        self.controller.upsert_tenant_quota(&quota)
    }

    fn list_ilm(&self) -> Result<Vec<IlmPolicy>> {
        self.controller.list_ilm_policies()
    }

    fn upsert_ilm(&self, policy: IlmPolicy) -> Result<IlmPolicy> {
        self.controller.upsert_ilm_policy(&policy)
    }

    fn list_backup_schedules(&self) -> Result<Vec<SnapshotSchedule>> {
        self.controller.list_snapshot_schedules()
    }

    fn upsert_backup_schedule(&self, schedule: SnapshotSchedule) -> Result<SnapshotSchedule> {
        self.controller.upsert_snapshot_schedule(&schedule)
    }
}

impl OpsEventsBackend for ControllerOpsBackend {
    fn list_outbox(&self, since_seq: u64, limit: usize) -> Result<Vec<OutboxEventRecord>> {
        self.controller.list_outbox_events(since_seq, limit)
    }
}

impl OpsTelemetryBackend for ControllerOpsBackend {
    fn telemetry(&self, window: RollupWindow) -> Result<ClusterTelemetrySummary> {
        let view = self.provider.cluster_view().ok();
        if let Ok(mut summary) = self.controller.cluster_telemetry(window) {
            if let Some(v) = view {
                summary.apply_overview_bands(v.telemetry_bands);
            }
            return Ok(summary);
        }
        derive_telemetry_from_provider(&self.provider, window, view)
    }

    fn doctor(&self) -> Result<DoctorReport> {
        if let Ok(rep) = self.controller.doctor_report() {
            return Ok(rep);
        }
        derive_doctor_from_provider(&self.provider)
    }

    fn preflight(&self) -> Result<PreflightReport> {
        if let Ok(rep) = self.controller.preflight_report() {
            return Ok(rep);
        }
        derive_preflight_from_provider(&self.provider)
    }

    fn erasure_summary(&self) -> Result<ErasureSummaryReply> {
        if let Ok(status) = self.controller.get_erasure_status() {
            return Ok(build_erasure_reply(
                status.policy,
                status.healthy_nodes,
                status.resolution,
                status.active_policy_id,
            ));
        }
        derive_erasure_from_provider(&self.provider)
    }
}

/// Fail-closed ops backend used when no cluster controller is configured.
///
/// Control-plane policy, outbox, and webhook operations fail closed with `503 Service Unavailable`;
/// read-only diagnostics still derive live snapshots from `ClusterProvider`.
pub struct UnavailableOpsBackend {
    provider: Arc<ClusterProvider>,
}

impl UnavailableOpsBackend {
    pub fn new(provider: Arc<ClusterProvider>) -> Self {
        Self { provider }
    }
}

impl OpsPolicyBackend for UnavailableOpsBackend {
    fn list_quotas(&self) -> Result<Vec<TenantQuota>> {
        Err(controller_unavailable())
    }

    fn upsert_quota(&self, _quota: TenantQuota) -> Result<TenantQuota> {
        Err(controller_unavailable())
    }

    fn list_ilm(&self) -> Result<Vec<IlmPolicy>> {
        Err(controller_unavailable())
    }

    fn upsert_ilm(&self, _policy: IlmPolicy) -> Result<IlmPolicy> {
        Err(controller_unavailable())
    }

    fn list_backup_schedules(&self) -> Result<Vec<SnapshotSchedule>> {
        Err(controller_unavailable())
    }

    fn upsert_backup_schedule(&self, _schedule: SnapshotSchedule) -> Result<SnapshotSchedule> {
        Err(controller_unavailable())
    }
}

impl OpsEventsBackend for UnavailableOpsBackend {
    fn list_outbox(&self, _since_seq: u64, _limit: usize) -> Result<Vec<OutboxEventRecord>> {
        Err(controller_unavailable())
    }
}

impl OpsTelemetryBackend for UnavailableOpsBackend {
    fn telemetry(&self, window: RollupWindow) -> Result<ClusterTelemetrySummary> {
        derive_telemetry_from_provider(&self.provider, window, None)
    }

    fn doctor(&self) -> Result<DoctorReport> {
        derive_doctor_from_provider(&self.provider)
    }

    fn preflight(&self) -> Result<PreflightReport> {
        derive_preflight_from_provider(&self.provider)
    }

    fn erasure_summary(&self) -> Result<ErasureSummaryReply> {
        derive_erasure_from_provider(&self.provider)
    }
}

#[cfg(test)]
#[derive(Default)]
struct InMemoryOpsState {
    outbox: std::collections::VecDeque<OutboxEventRecord>,
    quotas: std::collections::BTreeMap<String, TenantQuota>,
    ilm: std::collections::BTreeMap<String, IlmPolicy>,
    schedules: std::collections::BTreeMap<String, SnapshotSchedule>,
}

/// Test-only in-memory ops strategy backed by `ClusterProvider`.
#[cfg(test)]
pub struct InMemoryOpsBackend {
    provider: Arc<ClusterProvider>,
    state: parking_lot::Mutex<InMemoryOpsState>,
}

#[cfg(test)]
impl InMemoryOpsBackend {
    pub fn new(provider: Arc<ClusterProvider>) -> Self {
        Self {
            provider,
            state: parking_lot::Mutex::new(InMemoryOpsState::default()),
        }
    }
}

#[cfg(test)]
impl OpsPolicyBackend for InMemoryOpsBackend {
    fn list_quotas(&self) -> Result<Vec<TenantQuota>> {
        Ok(self.state.lock().quotas.values().cloned().collect())
    }

    fn upsert_quota(&self, quota: TenantQuota) -> Result<TenantQuota> {
        self.state
            .lock()
            .quotas
            .insert(quota.tenant_id.clone(), quota.clone());
        Ok(quota)
    }

    fn list_ilm(&self) -> Result<Vec<IlmPolicy>> {
        Ok(self.state.lock().ilm.values().cloned().collect())
    }

    fn upsert_ilm(&self, policy: IlmPolicy) -> Result<IlmPolicy> {
        self.state
            .lock()
            .ilm
            .insert(policy.policy_id.clone(), policy.clone());
        Ok(policy)
    }

    fn list_backup_schedules(&self) -> Result<Vec<SnapshotSchedule>> {
        Ok(self.state.lock().schedules.values().cloned().collect())
    }

    fn upsert_backup_schedule(&self, schedule: SnapshotSchedule) -> Result<SnapshotSchedule> {
        self.state
            .lock()
            .schedules
            .insert(schedule.schedule_id.clone(), schedule.clone());
        Ok(schedule)
    }
}

#[cfg(test)]
impl OpsEventsBackend for InMemoryOpsBackend {
    fn list_outbox(&self, since_seq: u64, limit: usize) -> Result<Vec<OutboxEventRecord>> {
        let guard = self.state.lock();
        Ok(guard
            .outbox
            .iter()
            .filter(|rec| rec.seq > since_seq)
            .take(limit)
            .cloned()
            .collect())
    }
}

#[cfg(test)]
impl OpsTelemetryBackend for InMemoryOpsBackend {
    fn telemetry(&self, window: RollupWindow) -> Result<ClusterTelemetrySummary> {
        derive_telemetry_from_provider(&self.provider, window, None)
    }

    fn doctor(&self) -> Result<DoctorReport> {
        derive_doctor_from_provider(&self.provider)
    }

    fn preflight(&self) -> Result<PreflightReport> {
        derive_preflight_from_provider(&self.provider)
    }

    fn erasure_summary(&self) -> Result<ErasureSummaryReply> {
        derive_erasure_from_provider(&self.provider)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        ops_proxy::OpsProxyService,
        shared::{error_mapper::ConsoleErrorMapper, hooks_client::HooksClient},
    };
    use http::StatusCode;
    use std::net::{Ipv4Addr, SocketAddr};
    use transport::{AgentEndpoint, AgentPool};

    fn test_provider() -> Arc<ClusterProvider> {
        let lo = SocketAddr::from((Ipv4Addr::LOCALHOST, 7000));
        let pool = AgentPool::direct(
            AgentEndpoint::direct(lo),
            crate::test_mtls::get().pool_cfg(),
        )
        .unwrap();
        Arc::new(ClusterProvider::new(pool, None))
    }

    #[tokio::test]
    async fn ops_proxy_without_controller_fails_closed_with_503() -> Result<()> {
        let hooks = Arc::new(HooksClient::new(None, true)?);
        let svc = OpsProxyService::new(test_provider(), None, Arc::clone(&hooks));
        let is_503 = |e: model::Error| {
            ConsoleErrorMapper::to_response(&e).status() == StatusCode::SERVICE_UNAVAILABLE
        };
        let quota: TenantQuota = serde_json::from_str(
            r#"{"tenant_id":"bucket-a","soft_bytes":1000,"hard_bytes":2000,"max_iops":100,"max_bandwidth_bps":1000,"warn_at_pct":80}"#,
        )
        .unwrap();
        let ilm: IlmPolicy = serde_json::from_str(
            r#"{"policy_id":"ilm-1","dataset":"bucket-a","rules":[{"id":"r1","prefix":"logs/","action":{"action":"expire","after_days":7},"enabled":true}],"updated_at_ms":1}"#,
        )
        .unwrap();
        let sched: SnapshotSchedule = serde_json::from_str(
            r#"{"schedule_id":"sched-1","dataset":"bucket-a","interval_secs":3600,"keep_last":7,"max_age_secs":604800,"enabled":true}"#,
        )
        .unwrap();

        assert!(is_503(svc.list_quotas().unwrap_err()));
        assert!(is_503(svc.upsert_quota(quota.clone()).unwrap_err()));
        assert!(is_503(svc.list_ilm().unwrap_err()));
        assert!(is_503(svc.upsert_ilm(ilm.clone()).unwrap_err()));
        assert!(is_503(svc.list_backup_schedules().unwrap_err()));
        assert!(is_503(
            svc.upsert_backup_schedule(sched.clone()).unwrap_err()
        ));
        assert!(is_503(svc.list_outbox(0, 10).unwrap_err()));
        assert!(is_503(svc.hooks().list_hooks().unwrap_err()));
        assert!(is_503(
            svc.hooks().list_hook_dlq(Default::default()).unwrap_err()
        ));

        // Test-only InMemoryOpsBackend round-trips cleanly when wired explicitly.
        let mem = Arc::new(InMemoryOpsBackend::new(test_provider()));
        let mem_svc = OpsProxyService::with_backend(test_provider(), hooks, mem);
        mem_svc.upsert_quota(quota)?;
        mem_svc.upsert_ilm(ilm)?;
        mem_svc.upsert_backup_schedule(sched)?;
        assert_eq!(mem_svc.list_quotas()?.len(), 1);
        assert_eq!(mem_svc.list_ilm()?.len(), 1);
        assert_eq!(mem_svc.list_backup_schedules()?.len(), 1);
        assert!(mem_svc.list_outbox(0, 10)?.is_empty());
        Ok(())
    }
}
