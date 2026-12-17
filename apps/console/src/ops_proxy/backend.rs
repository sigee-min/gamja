//! Controller and fail-closed unavailable implementations of the segregated [`OpsBackend`] sub-traits.

use super::ports::{OpsEventsBackend, OpsPolicyBackend, OpsTelemetryBackend};

use super::ErasureSummaryReply;
use crate::shared::controller_unavailable;
use contracts::{
    events::OutboxEventRecord,
    ops::{
        ClusterTelemetrySummary, DoctorReport, IlmPolicy, PreflightReport, RollupWindow,
        SnapshotSchedule, TenantQuota,
    },
};
use model::Result;
use transport::ControllerClient;

/// Controller-backed ops strategy forwarding control-plane ops to `ControllerClient`.
pub struct ControllerOpsBackend {
    controller: ControllerClient,
}

impl ControllerOpsBackend {
    pub fn new(controller: ControllerClient) -> Self {
        Self { controller }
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
        self.controller.cluster_telemetry(window)
    }

    fn doctor(&self) -> Result<DoctorReport> {
        self.controller.doctor_report()
    }

    fn preflight(&self) -> Result<PreflightReport> {
        self.controller.preflight_report()
    }

    fn erasure_summary(&self) -> Result<ErasureSummaryReply> {
        self.controller.get_erasure_status().map(Into::into)
    }
}

/// Fail-closed ops backend used when no cluster controller is configured.
pub struct UnavailableOpsBackend;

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
    fn telemetry(&self, _window: RollupWindow) -> Result<ClusterTelemetrySummary> {
        Err(controller_unavailable())
    }

    fn doctor(&self) -> Result<DoctorReport> {
        Err(controller_unavailable())
    }

    fn preflight(&self) -> Result<PreflightReport> {
        Err(controller_unavailable())
    }

    fn erasure_summary(&self) -> Result<ErasureSummaryReply> {
        Err(controller_unavailable())
    }
}

