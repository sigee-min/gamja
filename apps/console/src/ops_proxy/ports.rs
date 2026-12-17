//! Segregated ISP backend ports for [`super::OpsProxyService`].
//!
//! Splits the console control-plane backend into three cohesive capability boundaries:
//! - [`OpsPolicyBackend`]: tenant quotas, ILM lifecycle policies, and snapshot schedules.
//! - [`OpsEventsBackend`]: outbox event listing.
//! - [`OpsTelemetryBackend`]: cluster telemetry rollups, doctor, preflight, and erasure summaries.
//!
//! Webhooks live in the shared `crate::shared::hooks_client` owner used by both binaries.
//! [`OpsBackend`] composes all three sub-traits via a blanket implementation so callers can
//! depend on the narrowest capability they need while services inject a single
//! `Arc<dyn OpsBackend>`.

use super::ErasureSummaryReply;
use contracts::{
    events::OutboxEventRecord,
    ops::{
        ClusterTelemetrySummary, DoctorReport, IlmPolicy, PreflightReport, RollupWindow,
        SnapshotSchedule, TenantQuota,
    },
};
use model::Result;
use std::sync::Arc;

/// Control-plane governance policy capability: tenant quotas, ILM policies, and backup schedules.
pub trait OpsPolicyBackend: Send + Sync {
    fn list_quotas(&self) -> Result<Vec<TenantQuota>>;
    fn upsert_quota(&self, quota: TenantQuota) -> Result<TenantQuota>;
    fn list_ilm(&self) -> Result<Vec<IlmPolicy>>;
    fn upsert_ilm(&self, policy: IlmPolicy) -> Result<IlmPolicy>;
    fn list_backup_schedules(&self) -> Result<Vec<SnapshotSchedule>>;
    fn upsert_backup_schedule(&self, schedule: SnapshotSchedule) -> Result<SnapshotSchedule>;
}

/// Event-stream capability: outbox pagination.
pub trait OpsEventsBackend: Send + Sync {
    fn list_outbox(&self, since_seq: u64, limit: usize) -> Result<Vec<OutboxEventRecord>>;
}

/// Read-only cluster diagnostics capability: telemetry rollups, doctor, preflight, and erasure summary.
pub trait OpsTelemetryBackend: Send + Sync {
    fn telemetry(&self, window: RollupWindow) -> Result<ClusterTelemetrySummary>;
    fn doctor(&self) -> Result<DoctorReport>;
    fn preflight(&self) -> Result<PreflightReport>;
    fn erasure_summary(&self) -> Result<ErasureSummaryReply>;
}

/// Composite domain port abstracting cluster Controller RPCs vs standalone in-memory ops state.
///
/// Automatically implemented for any type implementing [`OpsPolicyBackend`],
/// [`OpsEventsBackend`], and [`OpsTelemetryBackend`].
pub trait OpsBackend: OpsPolicyBackend + OpsEventsBackend + OpsTelemetryBackend {}

impl<T> OpsBackend for T where T: OpsPolicyBackend + OpsEventsBackend + OpsTelemetryBackend + ?Sized {}

impl<T: OpsPolicyBackend + ?Sized> OpsPolicyBackend for Arc<T> {
    fn list_quotas(&self) -> Result<Vec<TenantQuota>> {
        (**self).list_quotas()
    }
    fn upsert_quota(&self, quota: TenantQuota) -> Result<TenantQuota> {
        (**self).upsert_quota(quota)
    }
    fn list_ilm(&self) -> Result<Vec<IlmPolicy>> {
        (**self).list_ilm()
    }
    fn upsert_ilm(&self, policy: IlmPolicy) -> Result<IlmPolicy> {
        (**self).upsert_ilm(policy)
    }
    fn list_backup_schedules(&self) -> Result<Vec<SnapshotSchedule>> {
        (**self).list_backup_schedules()
    }
    fn upsert_backup_schedule(&self, schedule: SnapshotSchedule) -> Result<SnapshotSchedule> {
        (**self).upsert_backup_schedule(schedule)
    }
}

impl<T: OpsEventsBackend + ?Sized> OpsEventsBackend for Arc<T> {
    fn list_outbox(&self, since_seq: u64, limit: usize) -> Result<Vec<OutboxEventRecord>> {
        (**self).list_outbox(since_seq, limit)
    }
}

impl<T: OpsTelemetryBackend + ?Sized> OpsTelemetryBackend for Arc<T> {
    fn telemetry(&self, window: RollupWindow) -> Result<ClusterTelemetrySummary> {
        (**self).telemetry(window)
    }
    fn doctor(&self) -> Result<DoctorReport> {
        (**self).doctor()
    }
    fn preflight(&self) -> Result<PreflightReport> {
        (**self).preflight()
    }
    fn erasure_summary(&self) -> Result<ErasureSummaryReply> {
        (**self).erasure_summary()
    }
}

