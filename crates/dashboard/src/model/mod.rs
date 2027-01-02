//! Bounded read-only telemetry. Missing measurements remain null rather than fabricated zeros.
pub use crate::usage::{
    MAX_USAGE_SPACES, StorageSpaceKind, StorageSpaceUsage, StorageUsageSummary,
};
use contracts::agent::{CapacityAnalysisDto, DeviceTelemetry};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Snapshot {
    pub source: String,
    pub captured_at_ms: u64,
    pub runtime: Runtime,
    pub volume: Volume,
    pub memory: Memory,
    pub performance: Performance,
    pub devices: Vec<DeviceTelemetry>,
    pub services: Vec<Service>,
    pub jobs: Vec<Job>,
    pub notices: Vec<Notice>,
    #[serde(default)]
    pub history: Vec<Sample>,
    #[serde(default)]
    pub history_hour: Vec<Sample>,
    #[serde(default)]
    pub history_six_hours: Vec<Sample>,
    #[serde(default)]
    pub analysis: Option<CapacityAnalysisDto>,
    #[serde(default)]
    pub management: Vec<String>,
    #[serde(default)]
    pub candidates: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub candidate_states: Vec<CandidateState>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unapproved_devices: Vec<String>,
    #[serde(default)]
    pub storage_usage: Vec<StorageSpaceUsage>,
    #[serde(default)]
    pub storage_usage_summary: Option<StorageUsageSummary>,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CandidateState {
    NewImagePath,
    ActiveMember,
    MatchingMember,
    InactiveMember,
    ForeignPool,
    PendingTransfer,
    Retired,
    Nonblank,
    UnverifiedDevice,
    UnverifiedImage,
    Unavailable,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Runtime {
    #[serde(default)]
    pub started_at_ms: u64,
    pub name: String,
    pub version: String,
    pub uptime_seconds: u64,
    pub state: String,
    pub transactions: usize,
    pub read_views: usize,
    pub write_waiters: usize,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Volume {
    pub id: String,
    pub generation: u64,
    pub capacity_bytes: u64,
    pub committed_bytes: u64,
    pub append_only: bool,
    pub buffered_io: bool,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Memory {
    pub accounted_bytes: u64,
    pub cache_bytes: u64,
    pub budget_bytes: u64,
    pub rss_bytes: Option<u64>,
    pub idle_target_bytes: u64,
}
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Performance {
    pub read_iops: Option<f64>,
    pub write_iops: Option<f64>,
    pub read_bytes_per_second: Option<f64>,
    pub write_bytes_per_second: Option<f64>,
    pub p50_ms: Option<f64>,
    pub p95_ms: Option<f64>,
    pub p99_ms: Option<f64>,
    pub errors_per_second: Option<f64>,
    pub compression_ratio: Option<f64>,
    pub dedup_ratio: Option<f64>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Service {
    pub name: String,
    pub state: String,
    pub endpoint: Option<String>,
    pub detail: String,
}
pub(crate) const MAX_JOB_DETAIL_BYTES: usize = 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Job {
    #[serde(default)]
    pub id: u64,
    #[serde(default)]
    pub updated_at_ms: u64,
    pub name: String,
    pub state: String,
    pub progress: Option<f64>,
    pub detail: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Notice {
    pub level: String,
    pub title: String,
    pub detail: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Sample {
    pub at_ms: u64,
    pub read_iops: Option<f64>,
    pub write_iops: Option<f64>,
    pub p99_ms: Option<f64>,
    pub rss_bytes: Option<u64>,
    pub accounted_bytes: u64,
}

const MAX_SNAPSHOT_BYTES: usize = 60 * 1024;

impl Snapshot {
    pub fn validate(&self) -> ::model::Result<()> {
        self.validate_fields()?;
        self.encode_bounded().map(|_| ())
    }

    pub(crate) fn validate_sample(sample: &Sample) -> ::model::Result<()> {
        if [sample.read_iops, sample.write_iops, sample.p99_ms]
            .into_iter()
            .flatten()
            .any(|v| !v.is_finite() || v < 0.0)
        {
            return Err(::model::Error::InvalidArgument(
                "invalid dashboard measurement".into(),
            ));
        }
        Ok(())
    }

    pub(crate) fn validate_fields(&self) -> ::model::Result<()> {
        use model::Error;
        if self.devices.len() > 32
            || self.services.len() > 8
            || self.jobs.len() > 16
            || self.notices.len() > 8
            || self.history.len() > 120
            || self.history_hour.len() > 120
            || self.history_six_hours.len() > 120
            || self.management.len() > 8
            || self.management.iter().any(|s| s.len() > 64)
            || self.candidates.len() > 32
            || (!self.candidate_states.is_empty()
                && self.candidate_states.len() != self.candidates.len())
            || self.candidates.iter().any(|s| s.len() > 2048)
            || self.unapproved_devices.len() > 32
            || self.unapproved_devices.iter().any(|s| s.len() > 255)
            || self.storage_usage.len() > MAX_USAGE_SPACES
        {
            return Err(Error::ResourceExhausted(
                "dashboard telemetry count bound exceeded".into(),
            ));
        }
        if self.source.len() > 32
            || self.runtime.name.len() > 128
            || self.runtime.version.len() > 64
            || self.runtime.state.len() > 64
            || self.volume.id.len() > 128
            || self.devices.iter().any(|d| {
                d.uuid.len() > 128
                    || d.kind.len() > 32
                    || d.state.len() > 64
                    || d.path.as_ref().is_some_and(|p| p.len() > 2048)
                    || d.error.as_ref().is_some_and(|e| e.len() > 2048)
            })
            || self.services.iter().any(|s| {
                s.name.len() > 128
                    || s.state.len() > 64
                    || s.detail.len() > 1024
                    || s.endpoint.as_ref().is_some_and(|e| e.len() > 2048)
            })
            || self.jobs.iter().any(|j| {
                j.name.len() > 128 || j.state.len() > 64 || j.detail.len() > MAX_JOB_DETAIL_BYTES
            })
            || self
                .notices
                .iter()
                .any(|n| n.level.len() > 32 || n.title.len() > 256 || n.detail.len() > 2048)
            || self.storage_usage.iter().any(|u| {
                u.id.len() > 256
                    || u.name.len() > 256
                    || u.owner.as_ref().is_some_and(|o| o.len() > 256)
            })
        {
            return Err(Error::InvalidArgument(
                "dashboard text exceeds field bounds".into(),
            ));
        }
        let p = &self.performance;
        let numbers = [
            p.read_iops,
            p.write_iops,
            p.read_bytes_per_second,
            p.write_bytes_per_second,
            p.p50_ms,
            p.p95_ms,
            p.p99_ms,
            p.errors_per_second,
            p.compression_ratio,
            p.dedup_ratio,
        ];
        if numbers
            .into_iter()
            .flatten()
            .any(|v| !v.is_finite() || v < 0.0)
            || self.jobs.iter().any(|j| {
                j.progress
                    .is_some_and(|v| !v.is_finite() || !(0.0..=1.0).contains(&v))
            })
        {
            return Err(Error::InvalidArgument(
                "invalid dashboard measurement".into(),
            ));
        }
        for sample in self
            .history
            .iter()
            .chain(&self.history_hour)
            .chain(&self.history_six_hours)
        {
            Self::validate_sample(sample)?;
        }
        Ok(())
    }

    pub(crate) fn encode_bounded(&self) -> ::model::Result<Vec<u8>> {
        let bytes = serde_json::to_vec(self).map_err(::model::Error::backend)?;
        if bytes.len() > MAX_SNAPSHOT_BYTES {
            return Err(::model::Error::ResourceExhausted(
                "dashboard snapshot exceeds60KiB".into(),
            ));
        }
        Ok(bytes)
    }
}
