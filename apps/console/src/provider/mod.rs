//! Stateless `ClusterProvider` implementing `dashboard::provider::Provider` over
//! `ControllerClient::cluster_snapshot()` + `AgentClient::telemetry()` (zero local storage state).

pub mod snapshot;
pub mod telemetry_bands;
mod telemetry_cache;
#[cfg(test)]
mod tests;
pub mod views;

pub(crate) use telemetry_cache::TelemetryPeerReloader;
pub use views::{AgentCardView, ClusterView};

use contracts::{
    agent::{AgentAdmin, CapacityAnalysisDto, DeviceOpRequest, DeviceTelemetry},
    usage::{StorageUsageProvider, StorageUsageReport, UsageScope},
};
use dashboard::{
    management::{Command, Outcome},
    model::*,
    provider::{PerformanceWindow, Provider, now_ms},
};
use model::{Error, Result};
use parking_lot::Mutex;
use std::{
    sync::{Arc, atomic::AtomicBool},
    time::{Duration, Instant},
};
use telemetry_cache::{CLUSTER_VIEW_CACHE_TTL_MS, ClusterViewCache, TelemetryClientResolver};
use transport::{AgentPool, ControllerClient, DirectPeerPool};

pub(super) const DEFAULT_SNAPSHOT_PIN_TTL_SECS: u64 = 1_800;
const USAGE_CACHE_TTL: Duration = Duration::from_secs(15);

pub(super) fn map_devices(mut raw: Vec<DeviceTelemetry>) -> Vec<DeviceTelemetry> {
    raw.truncate(32);
    raw
}

pub struct ClusterProvider {
    pub(super) pool: AgentPool,
    pub(super) controller: Option<ControllerClient>,
    telemetry_resolver: TelemetryClientResolver,
    cluster_view_cache: ClusterViewCache,
    pub(super) performance: Mutex<PerformanceWindow>,
    pub(super) analysis: Mutex<Option<CapacityAnalysisDto>>,
    usage: Option<Arc<dyn StorageUsageProvider>>,
    usage_cache: Mutex<Option<(Instant, StorageUsageReport)>>,
    pub(super) started: Instant,
    pub(super) started_at_ms: u64,
}

impl ClusterProvider {
    pub fn new(pool: AgentPool, controller: Option<ControllerClient>) -> Self {
        let telemetry_resolver = TelemetryClientResolver::new(pool.clone(), None);
        Self {
            pool,
            controller,
            telemetry_resolver,
            cluster_view_cache: ClusterViewCache::new(CLUSTER_VIEW_CACHE_TTL_MS),
            performance: Mutex::new(PerformanceWindow::new()),
            analysis: Mutex::new(None),
            usage: None,
            usage_cache: Mutex::new(None),
            started: Instant::now(),
            started_at_ms: now_ms(),
        }
    }

    /// Attach a dedicated [`DirectPeerPool`] for short-timeout, keep-alive parallel telemetry fan-out.
    pub fn with_telemetry_peers(mut self, peers: DirectPeerPool) -> Self {
        self.telemetry_resolver = self.telemetry_resolver.with_direct_peers(peers);
        self
    }

    pub fn with_usage(mut self, usage: Arc<dyn StorageUsageProvider>) -> Self {
        self.usage = Some(usage);
        self
    }

    /// Drop any cached [`ClusterView`] so the next caller observes fresh cluster state immediately.
    pub fn invalidate_cluster_view_cache(&self) {
        self.cluster_view_cache.invalidate();
    }

    #[cfg(test)]
    pub(super) fn with_telemetry_timeout(mut self, timeout: Duration) -> Self {
        self.telemetry_resolver = self.telemetry_resolver.with_timeout(timeout);
        self
    }

    #[cfg(test)]
    pub(super) fn with_cluster_view_ttl_ms(mut self, ttl_ms: u64) -> Self {
        self.cluster_view_cache = ClusterViewCache::new(ttl_ms);
        self
    }

    pub(crate) fn agent_pool(&self) -> &AgentPool {
        &self.pool
    }

    pub(crate) fn controller_client(&self) -> Option<&ControllerClient> {
        self.controller.as_ref()
    }

    pub(super) fn cached_usage(&self) -> Result<Option<StorageUsageReport>> {
        let Some(provider) = self.usage.as_ref() else {
            return Ok(None);
        };
        {
            let guard = self.usage_cache.lock();
            if let Some((at, report)) = guard.as_ref()
                && at.elapsed() < USAGE_CACHE_TTL
            {
                return Ok(Some(report.clone()));
            }
        }
        let report = provider.collect_usage(&UsageScope::all())?;
        *self.usage_cache.lock() = Some((Instant::now(), report.clone()));
        Ok(Some(report))
    }
}

impl Provider for ClusterProvider {
    fn snapshot(&self) -> Result<Snapshot> {
        let telemetry = self.telemetry_resolver.primary_telemetry()?;
        self.map_snapshot(telemetry)
    }

    fn preview_placement(&self, bytes: &[u8]) -> Result<Vec<u8>> {
        let plan = placement::plan_bytes(bytes)?;
        serde_json::to_vec_pretty(&plan).map_err(Error::backend)
    }

    fn execute(&self, command: Command, _cancelled: &AtomicBool) -> Result<Outcome> {
        let client = self.pool.agent_client()?;
        let outcome = match command {
            Command::Analyze => {
                let analysis = client.analyze_capacity()?;
                *self.analysis.lock() = Some(analysis);
                Ok(Outcome {
                    detail: format!("Capacity analyzed at generation {}", analysis.generation),
                    analysis: Some(analysis),
                    submitted: false,
                })
            }
            Command::Grow { device, capacity } => {
                device_op_outcome(client.device_op(DeviceOpRequest::Grow {
                    device,
                    capacity_bytes: capacity,
                }))
            }
            Command::Join {
                candidate,
                capacity,
            } => device_op_outcome(client.device_op(DeviceOpRequest::Join {
                candidate,
                capacity_bytes: capacity,
            })),
            Command::Drain => device_op_outcome(client.device_op(DeviceOpRequest::Drain {
                device: None,
                timeout_ms: None,
            })),
            Command::Replace {
                device,
                candidate,
                capacity,
            } => device_op_outcome(client.device_op(DeviceOpRequest::Replace {
                device,
                candidate,
                capacity_bytes: capacity,
            })),
            Command::Remove { device } => {
                device_op_outcome(client.device_op(DeviceOpRequest::Remove { device }))
            }
            Command::Handoff | Command::Restart => Err(Error::InvalidArgument(
                "use guarded cluster admin ops for rolling restart or handoff".into(),
            )),
        }?;
        self.invalidate_cluster_view_cache();
        Ok(outcome)
    }
}

fn device_op_outcome(res: Result<contracts::agent::DeviceOpOutcome>) -> Result<Outcome> {
    let res = res?;
    Ok(Outcome {
        detail: res.detail,
        analysis: None,
        submitted: res.submitted,
    })
}
