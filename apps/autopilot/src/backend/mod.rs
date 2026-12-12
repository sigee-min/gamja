//! Read-only + bounded operational `ClusterBackend` over a live `transport::ControllerClient`.

mod ops;
mod shield;
mod snapshot;
mod tier0;

use self::{
    ops::{execute_tier1_blocking, execute_tier2_blocking},
    shield::{
        quarantine_principal_blocking, restore_worm_snapshot_blocking, seal_worm_snapshot_blocking,
    },
};
use autopilot::{
    BoxFuture, ClusterBackend, ControllerMaintenance, ExecutionContext, Tier0Tool, Tier1Action,
    Tier2Action,
};
use transport::ControllerClient;

/// Runtime backend facade combining [`ClusterBackend`] with cluster metadata snapshot &
/// maintenance synchronization for [`crate::service::AutopilotService`].
pub(crate) trait AutopilotRuntimeBackend: ClusterBackend {
    fn snapshot_metadata(&self) -> Result<serde_json::Value, String>;
    fn live_decision_snapshot(&self) -> model::Result<(String, serde_json::Value)>;
    fn sync_maintenance_markers(
        &self,
        cluster: &str,
        now_ms: u64,
    ) -> model::Result<ControllerMaintenance>;
}

/// Narrow metadata-only + gated operational backend adapter over a live [`ControllerClient`].
///
/// - Zero object/table/block data-body read methods exist.
/// - Checks `in_flight_maintenance` before suggesting or applying autonomous remediations.
/// - Propagates explicit immutable [`ExecutionContext`] per call with zero ambient mutable actor state.
#[derive(Clone)]
pub struct ControllerBackend {
    controller: ControllerClient,
}

impl ControllerBackend {
    pub fn new(controller: ControllerClient) -> Self {
        Self { controller }
    }

    pub fn controller(&self) -> &ControllerClient {
        &self.controller
    }

    /// Capture scrubbed-ready cluster metadata snapshot (plus active `in_flight_maintenance` summary).
    pub fn snapshot_metadata(&self) -> Result<serde_json::Value, String> {
        snapshot::snapshot_metadata(&self.controller)
    }

    /// Capture a live `ClusterFeatureVector` & `Tier2EvidenceDossier`-compatible snapshot
    /// Includes the newest 16 retained outbox events in ascending sequence order.
    pub fn live_decision_snapshot(&self) -> model::Result<(String, serde_json::Value)> {
        snapshot::live_decision_snapshot(&self.controller)
    }

    /// Synchronize live `in_flight_maintenance` flags from controller snapshot into
    /// `ControllerMaintenance` so planned maintenance suppresses autonomous remediation.
    pub fn sync_maintenance_markers(
        &self,
        cluster: &str,
        now_ms: u64,
    ) -> model::Result<ControllerMaintenance> {
        snapshot::sync_maintenance_markers(&self.controller, cluster, now_ms)
    }

    fn run_blocking<'a, F>(
        &'a self,
        worker_label: &'static str,
        op: F,
    ) -> BoxFuture<'a, Result<serde_json::Value, String>>
    where
        F: FnOnce(&ControllerClient) -> Result<serde_json::Value, String> + Send + 'static,
    {
        let controller = self.controller.clone();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || op(&controller))
                .await
                .map_err(|_| format!("autopilot {worker_label} worker failed"))?
        })
    }
}

impl AutopilotRuntimeBackend for ControllerBackend {
    fn snapshot_metadata(&self) -> Result<serde_json::Value, String> {
        ControllerBackend::snapshot_metadata(self)
    }

    fn live_decision_snapshot(&self) -> model::Result<(String, serde_json::Value)> {
        ControllerBackend::live_decision_snapshot(self)
    }

    fn sync_maintenance_markers(
        &self,
        cluster: &str,
        now_ms: u64,
    ) -> model::Result<ControllerMaintenance> {
        ControllerBackend::sync_maintenance_markers(self, cluster, now_ms)
    }
}

impl ClusterBackend for ControllerBackend {
    fn is_configured(&self) -> bool {
        true
    }

    fn execute_tier0<'a>(
        &'a self,
        tool: &'a Tier0Tool,
    ) -> BoxFuture<'a, Result<serde_json::Value, String>> {
        let tool = tool.clone();
        self.run_blocking("tier0", move |ctrl| {
            tier0::execute_tier0_blocking(ctrl, &tool)
        })
    }

    fn execute_tier1<'a>(
        &'a self,
        action: &'a Tier1Action,
        exec_ctx: &'a ExecutionContext,
    ) -> BoxFuture<'a, Result<serde_json::Value, String>> {
        let action = action.clone();
        let exec_ctx = exec_ctx.clone();
        self.run_blocking("tier1", move |ctrl| {
            execute_tier1_blocking(ctrl, &action, &exec_ctx)
        })
    }

    fn execute_tier2_approved<'a>(
        &'a self,
        action: &'a Tier2Action,
        exec_ctx: &'a ExecutionContext,
    ) -> BoxFuture<'a, Result<serde_json::Value, String>> {
        let exec_ctx = exec_ctx.clone();
        let action = action.clone();
        self.run_blocking("tier2", move |ctrl| {
            execute_tier2_blocking(ctrl, &action, &exec_ctx)
        })
    }

    fn seal_worm_snapshot<'a>(
        &'a self,
        action: &'a Tier1Action,
        exec_ctx: &'a ExecutionContext,
    ) -> BoxFuture<'a, Result<serde_json::Value, String>> {
        let action = action.clone();
        let exec_ctx = exec_ctx.clone();
        self.run_blocking("seal_worm_snapshot", move |ctrl| {
            seal_worm_snapshot_blocking(ctrl, &action, &exec_ctx)
        })
    }

    fn quarantine_principal<'a>(
        &'a self,
        action: &'a Tier1Action,
        exec_ctx: &'a ExecutionContext,
    ) -> BoxFuture<'a, Result<serde_json::Value, String>> {
        let action = action.clone();
        let exec_ctx = exec_ctx.clone();
        self.run_blocking("quarantine_principal", move |ctrl| {
            quarantine_principal_blocking(ctrl, &action, &exec_ctx)
        })
    }

    fn restore_worm_snapshot<'a>(
        &'a self,
        action: &'a Tier2Action,
        exec_ctx: &'a ExecutionContext,
    ) -> BoxFuture<'a, Result<serde_json::Value, String>> {
        let action = action.clone();
        let exec_ctx = exec_ctx.clone();
        self.run_blocking("restore_worm_snapshot", move |ctrl| {
            restore_worm_snapshot_blocking(ctrl, &action, &exec_ctx)
        })
    }
}

/// Test-only disconnected mock backend for pure unit tests without a live controller.
#[cfg(test)]
#[derive(Clone, Default)]
pub(crate) struct MockDisconnectedBackend;

#[cfg(test)]
impl AutopilotRuntimeBackend for MockDisconnectedBackend {
    fn snapshot_metadata(&self) -> Result<serde_json::Value, String> {
        Err("controller endpoint not configured (test mock)".to_owned())
    }

    fn live_decision_snapshot(&self) -> model::Result<(String, serde_json::Value)> {
        Ok(("default".to_owned(), serde_json::Value::Null))
    }

    fn sync_maintenance_markers(&self, _: &str, _: u64) -> model::Result<ControllerMaintenance> {
        Ok(ControllerMaintenance::new(
            0,
            0,
            0,
            std::time::Instant::now(),
            [],
        ))
    }
}

#[cfg(test)]
impl ClusterBackend for MockDisconnectedBackend {
    fn is_configured(&self) -> bool {
        false
    }

    fn execute_tier0<'a>(
        &'a self,
        tool: &'a Tier0Tool,
    ) -> BoxFuture<'a, Result<serde_json::Value, String>> {
        let name = tool.name().to_owned();
        Box::pin(async move {
            Err(format!(
                "controller endpoint not configured (test mock): {name}"
            ))
        })
    }

    fn execute_tier1<'a>(
        &'a self,
        action: &'a Tier1Action,
        _: &'a ExecutionContext,
    ) -> BoxFuture<'a, Result<serde_json::Value, String>> {
        let name = action.name().to_owned();
        Box::pin(async move {
            Err(format!(
                "controller endpoint not configured (test mock): {name}"
            ))
        })
    }

    fn execute_tier2_approved<'a>(
        &'a self,
        action: &'a Tier2Action,
        _: &'a ExecutionContext,
    ) -> BoxFuture<'a, Result<serde_json::Value, String>> {
        let name = action.name().to_owned();
        Box::pin(async move {
            Err(format!(
                "controller endpoint not configured (test mock): {name}"
            ))
        })
    }

    fn seal_worm_snapshot<'a>(
        &'a self,
        _: &'a Tier1Action,
        _: &'a ExecutionContext,
    ) -> BoxFuture<'a, Result<serde_json::Value, String>> {
        Box::pin(async { Err("controller endpoint not configured (test mock)".to_owned()) })
    }

    fn quarantine_principal<'a>(
        &'a self,
        _: &'a Tier1Action,
        _: &'a ExecutionContext,
    ) -> BoxFuture<'a, Result<serde_json::Value, String>> {
        Box::pin(async { Err("controller endpoint not configured (test mock)".to_owned()) })
    }

    fn restore_worm_snapshot<'a>(
        &'a self,
        _: &'a Tier2Action,
        _: &'a ExecutionContext,
    ) -> BoxFuture<'a, Result<serde_json::Value, String>> {
        Box::pin(async { Err("controller endpoint not configured (test mock)".to_owned()) })
    }
}
