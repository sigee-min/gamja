//! Shared native webhook + DLQ client used by both `gamja-console-user` (tenant-scoped webhooks)
//! and `gamja-console-admin` (cluster-wide hooks), with zero dependency on the admin ops proxy.

use super::{controller_unavailable, now_ms, run_blocking};
use ::hooks::{HookDispatcherConfig, HookEngine};
use contracts::events::{
    CloudEvent, EventSeverity, HookConfig, HookDeliveryRecord, HookDeliveryStatus, HookDlqPage,
    HookDlqQuery, HookUpsertRequest,
};
use model::{Error, Result};
use serde::Deserialize;
use transport::ControllerClient;

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HookTestRequest {
    #[serde(default)]
    pub hook_id: Option<String>,
    #[serde(default)]
    pub hook: Option<HookUpsertRequest>,
    #[serde(default)]
    pub summary: Option<String>,
}

/// Single owner of webhook CRUD, synthetic test delivery, and DLQ replay for both binaries.
pub struct HooksClient {
    controller: Option<ControllerClient>,
    allow_loopback_hooks: bool,
}

impl HooksClient {
    pub fn new(controller: Option<ControllerClient>, allow_loopback_hooks: bool) -> Result<Self> {
        Ok(Self {
            controller,
            allow_loopback_hooks,
        })
    }

    fn controller(&self) -> Result<&ControllerClient> {
        self.controller.as_ref().ok_or_else(controller_unavailable)
    }

    pub fn list_hooks(&self) -> Result<Vec<HookConfig>> {
        self.controller()?.list_hooks()
    }

    pub fn upsert_hook(&self, req: HookUpsertRequest) -> Result<HookConfig> {
        req.validate_with_loopback(self.allow_loopback_hooks)?;
        self.controller()?
            .upsert_hook_with_loopback(&req, self.allow_loopback_hooks)
    }

    pub fn delete_hook(&self, hook_id: &str) -> Result<serde_json::Value> {
        self.controller()?.delete_hook(hook_id)?;
        Ok(serde_json::json!({ "deleted": true, "hook_id": hook_id }))
    }

    pub async fn test_hook(&self, req: HookTestRequest) -> Result<serde_json::Value> {
        let target_id = req
            .hook
            .as_ref()
            .map(|hook| &hook.id)
            .or(req.hook_id.as_ref())
            .ok_or_else(|| Error::InvalidArgument("test_hook requires hook_id or hook".into()))?;
        let now = now_ms();
        let evt = CloudEvent::new(
            format!("test-hook-{now}"),
            "gamja-console",
            "io.gamja.hook.test",
            now,
            target_id.clone(),
            EventSeverity::Info,
            serde_json::json!({
                "summary": req.summary.unwrap_or_else(|| "Gamja Console synthetic webhook test".to_owned()),
                "hook_id": target_id,
            }),
        );
        let Some(hook) = req.hook else {
            let ctrl = self.controller()?.clone();
            let id = target_id.clone();
            let record = run_blocking("test hook worker failed", move || {
                ctrl.test_hook_with_event(&id, Some(evt))
            })
            .await?;
            return Ok(serde_json::json!({
                "ok": record.status == HookDeliveryStatus::Delivered,
                "hook_id": target_id,
                "suppressed_dedup": false,
                "skipped_filter": false,
                "skipped_circuit_open": false,
                "record": record,
                "dlq_entry": null,
            }));
        };
        // Inline tests are isolated even when concurrent requests use the same ID.
        let engine = HookEngine::new(HookDispatcherConfig {
            max_retries: 0,
            allow_loopback: self.allow_loopback_hooks,
            ..Default::default()
        })?;
        engine.upsert_hook(&hook)?;
        let report = engine.send_targeted(&hook.id, &evt, &()).await?;
        let ok = report
            .record
            .as_ref()
            .is_some_and(|r| r.status == HookDeliveryStatus::Delivered);
        Ok(serde_json::json!({
            "ok": ok,
            "hook_id": report.hook_id,
            "suppressed_dedup": report.suppressed_dedup,
            "skipped_filter": report.skipped_filter,
            "skipped_circuit_open": report.skipped_circuit_open,
            "record": report.record,
            "dlq_entry": report.dlq_entry,
        }))
    }

    pub fn list_hook_dlq(&self, query: HookDlqQuery) -> Result<HookDlqPage> {
        self.controller()?.list_hook_dlq(query)
    }

    pub async fn replay_hook_dlq(&self, entry_id: &str) -> Result<HookDeliveryRecord> {
        let ctrl = self.controller()?.clone();
        let entry_id = entry_id.to_owned();
        run_blocking("replay hook dlq worker failed", move || {
            ctrl.replay_hook_dlq(&entry_id)
        })
        .await
    }
}
