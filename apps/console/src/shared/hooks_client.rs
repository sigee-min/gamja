//! Shared native webhook + DLQ client used by both `gamja-console-user` (tenant-scoped webhooks)
//! and `gamja-console-admin` (cluster-wide hooks), with zero dependency on the admin ops proxy.

use super::{controller_unavailable, now_ms, proxy_transport::ProxyTransport};
use ::hooks::{HookDispatcherConfig, HookEngine};
use contracts::events::{
    CloudEvent, EventSeverity, HookConfig, HookDeliveryRecord, HookDeliveryStatus, HookDlqPage,
    HookDlqQuery, HookUpsertRequest,
};
use model::{Error, Result};
use serde::Deserialize;
use std::{future::Future, pin::Pin, sync::Arc};
use transport::ControllerClient;

/// Boxed `Send` future returned by asynchronous hook-backend methods.
pub type HooksFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T>> + Send + 'a>>;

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

/// Native webhook and dead-letter queue capability: CRUD, saved test delivery, synthetic test event
/// recording, and DLQ replay.
pub trait OpsHooksBackend: Send + Sync {
    fn list_hooks(&self) -> Result<Vec<HookConfig>>;
    fn upsert_hook(&self, req: &HookUpsertRequest) -> Result<HookConfig>;
    fn delete_hook(&self, hook_id: &str) -> Result<()>;
    fn test_saved_hook<'a>(
        &'a self,
        hook_id: &'a str,
        event: CloudEvent,
    ) -> HooksFuture<'a, HookDeliveryRecord>;
    fn list_hook_dlq(&self, query: HookDlqQuery) -> Result<HookDlqPage>;
    fn replay_hook_dlq<'a>(&'a self, entry_id: &'a str) -> HooksFuture<'a, HookDeliveryRecord>;
    fn record_synthetic_event(&self, event: CloudEvent);
}

/// Controller-backed hooks strategy.
struct ControllerHooksBackend {
    controller: ControllerClient,
    allow_loopback_hooks: bool,
}

impl OpsHooksBackend for ControllerHooksBackend {
    fn list_hooks(&self) -> Result<Vec<HookConfig>> {
        self.controller.list_hooks()
    }

    fn upsert_hook(&self, req: &HookUpsertRequest) -> Result<HookConfig> {
        self.controller
            .upsert_hook_with_loopback(req, self.allow_loopback_hooks)
    }

    fn delete_hook(&self, hook_id: &str) -> Result<()> {
        self.controller.delete_hook(hook_id)
    }

    fn test_saved_hook<'a>(
        &'a self,
        hook_id: &'a str,
        event: CloudEvent,
    ) -> HooksFuture<'a, HookDeliveryRecord> {
        let ctrl = self.controller.clone();
        let id = hook_id.to_owned();
        Box::pin(async move {
            ProxyTransport::run_blocking("test hook worker failed", move || {
                ctrl.test_hook_with_event(&id, Some(event))
            })
            .await
        })
    }

    fn list_hook_dlq(&self, query: HookDlqQuery) -> Result<HookDlqPage> {
        self.controller.list_hook_dlq(query)
    }

    fn replay_hook_dlq<'a>(&'a self, entry_id: &'a str) -> HooksFuture<'a, HookDeliveryRecord> {
        let ctrl = self.controller.clone();
        let entry_id = entry_id.to_owned();
        Box::pin(async move {
            ProxyTransport::run_blocking("replay hook dlq worker failed", move || {
                ctrl.replay_hook_dlq(&entry_id)
            })
            .await
        })
    }

    fn record_synthetic_event(&self, _event: CloudEvent) {}
}

/// Fail-closed hooks strategy used without a cluster controller (`503 Service Unavailable`).
struct UnavailableHooksBackend;

impl OpsHooksBackend for UnavailableHooksBackend {
    fn list_hooks(&self) -> Result<Vec<HookConfig>> {
        Err(controller_unavailable())
    }

    fn upsert_hook(&self, _req: &HookUpsertRequest) -> Result<HookConfig> {
        Err(controller_unavailable())
    }

    fn delete_hook(&self, _hook_id: &str) -> Result<()> {
        Err(controller_unavailable())
    }

    fn test_saved_hook<'a>(
        &'a self,
        _hook_id: &'a str,
        _event: CloudEvent,
    ) -> HooksFuture<'a, HookDeliveryRecord> {
        Box::pin(async { Err(controller_unavailable()) })
    }

    fn list_hook_dlq(&self, _query: HookDlqQuery) -> Result<HookDlqPage> {
        Err(controller_unavailable())
    }

    fn replay_hook_dlq<'a>(&'a self, _entry_id: &'a str) -> HooksFuture<'a, HookDeliveryRecord> {
        Box::pin(async { Err(controller_unavailable()) })
    }

    fn record_synthetic_event(&self, _event: CloudEvent) {}
}

/// Single owner of webhook CRUD, synthetic test delivery, and DLQ replay for both binaries.
pub struct HooksClient {
    backend: Arc<dyn OpsHooksBackend>,
    allow_loopback_hooks: bool,
}

impl HooksClient {
    pub fn new(controller: Option<ControllerClient>, allow_loopback_hooks: bool) -> Result<Self> {
        let backend: Arc<dyn OpsHooksBackend> = match controller {
            Some(controller) => Arc::new(ControllerHooksBackend {
                controller,
                allow_loopback_hooks,
            }),
            None => Arc::new(UnavailableHooksBackend),
        };
        Ok(Self::with_backend(backend, allow_loopback_hooks))
    }

    pub fn with_backend(backend: Arc<dyn OpsHooksBackend>, allow_loopback_hooks: bool) -> Self {
        Self {
            backend,
            allow_loopback_hooks,
        }
    }

    pub fn list_hooks(&self) -> Result<Vec<HookConfig>> {
        self.backend.list_hooks()
    }

    pub fn upsert_hook(&self, req: HookUpsertRequest) -> Result<HookConfig> {
        req.validate_with_loopback(self.allow_loopback_hooks)?;
        self.backend.upsert_hook(&req)
    }

    pub fn delete_hook(&self, hook_id: &str) -> Result<serde_json::Value> {
        self.backend.delete_hook(hook_id)?;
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
            let record = self.backend.test_saved_hook(target_id, evt).await?;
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
        self.backend.record_synthetic_event(evt.clone());
        let report = engine.send_test_event(&hook.id, &evt).await?;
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
        self.backend.list_hook_dlq(query)
    }

    pub async fn replay_hook_dlq(&self, entry_id: &str) -> Result<HookDeliveryRecord> {
        self.backend.replay_hook_dlq(entry_id).await
    }
}

