#![forbid(unsafe_code)]
//! Native Hook & Alert Engine: stateless delivery worker providing filtering, dedup suppression,
//! circuit breaking, exponential backoff retries, and `transport::http_client` HTTP/TLS dispatch.
//! Persistent DLQ authority lives exclusively in `gamja-controller`'s Raft-replicated `HOOK_DLQ`.

mod config;
mod delivery;
mod filter;
mod pending;
mod state;
pub use pending::DeliveryProgress;
#[cfg(test)]
mod tests;

pub use config::{DEFAULT_MAX_DEDUP_ENTRIES, HookDispatchReport, HookDispatcherConfig};
pub use filter::wildcard_match;

use crate::{
    circuit::{CircuitBreaker, CircuitState},
    error::{HookError, Result},
};
use contracts::events::{CloudEvent, HookConfig, HookDlqEntry, HookEventFilter, HookUpsertRequest};
use model::time::now_ms;
use parking_lot::Mutex;
use state::{EngineState, RegisteredHook};
use std::collections::BTreeMap;
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};
use transport::http_client::{
    HostResolver, HttpClient, HttpClientConfig, SsrfSafeResolver, TlsMode,
};

const MAX_CONCURRENT_FANOUT: usize = 16;
static NEXT_ENGINE_INSTANCE: AtomicU64 = AtomicU64::new(1);

/// Stateless Hook & Alert delivery worker supporting presets, HMAC signing, dedup, and circuit breaking.
///
/// Failed deliveries are returned as [`HookDispatchReport::dlq_entry`] so the owning control plane
/// (Raft `HOOK_DLQ`) acts as the sole persistent DLQ authority.
#[derive(Clone)]
pub struct HookEngine {
    pub(super) config: HookDispatcherConfig,
    pub(super) http: HttpClient,
    state: Arc<Mutex<EngineState>>,
    pub(super) seq: Arc<AtomicU64>,
    pub(super) instance_tag: u64,
}

/// Canonical alias for [`HookEngine`].
pub type HookDispatcher = HookEngine;

/// A resolved signing key must never be a redaction or a public preview.
/// Every nonempty preview is unchanged by masking it again.
pub fn validate_resolved_secret(req: &HookUpsertRequest) -> Result<()> {
    if let Some(secret) = &req.secret {
        let raw = secret.expose_secret();
        if raw == contracts::REDACTED
            || (!raw.is_empty() && contracts::events::mask_secret(raw) == raw)
        {
            return Err(HookError::InvalidArgument(
                "unresolved hook secret placeholder".into(),
            ));
        }
    }
    Ok(())
}

impl HookEngine {
    pub fn new(config: HookDispatcherConfig) -> Result<Self> {
        let resolver = Arc::new(SsrfSafeResolver::new(config.allow_loopback));
        Self::build(config, resolver)
    }

    /// Construct a [`HookEngine`] wrapping `inner_resolver` inside [`SsrfSafeResolver`]
    /// so every resolved IP is still validated and pinned against SSRF ranges.
    pub fn with_host_resolver(
        config: HookDispatcherConfig,
        inner_resolver: Arc<dyn HostResolver>,
    ) -> Result<Self> {
        let resolver = Arc::new(SsrfSafeResolver::with_inner(
            config.allow_loopback,
            inner_resolver,
        ));
        Self::build(config, resolver)
    }

    fn build(config: HookDispatcherConfig, resolver: Arc<SsrfSafeResolver>) -> Result<Self> {
        let http = HttpClient::new(HttpClientConfig {
            tls: TlsMode::WebPki,
            https_only: !config.allow_loopback,
            request_timeout: config.request_timeout,
            max_response_bytes: 1024 * 1024,
            resolver: Some(resolver),
            ..HttpClientConfig::default()
        })
        .map_err(|e| HookError::Http(format!("failed to build HTTP client: {e}")))?;
        let instance_id = NEXT_ENGINE_INSTANCE.fetch_add(1, Ordering::Relaxed);
        let instance_tag = ((now_ms() & 0xffff_ffff) << 16) | (instance_id & 0xffff);
        Ok(Self {
            config,
            http,
            state: Arc::new(Mutex::new(EngineState::default())),
            seq: Arc::new(AtomicU64::new(1)),
            instance_tag,
        })
    }

    /// Monotonically advance the internal delivery/DLQ sequence floor (e.g., from persisted Raft metadata).
    pub fn seed_seq(&self, min_next_seq: u64) {
        self.seq.fetch_max(min_next_seq.max(1), Ordering::AcqRel);
    }

    fn lock_state(&self) -> parking_lot::MutexGuard<'_, EngineState> {
        self.state.lock()
    }

    fn registration(&self, req: &HookUpsertRequest, incarnation: u64) -> Result<RegisteredHook> {
        req.validate_with_loopback(self.config.allow_loopback)
            .map_err(|e| HookError::InvalidArgument(e.to_string()))?;
        validate_resolved_secret(req)?;
        Ok(RegisteredHook {
            incarnation,
            config: Arc::new(req.to_masked_config()),
            secret: req.secret.clone(),
            circuit: CircuitBreaker::new(self.config.circuit_breaker),
        })
    }

    /// Install one complete standalone configuration. Only Raft apply resolves patches.
    pub fn upsert_hook(&self, req: &HookUpsertRequest) -> Result<HookConfig> {
        let mut hook = self.registration(req, 0)?;
        let mut state = self.lock_state();
        if let Some(existing) = state.hooks.get(&req.id) {
            hook.incarnation = existing.incarnation;
            hook.circuit = existing.circuit.clone();
        } else {
            // Standalone registrations have no Raft creation revision. Never
            // reuse the deleted registration's identity on a new upsert.
            hook.incarnation = getrandom::u64().map_err(|e| HookError::Internal(e.to_string()))?;
        }
        let config = (*hook.config).clone();
        state.enabled = None;
        state.hooks.insert(req.id.clone(), hook);
        Ok(config)
    }

    /// Publish a complete catalog in one swap. Validation never touches live state.
    pub fn install_snapshot<'a>(
        &self,
        registrations: impl IntoIterator<Item = (&'a HookUpsertRequest, u64)>,
    ) -> Result<()> {
        let mut next = BTreeMap::new();
        for (req, incarnation) in registrations {
            let hook = self.registration(req, incarnation)?;
            if next.insert(req.id.clone(), hook).is_some() {
                return Err(HookError::InvalidArgument("duplicate hook id".into()));
            }
        }
        self.lock_state().replace_hooks(next);
        Ok(())
    }

    pub fn remove_hook(&self, hook_id: &str) -> Result<bool> {
        let mut state = self.lock_state();
        state.enabled = None;
        state.forget_hook(hook_id);
        Ok(state.hooks.remove(hook_id).is_some())
    }

    pub fn get_hook(&self, hook_id: &str) -> Option<HookConfig> {
        self.state
            .lock()
            .hooks
            .get(hook_id)
            .map(|h| (*h.config).clone())
    }

    pub fn list_hooks(&self) -> Vec<HookConfig> {
        self.state
            .lock()
            .hooks
            .values()
            .map(|h| (*h.config).clone())
            .collect()
    }

    pub fn circuit_state(&self, hook_id: &str) -> Option<CircuitState> {
        self.state
            .lock()
            .hooks
            .get(hook_id)
            .map(|h| h.circuit.state())
    }

    pub fn dedup_cache_len(&self) -> usize {
        self.state.lock().dedup_cache_len()
    }

    /// Evaluate whether `event` matches `filter` (`min_severity`, `event_types`, `subjects`, `tenant_scope`).
    pub fn matches_filter(filter: &HookEventFilter, event: &CloudEvent) -> bool {
        filter::matches_event_filter(filter, event)
    }

    /// Evaluate whether `event` matches `hook`'s canonical tenant scope binding and event filter.
    pub fn matches_hook(hook: &HookConfig, event: &CloudEvent) -> bool {
        filter::matches_hook_filter(&hook.id, &hook.filter, event)
    }

    /// Dispatch `event` to all matching enabled hooks using current wall-clock time.
    pub async fn dispatch_event(&self, event: &CloudEvent) -> Result<Vec<HookDispatchReport>> {
        self.dispatch_event_at(event, now_ms()).await
    }

    /// Dispatch `event` to all matching enabled hooks using caller-supplied `now_ms`.
    pub async fn dispatch_event_at(
        &self,
        event: &CloudEvent,
        now_ms: u64,
    ) -> Result<Vec<HookDispatchReport>> {
        self.dispatch_with_progress(event, now_ms, ()).await
    }

    /// Drain every admitted target, even if one sibling fails to commit.
    pub async fn dispatch_with_progress<P: DeliveryProgress>(
        &self,
        event: &CloudEvent,
        now_ms: u64,
        progress: P,
    ) -> Result<Vec<HookDispatchReport>> {
        let mut reports = Vec::new();
        self.fanout(event, now_ms, progress, Some(&mut reports))
            .await?;
        Ok(reports.into_iter().flatten().collect())
    }

    /// The outbox owns durable progress, so it need not retain an O(hooks)
    /// report list while waiting for the last target.
    pub async fn dispatch_outbox<P: DeliveryProgress>(
        &self,
        event: &CloudEvent,
        now_ms: u64,
        progress: P,
    ) -> Result<()> {
        self.fanout(event, now_ms, progress, None).await
    }

    async fn fanout<P: DeliveryProgress>(
        &self,
        event: &CloudEvent,
        now_ms: u64,
        progress: P,
        mut ordered: Option<&mut Vec<Option<HookDispatchReport>>>,
    ) -> Result<()> {
        event
            .validate()
            .map_err(|e| HookError::InvalidArgument(e.to_string()))?;
        // Take one immutable registry image. Filter outside the lock and
        // reserve only matches; the live gate still rechecks before sending.
        let enabled = self.lock_state().enabled();
        let mut pending = enabled.iter().enumerate();
        let mut failure = None;
        let mut cancelled = false;
        let mut join_set = tokio::task::JoinSet::new();
        let shared_event = std::cell::OnceCell::new();

        loop {
            let mut available = if cancelled {
                0
            } else {
                MAX_CONCURRENT_FANOUT - join_set.len()
            };
            while available > 0
                && let Some((idx, (cfg, incarnation))) = pending.next()
            {
                if !Self::matches_hook(cfg, event) {
                    if let Some(reports) = &mut ordered {
                        reports.push(Some(HookDispatchReport::skipped_filter(&cfg.id)));
                    }
                    continue;
                }
                available -= 1;
                if let Some(reports) = &mut ordered {
                    reports.push(None);
                }
                let hook_id = cfg.id.clone();
                let incarnation = *incarnation;
                if let Err(err) = progress.check_active() {
                    failure.get_or_insert(err);
                    // Drain already admitted work without scheduling another target.
                    cancelled = true;
                    break;
                }
                let progress = progress.clone();
                let engine = self.clone();
                let event = Arc::clone(shared_event.get_or_init(|| Arc::new(event.clone())));
                join_set.spawn(async move {
                    engine
                        .dispatch_reserved(&hook_id, incarnation, &event, now_ms, progress)
                        .await
                        .map(|report| (idx, report))
                });
            }
            let Some(res) = join_set.join_next().await else {
                break;
            };
            match res.unwrap_or_else(|e| {
                Err(HookError::Internal(format!("hook fanout task failed: {e}")))
            }) {
                Ok((idx, report)) => {
                    if let Some(reports) = &mut ordered {
                        reports[idx] = Some(report);
                    }
                }
                Err(err) => {
                    failure.get_or_insert(err);
                }
            }
        }

        if let Some(err) = failure {
            return Err(err);
        }
        Ok(())
    }

    /// Deliver a test or targeted event to a specific hook, bypassing filter & dedup checks.
    pub async fn send_test_event(
        &self,
        hook_id: &str,
        event: &CloudEvent,
    ) -> Result<HookDispatchReport> {
        self.send_targeted(hook_id, event, &()).await
    }

    /// Manual targeting bypasses filters but still requires a live dispatch authority.
    pub async fn send_targeted(
        &self,
        hook_id: &str,
        event: &CloudEvent,
        progress: &impl DeliveryProgress,
    ) -> Result<HookDispatchReport> {
        event
            .validate()
            .map_err(|e| HookError::InvalidArgument(e.to_string()))?;
        self.dispatch_to_hook(hook_id, event, now_ms(), delivery::Mode::Test, progress)
            .await
    }

    /// Replay a persisted [`HookDlqEntry`] supplied by the external DLQ authority using current time.
    pub async fn replay_dlq_entry(&self, entry: &HookDlqEntry) -> Result<HookDispatchReport> {
        self.replay_dlq_entry_at(entry, now_ms()).await
    }

    /// Replay a persisted [`HookDlqEntry`] at caller-supplied `now_ms`.
    ///
    /// On repeated failure, preserves `entry.entry_id` and accumulates `entry.attempts` on
    /// `report.dlq_entry` so the caller can atomically update Raft `HOOK_DLQ`.
    pub async fn replay_dlq_entry_at(
        &self,
        entry: &HookDlqEntry,
        now_ms: u64,
    ) -> Result<HookDispatchReport> {
        entry
            .event
            .validate()
            .map_err(|e| HookError::InvalidArgument(e.to_string()))?;
        let incarnation = entry.incarnation.ok_or_else(|| {
            HookError::InvalidArgument("dead letter has no registration identity".into())
        })?;
        let mut report = self
            .dispatch_to_hook(
                &entry.hook_id,
                &entry.event,
                now_ms,
                delivery::Mode::Replay(incarnation),
                &(),
            )
            .await?;
        if report.skipped_circuit_open {
            return Err(HookError::CircuitOpen(format!(
                "hook {} circuit breaker is open during DLQ replay",
                entry.hook_id
            )));
        }
        if let Some(ref mut next_dlq) = report.dlq_entry {
            next_dlq.entry_id = entry.entry_id.clone();
            next_dlq.attempts = entry.attempts.saturating_add(next_dlq.attempts);
        }
        Ok(report)
    }
}
