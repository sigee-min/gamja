//! Webhook payload formatting, HMAC signing, exponential-backoff HTTP delivery, and dispatch.

use super::{HookDispatchReport, HookEngine, filter::matches_hook_filter};
use crate::{
    format::{format_hook_payload_with_secret, resolve_pagerduty_routing_key},
    secret::{GAMJA_SIGNATURE_HEADER, sign_hmac_sha256},
};
use contracts::{
    SecretString,
    events::{
        CloudEvent, HookConfig, HookDeliveryRecord, HookDeliveryStatus, HookDlqEntry,
        HookTargetPreset,
    },
};
use model::{Error, ExponentialBackoff, Result};
use std::sync::atomic::Ordering;
use transport::http_client::{Bytes, HttpRequest};

#[derive(Clone, Copy)]
pub(super) enum Mode {
    Automatic(u64),
    Replay(u64),
    Test,
}

enum HookGateOutcome {
    Deliver(std::sync::Arc<HookConfig>, Option<SecretString>, u64),
    SkippedFilter,
    SuppressedDedup,
    SkippedCircuitOpen(u64),
}

struct DeliveryOutcome {
    attempts: u32,
    http_status: Option<u16>,
    error: Option<String>,
}

impl DeliveryOutcome {
    fn into_report(
        self,
        hook_id: &str,
        event: &CloudEvent,
        now_ms: u64,
        id_suffix: String,
        incarnation: u64,
    ) -> HookDispatchReport {
        let Self {
            attempts,
            http_status,
            error,
        } = self;
        HookDispatchReport {
            hook_id: hook_id.to_owned(),
            suppressed_dedup: false,
            skipped_filter: false,
            skipped_circuit_open: attempts == 0,
            record: (attempts > 0).then(|| HookDeliveryRecord {
                delivery_id: format!("del-{id_suffix}"),
                hook_id: hook_id.to_owned(),
                event_id: event.id.clone(),
                event_type: event.event_type.clone(),
                status: if error.is_some() {
                    HookDeliveryStatus::DeadLetter
                } else {
                    HookDeliveryStatus::Delivered
                },
                attempt: attempts,
                http_status,
                error: error.clone(),
                updated_at_ms: now_ms,
            }),
            dlq_entry: error.map(|last_error| HookDlqEntry {
                incarnation,
                entry_id: format!("dlq-{id_suffix}"),
                hook_id: hook_id.to_owned(),
                event: event.clone(),
                attempts,
                last_error,
                last_http_status: http_status,
                failed_at_ms: now_ms,
            }),
        }
    }
}

struct ProbeLeaseGuard<'a> {
    engine: &'a HookEngine,
    hook_id: &'a str,
    incarnation: u64,
    armed: bool,
}

impl Drop for ProbeLeaseGuard<'_> {
    fn drop(&mut self) {
        if self.armed
            && let Some(hook) = self
                .engine
                .lock_state()
                .hooks
                .get_mut(self.hook_id)
                .filter(|h| h.incarnation == self.incarnation)
        {
            hook.circuit.release_probe();
        }
    }
}

struct DeliverySendParams<'a> {
    preset: HookTargetPreset,
    url: &'a str,
    event: &'a CloudEvent,
    payload_bytes: Bytes,
    secret: Option<&'a SecretString>,
    signature: Option<&'a str>,
}

impl HookEngine {
    pub(super) async fn dispatch_to_hook(
        &self,
        hook_id: &str,
        event: &CloudEvent,
        now_ms: u64,
        mode: Mode,
        progress: &impl super::DeliveryProgress,
    ) -> Result<HookDispatchReport> {
        progress.check_active()?;
        let (config, secret, incarnation) = match self
            .gate_hook_delivery(hook_id, event, now_ms, mode)?
        {
            HookGateOutcome::Deliver(config, secret, incarnation) => (config, secret, incarnation),
            HookGateOutcome::SkippedFilter => {
                return Ok(HookDispatchReport::skipped_filter(hook_id));
            }
            HookGateOutcome::SuppressedDedup => {
                return Ok(HookDispatchReport::suppressed_dedup(hook_id));
            }
            HookGateOutcome::SkippedCircuitOpen(incarnation) => {
                return Ok(DeliveryOutcome {
                    attempts: 0,
                    http_status: None,
                    error: Some(format!("circuit open: hook {hook_id}")),
                }
                .into_report(
                    hook_id,
                    event,
                    now_ms,
                    self.next_id_suffix(),
                    incarnation,
                ));
            }
        };

        let mut probe_guard = ProbeLeaseGuard {
            engine: self,
            hook_id,
            incarnation,
            armed: true,
        };
        let payload_bytes = serialize_payload(&config, event, secret.as_ref())?;
        let signature = sign_payload(secret.as_ref(), &payload_bytes);
        contracts::events::validate_hook_url_with_loopback(
            &config.url,
            self.config.allow_loopback,
        )?;
        let outcome = self
            .send_with_retries(
                &DeliverySendParams {
                    preset: config.preset,
                    url: &config.url,
                    event,
                    payload_bytes,
                    secret: secret.as_ref(),
                    signature: signature.as_deref(),
                },
                progress,
            )
            .await?;

        // A request already in flight may finish after demotion. Release the
        // probe without mutating the successor's circuit or dedup state.
        progress.check_active()?;
        let id_suffix = self.next_id_suffix();
        self.lock_state().record_circuit_result(
            incarnation,
            hook_id,
            now_ms,
            outcome.error.is_none(),
        );
        probe_guard.armed = false;
        Ok(outcome.into_report(hook_id, event, now_ms, id_suffix, incarnation))
    }

    fn next_id_suffix(&self) -> String {
        let seq = self.seq.fetch_add(1, Ordering::Relaxed);
        format!("{:x}-{seq}", self.instance_tag)
    }

    fn gate_hook_delivery(
        &self,
        hook_id: &str,
        event: &CloudEvent,
        now_ms: u64,
        mode: Mode,
    ) -> Result<HookGateOutcome> {
        let mut state = self.lock_state();
        let hook = state.hooks.get(hook_id).ok_or(Error::NotFound)?;
        if let Mode::Replay(i) = mode
            && i != hook.incarnation
        {
            return Err(Error::InvalidArgument(
                "dead letter belongs to another hook registration".into(),
            ));
        }
        if let Mode::Automatic(i) = mode
            && i != hook.incarnation
        {
            return Err(Error::outcome_unknown(
                "hook registration changed during dispatch",
            ));
        }
        if matches!(mode, Mode::Automatic(_))
            && (!hook.config.enabled
                || !matches_hook_filter(&hook.config.id, &hook.config.filter, event))
        {
            return Ok(HookGateOutcome::SkippedFilter);
        }
        let dedup_window_secs = hook.config.dedup_window_secs;
        if matches!(mode, Mode::Automatic(_))
            && state.suppressed(hook_id, event, dedup_window_secs, now_ms)
        {
            return Ok(HookGateOutcome::SuppressedDedup);
        }
        let hook_mut = state.hooks.get_mut(hook_id).ok_or(Error::NotFound)?;
        if !hook_mut.circuit.allow_request(now_ms) {
            return Ok(HookGateOutcome::SkippedCircuitOpen(hook_mut.incarnation));
        }
        Ok(HookGateOutcome::Deliver(
            hook_mut.config.clone(),
            hook_mut.secret.clone(),
            hook_mut.incarnation,
        ))
    }

    async fn send_with_retries(
        &self,
        params: &DeliverySendParams<'_>,
        progress: &impl super::DeliveryProgress,
    ) -> Result<DeliveryOutcome> {
        let total_attempts = self.config.max_retries.saturating_add(1);
        let mut backoff = ExponentialBackoff::from_millis(
            self.config.base_backoff_ms,
            self.config.max_backoff_ms,
        );
        let mut attempts = 0;
        loop {
            attempts += 1;
            let req = build_delivery_request(params);
            progress.check_active()?;
            let response = match req {
                Ok(req) => self.http.send(req).await.map_err(|err| err.to_string()),
                Err(err) => Err(err.to_string()),
            };
            let (http_status, error) = match response {
                Ok(resp) => {
                    let code = resp.status.as_u16();
                    (
                        Some(code),
                        (!resp.status.is_success()).then(|| format!("HTTP {code}")),
                    )
                }
                Err(err) => (None, Some(format!("transport error: {err}"))),
            };
            if error.is_none() || attempts == total_attempts {
                return Ok(DeliveryOutcome {
                    attempts,
                    http_status,
                    error,
                });
            }
            progress.check_active()?;
            let delay = backoff.next_delay();
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
        }
    }
}

fn build_delivery_request(params: &DeliverySendParams<'_>) -> Result<HttpRequest> {
    let mut req = HttpRequest::post(params.url)
        .header("Content-Type", "application/json")?
        .header("X-Gamja-Event-Id", &params.event.id)?
        .header("X-Gamja-Event-Type", &params.event.event_type)?;
    if let Some(sig) = params.signature {
        req = req.header(GAMJA_SIGNATURE_HEADER, sig)?;
    }
    let secret_str = params
        .secret
        .map(SecretString::expose_secret)
        .filter(|s| !s.is_empty());
    match params.preset {
        HookTargetPreset::Opsgenie => {
            if let Some(api_key) = secret_str {
                let auth_val = if api_key.starts_with("GenieKey ") {
                    api_key.to_owned()
                } else {
                    format!("GenieKey {api_key}")
                };
                req = req.header("Authorization", &auth_val)?;
            }
        }
        HookTargetPreset::PagerDuty => {
            if let Some(routing_key) = resolve_pagerduty_routing_key(params.event, secret_str) {
                req = req.header("X-Routing-Key", routing_key)?;
            }
        }
        HookTargetPreset::Webhook
        | HookTargetPreset::Slack
        | HookTargetPreset::Discord
        | HookTargetPreset::Teams => {}
    }
    Ok(req.body(params.payload_bytes.clone()))
}

fn serialize_payload(
    config: &HookConfig,
    event: &CloudEvent,
    secret: Option<&SecretString>,
) -> Result<Bytes> {
    let payload_value = format_hook_payload_with_secret(
        config.preset,
        event,
        secret
            .map(SecretString::expose_secret)
            .filter(|s| !s.is_empty()),
    )?;
    serde_json::to_vec(&payload_value)
        .map(Bytes::from)
        .map_err(|e| Error::invalid_input("failed to serialize hook payload", e))
}

fn sign_payload(secret: Option<&SecretString>, payload_bytes: &[u8]) -> Option<String> {
    secret
        .map(SecretString::expose_secret)
        .filter(|s| !s.is_empty())
        .map(|s| sign_hmac_sha256(s.as_bytes(), payload_bytes))
}
