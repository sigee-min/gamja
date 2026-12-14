//! Webhook payload formatting, HMAC signing, exponential-backoff HTTP delivery, and dispatch.

use super::{HookDispatchReport, HookEngine, filter::matches_hook_filter, state::DeliveryOutcome};
use crate::{
    error::{HookError, Result},
    format::{format_hook_payload_with_secret, resolve_pagerduty_routing_key},
    secret::{GAMJA_SIGNATURE_HEADER, sign_hmac_sha256},
};
use contracts::{
    SecretString,
    events::{CloudEvent, HookConfig, HookTargetPreset},
};
use model::ExponentialBackoff;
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
                return Ok(HookDispatchReport::deferred_circuit_open(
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
        contracts::events::validate_hook_url_with_loopback(&config.url, self.config.allow_loopback)
            .map_err(|e| HookError::InvalidArgument(e.to_string()))?;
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
        let mut state = self.lock_state();
        probe_guard.armed = false;
        Ok(state.record_delivery_outcome(incarnation, hook_id, event, &id_suffix, now_ms, outcome))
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
        let hook = state
            .hooks
            .get(hook_id)
            .ok_or_else(|| HookError::NotFound(format!("hook {hook_id} not found")))?;
        if let Mode::Replay(i) = mode
            && i != hook.incarnation
        {
            return Err(HookError::InvalidArgument(
                "dead letter belongs to another hook registration".into(),
            ));
        }
        if let Mode::Automatic(i) = mode
            && i != hook.incarnation
        {
            return Err(HookError::Internal(
                "hook registration changed during dispatch".into(),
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
        let hook_mut = state
            .hooks
            .get_mut(hook_id)
            .ok_or_else(|| HookError::NotFound(format!("hook {hook_id} not found")))?;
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
        let mut last_http_status = None;
        let mut last_error = String::new();
        let mut delivered = false;
        let mut attempts_run = 0u32;

        for attempt in 1..=total_attempts {
            attempts_run = attempt;
            let req = build_delivery_request(params);

            progress.check_active()?;
            match req {
                Ok(req) => match self.http.send(req).await {
                    Ok(resp) => {
                        let code = resp.status.as_u16();
                        last_http_status = Some(code);
                        if resp.status.is_success() {
                            delivered = true;
                            break;
                        }
                        last_error = format!("HTTP {code}");
                    }
                    Err(err) => {
                        last_http_status = None;
                        last_error = format!("transport error: {err}");
                    }
                },
                Err(err) => {
                    last_http_status = None;
                    last_error = format!("transport error: {err}");
                }
            }

            if attempt < total_attempts {
                progress.check_active()?;
                let delay = backoff.next_delay();
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
            }
        }

        Ok(DeliveryOutcome {
            delivered,
            attempts_run,
            last_http_status,
            last_error,
        })
    }
}

fn build_delivery_request(
    params: &DeliverySendParams<'_>,
) -> std::result::Result<HttpRequest, model::Error> {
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
        .map_err(|e| HookError::InvalidArgument(format!("failed to serialize hook payload: {e}")))
}

fn sign_payload(secret: Option<&SecretString>, payload_bytes: &[u8]) -> Option<String> {
    secret
        .map(SecretString::expose_secret)
        .filter(|s| !s.is_empty())
        .map(|s| sign_hmac_sha256(s.as_bytes(), payload_bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secret::verify_hmac_sha256;
    use contracts::events::EventSeverity;

    fn event() -> CloudEvent {
        CloudEvent::new(
            "evt-1",
            "gamja/hooks",
            "io.gamja.test",
            1_700_000_000_000,
            "test",
            EventSeverity::Info,
            serde_json::json!({"message": "감자"}),
        )
    }

    #[test]
    fn retry_requests_share_the_signed_payload() {
        let event = event();
        let config = HookConfig {
            id: "hook".into(),
            name: "test".into(),
            preset: HookTargetPreset::Webhook,
            url: "https://example.com/hook".into(),
            secret_masked: None,
            enabled: true,
            dedup_window_secs: 0,
            filter: Default::default(),
        };
        let secret = SecretString::new("test-key");
        let payload_bytes = serialize_payload(&config, &event, Some(&secret)).unwrap();
        let signature = sign_payload(Some(&secret), &payload_bytes).unwrap();
        let params = DeliverySendParams {
            preset: config.preset,
            url: &config.url,
            event: &event,
            payload_bytes,
            secret: Some(&secret),
            signature: Some(&signature),
        };
        let attempts = [(); 3].map(|_| build_delivery_request(&params).unwrap());
        for request in &attempts {
            assert_eq!(request.body.as_ptr(), params.payload_bytes.as_ptr());
            assert_eq!(request.body, params.payload_bytes);
            let header = request.headers[GAMJA_SIGNATURE_HEADER].to_str().unwrap();
            assert_eq!(header, signature);
            assert!(verify_hmac_sha256(b"test-key", &request.body, header));
        }
    }

    #[test]
    fn invalid_signature_header_is_rejected_and_unsigned_body_is_shared() {
        let event = event();
        let mut params = DeliverySendParams {
            preset: HookTargetPreset::Webhook,
            url: "https://example.com/hook",
            event: &event,
            payload_bytes: Bytes::from_static(b"{}"),
            secret: None,
            signature: Some("invalid\nheader"),
        };
        assert!(build_delivery_request(&params).is_err());
        params.signature = None;
        let request = build_delivery_request(&params).unwrap();
        assert!(!request.headers.contains_key(GAMJA_SIGNATURE_HEADER));
        assert_eq!(request.body.as_ptr(), params.payload_bytes.as_ptr());
    }
}
