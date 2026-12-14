//! Hook engine configuration, dispatch report types, and clock helpers.

use crate::circuit::CircuitBreakerConfig;
use contracts::events::{CloudEvent, HookDeliveryRecord, HookDlqEntry};
use std::time::Duration;

/// Default hard cap for the in-memory deduplication cache.
pub const DEFAULT_MAX_DEDUP_ENTRIES: usize = 10_000;

/// Configuration for [`super::HookEngine`].
#[derive(Clone, Debug)]
pub struct HookDispatcherConfig {
    pub max_retries: u32,
    pub base_backoff_ms: u64,
    pub max_backoff_ms: u64,
    pub request_timeout: Duration,
    pub circuit_breaker: CircuitBreakerConfig,
    pub max_dedup_entries: usize,
    /// Explicitly opt in to loopback (`127.0.0.1` / `::1` / `localhost`) targets for local dev/tests.
    /// Must remain `false` in production.
    pub allow_loopback: bool,
}

impl Default for HookDispatcherConfig {
    fn default() -> Self {
        Self {
            max_retries: 3,
            base_backoff_ms: 50,
            max_backoff_ms: 2_000,
            request_timeout: Duration::from_secs(5),
            circuit_breaker: CircuitBreakerConfig::default(),
            max_dedup_entries: DEFAULT_MAX_DEDUP_ENTRIES,
            allow_loopback: false,
        }
    }
}

/// Per-hook outcome from dispatching a [`contracts::events::CloudEvent`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HookDispatchReport {
    pub hook_id: String,
    pub suppressed_dedup: bool,
    pub skipped_filter: bool,
    /// Deferred without an HTTP attempt. The DLQ entry remains in this
    /// report until the external progress authority confirms its commit.
    pub skipped_circuit_open: bool,
    pub record: Option<HookDeliveryRecord>,
    pub dlq_entry: Option<HookDlqEntry>,
}

impl HookDispatchReport {
    pub(super) fn skipped_filter(hook_id: &str) -> Self {
        Self {
            hook_id: hook_id.to_owned(),
            suppressed_dedup: false,
            skipped_filter: true,
            skipped_circuit_open: false,
            record: None,
            dlq_entry: None,
        }
    }

    pub(super) fn suppressed_dedup(hook_id: &str) -> Self {
        Self {
            hook_id: hook_id.to_owned(),
            suppressed_dedup: true,
            skipped_filter: false,
            skipped_circuit_open: false,
            record: None,
            dlq_entry: None,
        }
    }

    pub(super) fn deferred_circuit_open(
        hook_id: &str,
        event: &CloudEvent,
        now_ms: u64,
        id_suffix: String,
        incarnation: u64,
    ) -> Self {
        Self {
            hook_id: hook_id.to_owned(),
            suppressed_dedup: false,
            skipped_filter: false,
            skipped_circuit_open: true,
            record: None,
            dlq_entry: Some(HookDlqEntry {
                incarnation: Some(incarnation),
                entry_id: format!("dlq-{id_suffix}"),
                hook_id: hook_id.into(),
                event: event.clone(),
                attempts: 0,
                last_error: crate::HookError::CircuitOpen(format!("hook {hook_id}")).to_string(),
                last_http_status: None,
                failed_at_ms: now_ms,
            }),
        }
    }
}
