//! In-memory hook registry, circuit breakers, and bounded deduplication cache.

use super::config::HookDispatchReport;
#[cfg(test)]
use super::config::HookDispatcherConfig;
use crate::circuit::CircuitBreaker;
use contracts::{
    SecretString,
    events::{CloudEvent, HookConfig, HookDeliveryRecord, HookDeliveryStatus, HookDlqEntry},
    secret::REDACTED,
};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    fmt,
    sync::Arc,
};

#[derive(Clone)]
pub(super) struct RegisteredHook {
    pub(super) incarnation: u64,
    pub(super) config: Arc<HookConfig>,
    pub(super) secret: Option<SecretString>,
    pub(super) circuit: CircuitBreaker,
}

impl fmt::Debug for RegisteredHook {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RegisteredHook")
            .field("config", &self.config)
            .field("secret", &self.secret.as_ref().map(|_| REDACTED))
            .field("circuit", &self.circuit)
            .finish()
    }
}

type DedupKey = (String, String, String, u64);

// Field order determines eviction priority, with the key breaking exact ties.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct DedupEntry {
    expires_at_ms: u64,
    seen_ms: u64,
}

type Enabled = Arc<[(Arc<HookConfig>, u64)]>;

#[derive(Default)]
pub(super) struct EngineState {
    pub(super) enabled: Option<Enabled>,
    pub(super) hooks: BTreeMap<String, RegisteredHook>,
    pub(super) pending: super::pending::Reservations,
    dedup: BTreeMap<Arc<DedupKey>, DedupEntry>,
    by_expiry: BTreeSet<(DedupEntry, Arc<DedupKey>)>,
    #[cfg(test)]
    expiry_visits: usize,
    #[cfg(test)]
    reconciliation_visits: [usize; 2],
}

pub(super) struct DeliveryOutcome {
    pub(super) delivered: bool,
    pub(super) attempts_run: u32,
    pub(super) last_http_status: Option<u16>,
    pub(super) last_error: String,
}

impl EngineState {
    pub(super) fn dedup_cache_len(&self) -> usize {
        self.dedup.len()
    }

    fn evict_first(&mut self) {
        if let Some((_, key)) = self.by_expiry.pop_first() {
            self.dedup.remove(&key);
        }
    }

    // Each expired entry is visited once across all matching hooks.
    fn prune_expired(&mut self, now_ms: u64) {
        while let Some((entry, _)) = self.by_expiry.first() {
            #[cfg(test)]
            {
                self.expiry_visits += 1;
            }
            if entry.expires_at_ms > now_ms {
                break;
            }
            self.evict_first();
        }
    }

    pub(super) fn enabled(&mut self) -> Enabled {
        self.enabled
            .get_or_insert_with(|| {
                self.hooks
                    .values()
                    .filter(|hook| hook.config.enabled)
                    .map(|hook| (hook.config.clone(), hook.incarnation))
                    .collect()
            })
            .clone()
    }

    pub(super) fn replace_hooks(&mut self, mut next: BTreeMap<String, RegisteredHook>) {
        for (id, hook) in &mut next {
            if let Some(old) = self.hooks.get(id)
                && old.incarnation == hook.incarnation
            {
                hook.circuit = old.circuit.clone();
            }
        }
        // Pending owners retain their incarnation-scoped reservation until completion.
        // Late completions cannot update the new circuit or suppression window.
        let current: HashMap<_, _> = next
            .iter()
            .map(|(id, h)| (id.as_str(), h.incarnation))
            .collect();
        if self
            .hooks
            .iter()
            .any(|(id, h)| current.get(id.as_str()) != Some(&h.incarnation))
        {
            self.retain_deliveries(|key| current.get(key.0.as_str()) == Some(&key.3));
        }
        self.enabled = None;
        self.hooks = next;
    }

    pub(super) fn forget_hook(&mut self, id: &str) {
        self.retain_deliveries(|key| key.0 != id);
    }

    fn retain_deliveries(&mut self, keep: impl Fn(&DedupKey) -> bool) {
        self.dedup.retain(|key, _| {
            #[cfg(test)]
            {
                self.reconciliation_visits[0] += 1;
            }
            keep(key)
        });
        self.by_expiry.retain(|(_, key)| {
            #[cfg(test)]
            {
                self.reconciliation_visits[1] += 1;
            }
            keep(key)
        });
    }

    fn key(&self, hook_id: &str, event: &CloudEvent) -> DedupKey {
        (
            hook_id.to_owned(),
            event.event_type.clone(),
            event.subject.clone(),
            self.hooks.get(hook_id).map_or(0, |h| h.incarnation),
        )
    }

    pub(super) fn suppressed(
        &mut self,
        hook_id: &str,
        event: &CloudEvent,
        window: u64,
        now: u64,
    ) -> bool {
        if window == 0 {
            return false;
        }
        self.prune_expired(now);
        self.dedup
            .get(&self.key(hook_id, event))
            .is_some_and(|entry| now.saturating_sub(entry.seen_ms) < window.saturating_mul(1000))
    }

    /// Returns `true` when the event is suppressed as a duplicate within `dedup_window_secs`.
    pub(super) fn check_and_record_dedup(
        &mut self,
        hook_id: &str,
        event: &CloudEvent,
        dedup_window_secs: u64,
        now_ms: u64,
        max_entries: usize,
    ) -> bool {
        if max_entries == 0 || dedup_window_secs == 0 {
            return false;
        }
        if self.suppressed(hook_id, event, dedup_window_secs, now_ms) {
            return true;
        }
        let key = self.key(hook_id, event);
        let window_ms = dedup_window_secs.saturating_mul(1000);
        let key = if let Some((stored, &entry)) = self.dedup.get_key_value(&key) {
            // A shorter hook window can replace a still-live entry.
            self.by_expiry.remove(&(entry, Arc::clone(stored)));
            Arc::clone(stored)
        } else {
            if self.dedup.len() >= max_entries {
                self.evict_first();
            }
            Arc::new(key)
        };
        let entry = DedupEntry {
            seen_ms: now_ms,
            expires_at_ms: now_ms.saturating_add(window_ms),
        };
        self.by_expiry.insert((entry, Arc::clone(&key)));
        self.dedup.insert(key, entry);
        false
    }

    pub(super) fn record_delivery_outcome(
        &mut self,
        incarnation: u64,
        hook_id: &str,
        event: &CloudEvent,
        id_suffix: &str,
        now_ms: u64,
        outcome: DeliveryOutcome,
    ) -> HookDispatchReport {
        let DeliveryOutcome {
            delivered,
            attempts_run,
            last_http_status,
            last_error,
        } = outcome;
        if let Some(hook) = self
            .hooks
            .get_mut(hook_id)
            .filter(|h| h.incarnation == incarnation)
        {
            if delivered {
                hook.circuit.record_success();
            } else {
                hook.circuit.record_failure(now_ms);
            }
        }

        let record = HookDeliveryRecord {
            delivery_id: format!("del-{id_suffix}"),
            hook_id: hook_id.to_owned(),
            event_id: event.id.clone(),
            event_type: event.event_type.clone(),
            status: if delivered {
                HookDeliveryStatus::Delivered
            } else {
                HookDeliveryStatus::DeadLetter
            },
            attempt: attempts_run,
            http_status: last_http_status,
            error: if delivered {
                None
            } else {
                Some(last_error.clone())
            },
            updated_at_ms: now_ms,
        };

        let dlq_entry = if delivered {
            None
        } else {
            Some(HookDlqEntry {
                incarnation: Some(incarnation),
                entry_id: format!("dlq-{id_suffix}"),
                hook_id: hook_id.to_owned(),
                event: event.clone(),
                attempts: attempts_run,
                last_error,
                last_http_status,
                failed_at_ms: now_ms,
            })
        };

        HookDispatchReport {
            hook_id: hook_id.to_owned(),
            suppressed_dedup: false,
            skipped_filter: false,
            skipped_circuit_open: false,
            record: Some(record),
            dlq_entry,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::circuit::CircuitBreakerConfig;
    use contracts::events::{HookEventFilter, HookTargetPreset};

    #[test]
    fn registered_hook_debug_redacts_secret() {
        let secret_val = "whsec_super_sensitive_hmac_key_12345";
        let hook = RegisteredHook {
            incarnation: 0,
            config: Arc::new(HookConfig {
                id: "hook-1".into(),
                name: "alerts".into(),
                preset: HookTargetPreset::default(),
                url: "https://hooks.example.test/v1/events".into(),
                secret_masked: Some("whse...2345".into()),
                enabled: true,
                dedup_window_secs: 0,
                filter: HookEventFilter::default(),
            }),
            secret: Some(SecretString::new(secret_val)),
            circuit: CircuitBreaker::new(CircuitBreakerConfig::default()),
        };
        let dbg = format!("{hook:?}");
        assert!(dbg.contains(REDACTED));
        assert!(!dbg.contains(secret_val));
    }

    fn event() -> CloudEvent {
        CloudEvent::new(
            "evt-1",
            "gamja/agent",
            "io.gamja.node.slow",
            1000,
            "node-1",
            contracts::events::EventSeverity::Warning,
            serde_json::json!({}),
        )
    }

    #[test]
    fn dedup_eviction_orders_by_expiry_then_seen_then_key() {
        let mut state = EngineState::default();
        let event = event();
        for (id, window, now) in [("a", 10, 0), ("c", 3, 0), ("b", 3, 0), ("d", 2, 1000)] {
            assert!(!state.check_and_record_dedup(id, &event, window, now, 4));
        }
        for (id, victim) in [("e", "b"), ("f", "c"), ("g", "d")] {
            assert!(!state.check_and_record_dedup(id, &event, 20, 1500, 4));
            assert!(state.dedup.keys().all(|key| key.0 != victim));
            assert_eq!(state.dedup.len(), 4);
            assert_eq!(state.by_expiry.len(), 4);
        }
    }

    #[test]
    fn dedup_disabled_refresh_and_exact_expiry_leave_no_stale_index() {
        let mut state = EngineState::default();
        let event = event();
        for (window, cap) in [(1, 0), (0, 1)] {
            assert!(!state.check_and_record_dedup("a", &event, window, 0, cap));
            assert!(state.dedup.is_empty() && state.by_expiry.is_empty());
        }
        assert!(!state.check_and_record_dedup("a", &event, 10, 0, 1));
        assert!(state.check_and_record_dedup("a", &event, 1, 999, 1));
        assert!(!state.check_and_record_dedup("a", &event, 1, 1000, 1));
        assert_eq!(state.by_expiry.len(), 1);
        assert!(!state.check_and_record_dedup("a", &event, 60, 2000, 1));
        assert!(state.check_and_record_dedup("a", &event, 60, 10000, 1));
        state.prune_expired(62000);
        assert!(state.dedup.is_empty() && state.by_expiry.is_empty());
    }

    #[tokio::test]
    async fn dispatch_visits_only_the_expiry_frontier_after_filtering() {
        use super::super::{DEFAULT_MAX_DEDUP_ENTRIES as CAP, HookEngine};
        use contracts::events::HookUpsertRequest;
        let engine = HookEngine::new(HookDispatcherConfig::default()).unwrap();
        let event = event();
        {
            let mut state = engine.lock_state();
            for i in 1000..CAP {
                state.check_and_record_dedup(&format!("hook-{i}"), &event, 60, 0, CAP);
            }
            state.expiry_visits = 0;
        }
        let mut miss = event.clone();
        miss.event_type = "io.gamja.node.healthy".into();
        let mut registered = 0;
        for count in [1, 100, 1000] {
            for i in registered..count {
                engine
                    .upsert_hook(&HookUpsertRequest {
                        id: format!("hook-{i}"),
                        name: "alerts".into(),
                        preset: HookTargetPreset::Webhook,
                        url: "https://hooks.example.test/v1/events".into(),
                        secret: None,
                        enabled: true,
                        dedup_window_secs: 60,
                        filter: HookEventFilter {
                            event_types: vec![event.event_type.clone()],
                            ..Default::default()
                        },
                    })
                    .unwrap();
            }
            {
                let mut state = engine.lock_state();
                for i in registered..count {
                    state.check_and_record_dedup(&format!("hook-{i}"), &event, 60, 0, CAP);
                }
                state.expiry_visits = 0;
            }
            registered = count;
            let reports = engine.dispatch_event_at(&miss, 1000).await.unwrap();
            assert_eq!(reports.len(), count);
            assert!(reports.iter().all(|r| r.skipped_filter));
            assert_eq!(engine.lock_state().expiry_visits, 0);
            let reports = engine.dispatch_event_at(&event, 1000).await.unwrap();
            assert_eq!(reports.len(), count);
            assert!(reports.iter().all(|r| r.suppressed_dedup));
            let mut state = engine.lock_state();
            assert_eq!(state.expiry_visits, count);
            state.expiry_visits = 0;
        }
        let mut state = engine.lock_state();
        for i in 0..1000 {
            state.check_and_record_dedup(&format!("new-{i}"), &event, 60, 2000, CAP);
        }
        assert_eq!(state.expiry_visits, 1000);
        assert_eq!(state.by_expiry.len(), CAP);
        assert_eq!(state.dedup.len(), CAP);
        state.prune_expired(60000);
        assert_eq!(state.dedup.len(), 1000);
        assert_eq!(state.by_expiry.len(), 1000);
    }
}

#[cfg(test)]
#[test]
fn snapshot_reconciles_each_index_once() {
    use contracts::events::{EventSeverity, HookUpsertRequest};
    let registrations: Vec<_> = (0..100)
        .map(|i| HookUpsertRequest {
            id: format!("hook-{i}"),
            name: "alerts".into(),
            url: "https://example.org/hook".into(),
            enabled: true,
            secret: None,
            preset: Default::default(),
            filter: Default::default(),
            dedup_window_secs: 60,
        })
        .collect();
    for removed in [1, 50, 99] {
        let engine = super::HookEngine::new(HookDispatcherConfig::default()).unwrap();
        engine
            .install_snapshot(registrations.iter().map(|r| (r, 1)))
            .unwrap();
        let mut event = CloudEvent::new(
            "evt",
            "src",
            "test",
            1,
            "subject",
            EventSeverity::Info,
            serde_json::json!({}),
        );
        {
            let mut state = engine.lock_state();
            for r in &registrations {
                for subject in 0..100 {
                    event.subject = subject.to_string();
                    state.check_and_record_dedup(&r.id, &event, 60, 1, 10_000);
                }
            }
        }
        engine
            .install_snapshot(
                registrations[removed..]
                    .iter()
                    .map(|r| (r, if r.id == "hook-98" { 2 } else { 1 })),
            )
            .unwrap();
        let state = engine.lock_state();
        assert_eq!(state.reconciliation_visits, [10_000; 2]);
        assert_eq!(
            state.dedup.len(),
            (100 - removed - usize::from(removed <= 98)) * 100
        );
        assert_eq!(state.by_expiry.len(), state.dedup.len());
        for (entry, key) in &state.by_expiry {
            assert_eq!(state.hooks[&key.0].incarnation, key.3);
            assert!(state.dedup.get(key) == Some(entry));
        }
    }
}
