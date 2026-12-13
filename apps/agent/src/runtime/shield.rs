#![forbid(unsafe_code)]
//! Zero-ms write-path ransomware detector (`pool::shield::ShieldDetector`) and principal
//! quarantine enforcement for `gamja-agent`.

use super::shield_service::ShieldObjectService;
use crate::catalog::Catalog;
use arc_swap::{ArcSwap, ArcSwapOption};
use contracts::{
    ObjectService, QuarantineSet,
    containers::{Directory, Kind as ContainerKind},
    events::CloudEvent,
    security_shield::{
        QuarantineTarget, QuarantinedPrincipal, RANSOMWARE_EVENT, ShieldStatusReply,
    },
    shield::EvaluatedShieldAlert,
};
use model::{DatasetId, Error, ObjectMutation, PutOutcome, Result, time::now_ms};
use parking_lot::{Condvar, Mutex};
use pool::{MicroStoreRouter, shield::ShieldDetector};
use std::{
    collections::{BTreeMap, VecDeque},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};
use tokio::sync::broadcast;

const MAX_RECENT_SHIELD_EVENTS: usize = 256;
pub(super) const DEFAULT_AGENT_PRINCIPAL: &str = "agent:data-plane";

/// Bind `principal_id` for synchronous object writes/mutations on the current thread.
///
/// Delegates to canonical [`contracts::shield::with_caller_principal`] so mTLS-propagated
/// `x-gamja-principal` headers and direct in-process callers share a single thread-local context.
pub fn with_principal<T>(principal_id: &str, f: impl FnOnce() -> T) -> T {
    contracts::shield::with_caller_principal(principal_id, f)
}

pub(super) fn current_principal() -> Option<String> {
    contracts::shield::current_caller_principal()
}

/// Sink notified whenever `ShieldDetector` emits a `CloudEvent`.
pub trait ShieldEventSink: Send + Sync {
    fn emit(&self, event: &CloudEvent) -> Result<()>;
}

/// Non-blocking [`ShieldEventSink`] forwarding `gamja-agent` ransomware alerts to
/// `gamja-controller`'s `/v1/ctrl/events/ingest` (durable outbox, webhooks, and auto-quarantine).
pub struct ControllerShieldEventSink {
    queue: Mutex<VecDeque<CloudEvent>>,
    notify: Condvar,
}

impl ControllerShieldEventSink {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            queue: Mutex::new(VecDeque::with_capacity(32)),
            notify: Condvar::new(),
        })
    }

    pub fn recv_timeout(&self, timeout: std::time::Duration) -> Option<CloudEvent> {
        let mut guard = self.queue.lock();
        if let Some(evt) = guard.pop_front() {
            return Some(evt);
        }
        self.notify.wait_for(&mut guard, timeout);
        guard.pop_front()
    }

    pub fn try_pop(&self) -> Option<CloudEvent> {
        self.queue.lock().pop_front()
    }
}

impl ShieldEventSink for ControllerShieldEventSink {
    fn emit(&self, event: &CloudEvent) -> Result<()> {
        let mut guard = self.queue.lock();
        if guard.len() < MAX_RECENT_SHIELD_EVENTS {
            guard.push_back(event.clone());
            self.notify.notify_one();
        }
        Ok(())
    }
}

fn check_quarantine_write(quarantine: &QuarantineSet, principal_id: &str) -> Result<()> {
    if quarantine.is_quarantined(principal_id) {
        return Err(QuarantineSet::denied_error());
    }
    Ok(())
}

fn check_quarantine_read(quarantine: &QuarantineSet, principal_id: &str) -> Result<()> {
    if quarantine.block_reads() && quarantine.is_quarantined(principal_id) {
        return Err(QuarantineSet::denied_error());
    }
    Ok(())
}

/// Apply the enforcement decision carried by the evaluated alert, never the current policy.
fn quarantine_alert(
    quarantine: &QuarantineSet,
    alert: &EvaluatedShieldAlert,
    event_id: &str,
    source: &str,
) {
    let payload = &alert.payload;
    if alert.auto_quarantine_principal() && payload.principal_id != DEFAULT_AGENT_PRINCIPAL {
        let _ = quarantine.quarantine(QuarantinedPrincipal {
            target: QuarantineTarget {
                principal_id: payload.principal_id.clone(),
                reason: format!(
                    "auto-quarantined on ransomware alert (bucket={}, burst_ops={})",
                    payload.bucket, payload.burst_ops
                ),
                worm_lock_id: None,
            },
            incident_id: event_id.to_owned(),
            quarantined_at_ms: payload.detected_at_ms,
            quarantined_by: source.to_owned(),
        });
    }
}

/// Agent-local ransomware shield runtime combining `ShieldDetector`, wait-free
/// [`contracts::QuarantineSet`], [`MicroStoreRouter`], and `CloudEvent` emission.
pub struct AgentShieldRuntime {
    node_id: String,
    detector: Arc<ShieldDetector>,
    quarantine: Arc<QuarantineSet>,
    router: Arc<MicroStoreRouter>,
    catalog: Arc<Catalog>,
    objects: ArcSwapOption<Arc<dyn ObjectService>>,
    bucket_cache: ArcSwap<BTreeMap<DatasetId, String>>,
    bucket_cache_write: Mutex<()>,
    events: Mutex<VecDeque<CloudEvent>>,
    broadcast_tx: broadcast::Sender<CloudEvent>,
    external_sink: ArcSwapOption<Arc<dyn ShieldEventSink>>,
    seq: AtomicU64,
}

impl AgentShieldRuntime {
    pub fn new(
        node_id: impl Into<String>,
        router: Arc<MicroStoreRouter>,
        catalog: Arc<Catalog>,
    ) -> Self {
        let (broadcast_tx, _) = broadcast::channel(256);
        let mut initial_buckets = BTreeMap::new();
        if let Ok(entries) = catalog.containers(ContainerKind::Bucket) {
            for entry in entries {
                initial_buckets.insert(DatasetId(entry.dataset), entry.name);
            }
        }
        Self {
            node_id: node_id.into(),
            detector: Arc::new(ShieldDetector::with_defaults()),
            quarantine: Arc::new(QuarantineSet::new()),
            router,
            catalog,
            objects: ArcSwapOption::empty(),
            bucket_cache: ArcSwap::from_pointee(initial_buckets),
            bucket_cache_write: Mutex::new(()),
            events: Mutex::new(VecDeque::with_capacity(64)),
            broadcast_tx,
            external_sink: ArcSwapOption::empty(),
            seq: AtomicU64::new(1),
        }
    }

    pub fn detector(&self) -> &Arc<ShieldDetector> {
        &self.detector
    }

    pub fn quarantine(&self) -> &Arc<QuarantineSet> {
        &self.quarantine
    }

    pub(super) fn router(&self) -> &Arc<MicroStoreRouter> {
        &self.router
    }

    pub(super) fn catalog(&self) -> &Arc<Catalog> {
        &self.catalog
    }

    pub(super) fn objects(&self) -> Option<Arc<dyn ObjectService>> {
        self.objects.load().as_deref().map(Arc::clone)
    }

    pub fn check_write_allowed(&self, principal_id: &str) -> Result<()> {
        check_quarantine_write(&self.quarantine, principal_id)
    }

    pub fn check_read_allowed(&self, principal_id: &str) -> Result<()> {
        check_quarantine_read(&self.quarantine, principal_id)
    }

    pub fn attach_event_sink(&self, sink: Arc<dyn ShieldEventSink>) {
        self.external_sink.store(Some(Arc::new(sink)));
    }

    pub fn subscribe_events(&self) -> broadcast::Receiver<CloudEvent> {
        self.broadcast_tx.subscribe()
    }

    pub fn recent_events(&self) -> Vec<CloudEvent> {
        self.events.lock().iter().cloned().collect()
    }

    pub fn record_external_event(&self, event: CloudEvent) -> Result<()> {
        event.validate()?;
        if event.event_type != RANSOMWARE_EVENT {
            return Err(Error::InvalidArgument(
                "unexpected shield event type".into(),
            ));
        }
        self.publish_event(event);
        Ok(())
    }

    pub fn status_reply(&self) -> ShieldStatusReply<()> {
        // Lock IDs are shard-local: report every shard's record, never collapse equal IDs.
        let mut active_worm_locks = Vec::new();
        for shard in self.router.healthy_shards() {
            active_worm_locks.extend(
                shard
                    .worm_lock_store()
                    .list_worm_locks()
                    .unwrap_or_default(),
            );
        }
        ShieldStatusReply {
            policy_revision: (),
            policy: self.detector.policy(),
            active_worm_locks,
            quarantined_principals: self.quarantine.list(),
            suspected_alerts_total: self.detector.suspected_alerts_total(),
        }
    }

    /// Atomically apply a controller [`ShieldStatusReply`] snapshot (policy + quarantine list).
    ///
    /// Validates both the policy and every quarantine record before mutating local state so
    /// malformed snapshots never clear or corrupt the last-known-good quarantine set or policy.
    pub fn apply_status_reply(&self, reply: ShieldStatusReply) -> Result<()> {
        reply.policy.validate()?;
        for record in &reply.quarantined_principals {
            record.validate()?;
        }
        self.quarantine.replace_list(reply.quarantined_principals)?;
        self.detector.update_policy(reply.policy)?;
        Ok(())
    }

    /// Pull the latest [`ShieldStatusReply`] from `gamja-controller` and apply it locally.
    ///
    /// Fail-safe on transient outages or invalid payloads: logs a warning, preserves the
    /// last-known-good quarantine set and detector policy untouched, and returns `false`
    /// so the caller retries on the next tick.
    pub fn sync_from_controller(&self, controller: &transport::ControllerClient) -> bool {
        let reply = match controller.shield_status() {
            Ok(reply) => reply,
            Err(err) => {
                model::log::warn(
                    "gamja-agent",
                    "controller shield sync failed; preserving last-known quarantine and policy",
                    &[model::log::Field::display("error", &err)],
                );
                return false;
            }
        };
        match self.apply_status_reply(reply) {
            Ok(()) => true,
            Err(err) => {
                model::log::warn(
                    "gamja-agent",
                    "controller shield snapshot invalid; preserving last-known quarantine and policy",
                    &[model::log::Field::display("error", &err)],
                );
                false
            }
        }
    }

    pub fn wrap_objects(self: &Arc<Self>, inner: Arc<dyn ObjectService>) -> Arc<dyn ObjectService> {
        self.objects.store(Some(Arc::new(Arc::clone(&inner))));
        Arc::new(ShieldObjectService::new(inner, Arc::clone(self)))
    }

    fn resolve_bucket(&self, dataset: DatasetId) -> String {
        if let Some(name) = self.bucket_cache.load().get(&dataset) {
            return name.clone();
        }
        if let Ok(entries) = self.catalog.containers(ContainerKind::Bucket) {
            let _guard = self.bucket_cache_write.lock();
            let current = self.bucket_cache.load();
            if let Some(name) = current.get(&dataset) {
                return name.clone();
            }
            let mut next = (**current).clone();
            for entry in entries {
                next.insert(DatasetId(entry.dataset), entry.name);
            }
            let resolved = next.get(&dataset).cloned();
            self.bucket_cache.store(Arc::new(next));
            if let Some(name) = resolved {
                return name;
            }
        }
        format!("dataset-{}", dataset.0)
    }

    pub(super) fn observe_put(
        &self,
        principal: &str,
        dataset: DatasetId,
        key: &str,
        sample: &[u8],
        outcome: &PutOutcome,
    ) {
        let PutOutcome::Committed { info, stored_bytes } = outcome else {
            return;
        };
        // Classify from the committed outcome, never the request condition: `Any` may create,
        // and a replay commits nothing. An outcome the backend did not report fails closed.
        let is_overwrite = match info.mutation {
            Some(ObjectMutation::Replayed) => return,
            Some(ObjectMutation::Created) => false,
            Some(ObjectMutation::Replaced) | None => true,
        };
        let raw_bytes = info.size;
        if raw_bytes == 0 {
            return;
        }
        let magic = &sample[..sample.len().min(16)];
        let compressed_bytes = *stored_bytes;
        let bucket = self.resolve_bucket(dataset);
        let now_ms = now_ms();
        if let Some(alert) = self
            .detector
            .record_write(contracts::shield::WriteObservation {
                principal,
                bucket: &bucket,
                key,
                magic,
                raw_bytes,
                compressed_bytes,
                is_overwrite_or_delete: is_overwrite,
                now_ms,
            })
        {
            let seq = self.seq.fetch_add(1, Ordering::Relaxed);
            let event_id = format!("shield-agent-{now_ms:013}-{seq:06}");
            let source = format!("gamja/agent/{}", self.node_id);
            quarantine_alert(&self.quarantine, &alert, &event_id, &source);
            if let Ok(event) = alert.payload.to_cloud_event(event_id, source) {
                self.publish_event(event);
            }
        }
    }

    pub(super) fn observe_delete(&self, principal: &str, dataset: DatasetId, key: &str) {
        let bucket = self.resolve_bucket(dataset);
        self.detector
            .record_delete(principal, &bucket, key, now_ms());
    }

    fn publish_event(&self, event: CloudEvent) {
        {
            let mut guard = self.events.lock();
            if guard.len() >= MAX_RECENT_SHIELD_EVENTS {
                guard.pop_front();
            }
            guard.push_back(event.clone());
        }
        let _ = self.broadcast_tx.send(event.clone());
        if let Some(sink) = self.external_sink.load().as_deref() {
            let _ = sink.emit(&event);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::security_shield::{QuarantineTarget, QuarantinedPrincipal};

    fn sample(id: &str, inc: &str) -> QuarantinedPrincipal {
        QuarantinedPrincipal {
            target: QuarantineTarget {
                principal_id: id.into(),
                reason: "burst".into(),
                worm_lock_id: Some("w1".into()),
            },
            incident_id: inc.into(),
            quarantined_at_ms: 1_700_000_000_000,
            quarantined_by: "engine".into(),
        }
    }

    #[test]
    fn alert_enforcement_retains_the_evaluated_policy_after_publication() {
        use contracts::shield::{ShieldPolicy, WriteObservation};

        // Test both directions of the policy change, as well as the special internal principal.
        for (principal, auto_quarantine, expected) in [
            ("user:enabled", true, true),
            ("user:disabled", false, false),
            (DEFAULT_AGENT_PRINCIPAL, true, false),
        ] {
            let policy = ShieldPolicy {
                min_burst_ops: 1,
                min_burst_bytes: 100,
                auto_quarantine_principal: auto_quarantine,
                ..ShieldPolicy::default()
            };
            let detector = ShieldDetector::new(policy.clone()).unwrap();
            let quarantine = QuarantineSet::new();
            let evaluated = detector
                .record_write(WriteObservation {
                    principal,
                    bucket: "records",
                    key: "sample.bin",
                    magic: &[],
                    raw_bytes: 100,
                    compressed_bytes: 100,
                    is_overwrite_or_delete: true,
                    now_ms: 1_700_000_000_000,
                })
                .unwrap();

            detector
                .update_policy(ShieldPolicy {
                    auto_quarantine_principal: !auto_quarantine,
                    ..policy
                })
                .unwrap();
            assert_eq!(
                detector.policy().auto_quarantine_principal,
                !auto_quarantine
            );
            quarantine_alert(&quarantine, &evaluated, "inc-1", "gamja/agent/node");
            assert_eq!(quarantine.is_quarantined(principal), expected);
            if expected {
                let record = quarantine.get(principal).unwrap();
                assert_eq!(record.incident_id, "inc-1");
                assert_eq!(record.quarantined_at_ms, evaluated.payload.detected_at_ms);
            }
        }
    }

    #[test]
    fn quarantine_enforcement_preserves_upsert_replace_lookup_and_block_reads() {
        let set = QuarantineSet::new();
        assert!(
            check_quarantine_write(&set, "user:alice").is_ok()
                && check_quarantine_read(&set, "user:alice").is_ok()
        );
        for (u, i) in [
            ("user:zoe", "inc-2"),
            ("user:alice", "inc-1"),
            ("user:alice", "inc-1b"),
        ] {
            set.quarantine(sample(u, i)).unwrap();
        }
        assert_eq!(set.get("user:alice").unwrap().incident_id, "inc-1b");
        assert_eq!(
            set.list()
                .into_iter()
                .map(|r| r.target.principal_id)
                .collect::<Vec<_>>(),
            vec!["user:alice", "user:zoe"]
        );
        assert!(QuarantineSet::is_quarantine_error(
            &check_quarantine_write(&set, "user:alice").unwrap_err()
        ));
        assert!(check_quarantine_read(&set, "user:alice").is_ok());
        set.set_block_reads(true);
        assert!(QuarantineSet::is_quarantine_error(
            &check_quarantine_read(&set, "user:alice").unwrap_err()
        ));
        let mut bad = sample("user:bad", "bad");
        bad.target.principal_id.clear();
        assert!(set.replace_list(vec![bad]).is_err() && set.is_quarantined("user:alice"));
        set.replace_list(vec![sample("user:mallory", "inc-3")])
            .unwrap();
        assert!(
            !set.is_quarantined("user:alice")
                && set.unquarantine("user:mallory").unwrap().incident_id == "inc-3"
        );
        assert!(check_quarantine_write(&set, "user:mallory").is_ok());
    }
}
