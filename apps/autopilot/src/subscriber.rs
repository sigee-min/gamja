//! Background Event Bus outbox subscriber feeding anomaly CloudEvents into Plane 1 DecisionEngine.
//!
//! Registered `PeerRole::Autopilot` peers are authorized on `/v1/ctrl/events/outbox`
//! strictly for repeated linearizable reads of the latest numeric outbox sequence
//! (`newest=true, since_seq=0, limit=1`) used to initialize the durable cursor in
//! `_gamja.autopilot.state`. Ongoing event subscription (`After` polling) remains
//! unauthorized on real controllers.

use crate::service::{AutopilotService, alert_from_cloud_event};
use autopilot::{
    AutopilotDurabilityPort, LeaseAcquireOutcome, PlatformTableAutopilotStore, StateWrite, now_ms,
};
use contracts::events::{CloudEvent, EventSeverity, OutboxEventRecord};
use std::{
    sync::{Arc, atomic::Ordering},
    time::Duration,
};
use tokio::{sync::watch, task::JoinHandle};
use transport::ControllerClient;

const OUTBOX_BATCH_LIMIT: usize = 128;

trait OutboxSource: Clone + Send + Sync + 'static {
    fn latest_seq(&self) -> model::Result<u64>;
    fn list_after(&self, since: u64) -> model::Result<Vec<OutboxEventRecord>>;
}

impl OutboxSource for ControllerClient {
    fn latest_seq(&self) -> model::Result<u64> {
        self.latest_outbox_seq()
    }

    /// Poll records strictly after `since`. Ongoing event subscription remains
    /// unauthorized for `PeerRole::Autopilot` peers on real controllers.
    fn list_after(&self, since: u64) -> model::Result<Vec<OutboxEventRecord>> {
        self.list_outbox_events(since, OUTBOX_BATCH_LIMIT)
    }
}

/// Lower bound on the nominal outbox poll interval before `±20%` jitter is applied.
const MIN_POLL_INTERVAL: Duration = Duration::from_millis(20);

/// Nominal outbox poll base interval, floored at [`MIN_POLL_INTERVAL`].
fn poll_base_interval(poll_interval: Duration) -> Duration {
    poll_interval.max(MIN_POLL_INTERVAL)
}

/// Returns `true` only for cluster anomaly events (`Warning`/`Critical` or explicit
/// node/disk/quorum fault indicators). Routine `Info` heartbeats are ignored so the
/// EventBus subscriber triggers zero steady-state LLM calls.
pub fn is_anomaly_event(event: &CloudEvent) -> bool {
    if matches!(
        event.severity,
        EventSeverity::Warning | EventSeverity::Critical
    ) || event.event_type == contracts::security_shield::RANSOMWARE_EVENT
    {
        return true;
    }
    let subject_lower = event.subject.to_ascii_lowercase();
    let type_lower = event.event_type.to_ascii_lowercase();
    let is_anomaly_keyword = |s: &str| {
        s.contains("degraded")
            || s.contains("offline")
            || s.contains("io_slow")
            || s.contains("disk_slow")
            || s.contains("quorum")
            || s.contains("failover")
            || s.contains("sub_quorum")
            || s.contains("checksum")
            || s.contains("bit_rot")
            || s.contains("fault")
            || s.contains("gray_failure")
            || s.contains("ransomware")
    };
    let is_infra_subject = subject_lower.contains("node")
        || subject_lower.contains("disk")
        || subject_lower.contains("nvme")
        || subject_lower.contains("quorum")
        || subject_lower.contains("raft")
        || subject_lower.contains("security.ransomware");
    is_anomaly_keyword(&type_lower)
        || (is_infra_subject && is_anomaly_keyword(&subject_lower))
        || (is_infra_subject
            && event
                .data
                .get("summary")
                .and_then(|v| v.as_str())
                .is_some_and(|s| is_anomaly_keyword(&s.to_ascii_lowercase())))
}

/// Handle to the background controller Event Bus subscriber loop.
pub struct EventSubscriberHandle {
    stop: watch::Sender<bool>,
    task: Option<JoinHandle<()>>,
}

#[derive(Debug, Default)]
struct SubscriberState {
    last_seq: u64,
    pending_initial_cursor: Option<u64>,
    initialized_cursor: bool,
    was_leader: bool,
}

impl EventSubscriberHandle {
    /// Start the background outbox polling subscriber with a live `ControllerClient` and
    /// mandatory durable `PlatformTableAutopilotStore` (fenced replica lease + durable cursor).
    pub async fn start(
        ctrl: ControllerClient,
        service: Arc<AutopilotService>,
        poll_interval: Duration,
        state_store: Arc<PlatformTableAutopilotStore>,
    ) -> Self {
        let (stop, mut stopping) = watch::channel(false);
        let mut state = SubscriberState::default();
        refresh_leadership(&mut state, &service, &state_store, ctrl.clone()).await;

        let mut schedule = model::JitterSchedule::new_default(poll_base_interval(poll_interval));
        let task = tokio::spawn(async move {
            loop {
                if *stopping.borrow() {
                    break;
                }
                poll_subscriber_once(&mut state, &service, &state_store, ctrl.clone()).await;

                tokio::select! {
                    _ = stopping.changed() => break,
                    _ = tokio::time::sleep(schedule.next_interval()) => {}
                }
            }
        });

        Self {
            stop,
            task: Some(task),
        }
    }

    pub async fn shutdown(mut self) {
        let _ = self.stop.send(true);
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }
}

/// Delay service construction and approvals until a lease holder publishes policy.
/// Retry acquisition so this same standby can finish bootstrap after expiry.
pub(crate) async fn wait_for_policy(
    store: &Arc<PlatformTableAutopilotStore>,
    poll_interval: Duration,
    clock: Arc<dyn model::time::Clock>,
) -> model::Result<LeaseAcquireOutcome> {
    let retry = poll_base_interval(poll_interval).min(Duration::from_millis(250));
    loop {
        let replica = Arc::clone(store);
        let clock = Arc::clone(&clock);
        let outcome =
            tokio::task::spawn_blocking(move || replica.try_become_leader(clock.now_ms()))
                .await
                .map_err(|_| {
                    model::Error::ResourceExhausted("autopilot lease worker failed".into())
                })??;
        match outcome {
            LeaseAcquireOutcome::PendingPolicy => tokio::time::sleep(retry).await,
            LeaseAcquireOutcome::Leader { .. } | LeaseAcquireOutcome::Standby { .. } => {
                return Ok(outcome);
            }
        }
    }
}

#[cfg(test)]
async fn initialize_subscriber_state<S: OutboxSource>(
    state_store: &Arc<PlatformTableAutopilotStore>,
    source: S,
) -> SubscriberState {
    let mut state = SubscriberState::default();
    let s = Arc::clone(state_store);
    let outcome = tokio::task::spawn_blocking(move || s.try_become_leader(now_ms())).await;
    if matches!(outcome, Ok(Ok(LeaseAcquireOutcome::Leader { .. }))) {
        let _ = sync_cursor_for_leader(&mut state, state_store, move || source.latest_seq()).await;
    }
    state
}

/// Synchronize the subscriber cursor upon acquiring leadership (startup or failover).
///
/// Strictly distinguishes `Ok(None)` (confirmed fresh start with no durable cursor) from
/// storage or blocking-task errors (`Err(_)`): on any error, fails closed without
/// tail-initializing or persisting a cursor so pending events are preserved and retried.
async fn sync_cursor_for_leader<F>(
    state: &mut SubscriberState,
    state_store: &Arc<PlatformTableAutopilotStore>,
    fetch_latest_seq: F,
) -> bool
where
    F: FnOnce() -> model::Result<u64> + Send + 'static,
{
    let s = Arc::clone(state_store);
    let cursor_res = tokio::task::spawn_blocking(move || s.load_outbox_cursor()).await;
    match cursor_res {
        Ok(Ok(Some(saved))) => {
            state.last_seq = saved;
            state.pending_initial_cursor = None;
            state.initialized_cursor = true;
            state.was_leader = true;
            true
        }
        Ok(Ok(None)) => {
            if state.initialized_cursor {
                state.was_leader = false;
                return false;
            }
            let s = Arc::clone(state_store);
            let Ok(Ok(fence)) = tokio::task::spawn_blocking(move || s.capture_cursor(None)).await
            else {
                return false;
            };
            let tail = match state.pending_initial_cursor {
                Some(cutoff) => cutoff,
                None => {
                    let tail_res = tokio::task::spawn_blocking(fetch_latest_seq).await;
                    let Ok(Ok(tail)) = tail_res else {
                        state.was_leader = false;
                        return false;
                    };
                    state.pending_initial_cursor = Some(tail);
                    tail
                }
            };
            let s = Arc::clone(state_store);
            let saved =
                tokio::task::spawn_blocking(move || s.commit(&fence, StateWrite::Cursor(tail)))
                    .await;
            if !matches!(saved, Ok(Ok(_))) {
                state.was_leader = false;
                return false;
            }
            state.pending_initial_cursor = None;
            state.last_seq = tail;
            state.initialized_cursor = true;
            state.was_leader = true;
            true
        }
        Ok(Err(_)) | Err(_) => {
            state.was_leader = false;
            false
        }
    }
}

async fn refresh_leadership<S: OutboxSource>(
    state: &mut SubscriberState,
    service: &AutopilotService,
    state_store: &Arc<PlatformTableAutopilotStore>,
    source: S,
) -> bool {
    let s = Arc::clone(state_store);
    let outcome = tokio::task::spawn_blocking(move || s.try_become_leader(now_ms())).await;
    match outcome {
        Ok(Ok(LeaseAcquireOutcome::Leader { fence_epoch })) => {
            // Another replica may have led and released between two polls.
            if !state.was_leader || service.engine_lock().await.policy_epoch() != Some(fence_epoch)
            {
                state.was_leader = false;
                let Ok(mut engine) = service.reload_state_snapshot().await else {
                    return false;
                };
                if !sync_cursor_for_leader(state, state_store, move || source.latest_seq()).await {
                    engine.suspend_writes();
                    return false;
                }
                service.sync_after_card_decision(&engine);
                true
            } else {
                true
            }
        }
        _ => {
            service.engine_lock().await.suspend_writes();
            state.was_leader = false;
            false
        }
    }
}

async fn poll_subscriber_once<S: OutboxSource>(
    state: &mut SubscriberState,
    service: &AutopilotService,
    state_store: &Arc<PlatformTableAutopilotStore>,
    source: S,
) {
    let can_poll = refresh_leadership(state, service, state_store, source.clone()).await;
    if !can_poll {
        return;
    }

    let since = state.last_seq;
    let batch_res = tokio::task::spawn_blocking(move || source.list_after(since)).await;
    if let Ok(Ok(records)) = batch_res {
        let ok = process_outbox_batch(&records, &mut state.last_seq, service, state_store).await;
        if !ok {
            state.was_leader = false;
        }
    }
}

async fn process_outbox_batch(
    records: &[OutboxEventRecord],
    last_seq: &mut u64,
    service: &AutopilotService,
    state_store: &Arc<PlatformTableAutopilotStore>,
) -> bool {
    for rec in records {
        if rec.seq <= *last_seq {
            continue;
        }
        let s = Arc::clone(state_store);
        let expected = *last_seq;
        let Ok(Ok(fence)) =
            tokio::task::spawn_blocking(move || s.capture_cursor(Some(expected))).await
        else {
            return false;
        };
        let consumed = match ingest_outbox_record(rec, service, expected).await {
            Ok(()) => true,
            Err(OutboxIngestError::InvalidRecord(reason)) => {
                if service
                    .record_skip(expected, rec.seq, reason)
                    .await
                    .is_err()
                {
                    return false;
                }
                eprintln!(
                    "gamja-autopilot: skipping permanently invalid outbox event seq={} type={}: {reason}",
                    rec.seq, rec.event.event_type
                );
                false
            }
            Err(OutboxIngestError::Downstream) => return false,
        };
        let s = Arc::clone(state_store);
        let seq = rec.seq;
        let saved = tokio::task::spawn_blocking(move || s.commit(&fence, StateWrite::Cursor(seq)))
            .await
            .ok()
            .is_some_and(|r| r.is_ok());
        if !saved {
            return false;
        }
        *last_seq = seq;
        if consumed {
            service
                .metrics()
                .subscriber_events_total
                .fetch_add(1, Ordering::Relaxed);
        }
    }
    true
}

#[derive(Debug)]
enum OutboxIngestError {
    InvalidRecord(&'static str),
    Downstream,
}

async fn ingest_outbox_record(
    rec: &OutboxEventRecord,
    service: &AutopilotService,
    previous: u64,
) -> Result<(), OutboxIngestError> {
    let replay = service
        .replayed(previous, rec.seq)
        .await
        .map_err(|_| OutboxIngestError::Downstream)?;
    if !replay && is_anomaly_event(&rec.event) {
        let alert = alert_from_cloud_event(&rec.event);
        crate::service::validate_alert_record(&alert).map_err(OutboxIngestError::InvalidRecord)?;
        service
            .ingest_position(alert, Some((previous, rec.seq)))
            .await
            .map_err(|_| OutboxIngestError::Downstream)?;
    } else if !replay {
        service
            .record_skip(previous, rec.seq, "filtered")
            .await
            .map_err(|_| OutboxIngestError::Downstream)?;
    }
    Ok(())
}

#[cfg(test)]
#[path = "subscriber_tests/mod.rs"]
mod tests;
