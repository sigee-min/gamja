//! Per-mapping ESM worker loop with lease-expiry fencing, consecutive-failure backoff,
//! and confirmed processing-result persistence.

use super::{
    poller::{EventSourcePoller, PollOutcome},
    record::EventSourceMappingRecord,
    supervisor::EsmSupervisorConfig,
};
use crate::{FunctionResult, store::PlatformFunctionMetadataStore};
use model::time::{Clock, now_ms};
use std::{future::Future, pin::Pin, sync::Arc, time::Duration};
use tokio::{sync::watch, task::JoinSet, time::Instant};
use tokio_util::sync::CancellationToken;

const COMPONENT: &str = "gamja-function-esm";
const DEFAULT_ESM_CONCURRENCY: usize = 2;

type StatusWriteFuture<'a> = Pin<Box<dyn Future<Output = FunctionResult<()>> + Send + 'a>>;

struct InFlightStatusWrite<'a> {
    result: String,
    fut: StatusWriteFuture<'a>,
}

#[derive(Clone)]
pub(super) struct WorkerState {
    pub record: EventSourceMappingRecord,
    pub lease_expires_at_ms: u64,
}

struct WorkerOutcomeState {
    namespace: String,
    uuid: String,
    consecutive_failures: u32,
    backoff_until: Option<Instant>,
    last_recorded_result: String,
    pending_result: Option<String>,
    result_retry_at: Option<Instant>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum WorkerPhase {
    Active,
    Draining,
    Flushing,
}

pub(super) async fn run_esm_worker(
    store: Arc<PlatformFunctionMetadataStore>,
    poller: Arc<dyn EventSourcePoller>,
    mut config_rx: watch::Receiver<WorkerState>,
    supervisor_cfg: EsmSupervisorConfig,
    cancel: CancellationToken,
    mut shutdown: watch::Receiver<Option<Instant>>,
    clock: Arc<dyn Clock>,
) {
    let mut in_flight: JoinSet<PollOutcome> = JoinSet::new();
    let mut in_flight_write: Option<InFlightStatusWrite<'_>> = None;
    let poll_cancel = cancel.child_token();
    let mut state = {
        let rec = &config_rx.borrow().record;
        WorkerOutcomeState {
            namespace: rec.namespace.clone(),
            uuid: rec.uuid.clone(),
            consecutive_failures: 0,
            backoff_until: None,
            last_recorded_result: rec.last_processing_result.clone(),
            pending_result: None,
            result_retry_at: None,
        }
    };
    let result_retry_delay = supervisor_cfg
        .initial_backoff
        .min(Duration::from_millis(200));
    let lease_ttl_ms = supervisor_cfg.lease_ttl.as_millis().max(100) as u64;
    let mut config_open = true;
    let mut phase = WorkerPhase::Active;
    let mut flush_started = false;

    loop {
        let deadline = *shutdown.borrow_and_update();
        if deadline.is_some_and(|at| Instant::now() >= at) {
            abort_worker(&mut in_flight_write, &poll_cancel, &mut in_flight).await;
            return;
        }
        if phase == WorkerPhase::Active && (deadline.is_some() || cancel.is_cancelled()) {
            phase = WorkerPhase::Draining;
        }
        if phase == WorkerPhase::Draining && in_flight.is_empty() {
            if in_flight_write.is_none() && state.pending_result.is_none() {
                return;
            }
            phase = WorkerPhase::Flushing;
            flush_started = in_flight_write.is_some();
        }

        let lease_expires_at_ms = config_rx.borrow_and_update().lease_expires_at_ms;
        let fence_at_ms = lease_fence_deadline_ms(lease_expires_at_ms, lease_ttl_ms);
        let now = clock.now_ms();
        if now >= fence_at_ms {
            abort_worker(&mut in_flight_write, &poll_cancel, &mut in_flight).await;
            return;
        }
        let fence_remaining = Duration::from_millis(fence_at_ms - now);

        match phase {
            WorkerPhase::Active => {
                let record = config_rx.borrow().record.clone();
                let max_conc = if state.consecutive_failures > 0 {
                    1
                } else {
                    effective_concurrency(&record, supervisor_cfg.node_max_concurrency)
                };
                if state.backoff_until.is_none() {
                    while in_flight.len() < max_conc && !poll_cancel.is_cancelled() {
                        let poller = Arc::clone(&poller);
                        let mapping = record.clone();
                        let task_cancel = poll_cancel.clone();
                        in_flight
                            .spawn(async move { poller.poll_once(&mapping, &task_cancel).await });
                    }
                }
            }
            WorkerPhase::Draining => {}
            WorkerPhase::Flushing => {
                if !flush_started {
                    state.maybe_start_status_write(&store, &mut in_flight_write);
                    flush_started = true;
                }
                if in_flight_write.is_none() {
                    return;
                }
            }
        }

        let backoff_deadline = (phase == WorkerPhase::Active)
            .then_some(state.backoff_until)
            .flatten();
        let retry_deadline = (phase != WorkerPhase::Flushing
            && in_flight_write.is_none()
            && state.pending_result.is_some())
        .then_some(state.result_retry_at)
        .flatten();

        tokio::select! {
            biased;
            Ok(()) = shutdown.changed(), if deadline.is_none() => continue,
            () = sleep_until_some(deadline), if deadline.is_some() => {
                abort_worker(&mut in_flight_write, &poll_cancel, &mut in_flight).await;
                return;
            }
            () = cancel.cancelled(), if phase == WorkerPhase::Active => {
                phase = WorkerPhase::Draining;
            }
            res = config_rx.changed(), if config_open => {
                if res.is_err() {
                    config_open = false;
                }
            }
            () = tokio::time::sleep(fence_remaining) => {}
            res = poll_status_write(&mut in_flight_write), if in_flight_write.is_some() => {
                if let Some(write) = in_flight_write.take() {
                    state.complete_status_write(
                        &store,
                        write,
                        res,
                        result_retry_delay,
                        &mut in_flight_write,
                    );
                }
            }
            Some(res) = in_flight.join_next(), if !in_flight.is_empty() => {
                if let Ok(outcome) = res
                    && state.record_outcome(outcome, &supervisor_cfg, in_flight_write.is_some())
                {
                    state.maybe_start_status_write(&store, &mut in_flight_write);
                }
            }
            () = sleep_until_some(backoff_deadline), if backoff_deadline.is_some() => {
                state.backoff_until = None;
                state.maybe_start_status_write(&store, &mut in_flight_write);
            }
            () = sleep_until_some(retry_deadline), if retry_deadline.is_some() => {
                state.result_retry_at = None;
                state.maybe_start_status_write(&store, &mut in_flight_write);
            }
        }
    }
}

async fn abort_worker(
    in_flight_write: &mut Option<InFlightStatusWrite<'_>>,
    poll_cancel: &CancellationToken,
    in_flight: &mut JoinSet<PollOutcome>,
) {
    drop(in_flight_write.take());
    poll_cancel.cancel();
    in_flight.shutdown().await;
}

async fn sleep_until_some(deadline: Option<Instant>) {
    if let Some(deadline) = deadline {
        tokio::time::sleep_until(deadline).await;
    }
}

fn lease_fence_deadline_ms(lease_expires_at_ms: u64, lease_ttl_ms: u64) -> u64 {
    let margin_ms = (lease_ttl_ms / 5).clamp(15, 200).min(lease_ttl_ms / 2);
    lease_expires_at_ms.saturating_sub(margin_ms)
}

fn effective_concurrency(mapping: &EventSourceMappingRecord, node_cap: usize) -> usize {
    if matches!(
        mapping.source,
        super::EventSource::Schedule(_) | super::EventSource::TableStream(_)
    ) {
        return 1;
    }

    let requested = mapping
        .maximum_concurrency
        .map(|n| n as usize)
        .unwrap_or(DEFAULT_ESM_CONCURRENCY);
    requested.clamp(1, node_cap.max(1))
}

impl WorkerOutcomeState {
    fn record_outcome(
        &mut self,
        outcome: PollOutcome,
        cfg: &EsmSupervisorConfig,
        write_in_flight: bool,
    ) -> bool {
        match outcome {
            PollOutcome::Idle => {
                if self.backoff_until.is_none() {
                    self.consecutive_failures = 0;
                }
                false
            }
            PollOutcome::Processed { processing_result } => {
                self.consecutive_failures = 0;
                self.backoff_until = None;
                self.set_pending_result(processing_result, write_in_flight);
                true
            }
            PollOutcome::Error { processing_result } => {
                self.consecutive_failures = self.consecutive_failures.saturating_add(1);
                self.backoff_until =
                    Some(Instant::now() + cfg.retry_delay(self.consecutive_failures));
                self.set_pending_result(processing_result, write_in_flight);
                true
            }
        }
    }

    fn set_pending_result(&mut self, processing_result: String, write_in_flight: bool) {
        if !write_in_flight && self.last_recorded_result == processing_result {
            self.pending_result = None;
            self.result_retry_at = None;
        } else {
            self.pending_result = Some(processing_result);
        }
    }

    fn maybe_start_status_write<'a>(
        &mut self,
        store: &'a Arc<PlatformFunctionMetadataStore>,
        in_flight_write: &mut Option<InFlightStatusWrite<'a>>,
    ) {
        if in_flight_write.is_some() {
            return;
        }
        let Some(result) = self.pending_result.as_deref() else {
            self.result_retry_at = None;
            return;
        };
        if self.last_recorded_result == result {
            self.pending_result = None;
            self.result_retry_at = None;
            return;
        }
        self.result_retry_at = None;
        let ns = self.namespace.clone();
        let id = self.uuid.clone();
        let result_for_call = result.to_owned();
        let fut = Box::pin(async move {
            store
                .update_esm_processing_result(&ns, &id, &result_for_call, now_ms())
                .await
        });
        *in_flight_write = Some(InFlightStatusWrite {
            result: result.to_owned(),
            fut,
        });
    }

    fn complete_status_write<'a>(
        &mut self,
        store: &'a Arc<PlatformFunctionMetadataStore>,
        write: InFlightStatusWrite<'_>,
        outcome: FunctionResult<()>,
        retry_delay: Duration,
        in_flight_write: &mut Option<InFlightStatusWrite<'a>>,
    ) {
        match outcome {
            Ok(()) => {
                self.last_recorded_result = write.result;
                self.maybe_start_status_write(store, in_flight_write);
            }
            Err(err) => {
                model::log::warn(
                    COMPONENT,
                    "failed to persist ESM processing result; will retry",
                    &[
                        model::log::Field::str("uuid", &self.uuid),
                        model::log::Field::str("error", err.detail()),
                    ],
                );
                if self.pending_result.as_deref() == Some(self.last_recorded_result.as_str()) {
                    self.pending_result = None;
                    self.result_retry_at = None;
                } else if self.pending_result.is_some() {
                    self.result_retry_at = Some(Instant::now() + retry_delay);
                }
            }
        }
    }
}

async fn poll_status_write(slot: &mut Option<InFlightStatusWrite<'_>>) -> FunctionResult<()> {
    match slot.as_mut() {
        Some(write) => write.fut.as_mut().await,
        None => std::future::pending().await,
    }
}
