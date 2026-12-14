//! Per-mapping ESM worker loop with lease-expiry fencing, consecutive-failure backoff,
//! and confirmed processing-result persistence.

use super::{
    poller::{EventSourcePoller, PollOutcome},
    record::EventSourceMappingRecord,
    supervisor::EsmSupervisorConfig,
};
use crate::{FunctionResult, ports::EventSourceMappingStore};
use model::time::{Clock, now_ms};
use std::{future::Future, pin::Pin, sync::Arc, time::Duration};
use tokio::{sync::watch, task::JoinSet, time::Instant};
use tokio_util::sync::CancellationToken;

const COMPONENT: &str = "gamja-function-esm";
const DEFAULT_ESM_CONCURRENCY: usize = 2;

type StatusWriteFuture<'a> = Pin<Box<dyn Future<Output = FunctionResult<()>> + Send + 'a>>;

struct InFlightStatusWrite<'a> {
    uuid: String,
    result: String,
    fut: StatusWriteFuture<'a>,
}

#[derive(Clone)]
pub(super) struct WorkerState {
    pub record: EventSourceMappingRecord,
    pub lease_expires_at_ms: u64,
}

struct WorkerOutcomeState {
    consecutive_failures: u32,
    backoff_until: Option<Instant>,
    last_recorded_result: String,
    pending_result: Option<String>,
    result_retry_at: Option<Instant>,
}

pub(super) async fn run_esm_worker<S: EventSourceMappingStore>(
    store: Arc<S>,
    poller: Arc<dyn EventSourcePoller>,
    mut config_rx: watch::Receiver<WorkerState>,
    supervisor_cfg: EsmSupervisorConfig,
    cancel: CancellationToken,
    force_abort: CancellationToken,
    clock: Arc<dyn Clock>,
) {
    let mut in_flight: JoinSet<PollOutcome> = JoinSet::new();
    let mut in_flight_write: Option<InFlightStatusWrite<'_>> = None;
    let poll_cancel = cancel.child_token();
    let initial_result = config_rx.borrow().record.last_processing_result.clone();
    let mut state = WorkerOutcomeState {
        consecutive_failures: 0,
        backoff_until: None,
        last_recorded_result: initial_result,
        pending_result: None,
        result_retry_at: None,
    };
    let result_retry_delay = supervisor_cfg
        .initial_backoff
        .min(Duration::from_millis(200));
    let lease_ttl_ms = supervisor_cfg.lease_ttl.as_millis().max(100) as u64;
    let mut config_open = true;

    while !cancel.is_cancelled() && !force_abort.is_cancelled() {
        let current = config_rx.borrow_and_update().clone();
        let fence_at_ms = lease_fence_deadline_ms(current.lease_expires_at_ms, lease_ttl_ms);
        let now = clock.now_ms();
        if now >= fence_at_ms {
            in_flight_write = None;
            poll_cancel.cancel();
            break;
        }
        let lease_remaining = Duration::from_millis(fence_at_ms - now);
        let max_conc = if state.consecutive_failures > 0 {
            1
        } else {
            effective_concurrency(&current.record, supervisor_cfg.node_max_concurrency)
        };

        if state.backoff_until.is_none() {
            while in_flight.len() < max_conc && !poll_cancel.is_cancelled() {
                let poller = Arc::clone(&poller);
                let mapping = current.record.clone();
                let task_cancel = poll_cancel.clone();
                in_flight.spawn(async move { poller.poll_once(&mapping, &task_cancel).await });
            }
        }

        let backoff_deadline = state.backoff_until;
        let retry_deadline = if in_flight_write.is_none() && state.pending_result.is_some() {
            state.result_retry_at
        } else {
            None
        };

        tokio::select! {
            biased;
            () = force_abort.cancelled() => {
                drop(in_flight_write.take());
                poll_cancel.cancel();
                in_flight.shutdown().await;
                return;
            }
            () = cancel.cancelled() => break,
            res = config_rx.changed(), if config_open => {
                if res.is_err() {
                    config_open = false;
                }
            }
            () = tokio::time::sleep(lease_remaining) => {
                let latest_expires = config_rx.borrow_and_update().lease_expires_at_ms;
                if clock.now_ms() >= lease_fence_deadline_ms(latest_expires, lease_ttl_ms) {
                    in_flight_write = None;
                    poll_cancel.cancel();
                    break;
                }
            }
            res = poll_status_write(&mut in_flight_write), if in_flight_write.is_some() => {
                if let Some(write) = in_flight_write.take() {
                    complete_status_write(
                        &store,
                        &current.record,
                        write,
                        res,
                        result_retry_delay,
                        &mut state,
                        &mut in_flight_write,
                    );
                }
            }
            Some(res) = in_flight.join_next(), if !in_flight.is_empty() => {
                if let Ok(outcome) = res
                    && record_outcome(
                        outcome,
                        &supervisor_cfg,
                        &mut state,
                        in_flight_write.is_some(),
                    )
                {
                    maybe_start_status_write(
                        &store,
                        &current.record,
                        &mut state,
                        &mut in_flight_write,
                    );
                }
            }
            () = async {
                if let Some(deadline) = backoff_deadline {
                    tokio::time::sleep_until(deadline).await;
                }
            }, if backoff_deadline.is_some() => {
                state.backoff_until = None;
                maybe_start_status_write(&store, &current.record, &mut state, &mut in_flight_write);
            }
            () = async {
                if let Some(deadline) = retry_deadline {
                    tokio::time::sleep_until(deadline).await;
                }
            }, if retry_deadline.is_some() => {
                state.result_retry_at = None;
                maybe_start_status_write(&store, &current.record, &mut state, &mut in_flight_write);
            }
        }
    }

    // Drain active batches while ownership remains valid, or abort-and-join strictly
    // before lease expiry / on forced shutdown so no replacement owner can overlap.
    while !in_flight.is_empty() {
        let lease_expires_at_ms = config_rx.borrow_and_update().lease_expires_at_ms;
        let fence_at_ms = lease_fence_deadline_ms(lease_expires_at_ms, lease_ttl_ms);
        let now = clock.now_ms();
        if now >= fence_at_ms {
            drop(in_flight_write.take());
            poll_cancel.cancel();
            in_flight.shutdown().await;
            return;
        }
        let fence_remaining = Duration::from_millis(fence_at_ms - now);
        let retry_deadline = if in_flight_write.is_none() && state.pending_result.is_some() {
            state.result_retry_at
        } else {
            None
        };
        tokio::select! {
            biased;
            () = force_abort.cancelled() => {
                drop(in_flight_write.take());
                poll_cancel.cancel();
                in_flight.shutdown().await;
                return;
            }
            res = config_rx.changed(), if config_open => {
                if res.is_err() {
                    config_open = false;
                }
            }
            () = tokio::time::sleep(fence_remaining) => {
                let latest_expires = config_rx.borrow_and_update().lease_expires_at_ms;
                if clock.now_ms() >= lease_fence_deadline_ms(latest_expires, lease_ttl_ms) {
                    drop(in_flight_write.take());
                    poll_cancel.cancel();
                    in_flight.shutdown().await;
                    return;
                }
            }
            res = poll_status_write(&mut in_flight_write), if in_flight_write.is_some() => {
                if let Some(write) = in_flight_write.take() {
                    let record = config_rx.borrow().record.clone();
                    complete_status_write(
                        &store,
                        &record,
                        write,
                        res,
                        result_retry_delay,
                        &mut state,
                        &mut in_flight_write,
                    );
                }
            }
            Some(res) = in_flight.join_next() => {
                if let Ok(outcome) = res
                    && record_outcome(
                        outcome,
                        &supervisor_cfg,
                        &mut state,
                        in_flight_write.is_some(),
                    )
                {
                    let record = config_rx.borrow().record.clone();
                    maybe_start_status_write(&store, &record, &mut state, &mut in_flight_write);
                }
            }
            () = async {
                if let Some(deadline) = retry_deadline {
                    tokio::time::sleep_until(deadline).await;
                }
            }, if retry_deadline.is_some() => {
                state.result_retry_at = None;
                let record = config_rx.borrow().record.clone();
                maybe_start_status_write(&store, &record, &mut state, &mut in_flight_write);
            }
        }
    }

    if !force_abort.is_cancelled() && (in_flight_write.is_some() || state.pending_result.is_some())
    {
        let mut flush_started = in_flight_write.is_some();
        loop {
            let lease_expires_at_ms = config_rx.borrow_and_update().lease_expires_at_ms;
            let fence_at_ms = lease_fence_deadline_ms(lease_expires_at_ms, lease_ttl_ms);
            let now = clock.now_ms();
            if now >= fence_at_ms {
                drop(in_flight_write.take());
                return;
            }
            if !flush_started {
                let record = config_rx.borrow().record.clone();
                maybe_start_status_write(&store, &record, &mut state, &mut in_flight_write);
                flush_started = true;
            }
            if in_flight_write.is_none() {
                break;
            }
            let fence_remaining = Duration::from_millis(fence_at_ms - now);
            tokio::select! {
                biased;
                () = force_abort.cancelled() => {
                    drop(in_flight_write.take());
                    return;
                }
                res = config_rx.changed(), if config_open => {
                    if res.is_err() {
                        config_open = false;
                    }
                }
                () = tokio::time::sleep(fence_remaining) => {
                    let latest_expires = config_rx.borrow_and_update().lease_expires_at_ms;
                    if clock.now_ms() >= lease_fence_deadline_ms(latest_expires, lease_ttl_ms) {
                        drop(in_flight_write.take());
                        return;
                    }
                }
                res = poll_status_write(&mut in_flight_write), if in_flight_write.is_some() => {
                    if let Some(write) = in_flight_write.take() {
                        let record = config_rx.borrow().record.clone();
                        complete_status_write(
                            &store,
                            &record,
                            write,
                            res,
                            result_retry_delay,
                            &mut state,
                            &mut in_flight_write,
                        );
                    }
                }
            }
        }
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

fn record_outcome(
    outcome: PollOutcome,
    cfg: &EsmSupervisorConfig,
    state: &mut WorkerOutcomeState,
    write_in_flight: bool,
) -> bool {
    match outcome {
        PollOutcome::Idle => {
            if state.backoff_until.is_none() {
                state.consecutive_failures = 0;
            }
            false
        }
        PollOutcome::Processed { processing_result } => {
            state.consecutive_failures = 0;
            state.backoff_until = None;
            set_pending_result(state, processing_result, write_in_flight);
            true
        }
        PollOutcome::Error { processing_result } => {
            state.consecutive_failures = state.consecutive_failures.saturating_add(1);
            let delay = cfg.retry_delay(state.consecutive_failures);
            state.backoff_until = Some(Instant::now() + delay);
            set_pending_result(state, processing_result, write_in_flight);
            true
        }
    }
}

fn set_pending_result(
    state: &mut WorkerOutcomeState,
    processing_result: String,
    write_in_flight: bool,
) {
    if !write_in_flight && state.last_recorded_result == processing_result {
        state.pending_result = None;
        state.result_retry_at = None;
    } else {
        state.pending_result = Some(processing_result);
    }
}

fn maybe_start_status_write<'a, S: EventSourceMappingStore>(
    store: &'a Arc<S>,
    mapping: &EventSourceMappingRecord,
    state: &mut WorkerOutcomeState,
    in_flight_write: &mut Option<InFlightStatusWrite<'a>>,
) {
    if in_flight_write.is_some() {
        return;
    }
    let Some(result) = state.pending_result.as_deref() else {
        state.result_retry_at = None;
        return;
    };
    if state.last_recorded_result == result {
        state.pending_result = None;
        state.result_retry_at = None;
        return;
    }
    state.result_retry_at = None;
    *in_flight_write = Some(start_status_write(store, mapping, result.to_owned()));
}

fn start_status_write<'a, S: EventSourceMappingStore>(
    store: &'a Arc<S>,
    mapping: &EventSourceMappingRecord,
    result: String,
) -> InFlightStatusWrite<'a> {
    let namespace = mapping.namespace.clone();
    let uuid = mapping.uuid.clone();
    let result_for_call = result.clone();
    let fut = Box::pin(async move {
        store
            .update_esm_processing_result(&namespace, &uuid, &result_for_call, now_ms())
            .await
    });
    InFlightStatusWrite {
        uuid: mapping.uuid.clone(),
        result,
        fut,
    }
}

async fn poll_status_write(slot: &mut Option<InFlightStatusWrite<'_>>) -> FunctionResult<()> {
    match slot.as_mut() {
        Some(write) => write.fut.as_mut().await,
        None => std::future::pending().await,
    }
}

fn complete_status_write<'a, S: EventSourceMappingStore>(
    store: &'a Arc<S>,
    mapping: &EventSourceMappingRecord,
    write: InFlightStatusWrite<'_>,
    outcome: FunctionResult<()>,
    retry_delay: Duration,
    state: &mut WorkerOutcomeState,
    in_flight_write: &mut Option<InFlightStatusWrite<'a>>,
) {
    match outcome {
        Ok(()) => {
            state.last_recorded_result = write.result;
            if state.pending_result.as_deref() == Some(state.last_recorded_result.as_str()) {
                state.pending_result = None;
                state.result_retry_at = None;
            } else {
                maybe_start_status_write(store, mapping, state, in_flight_write);
            }
        }
        Err(err) => {
            model::log::warn(
                COMPONENT,
                "failed to persist ESM processing result; will retry",
                &[
                    model::log::Field::str("uuid", &write.uuid),
                    model::log::Field::str("error", err.detail()),
                ],
            );
            if state.pending_result.as_deref() == Some(state.last_recorded_result.as_str()) {
                state.pending_result = None;
                state.result_retry_at = None;
            } else if state.pending_result.is_some() {
                state.result_retry_at = Some(Instant::now() + retry_delay);
            }
        }
    }
}
