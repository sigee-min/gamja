//! Bounded-concurrency background worker pool for `InvocationType=Event` async invocations
//! and AWS-formatted SQS `OnSuccess` / `OnFailure` destination dispatch.

use super::async_destination::{build_destination_record, dispatch_sqs_destination};
use contracts::sqs::MAX_VISIBILITY_TIMEOUT_SECS;
use function::{
    FunctionError, FunctionService,
    ports::{AsyncInvocationDelivery, CodeBundleStore, FunctionMetadataStore},
    record::{
        AsyncInvocationEnvelope, DeadLetterFailure, FailureSource, InvocationSource,
        InvocationStatus,
    },
    runtime::V8FunctionRuntime,
    service::{
        EffectiveEventInvokeConfig, FailureRouteOutcome, RecordInvocationInput,
        ResolvedAsyncTarget, TraceFailure,
    },
};
mod admission;
use serde_json::json;
use std::{
    future::Future,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

const COMPONENT: &str = "gamja-gw-function";
const SAFETY_NET_DLQ_DRAIN_INTERVAL: Duration = Duration::from_secs(5);
const SAFETY_NET_DLQ_DRAIN_BATCH: usize = 100;
const VISIBILITY_MARGIN_SECS: u32 = 30;

/// Tuning knobs for [`AsyncWorkerPool`] (configurable for fast integration tests).
#[derive(Clone, Debug)]
pub struct AsyncWorkerConfig {
    pub worker_count: usize,
    pub poll_wait_secs: u32,
    pub visibility_timeout_secs: u32,
    /// Base retry backoff in seconds (`base * 2^attempt`: e.g. 60s -> 120s).
    pub base_backoff_secs: u32,
    pub error_backoff: Duration,
}

impl AsyncWorkerConfig {
    pub fn from_gateway(worker_count: usize, max_timeout_seconds: u64) -> Self {
        let visibility = max_timeout_seconds
            .saturating_add(u64::from(VISIBILITY_MARGIN_SECS))
            .min(u64::from(MAX_VISIBILITY_TIMEOUT_SECS)) as u32;
        Self {
            worker_count: worker_count.max(1),
            poll_wait_secs: 2,
            visibility_timeout_secs: visibility.max(VISIBILITY_MARGIN_SECS),
            base_backoff_secs: 60,
            error_backoff: Duration::from_secs(1),
        }
    }
}

/// Running bounded-concurrency async invocation worker pool with clean cancellation drain.
pub struct AsyncWorkerPool {
    cancel: CancellationToken,
    handles: Vec<JoinHandle<()>>,
}

impl AsyncWorkerPool {
    pub fn spawn<M, C>(
        service: Arc<FunctionService<M, C, V8FunctionRuntime>>,
        cfg: AsyncWorkerConfig,
    ) -> Self
    where
        M: FunctionMetadataStore,
        C: CodeBundleStore,
    {
        let cancel = CancellationToken::new();
        let count = cfg.worker_count.max(1);
        let mut handles = Vec::with_capacity(count + 1);
        for _ in 0..count {
            let service = Arc::clone(&service);
            let cancel = cancel.clone();
            let cfg = cfg.clone();
            handles.push(tokio::spawn(async move {
                worker_loop(service, cfg, cancel).await;
            }));
        }
        let drain_service = Arc::clone(&service);
        let drain_cancel = cancel.clone();
        handles.push(tokio::spawn(async move {
            safety_net_dlq_drain_loop(drain_service, drain_cancel).await;
        }));
        Self { cancel, handles }
    }

    /// Stop polling immediately and wait for in-flight async invocations to drain within `timeout`.
    pub async fn shutdown(mut self, timeout: Duration) {
        self.cancel.cancel();
        let deadline = tokio::time::Instant::now() + timeout;
        for mut handle in std::mem::take(&mut self.handles) {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if tokio::time::timeout(remaining, &mut handle).await.is_err() {
                handle.abort();
                let _ = handle.await;
            }
        }
    }
}

impl Drop for AsyncWorkerPool {
    fn drop(&mut self) {
        self.cancel.cancel();
        for handle in &self.handles {
            handle.abort();
        }
    }
}

async fn safety_net_dlq_drain_loop<M, C>(
    service: Arc<FunctionService<M, C, V8FunctionRuntime>>,
    cancel: CancellationToken,
) where
    M: FunctionMetadataStore,
    C: CodeBundleStore,
{
    while !cancel.is_cancelled() {
        tokio::select! {
            biased;
            () = cancel.cancelled() => break,
            () = tokio::time::sleep(SAFETY_NET_DLQ_DRAIN_INTERVAL) => {}
        }
        if let Err(err) = service
            .drain_safety_net_dlq(SAFETY_NET_DLQ_DRAIN_BATCH)
            .await
        {
            model::log::warn(
                COMPONENT,
                "failed to drain internal safety-net DLQ into per-account DLQs",
                &[model::log::Field::str("error", err.detail())],
            );
        }
    }
}

async fn worker_loop<M, C>(
    service: Arc<FunctionService<M, C, V8FunctionRuntime>>,
    cfg: AsyncWorkerConfig,
    cancel: CancellationToken,
) where
    M: FunctionMetadataStore,
    C: CodeBundleStore,
{
    while !cancel.is_cancelled() {
        let deliveries = tokio::select! {
            biased;
            () = cancel.cancelled() => break,
            res = service.async_queue().poll(1, cfg.poll_wait_secs, cfg.visibility_timeout_secs) => res,
        };
        match deliveries {
            Ok(items) => {
                for delivery in items {
                    process_delivery(&service, &cfg, delivery).await;
                }
            }
            Err(err) => {
                model::log::warn(
                    COMPONENT,
                    "async invocation queue poll failed",
                    &[model::log::Field::str("error", err.detail())],
                );
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => break,
                    () = tokio::time::sleep(cfg.error_backoff) => {}
                }
            }
        }
    }
}

async fn process_delivery<M, C>(
    service: &FunctionService<M, C, V8FunctionRuntime>,
    cfg: &AsyncWorkerConfig,
    mut delivery: AsyncInvocationDelivery,
) where
    M: FunctionMetadataStore,
    C: CodeBundleStore,
{
    let Some((effective, admission, missing)) = admission::admit(service, cfg, &mut delivery).await
    else {
        return;
    };
    let queue = service.async_queue();
    let AsyncInvocationDelivery {
        receipt_handle,
        mut envelope,
        ..
    } = delivery;
    envelope.attempt = admission.ordinal;
    envelope.first_attempt_ms = Some(admission.first_ms);
    let started_ms = admission.last_ms;
    let started_at = Instant::now();
    service.publish_async_started(&envelope, started_ms);
    let result = if missing {
        Err(FunctionError::ResourceNotFound(format!(
            "Function not found: {}",
            envelope.function_name
        )))
    } else {
        service.execute_async_envelope(&envelope).await
    };
    let duration_ms = started_at.elapsed().as_millis() as u64;
    match result {
        Ok(exec) if exec.outcome.function_error.is_none() => {
            service.publish_async_succeeded(&envelope, started_ms, duration_ms);
            service.record_invocation(RecordInvocationInput {
                namespace: &envelope.namespace,
                function_name: &envelope.function_name,
                function_instance_id: &exec.target.function_instance_id,
                request_id: &envelope.request_id,
                started_ms,
                duration_ms,
                status: InvocationStatus::Succeeded,
                attempts: envelope.attempt,
                source: InvocationSource::Async,
                error_type: None,
                payload: envelope.payload.as_bytes(),
            });
            if let Some(dest) = &effective.destination_config.on_success {
                let record = build_destination_record(
                    &envelope,
                    &exec.target,
                    "Success",
                    envelope.attempt,
                    None,
                    &exec.outcome.payload,
                );
                let _ = dispatch_sqs_destination(
                    service,
                    &envelope,
                    &exec.target,
                    &dest.destination,
                    record,
                )
                .await;
            }
            ack_or_log(queue.as_ref(), &receipt_handle, &envelope.request_id).await;
        }
        Ok(exec) => {
            let error_kind = exec
                .outcome
                .function_error
                .map(|k| k.as_str())
                .unwrap_or("Unhandled");
            let response_payload = exec.outcome.payload;
            handle_failure(
                service,
                cfg,
                &receipt_handle,
                &envelope,
                &effective,
                FailureContext {
                    target: Some(exec.target),
                    function_error: error_kind,
                    trace_failure: exec
                        .outcome
                        .function_error
                        .map(TraceFailure::from)
                        .unwrap_or(TraceFailure::Unhandled),
                    response_payload,
                    started_ms,
                    duration_ms,
                },
            )
            .await;
        }
        Err(err @ FunctionError::ResourceNotFound(_)) => {
            let failure = DeadLetterFailure {
                attempts: envelope.attempt,
                last_error_type: err.code().to_owned(),
                last_error_message: err.public_message().to_owned(),
                first_attempt_ms: envelope.first_attempt_ms.unwrap_or(started_ms),
                last_attempt_ms: started_ms,
                source: FailureSource::Async,
            };
            route_terminal_failure(
                service,
                &receipt_handle,
                &envelope,
                envelope.function_instance_id.as_deref(),
                TerminalFailure {
                    trace_failure: TraceFailure::ResourceNotFound,
                    failure,
                    attempt: TerminalAttempt::Executed { duration_ms },
                },
                Option::<fn() -> std::future::Ready<bool>>::None,
            )
            .await;
        }
        Err(err) => {
            let response_payload = json!({
                "errorType": err.code(),
                "errorMessage": err.public_message(),
            })
            .to_string()
            .into();
            let target = service.resolve_async_target(&envelope).await.ok();
            handle_failure(
                service,
                cfg,
                &receipt_handle,
                &envelope,
                &effective,
                FailureContext {
                    target,
                    function_error: "Unhandled",
                    trace_failure: TraceFailure::RuntimeError,
                    response_payload,
                    started_ms,
                    duration_ms,
                },
            )
            .await;
        }
    }
}

struct FailureContext<'a> {
    target: Option<ResolvedAsyncTarget>,
    function_error: &'a str,
    trace_failure: TraceFailure,
    response_payload: bytes::Bytes,
    started_ms: u64,
    duration_ms: u64,
}

struct TerminalFailure {
    trace_failure: TraceFailure,
    failure: DeadLetterFailure,
    attempt: TerminalAttempt,
}

enum TerminalAttempt {
    Executed { duration_ms: u64 },
    Recover,
}

fn error_type_and_message(payload: &[u8], fallback_type: &str) -> (String, String) {
    #[derive(serde::Deserialize, Default)]
    #[serde(rename_all = "camelCase")]
    struct Fields<'a> {
        #[serde(borrow)]
        error_type: Option<&'a serde_json::value::RawValue>,
        #[serde(borrow)]
        error_message: Option<&'a serde_json::value::RawValue>,
    }
    let fields: Fields<'_> = serde_json::from_slice(payload).unwrap_or_default();
    let string = |v: &serde_json::value::RawValue| serde_json::from_str::<String>(v.get()).ok();
    let error_type = fields
        .error_type
        .and_then(string)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| fallback_type.to_owned());
    let error_message = fields
        .error_message
        .and_then(string)
        .unwrap_or_else(|| String::from_utf8_lossy(payload).into_owned());
    (error_type, error_message)
}

async fn route_terminal_failure<M, C, F, Fut>(
    service: &FunctionService<M, C, V8FunctionRuntime>,
    receipt_handle: &str,
    envelope: &AsyncInvocationEnvelope,
    function_instance_id: Option<&str>,
    terminal: TerminalFailure,
    on_failure: Option<F>,
) where
    M: FunctionMetadataStore,
    C: CodeBundleStore,
    F: FnOnce() -> Fut,
    Fut: Future<Output = bool>,
{
    let started_ms = terminal.failure.last_attempt_ms;
    let error_type = terminal.failure.last_error_type.clone();
    let routed = service
        .route_failed_event(envelope, terminal.failure, on_failure)
        .await;
    if envelope.attempt > 0 {
        record_terminal_outcome(
            service,
            envelope,
            function_instance_id,
            TerminalOutcome {
                attempt: terminal.attempt,
                routed,
                trace_failure: terminal.trace_failure,
                started_ms,
                error_type,
            },
        )
        .await;
    }
    ack_or_log(
        service.async_queue().as_ref(),
        receipt_handle,
        &envelope.request_id,
    )
    .await;
}

struct TerminalOutcome {
    attempt: TerminalAttempt,
    routed: FailureRouteOutcome,
    trace_failure: TraceFailure,
    started_ms: u64,
    error_type: String,
}

async fn record_terminal_outcome<M: FunctionMetadataStore, C: CodeBundleStore>(
    service: &FunctionService<M, C, V8FunctionRuntime>,
    envelope: &AsyncInvocationEnvelope,
    function_instance_id: Option<&str>,
    outcome: TerminalOutcome,
) {
    let TerminalOutcome {
        attempt,
        routed,
        trace_failure,
        started_ms,
        error_type,
    } = outcome;
    let attempts = envelope.attempt;
    let duration_ms = match attempt {
        TerminalAttempt::Executed { duration_ms } => duration_ms,
        TerminalAttempt::Recover if function_instance_id.is_none() => return,
        TerminalAttempt::Recover => 0,
    };
    let status = match routed {
        FailureRouteOutcome::DeliveredToDefaultDlq => InvocationStatus::DeadLettered,
        FailureRouteOutcome::DeliveredToOnFailure | FailureRouteOutcome::Dropped => {
            InvocationStatus::Failed
        }
    };
    if let Some(instance_id) = function_instance_id {
        let input = RecordInvocationInput {
            namespace: &envelope.namespace,
            function_name: &envelope.function_name,
            function_instance_id: instance_id,
            request_id: &envelope.request_id,
            started_ms,
            duration_ms,
            status,
            attempts,
            source: InvocationSource::Async,
            error_type: Some(error_type),
            payload: envelope.payload.as_bytes(),
        };
        match attempt {
            TerminalAttempt::Executed { .. } => {
                service.record_invocation(input);
            }
            TerminalAttempt::Recover => match service.recover_invocation(input).await {
                Ok(true) => {}
                Ok(false) => return,
                Err(err) => {
                    model::log::warn(
                        COMPONENT,
                        "failed to recover async invocation history",
                        &[model::log::Field::str("error", err.detail())],
                    );
                    return;
                }
            },
        }
    }
    service.publish_async_terminal(
        envelope,
        started_ms,
        routed,
        duration_ms,
        attempts,
        trace_failure,
    );
}

async fn handle_failure<M, C>(
    service: &FunctionService<M, C, V8FunctionRuntime>,
    cfg: &AsyncWorkerConfig,
    receipt_handle: &str,
    envelope: &AsyncInvocationEnvelope,
    effective: &EffectiveEventInvokeConfig,
    failure: FailureContext<'_>,
) where
    M: FunctionMetadataStore,
    C: CodeBundleStore,
{
    let queue = service.async_queue();
    let (error_type, error_message) =
        error_type_and_message(&failure.response_payload, failure.function_error);
    let instance_id = envelope.function_instance_id.as_deref();
    if envelope.attempt <= effective.maximum_retry_attempts {
        service.publish_async_retrying(
            envelope,
            failure.started_ms,
            failure.duration_ms,
            failure.trace_failure,
        );
        if let Some(instance_id) = instance_id {
            service.record_invocation(RecordInvocationInput {
                namespace: &envelope.namespace,
                function_name: &envelope.function_name,
                function_instance_id: instance_id,
                request_id: &envelope.request_id,
                started_ms: failure.started_ms,
                duration_ms: failure.duration_ms,
                status: InvocationStatus::Retrying,
                attempts: envelope.attempt,
                source: InvocationSource::Async,
                error_type: Some(error_type),
                payload: envelope.payload.as_bytes(),
            });
        }
        let shift = envelope.attempt.saturating_sub(1).min(10);
        let delay = cfg
            .base_backoff_secs
            .saturating_mul(1u32 << shift)
            .min(MAX_VISIBILITY_TIMEOUT_SECS);
        if let Err(err) = queue.nack_with_delay(receipt_handle, delay).await {
            model::log::warn(
                COMPONENT,
                "failed to re-schedule async invocation retry",
                &[
                    model::log::Field::str("request_id", &envelope.request_id),
                    model::log::Field::str("error", err.detail()),
                ],
            );
        }
        return;
    }

    let dlq_failure = DeadLetterFailure {
        attempts: envelope.attempt,
        last_error_type: error_type,
        last_error_message: error_message,
        first_attempt_ms: envelope.first_attempt_ms.unwrap_or(failure.started_ms),
        last_attempt_ms: failure.started_ms,
        source: FailureSource::Async,
    };
    let on_failure = envelope
        .schedule_destination
        .as_ref()
        .unwrap_or(&effective.destination_config)
        .on_failure
        .as_ref()
        .map(|dest| {
            let dest_arn = dest.destination.clone();
            let target = failure.target;
            let function_error = failure.function_error;
            let response_payload = failure.response_payload;
            move || async move {
                let Some(target) = target else {
                    return false;
                };
                let record = build_destination_record(
                    envelope,
                    &target,
                    "RetriesExhausted",
                    envelope.attempt,
                    Some(function_error),
                    &response_payload,
                );
                dispatch_sqs_destination(service, envelope, &target, &dest_arn, record).await
            }
        });
    route_terminal_failure(
        service,
        receipt_handle,
        envelope,
        instance_id,
        TerminalFailure {
            trace_failure: failure.trace_failure,
            failure: dlq_failure,
            attempt: TerminalAttempt::Executed {
                duration_ms: failure.duration_ms,
            },
        },
        on_failure,
    )
    .await;
}

async fn ack_or_log(
    queue: &dyn function::ports::AsyncInvocationQueue,
    receipt_handle: &str,
    request_id: &str,
) {
    if let Err(err) = queue.ack(receipt_handle).await {
        model::log::warn(
            COMPONENT,
            "failed to ack async invocation delivery",
            &[
                model::log::Field::str("request_id", request_id),
                model::log::Field::str("error", err.detail()),
            ],
        );
    }
}
