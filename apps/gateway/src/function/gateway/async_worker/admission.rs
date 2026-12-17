use super::{
    AsyncInvocationDelivery, AsyncWorkerConfig, COMPONENT, CodeBundleStore, DeadLetterFailure,
    EffectiveEventInvokeConfig, FailureSource, FunctionMetadataStore, FunctionService,
    TerminalAttempt, TerminalFailure, TraceFailure, V8FunctionRuntime, build_destination_record,
    dispatch_sqs_destination, route_terminal_failure,
};
use contracts::sqs::ExecutionAdmission;
use model::time::now_ms;
use std::time::{Duration, Instant};

pub(super) async fn admit<M: FunctionMetadataStore, C: CodeBundleStore>(
    service: &FunctionService<M, C, V8FunctionRuntime>,
    cfg: &AsyncWorkerConfig,
    delivery: &mut AsyncInvocationDelivery,
) -> Option<(EffectiveEventInvokeConfig, ExecutionAdmission, bool)> {
    let envelope = &mut delivery.envelope;
    let receipt_handle = &delivery.receipt_handle;
    let queue = service.async_queue();

    // A redrive selects the current instance once for this delivery. Config rows
    // are name-keyed, so check the incarnation again after reading the policy.
    let config = async {
        let ns = &envelope.namespace;
        let name = &envelope.function_name;
        if envelope.function_instance_id.is_none() {
            envelope.function_instance_id = service.get_function_instance_id(ns, name).await?;
        }
        let effective = service
            .effective_event_invoke_config(ns, name, envelope.qualifier.as_deref())
            .await;
        let current = service.get_function_instance_id(ns, name).await?;
        if current.is_some() && current == envelope.function_instance_id {
            effective.map(Some)
        } else {
            Ok(None)
        }
    }
    .await;
    let envelope = &delivery.envelope;
    let (effective, missing) = match config {
        Ok(Some(effective)) => (effective, false),
        Ok(None) => (EffectiveEventInvokeConfig::default(), true),
        Err(err) => {
            model::log::warn(
                COMPONENT,
                "failed to load event invoke config for async delivery",
                &[
                    model::log::Field::str("request_id", &envelope.request_id),
                    model::log::Field::str("error", err.detail()),
                ],
            );
            let _ = queue
                .nack_with_delay(receipt_handle, cfg.base_backoff_secs)
                .await;
            return None;
        }
    };

    let expires_at = envelope
        .enqueued_at_ms
        .saturating_add(u64::from(effective.maximum_event_age_in_seconds) * 1000);
    let max_attempts = effective.maximum_retry_attempts.saturating_add(1);
    let expired = now_ms() >= expires_at;
    if expired || envelope.attempt >= max_attempts {
        let (reason, trace_failure) = if missing {
            ("ResourceNotFoundException", TraceFailure::ResourceNotFound)
        } else if expired {
            ("EventAgeExceeded", TraceFailure::EventAgeExceeded)
        } else {
            ("RetriesExhausted", TraceFailure::RetriesExhausted)
        };
        let failure = DeadLetterFailure {
            attempts: envelope.attempt,
            last_error_type: reason.into(),
            last_error_message: format!("Async invocation stopped before admission ({reason})"),
            first_attempt_ms: envelope.first_attempt_ms.unwrap_or_default(),
            last_attempt_ms: delivery.last_attempt_ms.unwrap_or_default(),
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
                let env_ref = envelope;
                move || async move {
                    let Ok(target) = service.resolve_async_target(env_ref).await else {
                        return false;
                    };
                    let record = build_destination_record(
                        env_ref,
                        &target,
                        reason,
                        env_ref.attempt,
                        None,
                        b"null",
                    );
                    dispatch_sqs_destination(service, env_ref, &target, &dest_arn, record).await
                }
            });
        let instance_id = if envelope.attempt > 0 && delivery.last_attempt_ms.is_some() {
            envelope.function_instance_id.as_deref()
        } else {
            None
        };
        route_terminal_failure(
            service,
            receipt_handle,
            envelope,
            instance_id,
            TerminalFailure {
                trace_failure,
                failure,
                attempt: TerminalAttempt::Recover,
            },
            on_failure,
        )
        .await;
        return None;
    }

    // The gateway reserves this margin beyond the maximum runtime timeout.
    // A late reply cannot prove there is still enough visibility to dispatch.
    let reply_budget = cfg
        .visibility_timeout_secs
        .min(super::VISIBILITY_MARGIN_SECS);
    let sent = Instant::now();
    let admission = match queue
        .claim_execution(
            delivery,
            expires_at,
            max_attempts,
            cfg.visibility_timeout_secs,
        )
        .await
    {
        Ok(admission) => admission,
        Err(err) => {
            // The commit may have succeeded. Leave the receipt untouched for recovery.
            model::log::warn(
                COMPONENT,
                "async execution admission unconfirmed",
                &[
                    model::log::Field::str("request_id", &envelope.request_id),
                    model::log::Field::str("error", err.detail()),
                ],
            );
            return None;
        }
    };
    if sent.elapsed() >= Duration::from_secs(u64::from(reply_budget)) {
        return None;
    }
    Some((effective, admission, missing))
}
