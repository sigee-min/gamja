//! Best-effort CloudEvents 1.0 live trace emission for function invocations, ESMs, and schedules.

use super::{FailureRouteOutcome, FunctionService};
use crate::{
    aws::validation::function_arn,
    esm::EventSourceMappingRecord,
    ports::{CodeBundleStore, FunctionErrorKind, FunctionMetadataStore, FunctionRuntime},
    record::AsyncInvocationEnvelope,
};
use contracts::events::{
    TraceCloudEvent, TraceEventData, TraceEventPublisher, TraceEventType, payload_digest_sha256,
};
use std::{sync::Arc, time::Instant};

/// Runtime-owned failure classifications allowed in live function trace metadata.
#[derive(Clone, Copy)]
pub enum TraceFailure {
    Unhandled,
    RuntimeError,
    ResourceNotFound,
    EventAgeExceeded,
    RetriesExhausted,
    ResponseSizeTooLarge,
    BatchFailureResponseError,
    SqsDeleteBatchError,
}

impl From<FunctionErrorKind> for TraceFailure {
    fn from(kind: FunctionErrorKind) -> Self {
        match kind {
            FunctionErrorKind::Unhandled => Self::Unhandled,
        }
    }
}

impl TraceFailure {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Unhandled => "Unhandled",
            Self::RuntimeError => "RuntimeError",
            Self::ResourceNotFound => "ResourceNotFound",
            Self::RetriesExhausted => "RetriesExhausted",
            Self::EventAgeExceeded => "EventAgeExceeded",
            Self::ResponseSizeTooLarge => "Function.ResponseSizeTooLarge",
            Self::BatchFailureResponseError => "BatchFailureResponseError",
            Self::SqsDeleteBatchError => "SqsDeleteBatchError",
        }
    }
}

/// Metadata for one function invocation lifecycle CloudEvent.
pub struct InvocationEventInput<'a> {
    pub event_type: TraceEventType,
    pub namespace: &'a str,
    pub function_name: &'a str,
    pub request_id: &'a str,
    pub started_ms: u64,
    pub duration_ms: Option<u64>,
    pub attempt: Option<u32>,
    pub error_type: Option<TraceFailure>,
    pub payload: &'a [u8],
}

/// Metadata for one ESM batch or checkpoint CloudEvent.
pub struct EsmEventInput<'a> {
    pub event_type: TraceEventType,
    pub namespace: &'a str,
    pub function_name: &'a str,
    pub esm_uuid: &'a str,
    pub batch_size: u32,
    pub settled_count: Option<u32>,
    pub failed_count: Option<u32>,
    pub duration_ms: Option<u64>,
    pub error_type: Option<TraceFailure>,
}

impl<M, C, R> FunctionService<M, C, R>
where
    M: FunctionMetadataStore,
    C: CodeBundleStore,
    R: FunctionRuntime,
{
    /// Attach a non-blocking CloudEvents publisher (e.g. `AsyncLiveEventPublisher`).
    pub fn with_event_publisher(mut self, publisher: Arc<dyn TraceEventPublisher>) -> Self {
        self.event_publisher = publisher;
        self
    }

    pub fn event_publisher(&self) -> &Arc<dyn TraceEventPublisher> {
        &self.event_publisher
    }

    /// Publish a function invocation CloudEvent (`started`, `succeeded`, `failed`, `retrying`, `dead_lettered`).
    pub fn publish_invocation_event(&self, input: InvocationEventInput<'_>) {
        self.event_publisher
            .publish(build_invocation_event(&self.region, input));
    }

    /// Publish an ESM batch/checkpoint CloudEvent (`polled`, `settled`, `failed`, `checkpoint.advanced`).
    pub fn publish_esm_event(&self, input: EsmEventInput<'_>) {
        self.event_publisher
            .publish(build_esm_event(&self.region, input));
    }

    /// Publish a `gamja.schedule.fired` CloudEvent for a scheduled function trigger.
    pub fn publish_schedule_fired(
        &self,
        namespace: &str,
        function_name: &str,
        schedule_id: &str,
        invocation_id: Option<String>,
    ) {
        self.event_publisher
            .publish(TraceCloudEvent::schedule_fired(
                namespace,
                namespace,
                &self.region,
                function_name,
                schedule_id,
                invocation_id,
            ));
    }

    /// Emit `gamja.esm.batch.polled` and return a lightweight tracer for the batch lifecycle.
    pub fn trace_esm_batch<'a>(
        &'a self,
        mapping: &'a EventSourceMappingRecord,
        batch_size: u32,
    ) -> EsmBatchTracer<'a, M, C, R> {
        self.publish_esm_event(EsmEventInput {
            event_type: TraceEventType::EsmBatchPolled,
            namespace: &mapping.namespace,
            function_name: &mapping.function_name,
            esm_uuid: &mapping.uuid,
            batch_size,
            settled_count: None,
            failed_count: None,
            duration_ms: None,
            error_type: None,
        });
        EsmBatchTracer {
            service: self,
            mapping,
            batch_size,
            started_at: Instant::now(),
        }
    }

    /// Emit `gamja.function.invocation.started` for an async invocation attempt.
    pub fn publish_async_started(&self, env: &AsyncInvocationEnvelope, started_ms: u64) {
        self.publish_invocation_event(InvocationEventInput {
            event_type: TraceEventType::FunctionInvocationStarted,
            namespace: &env.namespace,
            function_name: &env.function_name,
            request_id: &env.request_id,
            started_ms,
            duration_ms: None,
            attempt: Some(env.attempt),
            error_type: None,
            payload: env.payload.as_bytes(),
        });
    }

    /// Emit `gamja.function.invocation.succeeded` for an async invocation attempt.
    pub fn publish_async_succeeded(
        &self,
        env: &AsyncInvocationEnvelope,
        started_ms: u64,
        duration_ms: u64,
    ) {
        self.publish_invocation_event(InvocationEventInput {
            event_type: TraceEventType::FunctionInvocationSucceeded,
            namespace: &env.namespace,
            function_name: &env.function_name,
            request_id: &env.request_id,
            started_ms,
            duration_ms: Some(duration_ms),
            attempt: Some(env.attempt),
            error_type: None,
            payload: env.payload.as_bytes(),
        });
    }

    /// Emit `gamja.function.invocation.retrying` for a failed async attempt scheduled for retry.
    pub fn publish_async_retrying(
        &self,
        env: &AsyncInvocationEnvelope,
        started_ms: u64,
        duration_ms: u64,
        error_type: TraceFailure,
    ) {
        self.publish_invocation_event(InvocationEventInput {
            event_type: TraceEventType::FunctionInvocationRetrying,
            namespace: &env.namespace,
            function_name: &env.function_name,
            request_id: &env.request_id,
            started_ms,
            duration_ms: Some(duration_ms),
            attempt: Some(env.attempt),
            error_type: Some(error_type),
            payload: env.payload.as_bytes(),
        });
    }

    /// Emit `gamja.function.invocation.{dead_lettered,failed}` for a terminal async failure.
    pub fn publish_async_terminal(
        &self,
        env: &AsyncInvocationEnvelope,
        started_ms: u64,
        routed: FailureRouteOutcome,
        duration_ms: u64,
        attempts: u32,
        error_type: TraceFailure,
    ) {
        let event_type = match routed {
            FailureRouteOutcome::DeliveredToDefaultDlq => {
                TraceEventType::FunctionInvocationDeadLettered
            }
            FailureRouteOutcome::DeliveredToOnFailure | FailureRouteOutcome::Dropped => {
                TraceEventType::FunctionInvocationFailed
            }
        };
        self.publish_invocation_event(InvocationEventInput {
            event_type,
            namespace: &env.namespace,
            function_name: &env.function_name,
            request_id: &env.request_id,
            started_ms,
            duration_ms: Some(duration_ms),
            attempt: Some(attempts),
            error_type: Some(error_type),
            payload: env.payload.as_bytes(),
        });
    }
}

/// Scoped helper tracking one polled ESM batch through settlement or failure.
pub struct EsmBatchTracer<'a, M, C, R> {
    service: &'a FunctionService<M, C, R>,
    mapping: &'a EventSourceMappingRecord,
    batch_size: u32,
    started_at: Instant,
}

impl<M, C, R> EsmBatchTracer<'_, M, C, R>
where
    M: FunctionMetadataStore,
    C: CodeBundleStore,
    R: FunctionRuntime,
{
    pub fn failed(&self, error_type: TraceFailure) {
        self.service.publish_esm_event(EsmEventInput {
            event_type: TraceEventType::EsmBatchFailed,
            namespace: &self.mapping.namespace,
            function_name: &self.mapping.function_name,
            esm_uuid: &self.mapping.uuid,
            batch_size: self.batch_size,
            settled_count: Some(0),
            failed_count: Some(self.batch_size),
            duration_ms: Some(self.started_at.elapsed().as_millis() as u64),
            error_type: Some(error_type),
        });
    }

    pub fn checkpoint_advanced(&self, settled: u32) {
        self.service.publish_esm_event(EsmEventInput {
            event_type: TraceEventType::EsmCheckpointAdvanced,
            namespace: &self.mapping.namespace,
            function_name: &self.mapping.function_name,
            esm_uuid: &self.mapping.uuid,
            batch_size: self.batch_size,
            settled_count: Some(settled),
            failed_count: Some(self.batch_size.saturating_sub(settled)),
            duration_ms: None,
            error_type: None,
        });
    }

    pub fn settled(&self, settled: u32) {
        self.service.publish_esm_event(EsmEventInput {
            event_type: TraceEventType::EsmBatchSettled,
            namespace: &self.mapping.namespace,
            function_name: &self.mapping.function_name,
            esm_uuid: &self.mapping.uuid,
            batch_size: self.batch_size,
            settled_count: Some(settled),
            failed_count: Some(self.batch_size.saturating_sub(settled)),
            duration_ms: Some(self.started_at.elapsed().as_millis() as u64),
            error_type: None,
        });
    }
}

fn build_invocation_event(region: &str, input: InvocationEventInput<'_>) -> TraceCloudEvent {
    let mut data = TraceEventData::for_function(
        input.namespace,
        input.namespace,
        input.function_name,
        input.event_type.default_status(),
    );
    data.region = Some(region.to_owned());
    data.function_arn =
        Some(function_arn(region, input.namespace, input.function_name, None).to_gamja_arn());
    data.invocation_id = Some(input.request_id.to_owned());
    data.started_ms = Some(input.started_ms);
    data.duration_ms = input.duration_ms;
    data.attempt = input.attempt;
    data.error_type = input.error_type.map(|failure| failure.as_str().to_owned());
    data.payload_digest = Some(payload_digest_sha256(input.payload));

    let subject = format!("{}/function/{}", input.namespace, input.function_name);
    TraceCloudEvent::new("/gamja/function", input.event_type, subject, data)
}

fn build_esm_event(region: &str, input: EsmEventInput<'_>) -> TraceCloudEvent {
    let mut data = TraceEventData::for_function(
        input.namespace,
        input.namespace,
        input.function_name,
        input.event_type.default_status(),
    );
    data.region = Some(region.to_owned());
    data.function_arn =
        Some(function_arn(region, input.namespace, input.function_name, None).to_gamja_arn());
    data.esm_uuid = Some(input.esm_uuid.to_owned());
    data.batch_size = Some(input.batch_size);
    data.settled_count = input.settled_count;
    data.failed_count = input.failed_count;
    data.duration_ms = input.duration_ms;
    data.error_type = input.error_type.map(|failure| failure.as_str().to_owned());

    let subject = format!("{}/esm/{}", input.namespace, input.esm_uuid);
    TraceCloudEvent::new("/gamja/esm/sqs", input.event_type, subject, data)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invocation_and_esm_builders_emit_valid_secret_free_cloudevents() {
        let secret_payload = br#"{"apiKey":"sk_secret_999"}"#;
        let ev = build_invocation_event(
            "us-east-1",
            InvocationEventInput {
                event_type: TraceEventType::FunctionInvocationFailed,
                namespace: "acct-a",
                function_name: "hello",
                request_id: "inv-42",
                started_ms: 42,
                duration_ms: Some(15),
                attempt: Some(1),
                error_type: Some(TraceFailure::from(FunctionErrorKind::Unhandled)),
                payload: secret_payload,
            },
        );
        ev.validate().expect("valid invocation cloudevent");
        assert_eq!(
            ev.data.payload_digest.as_deref(),
            Some(payload_digest_sha256(secret_payload).as_str())
        );
        let raw = serde_json::to_string(&ev).expect("serialize");
        assert!(!raw.contains("sk_secret_999"));
        assert_eq!(ev.data.error_type.as_deref(), Some("Unhandled"));

        let esm = build_esm_event(
            "us-east-1",
            EsmEventInput {
                event_type: TraceEventType::EsmCheckpointAdvanced,
                namespace: "acct-a",
                function_name: "hello",
                esm_uuid: "esm-1",
                batch_size: 10,
                settled_count: Some(9),
                failed_count: Some(1),
                duration_ms: Some(22),
                error_type: None,
            },
        );
        esm.validate().expect("valid esm cloudevent");
        assert_eq!(esm.data.batch_size, Some(10));
        assert_eq!(esm.data.settled_count, Some(9));
    }
}
