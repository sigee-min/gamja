//! Single-place failure routing SSOT, invocation recording, and DLQ redrive service methods.
#![forbid(unsafe_code)]

use crate::history::{
    GetInvocationRequest, InvocationSummary, ListInvocationsRequest, ListInvocationsResponse,
};
use std::{future::Future, sync::Arc};

use model::time::now_ms;

use super::FunctionService;
use crate::{
    FunctionResult,
    dlq::{
        DEFAULT_DLQ_PAGE_SIZE, ListDeadLettersRequest, ListDeadLettersResponse,
        RedriveDeadLettersRequest, RedriveDeadLettersResponse,
    },
    invocations::{BoundedInvocationWriter, payload_digest},
    metrics::FunctionMetrics,
    ports::{CodeBundleStore, FunctionMetadataStore, FunctionRuntime, RuntimePolicyConfig},
    record::{
        AsyncInvocationEnvelope, DeadLetterFailure, InvocationRecord, InvocationSource,
        InvocationStatus, MAX_FAILURE_ERROR_MESSAGE_BYTES,
    },
};

/// Result of routing a terminally failed event through [`FunctionService::route_failed_event`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FailureRouteOutcome {
    DeliveredToOnFailure,
    DeliveredToDefaultDlq,
    Dropped,
}

/// Parameters for recording one invocation attempt outcome in `_gamja.function.invocations`.
pub struct RecordInvocationInput<'a> {
    pub namespace: &'a str,
    pub function_name: &'a str,
    pub function_instance_id: &'a str,
    pub request_id: &'a str,
    pub started_ms: u64,
    pub duration_ms: u64,
    pub status: InvocationStatus,
    pub attempts: u32,
    pub source: InvocationSource,
    pub error_type: Option<String>,
    pub payload: &'a [u8],
}

impl<M, C, R> FunctionService<M, C, R>
where
    M: FunctionMetadataStore,
    C: CodeBundleStore,
    R: FunctionRuntime,
{
    pub(super) fn build(
        region: impl Into<String>,
        policy: RuntimePolicyConfig,
        metadata: M,
        bundles: C,
        runtime: R,
        async_queue: Arc<dyn crate::ports::AsyncInvocationQueue>,
    ) -> model::Result<Self> {
        policy.validate()?;
        let metadata = Arc::new(metadata);
        let metrics = Arc::new(FunctionMetrics::new());
        let invocation_writer = BoundedInvocationWriter::new(
            Arc::clone(&metadata) as Arc<dyn crate::invocations::InvocationRecordStore>,
            crate::invocations::DEFAULT_INVOCATION_WRITER_CAPACITY,
            crate::invocations::DEFAULT_INVOCATION_RECORD_TTL_SECS,
            Arc::clone(&metrics),
        );
        Ok(Self {
            metadata,
            bundles,
            runtime,
            async_queue,
            invocation_writer,
            event_publisher: Arc::new(contracts::events::NoopTraceEventPublisher),
            metrics,
            policy,
            region: region.into(),
            cleanup_cursor: Default::default(),
        })
    }

    pub fn metrics(&self) -> &Arc<FunctionMetrics> {
        &self.metrics
    }

    /// Replace the bounded invocation writer (e.g. for custom TTL, capacity, or saturation tests).
    pub fn with_invocation_writer(mut self, writer: BoundedInvocationWriter) -> Self {
        self.invocation_writer = writer;
        self
    }

    /// Configure the invocation record TTL in seconds (rebuilds the bounded writer on the same store).
    pub fn with_invocation_record_ttl_secs(mut self, ttl_secs: u64) -> Self {
        self.invocation_writer = BoundedInvocationWriter::new(
            Arc::clone(&self.metadata) as Arc<dyn crate::invocations::InvocationRecordStore>,
            crate::invocations::DEFAULT_INVOCATION_WRITER_CAPACITY,
            ttl_secs.max(1),
            Arc::clone(&self.metrics),
        );
        self
    }

    /// Non-blocking enqueue of one invocation attempt outcome to `_gamja.function.invocations`.
    /// Never awaits or blocks; increments `function_invocation_records_dropped_total` if saturated.
    pub fn record_invocation(&self, input: RecordInvocationInput<'_>) -> bool {
        self.invocation_writer
            .try_record(self.invocation_record(input))
    }

    /// Recover a lost admission reply without replacing a queued or durable outcome.
    pub async fn recover_invocation(
        &self,
        input: RecordInvocationInput<'_>,
    ) -> FunctionResult<bool> {
        let record = self.invocation_record(input);
        if self.invocation_writer.has_pending_outcome(&record) {
            return Ok(false);
        }
        self.metadata.insert_missing_invocation(record).await
    }

    fn invocation_record(&self, input: RecordInvocationInput<'_>) -> InvocationRecord {
        let ttl_secs = self.invocation_writer.ttl_secs();
        let ttl = (input.started_ms / 1_000).saturating_add(ttl_secs);
        InvocationRecord {
            namespace: input.namespace.to_owned(),
            function_name: input.function_name.to_owned(),
            function_instance_id: input.function_instance_id.to_owned(),
            started_ms: input.started_ms,
            request_id: input.request_id.to_owned(),
            status: input.status,
            attempts: input.attempts,
            duration_ms: input.duration_ms,
            source: input.source,
            error_type: input.error_type,
            payload_digest: payload_digest(input.payload),
            ttl,
        }
    }

    /// Look up the live `instance_id` for `(namespace, function_name)` if the function still exists.
    pub async fn get_function_instance_id(
        &self,
        namespace: &str,
        function_name: &str,
    ) -> FunctionResult<Option<String>> {
        Ok(self
            .metadata
            .get_function(namespace, function_name)
            .await?
            .map(|r| r.instance_id))
    }

    /// Drain safety-net dead-lettered messages from `_gamja.function.dlq` into per-account DLQs.
    pub async fn drain_safety_net_dlq(&self, max_messages: usize) -> FunctionResult<u64> {
        self.async_queue.drain_safety_net_dlq(max_messages).await
    }

    pub async fn list_invocations(
        &self,
        namespace: &str,
        request: ListInvocationsRequest,
    ) -> FunctionResult<ListInvocationsResponse> {
        self.metadata.list_invocations(namespace, request).await
    }
    pub async fn get_invocation(
        &self,
        namespace: &str,
        request: GetInvocationRequest,
    ) -> FunctionResult<InvocationSummary> {
        self.metadata.get_invocation(namespace, request).await
    }

    /// Flush bounded pending invocation records up to `timeout` and release the writer's store
    /// handle so backing tables/devices can close cleanly.
    pub async fn shutdown_invocation_writer(&self, timeout: std::time::Duration) {
        self.invocation_writer.shutdown(timeout).await;
    }

    /// Single canonical failure routing authority for async and ESM function events:
    /// - If `on_failure_deliver` is `Some`, attempt delivery there first; if that fails (`false`),
    ///   fall back to the per-account default DLQ.
    /// - If `on_failure_deliver` is `None`, deliver directly to the per-account default DLQ.
    /// - Drop only if the DLQ write itself fails, incrementing `function_events_lost_total` with an error log.
    pub async fn route_failed_event<F, Fut>(
        &self,
        envelope: &AsyncInvocationEnvelope,
        mut failure: DeadLetterFailure,
        on_failure_deliver: Option<F>,
    ) -> FailureRouteOutcome
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = bool>,
    {
        if let Some(deliver) = on_failure_deliver
            && deliver().await
        {
            return FailureRouteOutcome::DeliveredToOnFailure;
        }
        failure.last_error_message = model::text::truncate_utf8(
            &failure.last_error_message,
            MAX_FAILURE_ERROR_MESSAGE_BYTES,
        )
        .to_owned();
        if failure.attempts > 0 && failure.last_attempt_ms == 0 {
            failure.last_attempt_ms = now_ms();
        }
        let mut dlq_envelope = envelope.clone();
        dlq_envelope.failure = Some(failure);
        match self
            .async_queue
            .enqueue_dead_letter(&envelope.namespace, dlq_envelope)
            .await
        {
            Ok(()) => FailureRouteOutcome::DeliveredToDefaultDlq,
            Err(err) => {
                self.metrics.inc_events_lost();
                model::log::error(
                    "function",
                    "failed to write event to default function DLQ; event dropped",
                    &[
                        model::log::Field::str("namespace", &envelope.namespace),
                        model::log::Field::str("function_name", &envelope.function_name),
                        model::log::Field::str("request_id", &envelope.request_id),
                        model::log::Field::str("error", err.detail()),
                    ],
                );
                FailureRouteOutcome::Dropped
            }
        }
    }

    pub(crate) async fn list_dead_letters(
        &self,
        ns: &str,
        request: ListDeadLettersRequest,
    ) -> FunctionResult<ListDeadLettersResponse> {
        let page_size = request.page_size.unwrap_or(DEFAULT_DLQ_PAGE_SIZE);
        self.async_queue
            .list_dead_letters(
                ns,
                request.function.as_deref(),
                request.page.as_deref(),
                page_size,
            )
            .await
    }

    pub(crate) async fn redrive_dead_letters(
        &self,
        ns: &str,
        request: RedriveDeadLettersRequest,
    ) -> FunctionResult<RedriveDeadLettersResponse> {
        self.async_queue
            .redrive_dead_letters(
                ns,
                request.function.as_deref(),
                request.max_messages,
                request.page.as_deref(),
            )
            .await
    }
}
