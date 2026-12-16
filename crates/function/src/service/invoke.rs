//! Synchronous and asynchronous (`InvocationType=Event`) invocation.

use super::{
    COMMIT_ATTEMPTS, FunctionService, FunctionSnapshot, InvocationEventInput,
    RecordInvocationInput, TraceFailure,
};
use crate::{
    aws::{
        error::{FunctionError, FunctionResult},
        types::{InvocationType, LogType},
        validation::{FunctionTarget, MAX_LOG_TAIL_BYTES, Qualifier, function_arn},
    },
    ports::{
        CodeBundleStore, FunctionErrorKind, FunctionMetadataStore, FunctionRuntime,
        InvocationOutcome, InvocationRequest,
    },
    record::{AsyncInvocationEnvelope, InvocationSource, InvocationStatus},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use bytes::Bytes;
use contracts::events::TraceEventType;
use model::time::now_ms;
use std::{
    fmt,
    time::{Duration, Instant},
};

/// Invocation parameters taken from the request headers and body.
pub struct InvokeInput {
    pub request_id: String,
    pub invocation_type: InvocationType,
    pub log_type: LogType,
    pub payload: Bytes,
}

pub enum InvokeOutput {
    /// `DryRun`: the request is valid and authorized, and nothing ran.
    Validated,
    /// `Event`: validated and enqueued into the internal async SQS queue (`202 Accepted`).
    Accepted { request_id: String },
    Completed {
        payload: Bytes,
        executed_version: String,
        function_error: Option<FunctionErrorKind>,
        /// Base64 `X-Amz-Log-Result`.
        log_result: Option<String>,
    },
}

/// Resolved target metadata for async worker execution and destination dispatch.
#[derive(Clone, Debug)]
pub struct ResolvedAsyncTarget {
    pub function_arn: String,
    pub function_instance_id: String,
    pub executed_version: String,
    pub role_arn: String,
    pub timeout_secs: u32,
}

/// Result of executing one [`AsyncInvocationEnvelope`] in the background worker.
pub struct AsyncExecutionResult {
    pub target: ResolvedAsyncTarget,
    pub outcome: InvocationOutcome,
}

impl<M, C, R> FunctionService<M, C, R>
where
    M: FunctionMetadataStore,
    C: CodeBundleStore,
    R: FunctionRuntime,
{
    pub(crate) fn async_payload_limit(&self) -> usize {
        InvocationType::Event.payload_limit(self.policy.max_payload_bytes)
    }

    pub(crate) async fn invoke(
        &self,
        ns: &str,
        target: &FunctionTarget,
        input: InvokeInput,
    ) -> FunctionResult<InvokeOutput> {
        let payload = if input.payload.is_empty() {
            Bytes::from_static(b"{}")
        } else {
            serde_json::from_slice::<serde::de::IgnoredAny>(&input.payload).map_err(|e| {
                FunctionError::invalid(format!("Could not parse request body into json: {e}"))
            })?;
            input.payload
        };
        if input.invocation_type == InvocationType::DryRun {
            self.resolve(ns, target).await?;
            return Ok(InvokeOutput::Validated);
        }
        if input.invocation_type == InvocationType::Event {
            return self
                .enqueue_event(ns, target, input.request_id, &payload)
                .await;
        }

        let slot = self.runtime.acquire_slot()?;
        let (snapshot, code_bytes) = self.load_code(ns, target, None).await?;
        let input = InvokeInput { payload, ..input };
        self.execute_snapshot(slot, ns, target, snapshot, code_bytes, input)
            .await
    }

    async fn enqueue_event(
        &self,
        ns: &str,
        target: &FunctionTarget,
        request_id: String,
        payload: &[u8],
    ) -> FunctionResult<InvokeOutput> {
        let payload = std::str::from_utf8(payload)
            .map_err(|e| FunctionError::invalid(format!("Payload must be valid UTF-8: {e}")))?
            .to_owned();
        let envelope = self
            .prepare_async_event(ns, target, request_id.clone(), payload)
            .await?;
        self.async_queue.enqueue(envelope).await?;
        Ok(InvokeOutput::Accepted { request_id })
    }

    pub(crate) async fn prepare_async_event(
        &self,
        ns: &str,
        target: &FunctionTarget,
        request_id: String,
        payload: String,
    ) -> FunctionResult<AsyncInvocationEnvelope> {
        let snapshot = self.resolve(ns, target).await?;
        Ok(Self::snapshot_envelope(
            ns, target, &snapshot, request_id, payload,
        ))
    }

    pub(crate) fn snapshot_envelope(
        ns: &str,
        target: &FunctionTarget,
        snapshot: &FunctionSnapshot,
        request_id: String,
        payload: String,
    ) -> AsyncInvocationEnvelope {
        AsyncInvocationEnvelope {
            schedule_destination: None,
            request_id,
            namespace: ns.to_owned(),
            function_name: target.name.clone(),
            qualifier: target.qualifier.as_ref().map(ToString::to_string),
            function_instance_id: Some(snapshot.instance_id.clone()),
            payload,
            enqueued_at_ms: now_ms(),
            attempt: 0,
            first_attempt_ms: None,
            failure: None,
        }
    }

    pub(crate) async fn dispatch_schedule_event(
        &self,
        mut envelope: AsyncInvocationEnvelope,
    ) -> FunctionResult<()> {
        envelope.enqueued_at_ms = now_ms();
        let dedup_id = format!("schedule:{}", envelope.request_id);
        self.async_queue.enqueue_by_id(envelope, &dedup_id).await
    }

    /// Invoke a previously resolved [`FunctionSnapshot`] so queue polling and handler execution
    /// are bound to the exact same authorized role and code version.
    pub(crate) async fn invoke_snapshot(
        &self,
        ns: &str,
        target: &FunctionTarget,
        snapshot: FunctionSnapshot,
        input: InvokeInput,
    ) -> FunctionResult<InvokeOutput> {
        let max_payload = self.policy.max_payload_bytes;
        if input.payload.len() > max_payload {
            return Err(FunctionError::RequestTooLarge(format!(
                "{} byte payload is too large for the RequestResponse invocation type (limit {max_payload} bytes)",
                input.payload.len()
            )));
        }
        let payload = if input.payload.is_empty() {
            Bytes::from_static(b"{}")
        } else {
            serde_json::from_slice::<serde::de::IgnoredAny>(&input.payload).map_err(|e| {
                FunctionError::invalid(format!("Could not parse request body into json: {e}"))
            })?;
            input.payload
        };
        let slot = self.runtime.acquire_slot()?;
        let code_bytes = self.bundles.get_bundle(&snapshot.code.blob_key).await?;
        let input = InvokeInput { payload, ..input };
        self.execute_snapshot(slot, ns, target, snapshot, code_bytes, input)
            .await
    }

    async fn execute_snapshot(
        &self,
        slot: R::Slot,
        ns: &str,
        target: &FunctionTarget,
        snapshot: FunctionSnapshot,
        code_bytes: Bytes,
        input: InvokeInput,
    ) -> FunctionResult<InvokeOutput> {
        let max_payload = self.policy.max_payload_bytes;
        let settings = snapshot.settings;
        let instance_id = snapshot.instance_id;
        let qualifier = target.qualifier.as_ref().map(|q| q as &dyn fmt::Display);
        let started_ms = now_ms();
        let started_at = Instant::now();
        let req_id_for_record = input.request_id.clone();
        let req_payload_for_record = input.payload.clone();
        self.publish_invocation_event(InvocationEventInput {
            started_ms,
            event_type: TraceEventType::FunctionInvocationStarted,
            namespace: ns,
            function_name: &target.name,
            request_id: &req_id_for_record,
            duration_ms: None,
            attempt: Some(1),
            error_type: None,
            payload: &req_payload_for_record,
        });
        let outcome = match self
            .runtime
            .invoke_with_slot(
                slot,
                InvocationRequest {
                    request_id: input.request_id,
                    namespace: ns.to_owned(),
                    function_arn: function_arn(&self.region, ns, &target.name, qualifier)
                        .to_aws_arn(),
                    function_name: target.name.clone(),
                    executed_version: snapshot.version.to_string(),
                    role_arn: settings.role_arn,
                    handler: settings.handler,
                    runtime: settings.runtime,
                    memory_mb: settings.memory_mb,
                    timeout_secs: settings.timeout_secs,
                    environment: settings.environment,
                    code_bytes,
                    code_sha256: snapshot.code.sha256_base64,
                    payload: input.payload,
                    log_type: input.log_type,
                    deadline: Instant::now() + Duration::from_secs(settings.timeout_secs.into()),
                },
            )
            .await
        {
            Ok(outcome) => outcome,
            Err(err) => {
                let duration_ms = started_at.elapsed().as_millis() as u64;
                self.publish_invocation_event(InvocationEventInput {
                    started_ms,
                    event_type: TraceEventType::FunctionInvocationFailed,
                    namespace: ns,
                    function_name: &target.name,
                    request_id: &req_id_for_record,
                    duration_ms: Some(duration_ms),
                    attempt: Some(1),
                    error_type: Some(TraceFailure::RuntimeError),
                    payload: &req_payload_for_record,
                });
                self.record_invocation(RecordInvocationInput {
                    namespace: ns,
                    function_name: &target.name,
                    function_instance_id: &instance_id,
                    request_id: &req_id_for_record,
                    started_ms,
                    duration_ms,
                    status: InvocationStatus::Failed,
                    attempts: 1,
                    source: InvocationSource::Sync,
                    error_type: Some(err.code().to_owned()),
                    payload: &req_payload_for_record,
                });
                return Err(err);
            }
        };

        let response_too_large = outcome.payload.len() > max_payload;
        let (payload, function_error) = if response_too_large {
            let body = serde_json::json!({
                "errorType": "Function.ResponseSizeTooLarge",
                "errorMessage": format!(
                    "Response payload size exceeded maximum allowed payload size ({max_payload} bytes)."
                ),
            });
            (body.to_string().into(), Some(FunctionErrorKind::Unhandled))
        } else {
            (outcome.payload, outcome.function_error)
        };
        let (status, error_type, trace_type) = match function_error {
            None => (
                InvocationStatus::Succeeded,
                None,
                TraceEventType::FunctionInvocationSucceeded,
            ),
            Some(kind) => (
                InvocationStatus::Failed,
                Some(extract_error_type(&payload, kind.as_str())),
                TraceEventType::FunctionInvocationFailed,
            ),
        };
        let duration_ms = started_at.elapsed().as_millis() as u64;
        self.publish_invocation_event(InvocationEventInput {
            started_ms,
            event_type: trace_type,
            namespace: ns,
            function_name: &target.name,
            request_id: &req_id_for_record,
            duration_ms: Some(duration_ms),
            attempt: Some(1),
            error_type: function_error.map(|kind| {
                if response_too_large {
                    TraceFailure::ResponseSizeTooLarge
                } else {
                    TraceFailure::from(kind)
                }
            }),
            payload: &req_payload_for_record,
        });
        self.record_invocation(RecordInvocationInput {
            namespace: ns,
            function_name: &target.name,
            function_instance_id: &instance_id,
            request_id: &req_id_for_record,
            started_ms,
            duration_ms,
            status,
            attempts: 1,
            source: InvocationSource::Sync,
            error_type,
            payload: &req_payload_for_record,
        });
        Ok(InvokeOutput::Completed {
            payload,
            executed_version: outcome.executed_version,
            function_error,
            log_result: outcome
                .log_tail
                .filter(|_| input.log_type == LogType::Tail)
                .map(|log| STANDARD.encode(log_tail(&log))),
        })
    }

    /// Resolve metadata for an async envelope without loading its code bundle (used for
    /// `EventAgeExceeded` destination dispatch before invoking).
    pub async fn resolve_async_target(
        &self,
        envelope: &AsyncInvocationEnvelope,
    ) -> FunctionResult<ResolvedAsyncTarget> {
        let target = envelope_target(envelope)?;
        let snapshot = self
            .resolve_instance(
                &envelope.namespace,
                &target,
                envelope.function_instance_id.as_deref(),
            )
            .await?;
        let qualifier = target.qualifier.as_ref().map(|q| q as &dyn fmt::Display);
        Ok(ResolvedAsyncTarget {
            function_arn: function_arn(&self.region, &envelope.namespace, &target.name, qualifier)
                .to_aws_arn(),
            function_instance_id: snapshot.instance_id,
            executed_version: snapshot.version.to_string(),
            role_arn: snapshot.settings.role_arn,
            timeout_secs: snapshot.settings.timeout_secs,
        })
    }

    /// Execute one polled [`AsyncInvocationEnvelope`] through the configured runtime.
    pub async fn execute_async_envelope(
        &self,
        envelope: &AsyncInvocationEnvelope,
    ) -> FunctionResult<AsyncExecutionResult> {
        let target = envelope_target(envelope)?;
        let slot = self.runtime.acquire_slot()?;
        let (snapshot, code_bytes) = self
            .load_code(
                &envelope.namespace,
                &target,
                envelope.function_instance_id.as_deref(),
            )
            .await?;
        let settings = snapshot.settings;
        let qualifier = target.qualifier.as_ref().map(|q| q as &dyn fmt::Display);
        let function_arn =
            function_arn(&self.region, &envelope.namespace, &target.name, qualifier).to_aws_arn();
        let resolved = ResolvedAsyncTarget {
            function_arn: function_arn.clone(),
            function_instance_id: snapshot.instance_id,
            executed_version: snapshot.version.to_string(),
            role_arn: settings.role_arn.clone(),
            timeout_secs: settings.timeout_secs,
        };
        let outcome = self
            .runtime
            .invoke_with_slot(
                slot,
                InvocationRequest {
                    request_id: envelope.request_id.clone(),
                    namespace: envelope.namespace.clone(),
                    function_arn,
                    function_name: target.name.clone(),
                    executed_version: resolved.executed_version.clone(),
                    role_arn: settings.role_arn,
                    handler: settings.handler,
                    runtime: settings.runtime,
                    memory_mb: settings.memory_mb,
                    timeout_secs: settings.timeout_secs,
                    environment: settings.environment,
                    code_bytes,
                    code_sha256: snapshot.code.sha256_base64,
                    payload: Bytes::from(envelope.payload.clone()),
                    log_type: LogType::None,
                    deadline: Instant::now() + Duration::from_secs(settings.timeout_secs.into()),
                },
            )
            .await?;
        Ok(AsyncExecutionResult {
            target: resolved,
            outcome,
        })
    }

    async fn resolve_instance(
        &self,
        ns: &str,
        target: &FunctionTarget,
        expected: Option<&str>,
    ) -> FunctionResult<FunctionSnapshot> {
        let snapshot = self.resolve(ns, target).await?;
        if expected.is_some_and(|id| id != snapshot.instance_id) {
            return Err(self.not_found(ns, &target.name, None));
        }
        Ok(snapshot)
    }

    /// Resolve the target and read its bundle, resolving again if a concurrent update or delete
    /// removed the bundle in between.
    async fn load_code(
        &self,
        ns: &str,
        target: &FunctionTarget,
        expected: Option<&str>,
    ) -> FunctionResult<(FunctionSnapshot, Bytes)> {
        let mut missing = String::new();
        for _ in 0..COMMIT_ATTEMPTS {
            let snapshot = self.resolve_instance(ns, target, expected).await?;
            match self.bundles.get_bundle(&snapshot.code.blob_key).await {
                Ok(bundle) => return Ok((snapshot, bundle)),
                Err(FunctionError::ResourceNotFound(_)) => missing = snapshot.code.blob_key,
                Err(error) => return Err(error),
            }
        }
        Err(FunctionError::Service(format!(
            "code bundle {missing} is missing"
        )))
    }
}

fn envelope_target(envelope: &AsyncInvocationEnvelope) -> FunctionResult<FunctionTarget> {
    let qualifier = envelope
        .qualifier
        .as_deref()
        .map(Qualifier::parse)
        .transpose()?;
    Ok(FunctionTarget {
        name: envelope.function_name.clone(),
        qualifier,
    })
}

/// Last [`MAX_LOG_TAIL_BYTES`] of `log`, starting on a character boundary.
fn log_tail(log: &str) -> &str {
    let mut start = log.len().saturating_sub(MAX_LOG_TAIL_BYTES);
    while !log.is_char_boundary(start) {
        start += 1;
    }
    &log[start..]
}

fn extract_error_type(payload: &[u8], fallback: &str) -> String {
    serde_json::from_slice::<serde_json::Value>(payload)
        .ok()
        .and_then(|v| {
            v.get("errorType")
                .and_then(|t| t.as_str())
                .map(str::to_owned)
        })
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| fallback.to_owned())
}
