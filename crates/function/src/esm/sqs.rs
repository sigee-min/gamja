//! SQS Pull Event Source Poller (`aws:sqs` Standard & FIFO).
//!
//! Polls user SQS queues through `gw-sqs` HTTP (`InternalService::Sqs`) signed with the target
//! function's assumed execution role, formats the official AWS Lambda `aws:sqs` event payload,
//! invokes the function, and settles messages via `DeleteMessageBatch` with optional
//! `ReportBatchItemFailures` partial-failure and FIFO `MessageGroupId` ordering support.

use super::pull::{json_call, mapping_target};
use super::{
    poller::{EventSourcePoller, PollOutcome},
    record::{ESM_RESULT_FUNCTION_NOT_FOUND, ESM_RESULT_OK, EventSourceMappingRecord},
    sqs_codec::{SqsWireMessage, build_sqs_event_payload, compute_deletable_messages},
};
use crate::service::TraceFailure;
use crate::{
    FunctionError, FunctionResult, FunctionService,
    aws::types::{InvocationType, LogType},
    ports::{
        CodeBundleStore, FunctionMetadataStore, FunctionRuntime, InternalCallResponse,
        InternalPlatformBridge, InternalService,
    },
    runtime::V8FunctionRuntime,
    service::{InvokeInput, InvokeOutput},
};
use async_trait::async_trait;
use auth::TemporaryCredentials;
use bytes::Bytes;
use contracts::sqs::{MAX_WAIT_TIME_SECS, parse_queue_arn, queue_aws_arn};
use http::{HeaderValue, StatusCode};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    sync::Arc,
    time::{Duration, Instant},
};
use tokio_util::sync::CancellationToken;

const SQS_RECEIVE_TARGET: HeaderValue = HeaderValue::from_static("AmazonSQS.ReceiveMessage");
const SQS_DELETE_BATCH_TARGET: HeaderValue =
    HeaderValue::from_static("AmazonSQS.DeleteMessageBatch");
const SQS_GET_ATTRIBUTES_TARGET: HeaderValue =
    HeaderValue::from_static("AmazonSQS.GetQueueAttributes");
const MAX_VISIBILITY_TIMEOUT_SECS: u64 = 43_200;

/// Runtime capability required by [`SqsEventSourcePoller`] to assume execution credentials and
/// call `gw-sqs` over the internal platform bridge.
#[async_trait]
pub trait SqsPollerRuntime: FunctionRuntime {
    async fn assume_execution_credentials(
        &self,
        namespace: &str,
        function_name: &str,
        role_arn: &str,
        timeout_secs: u32,
    ) -> FunctionResult<Arc<TemporaryCredentials>>;

    fn internal_bridge(&self) -> &Arc<dyn InternalPlatformBridge>;
}

#[async_trait]
impl SqsPollerRuntime for V8FunctionRuntime {
    async fn assume_execution_credentials(
        &self,
        namespace: &str,
        function_name: &str,
        role_arn: &str,
        timeout_secs: u32,
    ) -> FunctionResult<Arc<TemporaryCredentials>> {
        V8FunctionRuntime::assume_execution_credentials(
            self,
            namespace,
            function_name,
            role_arn,
            timeout_secs,
        )
        .await
    }

    fn internal_bridge(&self) -> &Arc<dyn InternalPlatformBridge> {
        V8FunctionRuntime::internal_bridge(self)
    }
}

/// Tuning knobs for [`SqsEventSourcePoller`].
#[derive(Clone, Debug)]
pub struct SqsPollerConfig {
    /// Maximum SQS long-poll `WaitTimeSeconds` (`0..=20`).
    pub max_wait_time_secs: u32,
    /// HTTP timeout buffer added on top of `WaitTimeSeconds` for `ReceiveMessage`.
    pub http_timeout_buffer: Duration,
    /// HTTP timeout for `DeleteMessageBatch`.
    pub delete_timeout: Duration,
}

impl Default for SqsPollerConfig {
    fn default() -> Self {
        Self {
            max_wait_time_secs: MAX_WAIT_TIME_SECS,
            http_timeout_buffer: Duration::from_secs(10),
            delete_timeout: Duration::from_secs(10),
        }
    }
}

/// SQS pull poller implementing [`EventSourcePoller`].
pub struct SqsEventSourcePoller<M, C, R> {
    service: Arc<FunctionService<M, C, R>>,
    config: SqsPollerConfig,
}

impl<M, C, R> SqsEventSourcePoller<M, C, R> {
    pub fn new(service: Arc<FunctionService<M, C, R>>, config: SqsPollerConfig) -> Self {
        Self { service, config }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct ReceiveMessageJsonResp {
    #[serde(default)]
    messages: Vec<SqsWireMessage>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct DeleteMessageBatchJsonResp {
    #[serde(default)]
    failed: Vec<DeleteBatchFailure>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct DeleteBatchFailure {
    id: String,
    code: String,
    message: String,
}

#[async_trait]
impl<M, C, R> EventSourcePoller for SqsEventSourcePoller<M, C, R>
where
    M: FunctionMetadataStore,
    C: CodeBundleStore,
    R: SqsPollerRuntime,
{
    fn supports(&self, event_source_arn: &str) -> bool {
        parse_queue_arn(event_source_arn).is_ok()
    }

    async fn poll_once(
        &self,
        mapping: &EventSourceMappingRecord,
        cancel: &CancellationToken,
    ) -> PollOutcome {
        if cancel.is_cancelled() {
            return PollOutcome::Idle;
        }
        let (region, queue_ns, queue_name) = match parse_queue_arn(&mapping.event_source_arn) {
            Ok(parts) => parts,
            Err(_) => {
                return PollOutcome::Error {
                    processing_result: format!(
                        "PROBLEM: Invalid SQS EventSourceArn {}",
                        mapping.event_source_arn
                    ),
                };
            }
        };
        let target = match mapping_target(mapping) {
            Ok(t) => t,
            Err(err) => {
                return PollOutcome::Error {
                    processing_result: format!("PROBLEM: Invalid function target: {err}"),
                };
            }
        };
        let snapshot = match self
            .service
            .resolve_esm_snapshot(&mapping.namespace, &target)
            .await
        {
            Ok(info) => info,
            Err(FunctionError::ResourceNotFound(_)) => {
                return PollOutcome::Error {
                    processing_result: ESM_RESULT_FUNCTION_NOT_FOUND.to_owned(),
                };
            }
            Err(err) => {
                return PollOutcome::Error {
                    processing_result: format!(
                        "PROBLEM: Resolve function failed: {}",
                        err.detail()
                    ),
                };
            }
        };

        let required_visibility_secs = self.required_visibility_secs(
            mapping.maximum_batching_window_in_seconds,
            snapshot.settings.timeout_secs,
        );
        let creds = match self
            .service
            .runtime()
            .assume_execution_credentials(
                &mapping.namespace,
                &mapping.function_name,
                &snapshot.settings.role_arn,
                required_visibility_secs,
            )
            .await
        {
            Ok(c) => c,
            Err(err) => {
                return PollOutcome::Error {
                    processing_result: format!(
                        "PROBLEM: Failed to assume execution role: {}",
                        err.detail()
                    ),
                };
            }
        };

        let queue_url = format!("/{queue_ns}/{queue_name}");
        let queue_visibility_secs = self
            .fetch_queue_visibility_timeout(&queue_url, &mapping.event_source_arn, &creds, cancel)
            .await;
        if cancel.is_cancelled() {
            return PollOutcome::Idle;
        }
        let visibility_timeout_secs = queue_visibility_secs
            .unwrap_or(0)
            .max(required_visibility_secs);
        let messages = match self
            .receive_batch(mapping, &queue_url, &creds, visibility_timeout_secs, cancel)
            .await
        {
            Ok(msgs) => msgs,
            Err(problem) => {
                return PollOutcome::Error {
                    processing_result: problem,
                };
            }
        };
        if messages.is_empty() {
            return PollOutcome::Idle;
        }
        let trace = self.service.trace_esm_batch(mapping, messages.len() as u32);

        // `eventSourceARN` is AWS Lambda wire output; the stored mapping ARN stays canonical.
        let wire_source_arn = queue_aws_arn(&region, &queue_ns, &queue_name);
        let payload = build_sqs_event_payload(&messages, &wire_source_arn, &region);
        let request_id = crate::new_uuid_v4().unwrap_or_else(|_| mapping.uuid.clone());
        let invoke_out = self
            .service
            .invoke_snapshot(
                &mapping.namespace,
                &target,
                snapshot,
                InvokeInput {
                    request_id,
                    invocation_type: InvocationType::RequestResponse,
                    log_type: LogType::None,
                    payload,
                },
            )
            .await;

        let response_payload = match invoke_out {
            Ok(InvokeOutput::Completed {
                payload,
                function_error: None,
                ..
            }) => payload,
            Ok(InvokeOutput::Completed {
                function_error: Some(_),
                ..
            }) => {
                trace.failed(TraceFailure::Unhandled);
                return PollOutcome::Error {
                    processing_result: "PROBLEM: Function returned an unhandled error".to_owned(),
                };
            }
            Ok(_) => Bytes::new(),
            Err(FunctionError::ResourceNotFound(_)) => {
                trace.failed(TraceFailure::ResourceNotFound);
                return PollOutcome::Error {
                    processing_result: ESM_RESULT_FUNCTION_NOT_FOUND.to_owned(),
                };
            }
            Err(err) => {
                trace.failed(TraceFailure::RuntimeError);
                return PollOutcome::Error {
                    processing_result: format!(
                        "PROBLEM: Function invocation failed: {}",
                        err.detail()
                    ),
                };
            }
        };

        let to_delete = match compute_deletable_messages(
            &messages,
            &response_payload,
            mapping.reports_batch_item_failures(),
            mapping.is_fifo_sqs(),
        ) {
            Ok(list) => list,
            Err(problem) => {
                trace.failed(TraceFailure::BatchFailureResponseError);
                return PollOutcome::Error {
                    processing_result: problem,
                };
            }
        };

        if !to_delete.is_empty() {
            if let Err(problem) = self
                .delete_batch(&queue_url, &mapping.event_source_arn, &creds, &to_delete)
                .await
            {
                trace.failed(TraceFailure::SqsDeleteBatchError);
                return PollOutcome::Error {
                    processing_result: problem,
                };
            }
            trace.checkpoint_advanced(to_delete.len() as u32);
        }
        trace.settled(to_delete.len() as u32);

        PollOutcome::Processed {
            processing_result: ESM_RESULT_OK.to_owned(),
        }
    }
}

impl<M, C, R> SqsEventSourcePoller<M, C, R>
where
    M: FunctionMetadataStore,
    C: CodeBundleStore,
    R: SqsPollerRuntime,
{
    fn required_visibility_secs(&self, batching_window_secs: u32, invoke_timeout_secs: u32) -> u32 {
        let settle_buffer = self.config.delete_timeout.as_secs().max(5);
        (u64::from(batching_window_secs) + u64::from(invoke_timeout_secs) + settle_buffer)
            .clamp(1, MAX_VISIBILITY_TIMEOUT_SECS) as u32
    }

    async fn fetch_queue_visibility_timeout(
        &self,
        queue_url: &str,
        queue_arn: &str,
        creds: &Arc<TemporaryCredentials>,
        cancel: &CancellationToken,
    ) -> Option<u32> {
        let body = serde_json::to_vec(&json!({
            "QueueUrl": queue_url,
            "AttributeNames": ["VisibilityTimeout"],
        }))
        .ok()?;
        let resp = self
            .call_sqs(
                SqsCall {
                    target: SQS_GET_ATTRIBUTES_TARGET,
                    op_name: "GetQueueAttributes",
                    queue_arn,
                    body: Bytes::from(body),
                    creds,
                    timeout: self.config.http_timeout_buffer,
                },
                cancel,
            )
            .await
            .ok()??;
        let parsed: Value = serde_json::from_slice(&resp.body).ok()?;
        parsed
            .get("Attributes")
            .and_then(|a| a.get("VisibilityTimeout"))
            .and_then(Value::as_str)
            .and_then(|s| s.parse::<u32>().ok())
    }

    async fn receive_batch(
        &self,
        mapping: &EventSourceMappingRecord,
        queue_url: &str,
        creds: &Arc<TemporaryCredentials>,
        visibility_timeout_secs: u32,
        cancel: &CancellationToken,
    ) -> Result<Vec<SqsWireMessage>, String> {
        let target_size = mapping.batch_size.clamp(1, 10) as usize;
        let window = Duration::from_secs(u64::from(mapping.maximum_batching_window_in_seconds));
        let first_wait = self.config.max_wait_time_secs.min(MAX_WAIT_TIME_SECS);
        let mut batch = self
            .receive_once(
                ReceiveOnceReq {
                    queue_url,
                    queue_arn: &mapping.event_source_arn,
                    creds,
                    max_messages: target_size,
                    wait_secs: first_wait,
                    visibility_timeout_secs,
                },
                cancel,
            )
            .await?;

        if batch.is_empty() || batch.len() >= target_size || window.is_zero() {
            return Ok(batch);
        }

        let deadline = Instant::now() + window;
        while batch.len() < target_size && !cancel.is_cancelled() {
            let Some(remaining_time) = deadline.checked_duration_since(Instant::now()) else {
                break;
            };
            if remaining_time.is_zero() {
                break;
            }
            let wait_secs = remaining_time
                .as_secs()
                .min(u64::from(self.config.max_wait_time_secs))
                .min(u64::from(MAX_WAIT_TIME_SECS)) as u32;
            let more = self
                .receive_once(
                    ReceiveOnceReq {
                        queue_url,
                        queue_arn: &mapping.event_source_arn,
                        creds,
                        max_messages: target_size - batch.len(),
                        wait_secs,
                        visibility_timeout_secs,
                    },
                    cancel,
                )
                .await?;
            if more.is_empty() && wait_secs == 0 {
                let sleep_for = remaining_time.min(Duration::from_millis(50));
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => break,
                    () = tokio::time::sleep(sleep_for) => {}
                }
            } else {
                batch.extend(more);
            }
        }
        Ok(batch)
    }

    async fn receive_once(
        &self,
        req: ReceiveOnceReq<'_>,
        cancel: &CancellationToken,
    ) -> Result<Vec<SqsWireMessage>, String> {
        if cancel.is_cancelled() {
            return Ok(Vec::new());
        }
        let body = serde_json::to_vec(&json!({
            "QueueUrl": req.queue_url,
            "AttributeNames": ["All"],
            "MessageSystemAttributeNames": ["All"],
            "MessageAttributeNames": ["All"],
            "MaxNumberOfMessages": req.max_messages.clamp(1, 10),
            "WaitTimeSeconds": req.wait_secs.min(MAX_WAIT_TIME_SECS),
            "VisibilityTimeout": req.visibility_timeout_secs,
        }))
        .map_err(|e| format!("PROBLEM: Encode ReceiveMessage failed: {e}"))?;

        let timeout =
            Duration::from_secs(u64::from(req.wait_secs)) + self.config.http_timeout_buffer;
        // A short-poll ReceiveMessage (`wait_secs == 0`) is a non-blocking stateful lease on SQS:
        // dropping the future mid-flight after SQS locks messages strands them until
        // VisibilityTimeout expires. Let an already-dispatched short poll finish and settle its
        // batch during graceful drain (`force_abort` still aborts the task on hard deadline).
        let never_cancel = CancellationToken::new();
        let call_cancel = if req.wait_secs == 0 {
            &never_cancel
        } else {
            cancel
        };
        let resp = self
            .call_sqs(
                SqsCall {
                    target: SQS_RECEIVE_TARGET,
                    op_name: "ReceiveMessage",
                    queue_arn: req.queue_arn,
                    body: Bytes::from(body),
                    creds: req.creds,
                    timeout,
                },
                call_cancel,
            )
            .await?;
        let Some(resp) = resp else {
            return Ok(Vec::new());
        };
        let decoded: ReceiveMessageJsonResp = serde_json::from_slice(&resp.body)
            .map_err(|e| format!("PROBLEM: Decode ReceiveMessage failed: {e}"))?;
        Ok(decoded.messages)
    }

    async fn delete_batch(
        &self,
        queue_url: &str,
        queue_arn: &str,
        creds: &Arc<TemporaryCredentials>,
        messages: &[&SqsWireMessage],
    ) -> Result<(), String> {
        let entries: Vec<Value> = messages
            .iter()
            .enumerate()
            .map(|(idx, msg)| {
                json!({
                    "Id": idx.to_string(),
                    "ReceiptHandle": msg.receipt_handle,
                })
            })
            .collect();
        let body = serde_json::to_vec(&json!({
            "QueueUrl": queue_url,
            "Entries": entries,
        }))
        .map_err(|e| format!("PROBLEM: Encode DeleteMessageBatch failed: {e}"))?;

        let never_cancel = CancellationToken::new();
        let Some(resp) = self
            .call_sqs(
                SqsCall {
                    target: SQS_DELETE_BATCH_TARGET,
                    op_name: "DeleteMessageBatch",
                    queue_arn,
                    body: Bytes::from(body),
                    creds,
                    timeout: self.config.delete_timeout,
                },
                &never_cancel,
            )
            .await?
        else {
            return Ok(());
        };
        if !resp.body.is_empty() {
            let decoded: DeleteMessageBatchJsonResp = serde_json::from_slice(&resp.body)
                .map_err(|e| format!("PROBLEM: Decode DeleteMessageBatch failed: {e}"))?;
            if let Some(first) = decoded.failed.first() {
                return Err(format!(
                    "PROBLEM: DeleteMessageBatch failed for {}: {} ({})",
                    first.id, first.code, first.message
                ));
            }
        }
        Ok(())
    }

    async fn call_sqs(
        &self,
        call: SqsCall<'_>,
        cancel: &CancellationToken,
    ) -> Result<Option<InternalCallResponse>, String> {
        let res = json_call(
            self.service.runtime().internal_bridge().as_ref(),
            InternalService::Sqs,
            call.target,
            call.body,
            call.creds,
            call.timeout,
            cancel,
        )
        .await;
        let op_name = call.op_name;
        let queue_arn = call.queue_arn;
        let resp = match res {
            Ok(resp) => resp,
            Err(_) if cancel.is_cancelled() => return Ok(None),
            Err(e) => {
                return Err(format!(
                    "PROBLEM: SQS {op_name} transport error: {}",
                    e.detail()
                ));
            }
        };
        if resp.status.is_success() {
            return Ok(Some(resp));
        }
        if matches!(
            resp.status,
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN
        ) {
            return Err(format!(
                "PROBLEM: Execution role lacks SQS {op_name} permission on {queue_arn} (HTTP {})",
                resp.status.as_u16()
            ));
        }
        let body_snippet = String::from_utf8_lossy(&resp.body);
        let snippet = model::text::truncate_utf8(&body_snippet, 200);
        Err(format!(
            "PROBLEM: SQS {op_name} failed on {queue_arn} (HTTP {}): {snippet}",
            resp.status.as_u16()
        ))
    }
}

struct ReceiveOnceReq<'a> {
    queue_url: &'a str,
    queue_arn: &'a str,
    creds: &'a Arc<TemporaryCredentials>,
    max_messages: usize,
    wait_secs: u32,
    visibility_timeout_secs: u32,
}

struct SqsCall<'a> {
    target: HeaderValue,
    op_name: &'a str,
    queue_arn: &'a str,
    body: Bytes,
    creds: &'a Arc<TemporaryCredentials>,
    timeout: Duration,
}
