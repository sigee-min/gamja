//! AWS-formatted SQS `OnSuccess` / `OnFailure` async destination payload construction and dispatch.

use bytes::BufMut;
use contracts::sqs::EXTENDED_MAX_MESSAGE_SIZE;
use function::{
    FunctionService,
    ports::{CodeBundleStore, FunctionMetadataStore},
    record::AsyncInvocationEnvelope,
    runtime::V8FunctionRuntime,
    service::ResolvedAsyncTarget,
};
use model::time::{format_rfc3339_utc, now_ms};
use serde::Serialize;
use serde_json::value::RawValue;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Destination<'a> {
    version: &'static str,
    timestamp: String,
    request_context: RequestContext<'a>,
    request_payload: &'a RawValue,
    response_context: ResponseContext<'a>,
    response_payload: &'a RawValue,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RequestContext<'a> {
    request_id: &'a str,
    function_arn: &'a str,
    condition: &'a str,
    approximate_invoke_count: u32,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ResponseContext<'a> {
    status_code: u16,
    executed_version: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    function_error: Option<&'a str>,
}

pub(super) fn build_destination_record(
    envelope: &AsyncInvocationEnvelope,
    target: &ResolvedAsyncTarget,
    condition: &str,
    approximate_invoke_count: u32,
    function_error: Option<&str>,
    response_payload: &[u8],
) -> Option<String> {
    let size = envelope.payload.len().checked_add(response_payload.len())?;
    if size > EXTENDED_MAX_MESSAGE_SIZE {
        return None;
    }
    let ts_ms = now_ms();
    let utc = format_rfc3339_utc(ts_ms / 1_000);
    let record = Destination {
        version: "1.0",
        timestamp: format!("{}.{:03}Z", utc.trim_end_matches('Z'), ts_ms % 1_000),
        request_context: RequestContext {
            request_id: &envelope.request_id,
            function_arn: &target.function_arn,
            condition,
            approximate_invoke_count,
        },
        request_payload: serde_json::from_str(&envelope.payload).ok()?,
        response_context: ResponseContext {
            status_code: 200,
            executed_version: &target.executed_version,
            function_error,
        },
        response_payload: serde_json::from_slice(response_payload).ok()?,
    };
    let mut buf = Vec::with_capacity((size + 512).min(EXTENDED_MAX_MESSAGE_SIZE));
    serde_json::to_writer(
        (&mut buf).limit(EXTENDED_MAX_MESSAGE_SIZE).writer(),
        &record,
    )
    .ok()?;
    String::from_utf8(buf).ok()
}

pub(super) async fn dispatch_sqs_destination<M, C>(
    service: &FunctionService<M, C, V8FunctionRuntime>,
    envelope: &AsyncInvocationEnvelope,
    target: &ResolvedAsyncTarget,
    destination_arn: &str,
    record: Option<String>,
) -> bool
where
    M: FunctionMetadataStore,
    C: CodeBundleStore,
{
    let Some(record) = record else {
        model::log::warn(
            "function",
            "invalid or oversized async destination record",
            &[model::log::Field::str("request_id", &envelope.request_id)],
        );
        return false;
    };
    function::esm::dispatch_sqs_destination(
        service.runtime(),
        envelope,
        &target.role_arn,
        target.timeout_secs,
        destination_arn,
        &record,
        None,
    )
    .await
}
