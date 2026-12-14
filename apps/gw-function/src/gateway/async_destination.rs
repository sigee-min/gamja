//! AWS-formatted SQS `OnSuccess` / `OnFailure` async destination payload construction and dispatch.

use function::{
    FunctionService,
    ports::{CodeBundleStore, FunctionMetadataStore},
    record::AsyncInvocationEnvelope,
    runtime::V8FunctionRuntime,
    service::ResolvedAsyncTarget,
};
use model::time::{format_rfc3339_utc, now_ms};
use serde_json::{Value, json};
pub(super) fn build_destination_record(
    envelope: &AsyncInvocationEnvelope,
    target: &ResolvedAsyncTarget,
    condition: &str,
    approximate_invoke_count: u32,
    function_error: Option<&str>,
    response_payload: Value,
) -> Value {
    let ts_ms = now_ms();
    let utc = format_rfc3339_utc(ts_ms / 1_000);
    let timestamp = format!("{}.{:03}Z", utc.trim_end_matches('Z'), ts_ms % 1_000);
    let request_payload: Value = serde_json::from_str(&envelope.payload).unwrap_or(Value::Null);
    let mut response_ctx = serde_json::Map::new();
    response_ctx.insert("statusCode".into(), json!(200));
    response_ctx.insert("executedVersion".into(), json!(target.executed_version));
    if let Some(err) = function_error {
        response_ctx.insert("functionError".into(), json!(err));
    }
    json!({
        "version": "1.0",
        "timestamp": timestamp,
        "requestContext": {
            "requestId": envelope.request_id,
            "functionArn": target.function_arn,
            "condition": condition,
            "approximateInvokeCount": approximate_invoke_count,
        },
        "requestPayload": request_payload,
        "responseContext": Value::Object(response_ctx),
        "responsePayload": response_payload,
    })
}

pub(super) async fn dispatch_sqs_destination<M, C>(
    service: &FunctionService<M, C, V8FunctionRuntime>,
    envelope: &AsyncInvocationEnvelope,
    target: &ResolvedAsyncTarget,
    destination_arn: &str,
    record: Value,
) -> bool
where
    M: FunctionMetadataStore,
    C: CodeBundleStore,
{
    function::esm::dispatch_sqs_destination(
        service.runtime(),
        envelope,
        &target.role_arn,
        target.timeout_secs,
        destination_arn,
        &record.to_string(),
        None,
    )
    .await
}
