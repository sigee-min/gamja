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

#[cfg(test)]
mod tests {
    use super::*;

    fn record(request: &str, response: &[u8], error: Option<&str>) -> Option<String> {
        let envelope = AsyncInvocationEnvelope {
            schedule_destination: None,
            request_id: "id".into(),
            namespace: "root".into(),
            function_name: "test".into(),
            qualifier: None,
            function_instance_id: Some("instance".into()),
            payload: request.into(),
            enqueued_at_ms: 0,
            attempt: 1,
            first_attempt_ms: Some(0),
            failure: None,
        };
        let target = ResolvedAsyncTarget {
            function_arn: "arn".into(),
            function_instance_id: "instance".into(),
            executed_version: "1".into(),
            role_arn: "role".into(),
            timeout_secs: 1,
        };
        build_destination_record(
            &envelope,
            &target,
            if error.is_some() {
                "RetriesExhausted"
            } else {
                "Success"
            },
            1,
            error,
            response,
        )
    }

    #[test]
    fn preserves_raw_fragments_for_both_outcomes() {
        let deep = format!(
            "{}12345678901234567890.12345678901234567890{}",
            "[".repeat(256),
            "]".repeat(256)
        );
        // The fragments fit individually. The record metadata pushes them over the cap.
        let mut large = vec![b'a'; EXTENDED_MAX_MESSAGE_SIZE - 8];
        large[0] = b'"';
        *large.last_mut().unwrap() = b'"';
        for error in [None, Some("Unhandled")] {
            let body = record(&deep, deep.as_bytes(), error).unwrap();
            assert_eq!(body.matches(&deep).count(), 2);
            assert_eq!(body.contains("functionError"), error.is_some());
            assert!(record("{", b"null", error).is_none());
            assert!(record("{}", b"[", error).is_none());
            assert!(record("{}", &large, error).is_none());
        }
    }

    #[test]
    fn dense_array_buffer_grows_with_bytes_independent_of_node_count() {
        for count in [1024, 65536] {
            let dense = format!("[{}0]", "0,".repeat(count));
            let scalar = format!(r#""{}""#, "a".repeat(dense.len() - 2));
            let dense_body = record(&dense, b"null", None).unwrap();
            assert!(dense_body.contains(&dense));
            assert_eq!(
                dense_body.capacity(),
                record(&scalar, b"null", None).unwrap().capacity()
            );
            assert!(dense_body.capacity() <= dense.len() + 1024);
        }
    }
}
