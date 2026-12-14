//! Shared execution-role bridge and partial batch response validation.
use super::EventSourceMappingRecord;
use crate::{
    FunctionError, FunctionResult,
    aws::validation::{FunctionTarget, Qualifier},
    ports::{InternalCallRequest, InternalCallResponse, InternalPlatformBridge, InternalService},
};
use auth::TemporaryCredentials;
use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, Method, header::CONTENT_TYPE};
use serde_json::Value;
use std::{collections::HashSet, sync::Arc, time::Duration};
use tokio_util::sync::CancellationToken;
const X_AMZ_TARGET: HeaderName = HeaderName::from_static("x-amz-target");
const JSON_CONTENT_TYPE: HeaderValue = HeaderValue::from_static("application/x-amz-json-1.0");

pub(super) async fn json_call(
    bridge: &dyn InternalPlatformBridge,
    service: InternalService,
    target: HeaderValue,
    body: Bytes,
    creds: &Arc<TemporaryCredentials>,
    timeout: Duration,
    cancel: &CancellationToken,
) -> FunctionResult<InternalCallResponse> {
    let mut headers = HeaderMap::new();
    headers.insert(CONTENT_TYPE, JSON_CONTENT_TYPE);
    headers.insert(X_AMZ_TARGET, target);
    let req = InternalCallRequest {
        service,
        method: Method::POST,
        path: "/".to_owned(),
        query: String::new(),
        headers,
        body,
        credentials: Arc::clone(creds),
        timeout,
    };

    tokio::select! {
        biased;
        () = cancel.cancelled() => Err(FunctionError::Service("Poll cancelled".into())),
        res = bridge.call(req) => res,
    }
}
pub(super) fn batch_failures<'a>(
    response_payload: &[u8],
    ids: impl Iterator<Item = &'a str>,
) -> Result<HashSet<String>, String> {
    let trimmed = std::str::from_utf8(response_payload)
        .map_err(|_| "PROBLEM: Invalid UTF-8 in batchItemFailures response".to_owned())?
        .trim();
    if trimmed.is_empty() || trimmed == "null" {
        return Ok(HashSet::new());
    }
    let value: Value = serde_json::from_str(trimmed)
        .map_err(|_| "PROBLEM: Invalid JSON in batchItemFailures response".to_owned())?;
    let Some(obj) = value.as_object() else {
        return Err("PROBLEM: batchItemFailures response must be a JSON object".to_owned());
    };
    let failed_ids: HashSet<String> = match obj.get("batchItemFailures") {
        None | Some(Value::Null) => HashSet::new(),
        Some(Value::Array(items)) => {
            let mut ids = HashSet::with_capacity(items.len());
            for item in items {
                let Some(id) = item
                    .as_object()
                    .and_then(|o| o.get("itemIdentifier"))
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                else {
                    return Err(
                        "PROBLEM: Invalid itemIdentifier in batchItemFailures response".to_owned(),
                    );
                };
                ids.insert(id.to_owned());
            }
            ids
        }
        Some(_) => {
            return Err("PROBLEM: batchItemFailures must be an array or null".to_owned());
        }
    };

    if failed_ids.is_empty() {
        return Ok(HashSet::new());
    }

    let batch_ids: HashSet<&str> = ids.collect();
    if let Some(unknown) = failed_ids
        .iter()
        .find(|id| !batch_ids.contains(id.as_str()))
    {
        return Err(format!(
            "PROBLEM: Unknown itemIdentifier '{unknown}' in batchItemFailures response"
        ));
    }

    Ok(failed_ids)
}
pub(super) fn mapping_target(mapping: &EventSourceMappingRecord) -> FunctionResult<FunctionTarget> {
    let qualifier = mapping
        .qualifier
        .as_deref()
        .map(Qualifier::parse)
        .transpose()?;
    Ok(FunctionTarget {
        name: mapping.function_name.clone(),
        qualifier,
    })
}

/// Dispatch an execution-role signed destination message for async or stream failures.
pub async fn dispatch_sqs_destination<R: super::SqsPollerRuntime>(
    runtime: &R,
    envelope: &crate::record::AsyncInvocationEnvelope,
    role_arn: &str,
    timeout_secs: u32,
    destination_arn: &str,
    payload: &str,
    group: Option<&str>,
) -> bool {
    use contracts::sqs::parse_queue_arn;
    const COMPONENT: &str = "function";
    let Ok((_, dest_ns, dest_queue)) = parse_queue_arn(destination_arn) else {
        model::log::warn(
            COMPONENT,
            "invalid SQS destination ARN; skipping dispatch",
            &[
                model::log::Field::str("request_id", &envelope.request_id),
                model::log::Field::str("destination", destination_arn),
            ],
        );
        return false;
    };
    let credentials = match runtime
        .assume_execution_credentials(
            &envelope.namespace,
            &envelope.function_name,
            role_arn,
            timeout_secs,
        )
        .await
    {
        Ok(creds) => creds,
        Err(err) => {
            model::log::warn(
                COMPONENT,
                "failed to assume execution role for async destination dispatch",
                &[
                    model::log::Field::str("request_id", &envelope.request_id),
                    model::log::Field::str("error", err.detail()),
                ],
            );
            return false;
        }
    };

    let mut body = serde_json::json!({
        "QueueUrl": format!("/{dest_ns}/{dest_queue}"),
        "MessageBody": payload,
    });
    if dest_queue.ends_with(".fifo")
        && let Some(group) = group
    {
        body["MessageGroupId"] = Value::String(group.to_owned());
        body["MessageDeduplicationId"] = Value::String(envelope.request_id.clone());
    }
    match json_call(
        runtime.internal_bridge().as_ref(),
        InternalService::Sqs,
        HeaderValue::from_static("AmazonSQS.SendMessage"),
        body.to_string().into(),
        &credentials,
        Duration::from_secs(10),
        &CancellationToken::new(),
    )
    .await
    {
        Ok(resp) if resp.status.is_success() => true,
        Ok(resp) => {
            model::log::warn(
                COMPONENT,
                "SQS async destination dispatch rejected by gateway",
                &[
                    model::log::Field::str("request_id", &envelope.request_id),
                    model::log::Field::str("destination", destination_arn),
                    model::log::Field::u64("status", u64::from(resp.status.as_u16())),
                ],
            );
            false
        }
        Err(err) => {
            model::log::warn(
                COMPONENT,
                "SQS async destination dispatch failed",
                &[
                    model::log::Field::str("request_id", &envelope.request_id),
                    model::log::Field::str("destination", destination_arn),
                    model::log::Field::str("error", err.detail()),
                ],
            );
            false
        }
    }
}
