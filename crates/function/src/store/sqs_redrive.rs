#![forbid(unsafe_code)]

use std::{collections::BTreeMap, time::Duration};

use contracts::sqs::{
    ChangeMessageVisibilityReq, ClaimMessageByCursorReq, DeleteMessageReq, PeekMessagesReq,
    SendMessageReq, SendRedrivenMessageReq, SqsErrorCode, SqsMessage, SqsMessageAttributeValue,
    SqsPort, SqsResult,
};

use super::service_error;
use crate::{
    FunctionError, FunctionResult, dlq::RedriveDeadLettersResponse, record::AsyncInvocationEnvelope,
};

/// Source move-claim lease duration while filtered redrive forwards to the destination owner.
const CLAIM_VISIBILITY_TIMEOUT_SECS: u32 = 30;
/// Lease-renewal cadence while waiting for the destination owner to confirm durability.
const CLAIM_RENEW_INTERVAL: Duration = Duration::from_secs(10);
/// Bounded requested-entry budget per filtered/capped redrive pass.
const MAX_DLQ_REDRIVE_SCAN_MESSAGES: usize = 10_000;
/// Interactive capped requests yield after at most 20 peeks, even on empty pages.
const CAPPED_SCAN_MESSAGES: usize = 2_000;
/// Upper bound per `peek_messages` RPC batch.
const PEEK_BATCH_SIZE: u32 = 100;

/// Filtered or capped DLQ redrive: peek for selection, claim exclusively on the source owner,
/// write durably to the destination owner, then ack or release on source.
pub(super) async fn redrive_filtered_dead_letters(
    sqs: &dyn SqsPort,
    source_url: &str,
    dest_url: &str,
    function: Option<&str>,
    max_messages: Option<usize>,
    page: Option<&str>,
) -> FunctionResult<RedriveDeadLettersResponse> {
    let limit = max_messages.unwrap_or(MAX_DLQ_REDRIVE_SCAN_MESSAGES);
    let scan_budget = if max_messages.is_some() {
        CAPPED_SCAN_MESSAGES
    } else {
        MAX_DLQ_REDRIVE_SCAN_MESSAGES
    };
    let mut cursor = page.filter(|s| !s.is_empty()).map(str::to_owned);
    let mut redriven_count = 0u64;
    let mut scanned = 0usize;

    while scanned < scan_budget && (redriven_count as usize) < limit {
        let batch_size = (scan_budget - scanned).min(PEEK_BATCH_SIZE as usize) as u32;
        let resp = sqs
            .peek_messages(&PeekMessagesReq {
                queue_url: source_url.to_owned(),
                max_number_of_messages: Some(batch_size),
                cursor: cursor.clone(),
            })
            .await
            .map_err(|err| match err.code {
                SqsErrorCode::InvalidParameterValue => {
                    FunctionError::invalid("Invalid 'page' token")
                }
                _ => service_error(err),
            })?;
        scanned += batch_size as usize;
        let batch_len = resp.messages.len();
        for (idx, peeked) in resp.messages.into_iter().enumerate() {
            let entry_cursor = peeked.cursor;
            let msg = peeked.message;
            let Ok(envelope) = serde_json::from_str::<AsyncInvocationEnvelope>(&msg.body) else {
                continue;
            };
            if function.is_some_and(|name| envelope.function_name != name) {
                continue;
            }
            let Some(claimed) = sqs
                .claim_message_by_cursor(&ClaimMessageByCursorReq {
                    queue_url: source_url.to_owned(),
                    cursor: entry_cursor.clone(),
                    message_id: msg.message_id,
                    visibility_timeout: Some(CLAIM_VISIBILITY_TIMEOUT_SECS),
                })
                .await
                .map_err(service_error)?
                .message
            else {
                continue;
            };
            transfer_claimed_message(sqs, source_url, dest_url, &claimed).await?;
            redriven_count += 1;
            if (redriven_count as usize) == limit {
                return Ok(RedriveDeadLettersResponse {
                    task_handle: None,
                    redriven_count: Some(redriven_count),
                    next_page: if idx + 1 < batch_len {
                        Some(entry_cursor)
                    } else {
                        resp.next_cursor
                    },
                });
            }
        }
        if resp.next_cursor == cursor {
            break;
        }
        cursor = resp.next_cursor;
        if cursor.is_none() {
            break;
        }
    }

    Ok(RedriveDeadLettersResponse {
        task_handle: None,
        redriven_count: Some(redriven_count),
        next_page: cursor,
    })
}

async fn transfer_claimed_message(
    sqs: &dyn SqsPort,
    source_url: &str,
    dest_url: &str,
    msg: &SqsMessage,
) -> FunctionResult<()> {
    let send_req = build_redrive_send_req(source_url, dest_url, msg);
    if let Err(err) = send_with_claim_renewal(sqs, source_url, &msg.receipt_handle, &send_req).await
    {
        release_source_claim(sqs, source_url, &msg.receipt_handle).await;
        return Err(service_error(err));
    }

    if let Err(err) = sqs
        .delete_message(&DeleteMessageReq {
            queue_url: source_url.to_owned(),
            receipt_handle: msg.receipt_handle.clone(),
        })
        .await
    {
        // The destination transfer is durably deduplicated by `(source_queue, message_id)`, so
        // releasing the claim makes retrying the source finalization immediately safe and
        // idempotent while failing closed rather than reporting an unconfirmed move.
        release_source_claim(sqs, source_url, &msg.receipt_handle).await;
        return Err(service_error(err));
    }
    Ok(())
}

async fn release_source_claim(sqs: &dyn SqsPort, source_url: &str, receipt_handle: &str) {
    let _ = sqs
        .change_message_visibility(&ChangeMessageVisibilityReq {
            execution: None,
            queue_url: source_url.to_owned(),
            receipt_handle: receipt_handle.to_owned(),
            visibility_timeout: 0,
        })
        .await;
}

fn build_redrive_send_req(
    source_url: &str,
    dest_url: &str,
    msg: &SqsMessage,
) -> SendRedrivenMessageReq {
    let mut message_system_attributes = BTreeMap::new();
    if let Some(trace) = msg.attributes.get("AWSTraceHeader") {
        message_system_attributes.insert(
            "AWSTraceHeader".into(),
            SqsMessageAttributeValue {
                data_type: "String".into(),
                string_value: Some(trace.clone()),
                ..Default::default()
            },
        );
    }
    SendRedrivenMessageReq {
        source_queue_url: source_url.to_owned(),
        source_message_id: msg.message_id.clone(),
        message: SendMessageReq {
            queue_url: dest_url.to_owned(),
            message_body: msg.body.clone(),
            delay_seconds: Some(0),
            message_attributes: msg.message_attributes.clone(),
            message_system_attributes,
            message_deduplication_id: None,
            message_group_id: msg.attributes.get("MessageGroupId").cloned(),
        },
    }
}

async fn send_with_claim_renewal(
    sqs: &dyn SqsPort,
    source_url: &str,
    receipt_handle: &str,
    send_req: &SendRedrivenMessageReq,
) -> SqsResult<()> {
    let send_fut = sqs.send_redriven_message(send_req);
    tokio::pin!(send_fut);
    let mut renew = tokio::time::interval_at(
        tokio::time::Instant::now() + CLAIM_RENEW_INTERVAL,
        CLAIM_RENEW_INTERVAL,
    );
    renew.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            res = &mut send_fut => return res,
            _ = renew.tick() => {
                let _ = sqs
                    .change_message_visibility(&ChangeMessageVisibilityReq {
                        execution: None,
                        queue_url: source_url.to_owned(),
                        receipt_handle: receipt_handle.to_owned(),
                        visibility_timeout: CLAIM_VISIBILITY_TIMEOUT_SECS,
                    })
                    .await;
            }
        }
    }
}
