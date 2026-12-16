//! Ordered settlement of one bounded batch per shard and polling round.
use super::*;
use crate::esm::pull::batch_failures;
use crate::{
    aws::types::{InvocationType, LogType},
    record::{DeadLetterFailure, FailureSource},
    service::{FailureRouteOutcome, InvokeInput, InvokeOutput, TraceFailure},
};
use model::time::now_ms;

#[derive(serde::Serialize)]
struct Event<'a> {
    #[serde(rename = "Records")]
    records: &'a [Value],
}

enum Outcome {
    Complete,
    Partial(usize),
    Failed,
}

struct Discard<'a> {
    shard: &'a str,
    first: u64,
    end: u64,
    attempts: u32,
    started: u64,
    reason: &'static str,
}

impl<C: CodeBundleStore, R: SqsPollerRuntime> Cycle<C, R> {
    pub(super) async fn trim(
        &self,
        shard: &str,
        cp: Option<&Checkpoint>,
        first: u64,
    ) -> FunctionResult<bool> {
        let (_, mut end) = self
            .iterator(shard, "TRIM_HORIZON", None)
            .await?
            .ok_or_else(invalid)?;
        // TRIM_HORIZON can precede an interior hole. AT accepts the first
        // retained sequence or the position just beyond the high watermark.
        if end <= first {
            end = first;
            loop {
                end = end.checked_add(1).ok_or_else(invalid)?;
                if self
                    .iterator(shard, "AT_SEQUENCE_NUMBER", Some(end))
                    .await?
                    .is_some()
                {
                    break;
                }
            }
        }
        self.discard_gap(shard, cp, first, end).await
    }

    pub(super) async fn discard_gap(
        &self,
        shard: &str,
        cp: Option<&Checkpoint>,
        first: u64,
        end: u64,
    ) -> FunctionResult<bool> {
        self.route(Discard {
            shard,
            first,
            end,
            attempts: 0,
            started: now_ms(),
            reason: "TrimmedDataAccessException",
        })
        .await?;
        self.service
            .metadata()
            .commit_position(&self.mapping, &self.config.owner_id, shard, cp, Some(end))
            .await?;
        self.service.metrics().add_trimmed(end - first);
        Ok(true)
    }

    async fn route(&self, discard: Discard<'_>) -> FunctionResult<()> {
        let m = &self.mapping;
        self.service
            .metadata()
            .leased_stream(m, &self.config.owner_id)
            .await?;
        let payload = json!({"DDBStreamBatchInfo":{
            "streamArn":self.arn,"shardId":discard.shard,
            "startSequenceNumber":discard.first.to_string(),
            "endSequenceNumber":(discard.end-1).to_string(),
            "nextSequenceNumber":discard.end.to_string(),
            "batchSize":discard.end-discard.first},
            "condition":discard.reason,"approximateInvokeCount":discard.attempts})
        .to_string();
        let envelope = Service::<C, R>::snapshot_envelope(
            &m.namespace,
            &mapping_target(m)?,
            &self.snapshot,
            crate::new_uuid_v4()?,
            payload,
        );
        let failure = DeadLetterFailure {
            attempts: discard.attempts,
            last_error_type: discard.reason.into(),
            last_error_message: discard.reason.into(),
            first_attempt_ms: discard.started,
            last_attempt_ms: now_ms(),
            source: FailureSource::Esm {
                mapping_id: m.uuid.clone(),
            },
        };
        let send = m
            .destination_config
            .as_ref()
            .and_then(|c| c.on_failure.as_ref())
            .map(|dest| {
                || {
                    crate::esm::dispatch_sqs_destination(
                        self.service.runtime(),
                        &envelope,
                        &self.snapshot.settings.role_arn,
                        30,
                        &dest.destination,
                        &envelope.payload,
                        Some(discard.shard),
                    )
                }
            });
        if matches!(
            self.service
                .route_failed_event(&envelope, failure, send)
                .await,
            FailureRouteOutcome::Dropped
        ) {
            return Err(FunctionError::Service(
                "Failed to deliver discarded stream range".into(),
            ));
        }
        Ok(())
    }

    async fn invoke(&self, records: &[Value]) -> FunctionResult<Outcome> {
        let m = &self.mapping;
        let target = mapping_target(m)?;
        self.service
            .metadata()
            .leased_stream(m, &self.config.owner_id)
            .await?;
        let input = InvokeInput {
            request_id: crate::new_uuid_v4()?,
            invocation_type: InvocationType::RequestResponse,
            log_type: LogType::None,
            payload: serde_json::to_vec(&Event { records })
                .map_err(|_| invalid())?
                .into(),
        };
        match self
            .service
            .invoke_snapshot(&m.namespace, &target, self.snapshot.clone(), input)
            .await
        {
            Ok(InvokeOutput::Completed {
                function_error: None,
                payload,
                ..
            }) => {
                if m.reports_batch_item_failures() {
                    let ids = records
                        .iter()
                        .map(|r| r["dynamodb"]["SequenceNumber"].as_str().unwrap_or_default());
                    let Ok(failed) = batch_failures(&payload, ids.clone()) else {
                        return Ok(Outcome::Failed);
                    };
                    if let Some(index) = ids.into_iter().position(|id| failed.contains(id)) {
                        return Ok(Outcome::Partial(index));
                    }
                }
                Ok(Outcome::Complete)
            }
            Err(e @ (FunctionError::ResourceNotFound(_) | FunctionError::TooManyRequests(_))) => {
                Err(e)
            }
            _ => Ok(Outcome::Failed),
        }
    }

    pub(super) async fn settle(
        &self,
        shard: &str,
        records: &[Value],
        cp: &mut Option<Checkpoint>,
        retry: &mut Retry,
    ) -> FunctionResult<()> {
        let hi = records.len();
        let (retries, bisect) = match retry.pending.last() {
            Some(Part {
                attempts,
                step: Step::Invoke { bisect },
                ..
            }) => (*attempts, *bisect),
            Some(_) => return Err(invalid()),
            None => (0, self.stream.bisect_batch_on_function_error),
        };
        let first = sequence(&records[0])?;
        let end = sequence(&records[hi - 1])?
            .checked_add(1)
            .ok_or_else(invalid)?;
        let trace = self.service.trace_esm_batch(&self.mapping, hi as u32);
        let outcome = self.invoke(records).await?;
        let can_retry = self.stream.maximum_retry_attempts < 0
            || retries < self.stream.maximum_retry_attempts as u32;
        let (settled, split) = match outcome {
            Outcome::Complete => (hi, false),
            Outcome::Partial(index) => {
                trace.failed(TraceFailure::BatchFailureResponseError);
                (index, false)
            }
            Outcome::Failed => {
                trace.failed(TraceFailure::Unhandled);
                (0, bisect && hi > 1)
            }
        };
        // read() verified contiguous sequence numbers. Replace the invocation
        // only after its outcome is known, in reverse order for the LIFO stack.
        // A shorter read leaves the rest of the original range underneath.
        if retry.pending.last().is_some_and(|part| part.end == end) {
            retry.pending.pop();
        }
        retry.next = first;
        if settled < hi {
            let attempts = retries.saturating_add(1);
            retry.pending.push(Part {
                end,
                attempts,
                step: if can_retry {
                    Step::Invoke { bisect: split }
                } else {
                    Step::Deliver
                },
            });
            if can_retry && split {
                retry.pending.push(Part {
                    end: first + (hi / 2) as u64,
                    attempts,
                    step: Step::Invoke { bisect: true },
                });
            }
        }
        if settled > 0 {
            retry.pending.push(Part {
                end: first + settled as u64,
                attempts: retries,
                step: Step::Checkpoint,
            });
        }
        self.finish_settlement(shard, cp, retry, |next| {
            let advanced = (next - first) as usize;
            if advanced == settled {
                trace.checkpoint_advanced(settled as u32);
                trace.settled(settled as u32);
            } else {
                trace.checkpoint_advanced((hi - settled) as u32);
            }
        })
        .await
    }

    pub(super) async fn finish_settlement(
        &self,
        shard: &str,
        cp: &mut Option<Checkpoint>,
        retry: &mut Retry,
        mut committed: impl FnMut(u64),
    ) -> FunctionResult<()> {
        while let Some(part) = retry.pending.last_mut() {
            match part.step {
                Step::Invoke { .. } => {
                    retry.ready = Instant::now() + self.config.retry_delay(part.attempts);
                    break;
                }
                Step::Deliver => {
                    self.route(Discard {
                        shard,
                        first: retry.next,
                        end: part.end,
                        attempts: part.attempts,
                        started: retry.started,
                        reason: "RetryAttemptsExhausted",
                    })
                    .await?;
                    part.step = Step::Checkpoint;
                }
                Step::Checkpoint => {
                    *cp = self
                        .service
                        .metadata()
                        .commit_position(
                            &self.mapping,
                            &self.config.owner_id,
                            shard,
                            cp.as_ref(),
                            Some(part.end),
                        )
                        .await?;
                    retry.next = part.end;
                    retry.pending.pop();
                    committed(retry.next);
                }
            }
        }
        Ok(())
    }
}
