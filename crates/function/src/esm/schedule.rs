//! Scheduled event source mappings run under the existing ESM lease.

mod expression;
#[cfg(test)]
mod tests;

use async_trait::async_trait;
use contracts::{authz::parse_arn, sqs::DURABLE_SEND_DEDUP_LIFETIME_MS};
use expression::{MINUTE_MS, ScheduleExpression};
use jiff::tz::TimeZone;
use model::{
    crypto::sha256,
    time::{Clock, SystemClock, format_rfc3339_utc},
};
use serde::{Deserialize, Serialize};
use std::{sync::Arc, time::Duration};
use tokio_util::sync::CancellationToken;

use super::{
    EventSource, EventSourceMappingRecord, EventSourcePoller, PollOutcome, Schedule,
    record::ESM_RESULT_OK,
};
use crate::{
    FunctionError, FunctionResult, FunctionService,
    aws::validation::parse_function_target,
    metrics::FunctionMetrics,
    ports::{CodeBundleStore, FunctionMetadataStore, FunctionRuntime},
    record::AsyncInvocationEnvelope,
};

const MAX_FLEXIBLE_MINUTES: u32 = 15;
const MAX_EXPRESSION_BYTES: usize = 256;
const POLL_INTERVAL: Duration = Duration::from_millis(500);

impl Schedule {
    pub(crate) fn new(
        expression: String,
        timezone: Option<String>,
        input: Option<serde_json::Value>,
        flexible_time_window_minutes: Option<u32>,
        now_ms: u64,
    ) -> FunctionResult<Self> {
        if expression.len() > MAX_EXPRESSION_BYTES {
            return Err(FunctionError::invalid(
                "ScheduleExpression exceeds 256 bytes",
            ));
        }
        ScheduleExpression::parse(&expression).map_err(|error| {
            FunctionError::invalid(format!("Invalid ScheduleExpression: {error}"))
        })?;
        let timezone = timezone.unwrap_or_else(|| "UTC".into());
        TimeZone::get(&timezone).map_err(|_| {
            FunctionError::invalid("ScheduleExpressionTimezone must name an IANA timezone")
        })?;
        let input = input.unwrap_or_else(|| serde_json::json!({}));
        let flexible_time_window_minutes = flexible_time_window_minutes.unwrap_or(0);
        if flexible_time_window_minutes > MAX_FLEXIBLE_MINUTES {
            return Err(FunctionError::invalid(
                "FlexibleTimeWindowMinutes must be within 0..=15",
            ));
        }
        Ok(Self {
            expression,
            timezone,
            input,
            flexible_time_window_minutes,
            start_ms: now_ms,
            last_fired_ms: now_ms,
        })
    }

    pub(crate) fn validate_payload(
        &self,
        uuid: &str,
        arn: &str,
        limit: usize,
    ) -> FunctionResult<()> {
        // Reserve space for the longest slot ID and timestamp this schedule can emit.
        let slot = u64::MAX;
        let event = self.wrapped_event(arn, &format!("{uuid}-{slot}"), slot)?;
        if event.len() > limit {
            return Err(FunctionError::RequestTooLarge(format!(
                "Wrapped scheduled event exceeds the async payload limit of {limit} bytes"
            )));
        }
        Ok(())
    }

    fn wrapped_event(&self, arn: &str, id: &str, slot_ms: u64) -> FunctionResult<String> {
        serde_json::to_string(&ScheduledEvent {
            version: "0",
            id,
            source: "gamja.scheduler",
            detail_type: "Scheduled Event",
            time: format_rfc3339_utc(slot_ms / 1000),
            resources: [arn],
            detail: &self.input,
        })
        .map_err(|error| FunctionError::Service(error.to_string()))
    }

    fn dispatch_delay_ms(&self, mapping_id: &str) -> u64 {
        let max = u64::from(self.flexible_time_window_minutes) * MINUTE_MS;
        if max == 0 {
            return 0;
        }
        let [a, b, c, d, ..] = sha256(mapping_id.as_bytes());
        u64::from(u32::from_be_bytes([a, b, c, d])) % max
    }
}

/// A claimed slot and the exact invocation it will enqueue. At most one is pending per mapping.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PendingScheduleDispatch {
    pub slot_ms: u64,
    pub claimed_at_ms: u64,
    pub envelope: AsyncInvocationEnvelope,
}

/// Schedule dispatch persistence under the current ESM lease.
#[async_trait]
pub trait ScheduleSlotStore: Send + Sync {
    /// Advance the checkpoint and persist the pending dispatch in one conditional row write.
    async fn claim_schedule_slot(
        &self,
        mapping: &EventSourceMappingRecord,
        owner: &str,
        pending: &PendingScheduleDispatch,
    ) -> FunctionResult<bool>;

    async fn pending_schedule_dispatch(
        &self,
        mapping: &EventSourceMappingRecord,
        owner: &str,
        now_ms: u64,
    ) -> FunctionResult<Option<PendingScheduleDispatch>>;

    /// Clear this exact dispatch. Another owner may already have completed it.
    async fn complete_schedule_dispatch(
        &self,
        mapping: &EventSourceMappingRecord,
        slot_ms: u64,
    ) -> FunctionResult<bool>;
}

#[async_trait]
trait ScheduleRuntime: Send + Sync + 'static {
    fn slots(&self) -> &dyn ScheduleSlotStore;
    fn metrics(&self) -> &FunctionMetrics;
    fn fired(&self, mapping: &EventSourceMappingRecord, function_name: &str, request_id: String);

    async fn prepare(
        &self,
        mapping: &EventSourceMappingRecord,
        id: String,
        payload: String,
    ) -> FunctionResult<AsyncInvocationEnvelope>;

    async fn dispatch(&self, envelope: AsyncInvocationEnvelope) -> FunctionResult<()>;
}

#[async_trait]
impl<M, C, R> ScheduleRuntime for FunctionService<M, C, R>
where
    M: FunctionMetadataStore + ScheduleSlotStore,
    C: CodeBundleStore,
    R: FunctionRuntime,
{
    fn slots(&self) -> &dyn ScheduleSlotStore {
        self.metadata()
    }

    fn metrics(&self) -> &FunctionMetrics {
        self.metrics()
    }

    fn fired(&self, mapping: &EventSourceMappingRecord, function_name: &str, request_id: String) {
        self.publish_schedule_fired(
            &mapping.namespace,
            function_name,
            &mapping.uuid,
            Some(request_id),
        );
    }

    async fn prepare(
        &self,
        mapping: &EventSourceMappingRecord,
        id: String,
        payload: String,
    ) -> FunctionResult<AsyncInvocationEnvelope> {
        let (_, arn) = mapping.parsed_arns()?;
        let target = parse_function_target(&mapping.function_arn, &arn.region, &mapping.namespace)?;
        self.prepare_async_event(&mapping.namespace, &target, id, payload)
            .await
    }

    async fn dispatch(&self, envelope: AsyncInvocationEnvelope) -> FunctionResult<()> {
        self.dispatch_schedule_event(envelope).await
    }
}

pub struct ScheduleEventSourcePoller {
    runtime: Arc<dyn ScheduleRuntime>,
    owner: String,
    clock: Arc<dyn Clock>,
}

impl ScheduleEventSourcePoller {
    pub fn new<M, C, R>(service: Arc<FunctionService<M, C, R>>, owner: String) -> Self
    where
        M: FunctionMetadataStore + ScheduleSlotStore,
        C: CodeBundleStore,
        R: FunctionRuntime,
    {
        Self::with_clock(service, owner, Arc::new(SystemClock))
    }

    pub fn with_clock<M, C, R>(
        service: Arc<FunctionService<M, C, R>>,
        owner: String,
        clock: Arc<dyn Clock>,
    ) -> Self
    where
        M: FunctionMetadataStore + ScheduleSlotStore,
        C: CodeBundleStore,
        R: FunctionRuntime,
    {
        Self {
            runtime: service,
            owner,
            clock,
        }
    }

    async fn poll_schedule(
        &self,
        mapping: &EventSourceMappingRecord,
        schedule: &Schedule,
        cancel: &CancellationToken,
    ) -> FunctionResult<bool> {
        if cancel.is_cancelled() {
            return Ok(false);
        }
        let slots = self.runtime.slots();
        let now = self.clock.now_ms();
        if let Some(pending) = slots
            .pending_schedule_dispatch(mapping, &self.owner, now)
            .await?
        {
            return self.dispatch_pending(mapping, pending, cancel).await;
        }

        let expression = ScheduleExpression::parse(&schedule.expression).map_err(|err| {
            FunctionError::Service(format!("stored ScheduleExpression is invalid: {err}"))
        })?;
        let zone = TimeZone::get(&schedule.timezone).map_err(|_| {
            FunctionError::Service("stored ScheduleExpressionTimezone is invalid".into())
        })?;
        let evaluated_at = now.saturating_sub(schedule.dispatch_delay_ms(&mapping.uuid));
        let Some(slot_ms) = expression.latest_slot(
            &zone,
            schedule.start_ms,
            schedule.last_fired_ms,
            evaluated_at,
        ) else {
            return Ok(false);
        };
        let id = format!("{}-{slot_ms}", mapping.uuid);
        let payload = schedule.wrapped_event(&mapping.event_source_arn, &id, slot_ms)?;
        let mut envelope = self.runtime.prepare(mapping, id, payload).await?;
        envelope.schedule_destination =
            Some(mapping.destination_config.clone().unwrap_or_default());
        let pending = PendingScheduleDispatch {
            slot_ms,
            claimed_at_ms: self.clock.now_ms(),
            envelope,
        };
        if cancel.is_cancelled()
            || !slots
                .claim_schedule_slot(mapping, &self.owner, &pending)
                .await?
        {
            return Ok(false);
        }
        self.dispatch_pending(mapping, pending, cancel).await
    }

    async fn dispatch_pending(
        &self,
        mapping: &EventSourceMappingRecord,
        pending: PendingScheduleDispatch,
        cancel: &CancellationToken,
    ) -> FunctionResult<bool> {
        if cancel.is_cancelled() {
            return Ok(false);
        }
        let age = self.clock.now_ms().saturating_sub(pending.claimed_at_ms);
        let expired = age >= DURABLE_SEND_DEDUP_LIFETIME_MS;
        let dispatched = if expired {
            None
        } else {
            // A recovered dispatch may predate a change to the mapping's target.
            let function_name = pending.envelope.function_name.clone();
            let request_id = pending.envelope.request_id.clone();
            self.runtime.dispatch(pending.envelope).await?;
            Some((function_name, request_id))
        };
        // Only the owner that clears this slot reports the deduplicated send.
        let removed = self
            .runtime
            .slots()
            .complete_schedule_dispatch(mapping, pending.slot_ms)
            .await?;
        if !removed {
            return Ok(!expired);
        }
        if let Some((function_name, request_id)) = dispatched {
            self.runtime.fired(mapping, &function_name, request_id);
        } else {
            self.runtime.metrics().inc_schedule_dispatches_expired();
            model::log::warn(
                "function",
                "pending schedule dispatch expired",
                &[
                    model::log::Field::display("mapping_uuid", &mapping.uuid),
                    model::log::Field::display("slot_ms", &pending.slot_ms),
                    model::log::Field::display("age_ms", &age),
                ],
            );
        }
        Ok(!expired)
    }
}

#[derive(Serialize)]
struct ScheduledEvent<'a> {
    version: &'static str,
    id: &'a str,
    source: &'static str,
    #[serde(rename = "detail-type")]
    detail_type: &'static str,
    time: String,
    resources: [&'a str; 1],
    detail: &'a serde_json::Value,
}

#[async_trait]
impl EventSourcePoller for ScheduleEventSourcePoller {
    fn supports(&self, event_source_arn: &str) -> bool {
        parse_arn(event_source_arn).is_ok_and(|arn| {
            arn.partition == contracts::authz::Partition::Gamja && arn.service == "scheduler"
        })
    }

    async fn poll_once(
        &self,
        mapping: &EventSourceMappingRecord,
        cancel: &CancellationToken,
    ) -> PollOutcome {
        let EventSource::Schedule(schedule) = &mapping.source else {
            return schedule_error("stored schedule configuration is missing");
        };
        match self.poll_schedule(mapping, schedule, cancel).await {
            Ok(true) => {
                return PollOutcome::Processed {
                    processing_result: ESM_RESULT_OK.into(),
                };
            }
            Ok(false) => {}
            Err(error) => return schedule_error(error),
        }
        tokio::select! {
            () = cancel.cancelled() => {}
            () = tokio::time::sleep(POLL_INTERVAL) => {}
        }
        PollOutcome::Idle
    }
}

fn schedule_error(error: impl std::fmt::Display) -> PollOutcome {
    PollOutcome::Error {
        processing_result: format!("PROBLEM: Schedule trigger failed: {error}"),
    }
}
