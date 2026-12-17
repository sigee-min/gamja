use super::support::{FixedClock, Fixture};
use serde_json::{Value, json};

pub(super) fn schedule_request() -> Value {
    json!({
        "FunctionName": "scheduled",
        "EventSourceArn": "arn:gamja:scheduler:us-east-1:root:schedule/console",
        "ScheduleExpression": "rate(1 minute)"
    })
}

pub(super) async fn fire_slot(fixture: &Fixture, uuid: &str) -> String {
    use function::{
        esm::{EventSource, EventSourcePoller, PollOutcome, schedule::ScheduleEventSourcePoller},
        ports::{EsmLeaseRequest, EventSourceMappingStore},
    };
    use std::sync::Arc;

    // Advance only the schedule clock. The gateway's async pool runs the real worker.
    let store = fixture.service.metadata();
    let mapping = store
        .get_event_source_mapping("root", uuid)
        .await
        .unwrap()
        .unwrap();
    let EventSource::Schedule(schedule) = mapping.source else {
        panic!("expected schedule")
    };
    let slot = schedule.start_ms + 60_000;
    let mapping = store
        .acquire_or_renew_esm_lease(EsmLeaseRequest {
            namespace: "root",
            uuid,
            owner: "gateway",
            now_ms: slot,
            ttl_ms: 15_000,
        })
        .await
        .unwrap()
        .unwrap();
    let poller = ScheduleEventSourcePoller::with_clock(
        fixture.service.clone(),
        "gateway".into(),
        Arc::new(FixedClock(slot)),
    );
    let outcome = poller
        .poll_once(&mapping, &tokio_util::sync::CancellationToken::new())
        .await;
    assert!(
        matches!(outcome, PollOutcome::Processed { .. }),
        "{outcome:?}"
    );

    format!("{uuid}-{slot}")
}
