use super::schedule::{fire_slot, schedule_request};
use crate::support::{
    ALLOWED_DEST_ARN, DELETED_DEST_ARN, DENIED_DEST_ARN, EVENT_INVOKE_FUNCTIONS, FUNCTIONS,
    Fixture, PassRole, ROLE, assert_status, json_body, zip,
};
use function::record::AsyncInvocationEnvelope;
use http::{Method, StatusCode};
use serde_json::{Value, json};
use std::time::Duration;

async fn wait_for<F>(timeout: Duration, mut cond: F)
where
    F: FnMut() -> bool,
{
    let deadline = tokio::time::Instant::now() + timeout;
    while tokio::time::Instant::now() < deadline {
        if cond() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("timed out waiting for async condition after {timeout:?}");
}

#[tokio::test]
async fn async_event_invocation_runs_v8_and_delivers_on_success_sqs_destination() {
    let fixture = Fixture::start(PassRole::Lambda).await;
    assert_status(
        &fixture
            .create(
                "async-ok",
                ROLE,
                5,
                &[(
                    "index.js",
                    "exports.handler = async (e) => ({ doubled: e.n * 2 });",
                )],
            )
            .await,
        StatusCode::CREATED,
    );

    let cfg_path = format!("{EVENT_INVOKE_FUNCTIONS}/async-ok/event-invoke-config");
    let put = fixture
        .request(
            Method::PUT,
            &cfg_path,
            Some(json!({
                "MaximumRetryAttempts": 1,
                "MaximumEventAgeInSeconds": 300,
                "DestinationConfig": {
                    "OnSuccess": { "Destination": ALLOWED_DEST_ARN }
                }
            })),
            &[],
        )
        .await;
    assert_status(&put, StatusCode::OK);
    assert_eq!(json_body(&put)["MaximumRetryAttempts"], 1);

    let invoke_path = format!("{FUNCTIONS}/async-ok/invocations");
    let resp = fixture
        .request(
            Method::POST,
            &invoke_path,
            Some(json!({"n": 21})),
            &[
                ("x-amz-invocation-type", "Event"),
                ("x-amz-log-type", "Tail"),
            ],
        )
        .await;
    assert_status(&resp, StatusCode::ACCEPTED);
    assert!(resp.body.is_empty());
    assert!(resp.headers.get("x-amzn-requestid").is_some());
    assert!(resp.headers.get("x-amz-log-result").is_none());

    wait_for(Duration::from_secs(10), || {
        !fixture.sqs_deliveries.lock().is_empty()
    })
    .await;
    let deliveries = fixture.sqs_deliveries.lock().clone();
    assert_eq!(deliveries.len(), 1);
    let (arn, record) = &deliveries[0];
    assert_eq!(
        arn.as_str(),
        contracts::sqs::canonical_queue_arn(ALLOWED_DEST_ARN).unwrap()
    );
    assert_eq!(record["version"], "1.0");
    assert_eq!(record["requestContext"]["condition"], "Success");
    assert_eq!(record["requestContext"]["approximateInvokeCount"], 1);
    assert_eq!(record["requestPayload"], json!({"n": 21}));
    assert_eq!(record["responseContext"]["statusCode"], 200);
    assert_eq!(record["responseContext"]["executedVersion"], "$LATEST");
    assert!(record["responseContext"].get("functionError").is_none());
    assert_eq!(record["responsePayload"], json!({"doubled": 42}));
}

#[tokio::test]
async fn async_retry_exhaustion_delivers_on_failure_sqs_destination() {
    let fixture = Fixture::start(PassRole::Lambda).await;
    assert_status(
        &fixture
            .create(
                "async-fail",
                ROLE,
                5,
                &[(
                    "index.js",
                    "exports.handler = () => { throw new Error('boom'); };",
                )],
            )
            .await,
        StatusCode::CREATED,
    );

    let cfg_path = format!("{EVENT_INVOKE_FUNCTIONS}/async-fail/event-invoke-config");
    assert_status(
        &fixture
            .request(
                Method::PUT,
                &cfg_path,
                Some(json!({
                    "MaximumRetryAttempts": 1,
                    "DestinationConfig": {
                        "OnFailure": { "Destination": ALLOWED_DEST_ARN }
                    }
                })),
                &[],
            )
            .await,
        StatusCode::OK,
    );

    let invoke_path = format!("{FUNCTIONS}/async-fail/invocations");
    assert_status(
        &fixture
            .request(
                Method::POST,
                &invoke_path,
                Some(json!({"job": "x"})),
                &[("x-amz-invocation-type", "Event")],
            )
            .await,
        StatusCode::ACCEPTED,
    );

    wait_for(Duration::from_secs(10), || {
        !fixture.sqs_deliveries.lock().is_empty()
    })
    .await;
    let (arn, record) = fixture.sqs_deliveries.lock()[0].clone();
    assert_eq!(
        arn.as_str(),
        contracts::sqs::canonical_queue_arn(ALLOWED_DEST_ARN).unwrap()
    );
    assert_eq!(record["requestContext"]["condition"], "RetriesExhausted");
    assert_eq!(record["requestContext"]["approximateInvokeCount"], 2);
    assert_eq!(record["responseContext"]["functionError"], "Unhandled");
    assert_eq!(record["responsePayload"]["errorMessage"], "boom");
}

#[tokio::test]
async fn async_event_age_exceeded_skips_invocation_and_dispatches_on_failure() {
    let fixture = expired_fixture(Some(ALLOWED_DEST_ARN), r#"{"stale":true}"#).await;
    let (arn, record) = fixture.sqs_deliveries.lock()[0].clone();
    assert_eq!(
        arn.as_str(),
        contracts::sqs::canonical_queue_arn(ALLOWED_DEST_ARN).unwrap()
    );
    assert!(fixture.queue_stub.attempts.lock().is_empty());
    assert_eq!(record["requestContext"]["requestId"], "expired-req-1");
    assert_eq!(record["requestContext"]["condition"], "EventAgeExceeded");
    assert_eq!(record["requestContext"]["approximateInvokeCount"], 0);
    assert_eq!(record["responsePayload"], Value::Null);
}

#[tokio::test]
async fn expiry_before_admission_leaves_default_dlq_attempt_times_unset() {
    let fixture = expired_fixture(None, "{}").await;
    let response = fixture
        .request(
            Method::POST,
            "/",
            Some(json!({"function":"async-expired"})),
            &[("x-amz-target", "GamjaFunction_20260101.ListDeadLetters")],
        )
        .await;
    assert_status(&response, StatusCode::OK);
    let failure = &json_body(&response)["dead_letters"][0]["failure"];
    assert_eq!(failure["attempts"], 0);
    assert_eq!(failure["first_attempt_ms"], 0);
    assert_eq!(failure["last_attempt_ms"], 0);
}

#[tokio::test]
async fn invalid_destination_fragment_falls_back_to_default_dlq() {
    let fixture = expired_fixture(Some(ALLOWED_DEST_ARN), "{").await;
    assert!(fixture.sqs_deliveries.lock().is_empty());
    let response = fixture
        .request(
            Method::POST,
            "/",
            Some(json!({"function":"async-expired"})),
            &[("x-amz-target", "GamjaFunction_20260101.ListDeadLetters")],
        )
        .await;
    assert_status(&response, StatusCode::OK);
    assert_eq!(
        json_body(&response)["dead_letters"][0]["failure"]["last_error_type"],
        "EventAgeExceeded"
    );
}

async fn expired_fixture(destination: Option<&str>, payload: &str) -> Fixture {
    let fixture = Fixture::start(PassRole::Lambda).await;
    assert_status(
        &fixture
            .create(
                "async-expired",
                ROLE,
                5,
                &[("index.js", "exports.handler = () => ({ ran: true });")],
            )
            .await,
        StatusCode::CREATED,
    );

    let cfg_path = format!("{EVENT_INVOKE_FUNCTIONS}/async-expired/event-invoke-config");
    assert_status(
        &fixture
            .request(
                Method::PUT,
                &cfg_path,
                Some(json!({
                    "MaximumRetryAttempts": 2,
                    "MaximumEventAgeInSeconds": 60,
                    "DestinationConfig": destination.map_or_else(|| json!({}), |arn| json!({
                        "OnFailure": { "Destination": arn }
                    }))
                })),
                &[],
            )
            .await,
        StatusCode::OK,
    );

    fixture
        .async_queue
        .enqueue(AsyncInvocationEnvelope {
            request_id: "expired-req-1".into(),
            namespace: "root".into(),
            function_name: "async-expired".into(),
            qualifier: None,
            function_instance_id: None,
            payload: payload.into(),
            enqueued_at_ms: model::time::now_ms().saturating_sub(120_000),
            attempt: 0,
            first_attempt_ms: None,
            failure: None,
        })
        .await
        .unwrap();

    let history = acknowledged_history(&fixture, "async-expired").await;
    assert!(history.is_empty());
    assert_eq!(*fixture.queue_stub.acknowledged.lock(), [None]);
    fixture
}

#[tokio::test]
async fn async_destination_dispatch_enforces_execution_role_sqs_iam() {
    let fixture = Fixture::start(PassRole::Lambda).await;
    assert_status(
        &fixture
            .create(
                "async-denied-dest",
                ROLE,
                5,
                &[("index.js", "exports.handler = () => ({ ok: true });")],
            )
            .await,
        StatusCode::CREATED,
    );

    let cfg_path = format!("{EVENT_INVOKE_FUNCTIONS}/async-denied-dest/event-invoke-config");
    assert_status(
        &fixture
            .request(
                Method::PUT,
                &cfg_path,
                Some(json!({
                    "DestinationConfig": {
                        "OnSuccess": { "Destination": DENIED_DEST_ARN }
                    }
                })),
                &[],
            )
            .await,
        StatusCode::OK,
    );

    let invoke_path = format!("{FUNCTIONS}/async-denied-dest/invocations");
    assert_status(
        &fixture
            .request(
                Method::POST,
                &invoke_path,
                Some(json!({})),
                &[("x-amz-invocation-type", "Event")],
            )
            .await,
        StatusCode::ACCEPTED,
    );

    wait_for(Duration::from_secs(10), || {
        !fixture.sqs_denied.lock().is_empty()
    })
    .await;
    assert_eq!(
        fixture.sqs_denied.lock().as_slice(),
        &[contracts::sqs::canonical_queue_arn(DENIED_DEST_ARN).unwrap()]
    );
    assert!(fixture.sqs_deliveries.lock().is_empty());
}

#[tokio::test]
async fn async_worker_pool_drains_in_flight_invocation_on_shutdown() {
    let mut fixture = Fixture::start(PassRole::Lambda).await;
    let started = std::sync::Arc::new(tokio::sync::Notify::new());
    let release = std::sync::Arc::new(tokio::sync::Notify::new());
    *fixture.s3_gate.lock() = Some((started.clone(), release.clone()));

    assert_status(
        &fixture
            .create(
                "async-drain",
                ROLE,
                5,
                &[(
                    "index.js",
                    r#"exports.handler = async () => {
                        const r = await gamja.fetchInternal("s3", "/allowed-bucket/drain-gate");
                        return { drained: true, status: r.status };
                    };"#,
                )],
            )
            .await,
        StatusCode::CREATED,
    );

    let cfg_path = format!("{EVENT_INVOKE_FUNCTIONS}/async-drain/event-invoke-config");
    assert_status(
        &fixture
            .request(
                Method::PUT,
                &cfg_path,
                Some(json!({
                    "DestinationConfig": {
                        "OnSuccess": { "Destination": ALLOWED_DEST_ARN }
                    }
                })),
                &[],
            )
            .await,
        StatusCode::OK,
    );

    let invoke_path = format!("{FUNCTIONS}/async-drain/invocations");
    assert_status(
        &fixture
            .request(
                Method::POST,
                &invoke_path,
                Some(json!({})),
                &[("x-amz-invocation-type", "Event")],
            )
            .await,
        StatusCode::ACCEPTED,
    );

    // Deterministically wait until the V8 invocation is actively executing in-flight.
    tokio::time::timeout(Duration::from_secs(10), started.notified())
        .await
        .expect("timed out waiting for in-flight async invocation to start");

    let workers = fixture.take_workers().expect("workers running");
    let shutdown_task = tokio::spawn(workers.shutdown(Duration::from_secs(5)));
    tokio::task::yield_now().await;
    assert!(
        !shutdown_task.is_finished(),
        "shutdown returned before in-flight async invocation completed"
    );

    release.notify_one();
    shutdown_task.await.unwrap();

    let deliveries = fixture.sqs_deliveries.lock().clone();
    assert_eq!(deliveries.len(), 1);
    assert_eq!(
        deliveries[0].1["responsePayload"],
        json!({"drained": true, "status": 200})
    );
}

#[tokio::test]
async fn async_failure_without_on_failure_lands_in_default_dlq_and_redrives_once_fixed() {
    use function::record::InvocationStatus;

    let fixture = Fixture::start(PassRole::Lambda).await;
    assert_status(
        &fixture
            .create(
                "async-default-dlq",
                ROLE,
                5,
                &[(
                    "index.js",
                    "exports.handler = () => { throw new Error('always-fails'); };",
                )],
            )
            .await,
        StatusCode::CREATED,
    );

    // No OnFailure configured; max retries = 1 (2 total attempts).
    let cfg_path = format!("{EVENT_INVOKE_FUNCTIONS}/async-default-dlq/event-invoke-config");
    assert_status(
        &fixture
            .request(
                Method::PUT,
                &cfg_path,
                Some(json!({ "MaximumRetryAttempts": 1 })),
                &[],
            )
            .await,
        StatusCode::OK,
    );

    let invoke_path = format!("{FUNCTIONS}/async-default-dlq/invocations");
    assert_status(
        &fixture
            .request(
                Method::POST,
                &invoke_path,
                Some(json!({"order": 42})),
                &[("x-amz-invocation-type", "Event")],
            )
            .await,
        StatusCode::ACCEPTED,
    );

    // Wait until the failed event appears in the default DLQ.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let dlq_item = loop {
        let resp = fixture
            .request(
                Method::POST,
                "/",
                Some(json!({"function": "async-default-dlq"})),
                &[("x-amz-target", "GamjaFunction_20260101.ListDeadLetters")],
            )
            .await;
        assert_status(&resp, StatusCode::OK);
        let body = json_body(&resp);
        let items = body["dead_letters"].as_array().unwrap();
        if !items.is_empty() {
            break items[0].clone();
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for event in default DLQ"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert_eq!(dlq_item["function_name"], "async-default-dlq");
    assert_eq!(dlq_item["failure"]["attempts"], 2);
    assert_eq!(dlq_item["failure"]["last_error_type"], "Error");
    assert!(
        dlq_item["failure"]["last_error_message"]
            .as_str()
            .unwrap()
            .contains("always-fails")
    );
    assert_eq!(dlq_item["failure"]["source"], "Async");
    assert!(fixture.sqs_deliveries.lock().is_empty());

    // Invocation record table recorded both attempts (Retrying + DeadLettered).
    let records = fixture
        .service
        .list_invocations("root", "async-default-dlq".into())
        .await
        .unwrap()
        .invocations;
    assert_eq!(records.len(), 2);
    assert_eq!(records[1].status, InvocationStatus::Retrying);
    assert_eq!(records[0].status, InvocationStatus::DeadLettered);
    assert_eq!(records[0].attempts, 2);
    assert_eq!(records[0].payload_digest.len(), 64);

    // Fix the function and attach OnSuccess so we can verify redrive executes once.
    let code_path = format!("{FUNCTIONS}/async-default-dlq/code");
    assert_status(
        &fixture
            .request(
                Method::PUT,
                &code_path,
                Some(json!({
                    "ZipFile": zip(&[(
                        "index.js",
                        "exports.handler = (event) => ({ fixed: true, order: event.order });",
                    )])
                })),
                &[],
            )
            .await,
        StatusCode::OK,
    );
    assert_status(
        &fixture
            .request(
                Method::PUT,
                &cfg_path,
                Some(json!({
                    "MaximumRetryAttempts": 1,
                    "DestinationConfig": {
                        "OnSuccess": { "Destination": ALLOWED_DEST_ARN }
                    }
                })),
                &[],
            )
            .await,
        StatusCode::OK,
    );

    let mut traces = fixture.traces.subscribe();
    // Unfiltered RedriveDeadLetters uses StartMessageMoveTask (returns task_handle).
    let redrive = fixture
        .request(
            Method::POST,
            "/",
            Some(json!({})),
            &[("x-amz-target", "GamjaFunction_20260101.RedriveDeadLetters")],
        )
        .await;
    assert_status(&redrive, StatusCode::OK);
    let redrive_body = json_body(&redrive);
    assert!(
        redrive_body["task_handle"].as_str().is_some(),
        "expected StartMessageMoveTask handle, got {redrive_body}"
    );

    wait_for(Duration::from_secs(10), || {
        !fixture.sqs_deliveries.lock().is_empty()
    })
    .await;
    let deliveries = fixture.sqs_deliveries.lock().clone();
    assert_eq!(deliveries.len(), 1);
    assert_eq!(
        deliveries[0].1["responsePayload"],
        json!({"fixed": true, "order": 42})
    );

    // DLQ is now empty and invocation records include the Succeeded redrive attempt.
    let after_list = fixture
        .request(
            Method::POST,
            "/",
            Some(json!({})),
            &[("x-amz-target", "GamjaFunction_20260101.ListDeadLetters")],
        )
        .await;
    assert_status(&after_list, StatusCode::OK);
    assert_eq!(json_body(&after_list)["dead_letters"], json!([]));

    fixture
        .service
        .shutdown_invocation_writer(Duration::from_secs(5))
        .await;
    let records_after = fixture
        .service
        .list_invocations("root", "async-default-dlq".into())
        .await
        .unwrap()
        .invocations;
    assert_eq!(records_after.len(), 3);
    assert_eq!(records_after[0].status, InvocationStatus::Succeeded);
    let started = traces.try_recv().unwrap();
    assert_eq!(
        started.event_type,
        contracts::events::TraceEventType::FunctionInvocationStarted
    );
    let success = traces.try_recv().unwrap();
    assert_eq!(
        success.event_type,
        contracts::events::TraceEventType::FunctionInvocationSucceeded
    );
    assert_eq!(
        success.data.invocation_id.as_deref(),
        Some(records_after[0].request_id.as_str())
    );
}

#[tokio::test]
async fn async_on_failure_pointing_to_deleted_queue_falls_back_to_default_dlq() {
    let fixture = Fixture::start(PassRole::Lambda).await;
    assert_status(
        &fixture
            .create(
                "async-deleted-onfail",
                ROLE,
                5,
                &[(
                    "index.js",
                    "exports.handler = () => { throw new Error('dest-gone'); };",
                )],
            )
            .await,
        StatusCode::CREATED,
    );

    let cfg_path = format!("{EVENT_INVOKE_FUNCTIONS}/async-deleted-onfail/event-invoke-config");
    assert_status(
        &fixture
            .request(
                Method::PUT,
                &cfg_path,
                Some(json!({
                    "MaximumRetryAttempts": 0,
                    "DestinationConfig": {
                        "OnFailure": { "Destination": DELETED_DEST_ARN }
                    }
                })),
                &[],
            )
            .await,
        StatusCode::OK,
    );

    let invoke_path = format!("{FUNCTIONS}/async-deleted-onfail/invocations");
    assert_status(
        &fixture
            .request(
                Method::POST,
                &invoke_path,
                Some(json!({"id": 7})),
                &[("x-amz-invocation-type", "Event")],
            )
            .await,
        StatusCode::ACCEPTED,
    );

    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let dlq_item = loop {
        let resp = fixture
            .request(
                Method::POST,
                "/",
                Some(json!({"function": "async-deleted-onfail"})),
                &[("x-amz-target", "GamjaFunction_20260101.ListDeadLetters")],
            )
            .await;
        assert_status(&resp, StatusCode::OK);
        let body = json_body(&resp);
        let items = body["dead_letters"].as_array().unwrap();
        if !items.is_empty() {
            break items[0].clone();
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for OnFailure fallback in default DLQ"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert_eq!(dlq_item["function_name"], "async-deleted-onfail");
    assert_eq!(dlq_item["failure"]["attempts"], 1);
    assert!(fixture.sqs_deliveries.lock().is_empty());
}

#[tokio::test]
async fn filtered_redrive_only_moves_matching_function_and_leaves_others_in_dlq() {
    use function::{
        record::{DeadLetterFailure, FailureSource},
        service::FailureRouteOutcome,
    };

    let fixture = Fixture::start(PassRole::Lambda).await;
    assert_status(
        &fixture
            .create(
                "fn-alpha",
                ROLE,
                5,
                &[("index.js", "exports.handler = () => ({ who: 'alpha' });")],
            )
            .await,
        StatusCode::CREATED,
    );
    assert_status(
        &fixture
            .request(
                Method::PUT,
                &format!("{EVENT_INVOKE_FUNCTIONS}/fn-alpha/event-invoke-config"),
                Some(json!({
                    "DestinationConfig": {
                        "OnSuccess": { "Destination": ALLOWED_DEST_ARN }
                    }
                })),
                &[],
            )
            .await,
        StatusCode::OK,
    );

    let now = model::time::now_ms();
    for name in ["fn-alpha", "fn-beta"] {
        let env = AsyncInvocationEnvelope {
            request_id: format!("req-{name}"),
            namespace: "root".into(),
            function_name: name.into(),
            qualifier: None,
            function_instance_id: None,
            payload: "{}".into(),
            enqueued_at_ms: now,
            attempt: 1,
            first_attempt_ms: Some(now),
            failure: None,
        };
        let outcome = fixture
            .service
            .route_failed_event(
                &env,
                DeadLetterFailure {
                    attempts: 2,
                    last_error_type: "Error".into(),
                    last_error_message: "seed".into(),
                    first_attempt_ms: now,
                    last_attempt_ms: now,
                    source: FailureSource::Async,
                },
                None::<fn() -> std::future::Ready<bool>>,
            )
            .await;
        assert_eq!(outcome, FailureRouteOutcome::DeliveredToDefaultDlq);
    }

    let redrive = fixture
        .request(
            Method::POST,
            "/",
            Some(json!({"function": "fn-alpha"})),
            &[("x-amz-target", "GamjaFunction_20260101.RedriveDeadLetters")],
        )
        .await;
    assert_status(&redrive, StatusCode::OK);
    let redrive_body = json_body(&redrive);
    assert_eq!(redrive_body["redriven_count"], 1);
    assert!(redrive_body["task_handle"].is_null());

    wait_for(Duration::from_secs(10), || {
        !fixture.sqs_deliveries.lock().is_empty()
    })
    .await;
    assert_eq!(
        fixture.sqs_deliveries.lock()[0].1["responsePayload"],
        json!({"who": "alpha"})
    );

    // Only fn-beta remains in the default DLQ.
    let list = fixture
        .request(
            Method::POST,
            "/",
            Some(json!({})),
            &[("x-amz-target", "GamjaFunction_20260101.ListDeadLetters")],
        )
        .await;
    assert_status(&list, StatusCode::OK);
    let remaining = json_body(&list)["dead_letters"].as_array().unwrap().clone();
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0]["function_name"], "fn-beta");
}

#[tokio::test]
async fn async_invoke_resource_not_found_routes_immediately_to_dlq_without_retry() {
    let fixture = Fixture::start(PassRole::Lambda).await;

    fixture
        .async_queue
        .enqueue(AsyncInvocationEnvelope {
            request_id: "req-missing-fn".into(),
            namespace: "root".into(),
            function_name: "deleted-before-delivery".into(),
            qualifier: None,
            function_instance_id: Some("inst-deleted".into()),
            payload: r#"{"gone":true}"#.into(),
            enqueued_at_ms: model::time::now_ms(),
            attempt: 0,
            first_attempt_ms: None,
            failure: None,
        })
        .await
        .unwrap();

    let mut dlq_item = None;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < deadline {
        let resp = fixture
            .request(
                Method::POST,
                "/",
                Some(json!({ "function": "deleted-before-delivery" })),
                &[("x-amz-target", "GamjaFunction_20260101.ListDeadLetters")],
            )
            .await;
        assert_status(&resp, StatusCode::OK);
        let items = json_body(&resp)["dead_letters"].as_array().unwrap().clone();
        if let Some(first) = items.into_iter().next() {
            dlq_item = Some(first);
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    let item = dlq_item.expect("ResourceNotFound async event must dead-letter immediately");
    assert_eq!(item["request_id"], "req-missing-fn");
    assert_eq!(
        item["failure"]["attempts"], 1,
        "ResourceNotFound must dead-letter on the first delivery without consuming retry attempts"
    );
    assert_eq!(
        item["failure"]["last_error_type"],
        "ResourceNotFoundException"
    );
}

#[tokio::test]
async fn async_invoke_preserves_first_attempt_ms_across_retries_and_resets_on_redrive() {
    let fixture = Fixture::start(PassRole::Lambda).await;

    assert_status(
        &fixture
            .create(
                "fn-first-attempt",
                ROLE,
                5,
                &[(
                    "index.js",
                    "exports.handler = async () => { throw new Error('always fails'); };",
                )],
            )
            .await,
        StatusCode::CREATED,
    );
    assert_status(
        &fixture
            .request(
                Method::PUT,
                &format!("{EVENT_INVOKE_FUNCTIONS}/fn-first-attempt/event-invoke-config"),
                Some(json!({ "MaximumRetryAttempts": 1 })),
                &[],
            )
            .await,
        StatusCode::OK,
    );

    // Enqueue with an enqueued_at_ms 30s in the past so any fallback to enqueued_at_ms is obvious.
    let enqueued_at_ms = model::time::now_ms().saturating_sub(30_000);
    fixture
        .async_queue
        .enqueue(AsyncInvocationEnvelope {
            request_id: "req-first-attempt".into(),
            namespace: "root".into(),
            function_name: "fn-first-attempt".into(),
            qualifier: None,
            function_instance_id: None,
            payload: r#"{"check":"ts"}"#.into(),
            enqueued_at_ms,
            attempt: 0,
            first_attempt_ms: None,
            failure: None,
        })
        .await
        .unwrap();

    let wait_for_dlq = || async {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while tokio::time::Instant::now() < deadline {
            let resp = fixture
                .request(
                    Method::POST,
                    "/",
                    Some(json!({ "function": "fn-first-attempt" })),
                    &[("x-amz-target", "GamjaFunction_20260101.ListDeadLetters")],
                )
                .await;
            assert_status(&resp, StatusCode::OK);
            let items = json_body(&resp)["dead_letters"].as_array().unwrap().clone();
            if let Some(first) = items.into_iter().next() {
                return first;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("timed out waiting for dead-lettered event");
    };

    let first_dlq = wait_for_dlq().await;
    assert_eq!(first_dlq["failure"]["attempts"], 2);
    let first_attempt_ms = first_dlq["failure"]["first_attempt_ms"].as_u64().unwrap();
    let last_attempt_ms = first_dlq["failure"]["last_attempt_ms"].as_u64().unwrap();
    assert!(
        first_attempt_ms >= enqueued_at_ms + 25_000,
        "first_attempt_ms ({first_attempt_ms}) must reflect execution admission after enqueued_at_ms ({enqueued_at_ms})"
    );
    assert!(
        last_attempt_ms > first_attempt_ms,
        "last_attempt_ms ({last_attempt_ms}) must be after first_attempt_ms ({first_attempt_ms}) across 1s retry backoff"
    );

    // Redrive and let it fail again: first_attempt_ms must reset to the new lifecycle.
    tokio::time::sleep(Duration::from_millis(20)).await;
    let redrive = fixture
        .request(
            Method::POST,
            "/",
            Some(json!({ "function": "fn-first-attempt", "max_messages": 1 })),
            &[("x-amz-target", "GamjaFunction_20260101.RedriveDeadLetters")],
        )
        .await;
    assert_status(&redrive, StatusCode::OK);

    let second_dlq = wait_for_dlq().await;
    let redriven_first_ms = second_dlq["failure"]["first_attempt_ms"].as_u64().unwrap();
    assert!(
        redriven_first_ms > first_attempt_ms,
        "redriven first_attempt_ms ({redriven_first_ms}) must reset past original ({first_attempt_ms})"
    );
}

#[tokio::test]
async fn history_targets_require_their_own_signed_action() {
    use contracts::iam_actions::lambda;
    use function::aws::wire::{X_AMZN_ERROR_TYPE, X_AMZN_REQUEST_ID};
    let fixture = Fixture::start(PassRole::Lambda).await;
    let key = fixture
        .create_scoped_key(
            "history-denied",
            json!({
                "Version":"2012-10-17",
                "Statement":[{"Effect":"Allow","Action":lambda::GET_FUNCTION,"Resource":"*"}]
            }),
        )
        .await;
    for (target, body) in [
        (
            "GamjaFunction_20260101.ListInvocations",
            json!({"function":"private"}),
        ),
        (
            "GamjaFunction_20260101.GetInvocation",
            json!({"function":"private","request_id":"req","started_ms":1}),
        ),
    ] {
        let mut req = fixture.prepare(Method::POST, "/", Some(body));
        req.headers
            .insert(contracts::headers::amz::TARGET, target.parse().unwrap());
        let denied = fixture.send_with_key(&key, "/", req).await;
        assert_status(&denied, StatusCode::FORBIDDEN);
        assert_eq!(denied.headers[X_AMZN_ERROR_TYPE], "AccessDeniedException");
        assert!(!denied.headers[X_AMZN_REQUEST_ID].is_empty());
    }
}

async fn acknowledged_history(
    fixture: &Fixture,
    name: &str,
) -> Vec<function::history::InvocationSummary> {
    wait_for(Duration::from_secs(5), || {
        !fixture.queue_stub.acknowledged.lock().is_empty()
    })
    .await;
    fixture
        .service
        .shutdown_invocation_writer(Duration::from_secs(5))
        .await;
    fixture
        .service
        .list_invocations("root", name.into())
        .await
        .unwrap()
        .invocations
}

async fn admission_fixture(retries: u32, code: &str) -> Fixture {
    let fixture = Fixture::start(PassRole::Lambda).await;
    assert_status(
        &fixture
            .create("admission", ROLE, 5, &[("index.js", code)])
            .await,
        StatusCode::CREATED,
    );
    assert_status(&fixture.request(Method::PUT,&format!("{EVENT_INVOKE_FUNCTIONS}/admission/event-invoke-config"),Some(json!({
        "MaximumRetryAttempts":retries,
        "DestinationConfig":{"OnSuccess":{"Destination":ALLOWED_DEST_ARN},"OnFailure":{"Destination":ALLOWED_DEST_ARN}}
    })),&[]).await,StatusCode::OK);
    fixture
}

async fn enqueue_admission(fixture: &Fixture) {
    fixture
        .async_queue
        .enqueue(AsyncInvocationEnvelope {
            request_id: "admission-test".into(),
            namespace: "root".into(),
            function_name: "admission".into(),
            qualifier: None,
            function_instance_id: None,
            payload: "{}".into(),
            enqueued_at_ms: model::time::now_ms(),
            attempt: 0,
            first_attempt_ms: None,
            failure: None,
        })
        .await
        .unwrap();
}

#[tokio::test]
async fn config_failure_then_runtime_retry_records_only_the_two_admissions() {
    use contracts::table::{
        AttributeValue, GetItemReq, KeyScalar, PlatformTableClient, PutItemReq, TableKey,
        platform_specs::{FUNCTION_ROW_PAYLOAD_ATTR, function_event_invoke_configs_spec},
    };
    use function::record::InvocationStatus;
    use std::sync::atomic::Ordering;
    let fixture =
        admission_fixture(1, "exports.handler = () => {throw new Error('first');};").await;
    // Make exactly the config read fail, then restore the row after its nack.
    let client = PlatformTableClient::from_unified(fixture.table().clone());
    let table_id = client
        .ensure_table(&function_event_invoke_configs_spec())
        .unwrap();
    let valid = client
        .tables()
        .get_item(&GetItemReq {
            table_id,
            key: TableKey {
                pk: KeyScalar::String("root/admission".into()),
                sk: Some(KeyScalar::String("$LATEST".into())),
            },
            consistent_read: true,
            projection_expr: None,
            expr_attr_names: Default::default(),
        })
        .unwrap()
        .item
        .unwrap();
    let put = |item| {
        client
            .tables()
            .put_item(&PutItemReq {
                table_id,
                item,
                condition: None,
                return_values: Default::default(),
            })
            .unwrap()
    };
    let mut invalid = valid.clone();
    invalid.insert(
        FUNCTION_ROW_PAYLOAD_ATTR.into(),
        AttributeValue::S("{".into()),
    );
    put(invalid);
    enqueue_admission(&fixture).await;
    let nacks = &fixture.queue_stub.nacks;
    wait_for(Duration::from_secs(5), || nacks.load(Ordering::SeqCst) == 1).await;
    assert!(fixture.queue_stub.attempts.lock().is_empty());
    put(valid);
    wait_for(Duration::from_secs(10), || {
        nacks.load(Ordering::SeqCst) == 2
    })
    .await;
    assert_eq!(*fixture.queue_stub.attempts.lock(), [1]);
    assert_status(
        &fixture
            .request(
                Method::PUT,
                &format!("{FUNCTIONS}/admission/code"),
                Some(json!({"ZipFile":zip(&[("index.js","exports.handler = () => 42;")])})),
                &[],
            )
            .await,
        StatusCode::OK,
    );
    wait_for(Duration::from_secs(10), || {
        !fixture.sqs_deliveries.lock().is_empty()
    })
    .await;
    let record = fixture.sqs_deliveries.lock()[0].1.clone();
    assert_eq!(record["requestContext"]["condition"], "Success");
    assert_eq!(record["requestContext"]["approximateInvokeCount"], 2);
    assert_eq!(*fixture.queue_stub.attempts.lock(), [1, 2]);
    let history = fixture
        .service
        .list_invocations("root", "admission".into())
        .await
        .unwrap()
        .invocations;
    assert_eq!(history.len(), 2);
    assert_eq!(
        (history[1].attempts, history[1].status),
        (1, InvocationStatus::Retrying)
    );
    assert_eq!(
        (history[0].attempts, history[0].status),
        (2, InvocationStatus::Succeeded)
    );
}

#[tokio::test]
async fn unknown_admission_and_lost_ack_exhaust_the_last_slot_without_another_execution() {
    use std::sync::atomic::Ordering;
    for lose_claim in [true, false] {
        let fixture = admission_fixture(0, "exports.handler = () => 42;").await;
        fixture
            .queue_stub
            .lose_claim
            .store(lose_claim, Ordering::SeqCst);
        fixture
            .queue_stub
            .lose_ack
            .store(!lose_claim, Ordering::SeqCst);
        enqueue_admission(&fixture).await;
        wait_for(Duration::from_secs(10), || {
            fixture
                .sqs_deliveries
                .lock()
                .iter()
                .any(|(_, v)| v["requestContext"]["condition"] == "RetriesExhausted")
        })
        .await;
        let history = acknowledged_history(&fixture, "admission").await;
        let admission = fixture.queue_stub.acknowledged.lock()[0].unwrap();
        assert_eq!(admission.ordinal, 1);
        assert_eq!(admission.first_ms, admission.last_ms);
        assert_eq!(history.len(), 1);
        let row = &history[0];
        assert_eq!(row.request_id, "admission-test");
        assert_eq!(row.attempts, admission.ordinal);
        assert_eq!(row.started_ms, admission.last_ms);
        use function::record::InvocationStatus;
        if lose_claim {
            assert_eq!(row.status, InvocationStatus::Failed);
            assert_eq!(row.error_type.as_deref(), Some("RetriesExhausted"));
        } else {
            assert_eq!(row.status, InvocationStatus::Succeeded);
            assert_eq!(row.error_type, None);
        }
        let records = fixture.sqs_deliveries.lock();
        assert_eq!(records.len(), if lose_claim { 1 } else { 2 });
        if !lose_claim {
            assert_eq!(records[0].1["requestContext"]["condition"], "Success");
        }
        assert_eq!(
            records.last().unwrap().1["requestContext"]["approximateInvokeCount"],
            1
        );
        assert_eq!(*fixture.queue_stub.attempts.lock(), [1]);
    }
}

async fn fire_first_slot(fixture: &Fixture) -> (String, String) {
    let response = fixture
        .request(
            Method::POST,
            "/2015-03-31/event-source-mappings",
            Some(schedule_request()),
            &[],
        )
        .await;
    assert_status(&response, StatusCode::ACCEPTED);
    let created = json_body(&response);
    let uuid = created["UUID"].as_str().unwrap();

    (uuid.to_owned(), fire_slot(fixture, uuid).await)
}

#[tokio::test]
async fn scheduled_invocation_links_fired_and_sandbox_traces_to_signed_history() {
    use contracts::events::TraceEventType;

    let fixture = Fixture::start(PassRole::Lambda).await;
    let mut traces = fixture.traces.subscribe();
    let handler = r#"exports.handler = (event, context) => {
        if (event.source !== "gamja.scheduler" || event.id !== context.awsRequestId)
            throw new Error("unexpected scheduled invocation");
        return event.id;
    };"#;
    assert_status(
        &fixture
            .create("scheduled", ROLE, 5, &[("index.js", handler)])
            .await,
        StatusCode::CREATED,
    );
    let (uuid, request_id) = fire_first_slot(&fixture).await;
    // Acknowledgement follows submission of the history row. Drain before querying it.
    tokio::time::timeout(Duration::from_secs(5), fixture.queue_stub.acked.notified())
        .await
        .unwrap();
    fixture
        .service
        .shutdown_invocation_writer(Duration::from_secs(5))
        .await;
    // Dispatch completion and worker admission can race after queue acceptance.
    let events = [(); 3].map(|_| traces.try_recv().unwrap());
    let find = |kind| {
        events
            .iter()
            .find(|event| event.event_type == kind)
            .unwrap()
    };
    let fired = find(TraceEventType::ScheduleFired);
    let started = find(TraceEventType::FunctionInvocationStarted);
    let succeeded = find(TraceEventType::FunctionInvocationSucceeded);
    assert_eq!(fired.data.schedule_id.as_deref(), Some(uuid.as_str()));
    for trace in &events {
        trace.validate().unwrap();
        assert_eq!(trace.data.function_name, "scheduled");
        assert_eq!(
            trace.data.invocation_id.as_deref(),
            Some(request_id.as_str())
        );
    }
    let started_ms = started.data.started_ms.unwrap();
    assert_eq!(succeeded.data.started_ms, Some(started_ms));
    assert_eq!(succeeded.data.attempt, Some(1));

    let list = fixture
        .request(
            Method::POST,
            "/",
            Some(json!({"function":"scheduled"})),
            &[("x-amz-target", "GamjaFunction_20260101.ListInvocations")],
        )
        .await;
    assert_status(&list, StatusCode::OK);
    let detail = fixture
        .request(
            Method::POST,
            "/",
            Some(json!({
                "function":"scheduled", "request_id":request_id, "started_ms":started_ms
            })),
            &[("x-amz-target", "GamjaFunction_20260101.GetInvocation")],
        )
        .await;
    assert_status(&detail, StatusCode::OK);
    let detail = json_body(&detail);
    assert_eq!(detail["request_id"], request_id);
    assert_eq!(detail["function_name"], "scheduled");
    assert_eq!(detail["status"], "Succeeded");
    assert_eq!(json_body(&list)["invocations"], json!([detail]));
}

#[tokio::test]
async fn paused_events_cannot_cross_a_function_recreation() {
    use gamja_gw_function::gateway::{AsyncWorkerConfig, AsyncWorkerPool};
    let mut fixture = admission_fixture(2, "exports.handler = () => 1;").await;
    fixture
        .take_workers()
        .unwrap()
        .shutdown(Duration::from_secs(2))
        .await;
    let queue = &fixture.async_queue;
    let original = fixture
        .service
        .get_function_instance_id("root", "admission")
        .await
        .unwrap()
        .unwrap();
    let now = model::time::now_ms();
    for (id, age) in [("retry", 0), ("paused", 0), ("expired", 86_400_000)] {
        queue
            .enqueue(AsyncInvocationEnvelope {
                request_id: id.into(),
                namespace: "root".into(),
                function_name: "admission".into(),
                qualifier: None,
                function_instance_id: Some(original.clone()),
                payload: "{}".into(),
                enqueued_at_ms: now - age,
                attempt: 0,
                first_attempt_ms: None,
                failure: None,
            })
            .await
            .unwrap();
    }
    let retry = queue.poll(1, 0, 30).await.unwrap().pop().unwrap();
    assert_eq!(retry.envelope.request_id, "retry");
    queue
        .claim_execution(&retry, now + 60_000, 3, 30)
        .await
        .unwrap();
    queue
        .nack_with_delay(&retry.receipt_handle, 0)
        .await
        .unwrap();
    assert_status(
        &fixture
            .request(Method::DELETE, &format!("{FUNCTIONS}/admission"), None, &[])
            .await,
        StatusCode::NO_CONTENT,
    );
    assert_status(
        &fixture
            .create(
                "admission",
                ROLE,
                5,
                &[("index.js", "exports.handler = () => 2;")],
            )
            .await,
        StatusCode::CREATED,
    );
    assert_status(&fixture.request(Method::PUT,&format!("{EVENT_INVOKE_FUNCTIONS}/admission/event-invoke-config"),Some(json!({
        "MaximumRetryAttempts":0,
        "DestinationConfig":{"OnSuccess":{"Destination":ALLOWED_DEST_ARN},"OnFailure":{"Destination":ALLOWED_DEST_ARN}}
    })),&[]).await,StatusCode::OK);
    let workers = AsyncWorkerPool::spawn(
        fixture.service.clone(),
        AsyncWorkerConfig::from_gateway(1, 5),
    );
    wait_for(Duration::from_secs(5), || {
        fixture.queue_stub.acknowledged.lock().len() == 3
    })
    .await;
    workers.shutdown(Duration::from_secs(2)).await;
    assert!(fixture.sqs_deliveries.lock().is_empty());
    assert!(acknowledged_history(&fixture, "admission").await.is_empty());
    let resp = fixture
        .request(
            Method::POST,
            "/",
            Some(json!({"function":"admission"})),
            &[(
                contracts::headers::amz::TARGET,
                "GamjaFunction_20260101.ListDeadLetters",
            )],
        )
        .await;
    assert_status(&resp, StatusCode::OK);
    let body = json_body(&resp);
    let letters = body["dead_letters"].as_array().unwrap();
    assert_eq!(letters.len(), 3);
    assert!(
        letters
            .iter()
            .all(|l| l["failure"]["last_error_type"] == "ResourceNotFoundException")
    );
}
