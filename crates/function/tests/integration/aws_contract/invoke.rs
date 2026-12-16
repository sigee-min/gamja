use super::support::*;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use function::{
    FunctionError,
    aws::types::{LogType, SupportedRuntime},
    ports::{FunctionErrorKind, InvocationOutcome, RuntimePolicyConfig},
};
use http::Method;
use serde_json::json;
use std::time::{Duration, Instant};

const INVOKE: &str = "/2015-03-31/functions/fn/invocations";

fn outcome(payload: &'static str, log: Option<String>) -> InvocationOutcome {
    InvocationOutcome {
        payload: payload.into(),
        function_error: None,
        log_tail: log,
        executed_version: "$LATEST".into(),
    }
}

#[tokio::test]
async fn request_response_passes_the_resolved_function_to_the_runtime() {
    let h = Harness::new();
    let mut body = create_body("fn", "v1");
    body["Environment"] = json!({"Variables": {"STAGE": "dev"}});
    body["Timeout"] = json!(30);
    h.call(Method::POST, FUNCTIONS, body, 201).await;

    let before = Instant::now();
    let response = h.send(request(Method::POST, INVOKE, json!({"n": 1}))).await;
    assert_eq!(response.status, 200);
    assert_eq!(response.body, r#"{"n":1}"#);
    assert_eq!(header(&response, "x-amz-executed-version"), Some("$LATEST"));
    assert_eq!(header(&response, "x-amz-function-error"), None);
    assert_eq!(header(&response, "x-amz-log-result"), None);

    let call = h.runtime.calls.lock().pop().unwrap();
    assert_eq!(call.request_id, "req-1");
    assert_eq!(
        (call.namespace.as_str(), call.function_name.as_str()),
        (NS, "fn")
    );
    assert_eq!(
        call.function_arn,
        "arn:aws:lambda:us-east-1:acme:function:fn"
    );
    assert_eq!(
        (call.role_arn.as_str(), call.handler.as_str()),
        (ROLE, "index.handler")
    );
    assert_eq!(
        (call.runtime, call.log_type),
        (SupportedRuntime::NodeJs22, LogType::None)
    );
    assert_eq!((call.memory_mb, call.timeout_secs), (128, 30));
    assert_eq!(call.environment["STAGE"], "dev");
    assert_eq!(
        (call.code_bytes, call.code_sha256),
        (bundle("v1").into(), sha("v1"))
    );
    let limit = Duration::from_secs(30);
    assert!(call.deadline >= before + limit && call.deadline <= Instant::now() + limit);

    h.send(raw_request(Method::POST, INVOKE, "")).await;
    assert_eq!(h.runtime.calls.lock().pop().unwrap().payload, "{}");
}

#[tokio::test]
async fn qualifiers_select_the_code_that_runs() {
    let h = Harness::new();
    h.create("fn").await;
    h.call(
        Method::POST,
        &format!("{FUNCTIONS}/fn/versions"),
        json!({}),
        201,
    )
    .await;
    let alias = json!({"Name": "prod", "FunctionVersion": "1"});
    h.call(Method::POST, &format!("{FUNCTIONS}/fn/aliases"), alias, 201)
        .await;
    let code = json!({"ZipFile": zip("v2")});
    h.call(Method::PUT, &format!("{FUNCTIONS}/fn/code"), code, 200)
        .await;

    for (query, version, code, arn_suffix) in [
        ("", "$LATEST", "v2", ""),
        ("?Qualifier=%24LATEST", "$LATEST", "v2", ":$LATEST"),
        ("?Qualifier=1", "1", "v1", ":1"),
        ("?Qualifier=prod", "1", "v1", ":prod"),
    ] {
        let response = h
            .send(request(
                Method::POST,
                &format!("{INVOKE}{query}"),
                json!({}),
            ))
            .await;
        assert_eq!(response.status, 200, "{query}");
        assert_eq!(header(&response, "x-amz-executed-version"), Some(version));
        let call = h.runtime.calls.lock().pop().unwrap();
        assert_eq!(call.code_bytes, bundle(code), "{query}");
        assert!(
            call.function_arn
                .ends_with(&format!(":function:fn{arn_suffix}"))
        );
    }
}

#[tokio::test]
async fn dry_run_and_event_never_reach_the_runtime() {
    let h = Harness::new();
    h.create("fn").await;
    let typed = |uri: &str, kind| {
        with_header(
            request(Method::POST, uri, json!({})),
            "x-amz-invocation-type",
            kind,
        )
    };
    let response = h.send(typed(INVOKE, "DryRun")).await;
    assert_eq!(response.status, 204);
    assert!(response.body.is_empty());
    h.expect_error(
        typed(&format!("{INVOKE}?Qualifier=9"), "DryRun"),
        404,
        "ResourceNotFoundException",
    )
    .await;
    let event_req = with_header(typed(INVOKE, "Event"), "x-amz-log-type", "Tail");
    let event_resp = h.send(event_req).await;
    assert_eq!(event_resp.status, 202);
    assert!(event_resp.body.is_empty());
    assert_eq!(header(&event_resp, "x-amzn-requestid"), Some("req-1"));
    assert_eq!(header(&event_resp, "x-amz-log-result"), None);
    use function::ports::AsyncInvocationQueue;
    let deliveries = h.async_queue.poll(1, 0, 30).await.unwrap();
    assert_eq!(deliveries.len(), 1);
    let enqueued = &deliveries[0].envelope;
    assert_eq!(enqueued.request_id, "req-1");
    assert_eq!(enqueued.namespace, NS);
    assert_eq!(enqueued.function_name, "fn");
    assert_eq!(enqueued.qualifier, None);
    assert_eq!(enqueued.payload, "{}");
    assert_eq!(enqueued.attempt, 0);
    h.async_queue
        .ack(&deliveries[0].receipt_handle)
        .await
        .unwrap();

    h.expect_error(
        typed(&format!("{INVOKE}?Qualifier=9"), "Event"),
        404,
        "ResourceNotFoundException",
    )
    .await;
    h.expect_error(
        typed(INVOKE, "Other"),
        400,
        "InvalidParameterValueException",
    )
    .await;
    assert!(h.runtime.calls.lock().is_empty());
}

#[tokio::test]
async fn event_invocation_enforces_256_kib_limit_and_json_validation() {
    let h = Harness::new();
    h.create("fn").await;
    let event_with_body = |body: String| {
        with_header(
            raw_request(Method::POST, INVOKE, body),
            "x-amz-invocation-type",
            "Event",
        )
    };
    let at_limit = format!("\"{}\"", "a".repeat(262_142));
    assert_eq!(at_limit.len(), 262_144);
    assert_eq!(h.send(event_with_body(at_limit)).await.status, 202);

    let over_limit = format!("\"{}\"", "a".repeat(262_143));
    assert_eq!(over_limit.len(), 262_145);
    h.expect_error(event_with_body(over_limit), 413, "RequestTooLargeException")
        .await;
    h.expect_error(
        event_with_body("{not-json".into()),
        400,
        "InvalidParameterValueException",
    )
    .await;
}

#[tokio::test]
async fn log_tail_is_base64_and_capped_at_4_kib() {
    let h = Harness::new();
    h.create("fn").await;
    let tail = || {
        with_header(
            request(Method::POST, INVOKE, json!({})),
            "x-amz-log-type",
            "Tail",
        )
    };
    for (log, expected) in [
        ("START\nEND".to_owned(), "START\nEND".to_owned()),
        (format!("drop{}", "x".repeat(4096)), "x".repeat(4096)),
        // 4096 is not a multiple of 3, so the cut lands inside a character and moves forward.
        ("한".repeat(2000), "한".repeat(1365)),
    ] {
        *h.runtime.next.lock() = Some(Ok(outcome("1", Some(log))));
        let response = h.send(tail()).await;
        let encoded = header(&response, "x-amz-log-result").unwrap();
        assert_eq!(STANDARD.decode(encoded).unwrap(), expected.as_bytes());
        assert_eq!(
            h.runtime.calls.lock().pop().unwrap().log_type,
            LogType::Tail
        );
    }
    *h.runtime.next.lock() = Some(Ok(outcome("1", Some("not requested".into()))));
    let response = h.send(request(Method::POST, INVOKE, json!({}))).await;
    assert_eq!(header(&response, "x-amz-log-result"), None);
}

#[tokio::test]
async fn function_errors_are_200_and_platform_errors_are_not() {
    let h = Harness::new();
    h.create("fn").await;
    let invoke = || request(Method::POST, INVOKE, json!({}));
    let thrown = r#"{"errorType":"Error","errorMessage":"boom"}"#;
    *h.runtime.next.lock() = Some(Ok(InvocationOutcome {
        function_error: Some(FunctionErrorKind::Unhandled),
        ..outcome(thrown, None)
    }));
    let response = h.send(invoke()).await;
    assert_eq!(
        (response.status.as_u16(), &response.body[..]),
        (200, thrown.as_bytes())
    );
    assert_eq!(header(&response, "x-amz-function-error"), Some("Unhandled"));
    assert_eq!(header(&response, "x-amz-executed-version"), Some("$LATEST"));

    *h.runtime.next.lock() = Some(Err(FunctionError::TooManyRequests("Rate Exceeded.".into())));
    h.expect_error(invoke(), 429, "TooManyRequestsException")
        .await;
    *h.runtime.next.lock() = Some(Err(FunctionError::Service(
        "isolate pool at 10.0.0.1".into(),
    )));
    let message = h.expect_error(invoke(), 500, "ServiceException").await;
    assert!(
        !message.contains("10.0.0.1"),
        "internal detail leaked: {message}"
    );
}

#[tokio::test]
async fn payload_limits_and_json_are_enforced() {
    let h = Harness::with_policy(RuntimePolicyConfig {
        max_payload_bytes: 1024,
        ..RuntimePolicyConfig::default()
    });
    h.create("fn").await;
    let large = request(Method::POST, INVOKE, json!("x".repeat(1023)));
    h.expect_error(large, 413, "RequestTooLargeException").await;
    let malformed = raw_request(Method::POST, INVOKE, "{");
    h.expect_error(malformed, 400, "InvalidParameterValueException")
        .await;
    let context = with_header(
        request(Method::POST, INVOKE, json!({})),
        "x-amz-client-context",
        "e30=",
    );
    h.expect_error(context, 400, "InvalidParameterValueException")
        .await;
    assert!(h.runtime.calls.lock().is_empty());

    let at_limit = request(Method::POST, INVOKE, json!("x".repeat(1022)));
    assert_eq!(h.send(at_limit).await.status, 200);

    let mut oversized = outcome("", None);
    oversized.payload = json!("x".repeat(1023)).to_string().into();
    *h.runtime.next.lock() = Some(Ok(oversized));
    let response = h.send(request(Method::POST, INVOKE, json!({}))).await;
    assert_eq!(response.status, 200);
    assert_eq!(header(&response, "x-amz-function-error"), Some("Unhandled"));
    let body: serde_json::Value = serde_json::from_slice(&response.body).unwrap();
    assert_eq!(body["errorType"], "Function.ResponseSizeTooLarge");
}

#[tokio::test]
async fn dlq_route_and_redrive_iam_and_control_plane_classification() {
    use function::aws::router::{LambdaRoute, classify_request};

    let h = Harness::new();
    h.create("fn").await;

    let list_req = with_header(
        request(Method::POST, "/", json!({"function": "fn"})),
        "x-amz-target",
        "GamjaFunction_20260101.ListDeadLetters",
    );
    let parsed_list = classify_request(&list_req, REGION, NS).unwrap();
    assert!(matches!(
        parsed_list.route(),
        LambdaRoute::ListDeadLetters(_)
    ));
    assert!(parsed_list.route().is_control_plane());
    assert!(!parsed_list.route().is_mutation());
    assert_eq!(parsed_list.authorization().action, "lambda:ListDeadLetters");
    assert_eq!(
        parsed_list.authorization().resource_arn,
        "arn:gamja:function:us-east-1:acme:function:fn"
    );

    let redrive_req = with_header(
        request(
            Method::POST,
            "/",
            json!({"function": "fn", "max_messages": 5}),
        ),
        "x-amz-target",
        "GamjaFunction_20260101.RedriveDeadLetters",
    );
    let parsed_redrive = classify_request(&redrive_req, REGION, NS).unwrap();
    assert!(matches!(
        parsed_redrive.route(),
        LambdaRoute::RedriveDeadLetters(_)
    ));
    assert!(parsed_redrive.route().is_control_plane());
    assert!(parsed_redrive.route().is_mutation());
    assert_eq!(
        parsed_redrive.authorization().action,
        "lambda:RedriveDeadLetters"
    );
    assert_eq!(
        parsed_redrive.authorization().resource_arn,
        "arn:gamja:function:us-east-1:acme:function:fn"
    );

    // Unfiltered request targets wildcard function ARN in caller namespace.
    let unfiltered = with_header(
        request(Method::POST, "/", json!({})),
        "x-amz-target",
        "GamjaFunction_20260101.RedriveDeadLetters",
    );
    let parsed_unfiltered = classify_request(&unfiltered, REGION, NS).unwrap();
    assert_eq!(
        parsed_unfiltered.authorization().resource_arn,
        "arn:gamja:function:us-east-1:acme:function:*"
    );

    // Unknown target fails closed with 404, and max_messages == 0 fails closed with 400.
    let bad_target = with_header(
        request(Method::POST, "/", json!({})),
        "x-amz-target",
        "GamjaFunction_20260101.DeleteEverything",
    );
    h.expect_error(bad_target, 404, "ResourceNotFoundException")
        .await;
    let zero_max = with_header(
        request(Method::POST, "/", json!({"max_messages": 0})),
        "x-amz-target",
        "GamjaFunction_20260101.RedriveDeadLetters",
    );
    h.expect_error(zero_max, 400, "InvalidParameterValueException")
        .await;

    // Valid HTTP dispatch succeeds.
    let resp = h.send(list_req).await;
    assert_eq!(resp.status, 200);
    let body: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(body["dead_letters"], json!([]));
}

#[tokio::test]
async fn failure_routing_ssot_handles_on_failure_fallback_truncation_and_dlq_loss() {
    use function::{
        record::{
            AsyncInvocationEnvelope, DeadLetterFailure, FailureSource,
            MAX_FAILURE_ERROR_MESSAGE_BYTES,
        },
        service::FailureRouteOutcome,
    };

    let h = Harness::new();
    let base_env = AsyncInvocationEnvelope {
        schedule_destination: None,
        request_id: "req-dlq-1".into(),
        namespace: NS.into(),
        function_name: "fn".into(),
        qualifier: None,
        function_instance_id: Some("inst-fn".into()),
        payload: r#"{"k":"v"}"#.into(),
        enqueued_at_ms: 1_000,
        attempt: 2,
        first_attempt_ms: Some(1_100),
        failure: None,
    };

    // 1. When OnFailure already succeeded, default DLQ is NOT written.
    let delivered = h
        .service
        .route_failed_event(
            &base_env,
            DeadLetterFailure {
                attempts: 3,
                last_error_type: "Error".into(),
                last_error_message: "boom".into(),
                first_attempt_ms: 1_100,
                last_attempt_ms: 1_500,
                source: FailureSource::Async,
            },
            Some(|| async { true }),
        )
        .await;
    assert_eq!(delivered, FailureRouteOutcome::DeliveredToOnFailure);
    use function::dlq::DeadLetterQueue;
    assert!(
        h.async_queue
            .list_dead_letters(NS, None, None, 10)
            .await
            .unwrap()
            .dead_letters
            .is_empty()
    );

    // 2. When OnFailure fails (e.g. deleted queue), default DLQ receives the envelope with a
    //    UTF-8-safe 4 KiB truncated error message.
    let oversized_utf8 = "한".repeat(2000); // 6000 bytes
    let routed = h
        .service
        .route_failed_event(
            &base_env,
            DeadLetterFailure {
                attempts: 3,
                last_error_type: "Unhandled".into(),
                last_error_message: oversized_utf8,
                first_attempt_ms: 1_100,
                last_attempt_ms: 1_500,
                source: FailureSource::Esm {
                    mapping_id: "esm-1".into(),
                },
            },
            Some(|| async { false }),
        )
        .await;
    assert_eq!(routed, FailureRouteOutcome::DeliveredToDefaultDlq);
    let dlq = h
        .async_queue
        .list_dead_letters(NS, None, None, 10)
        .await
        .unwrap()
        .dead_letters;
    assert_eq!(dlq.len(), 1);
    let failure = dlq[0].failure.as_ref().expect("failure metadata");
    assert_eq!(failure.attempts, 3);
    assert_eq!(failure.last_error_type, "Unhandled");
    assert!(failure.last_error_message.len() <= MAX_FAILURE_ERROR_MESSAGE_BYTES);
    assert_eq!(
        failure.source,
        FailureSource::Esm {
            mapping_id: "esm-1".into()
        }
    );

    // 3. When the DLQ write itself fails, function_events_lost_total increments.
    h.async_queue
        .fail_dlq_write
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let lost = h
        .service
        .route_failed_event(
            &base_env,
            DeadLetterFailure {
                attempts: 3,
                last_error_type: "Error".into(),
                last_error_message: "boom".into(),
                first_attempt_ms: 1_100,
                last_attempt_ms: 1_500,
                source: FailureSource::Async,
            },
            None::<fn() -> std::future::Ready<bool>>,
        )
        .await;
    assert_eq!(lost, FailureRouteOutcome::Dropped);
    assert_eq!(h.service.metrics().events_lost(), 1);
    assert!(
        h.service
            .metrics()
            .render_prometheus()
            .contains("function_events_lost_total 1")
    );
}

#[tokio::test]
async fn saturated_invocation_writer_never_blocks_and_increments_dropped_counter() {
    use function::{
        FunctionService, invocations::BoundedInvocationWriter, metrics::FunctionMetrics,
    };
    use std::sync::Arc;

    let metadata = FaultingMetadata::default();
    let bundles = ObservedBundles::default();
    let runtime = FakeRuntime::default();
    let async_queue = Arc::new(FaultingAsyncQueue::default());
    let metrics = Arc::new(FunctionMetrics::new());
    // Capacity 4 with a detached (undrained) writer so it saturates deterministically.
    let writer = BoundedInvocationWriter::detached_for_test(4, 3600, Arc::clone(&metrics));
    let service = Arc::new(
        FunctionService::new(
            REGION,
            RuntimePolicyConfig::default(),
            metadata.clone(),
            bundles.clone(),
            runtime.clone(),
            async_queue.clone(),
        )
        .unwrap()
        .with_invocation_writer(writer),
    );
    let h = Harness {
        metadata,
        bundles,
        runtime,
        async_queue,
        service,
    };
    h.create("fn").await;

    const CALLS: u64 = 200;
    let started = Instant::now();
    for i in 0..CALLS {
        let resp = h.send(request(Method::POST, INVOKE, json!({"i": i}))).await;
        assert_eq!(resp.status, 200);
    }
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_secs(2),
        "saturated invocation writer stalled invocations: {elapsed:?}"
    );
    assert_eq!(metrics.invocation_records_dropped(), CALLS - 4);
    assert!(metrics.render_prometheus().contains(&format!(
        "function_invocation_records_dropped_total {}",
        CALLS - 4
    )));
}

#[tokio::test]
async fn invoke_publishes_lifecycle_events_without_runtime_controlled_metadata() {
    use contracts::events::{
        LiveEventRing, LiveEventsPollRequest, TraceCloudEvent, TraceEventPublisher, TraceEventType,
        payload_digest_sha256,
    };
    use function::FunctionService;
    use std::sync::Arc;

    struct RingPublisher(Arc<LiveEventRing>);
    impl TraceEventPublisher for RingPublisher {
        fn publish(&self, event: TraceCloudEvent) {
            self.0.push(event);
        }
    }

    let ring = Arc::new(LiveEventRing::new(16));
    let metadata = FaultingMetadata::default();
    let bundles = ObservedBundles::default();
    let runtime = FakeRuntime::default();
    let async_queue = Arc::new(FaultingAsyncQueue::default());
    let service = Arc::new(
        FunctionService::new(
            REGION,
            RuntimePolicyConfig::default(),
            metadata.clone(),
            bundles.clone(),
            runtime.clone(),
            async_queue.clone(),
        )
        .unwrap()
        .with_event_publisher(Arc::new(RingPublisher(Arc::clone(&ring)))),
    );
    let h = Harness {
        metadata,
        bundles,
        runtime,
        async_queue,
        service,
    };
    h.create("fn").await;

    let body = json!({"secret": "super-sensitive-payload"});
    let resp = h.send(request(Method::POST, INVOKE, body.clone())).await;
    assert_eq!(resp.status, 200);

    let runtime_response = r#"{"errorType":"SensitivePrefix_abc123","errorMessage":"failure"}"#;
    *h.runtime.next.lock() = Some(Ok(InvocationOutcome {
        function_error: Some(FunctionErrorKind::Unhandled),
        ..outcome(runtime_response, None)
    }));
    let failed = h.send(request(Method::POST, INVOKE, body.clone())).await;
    assert_eq!(failed.body.as_ref(), runtime_response.as_bytes());

    let poll = ring.poll(&LiveEventsPollRequest {
        account: NS.to_owned(),
        namespace: NS.to_owned(),
        types_glob: Some("gamja.function.invocation.*".to_owned()),
        function_name: Some("fn".to_owned()),
        after: None,
        limit: 10,
        tail_only: false,
    });
    assert_eq!(poll.events.len(), 4);
    assert_eq!(
        poll.events[0].event.event_type,
        TraceEventType::FunctionInvocationStarted
    );
    assert_eq!(
        poll.events[1].event.event_type,
        TraceEventType::FunctionInvocationSucceeded
    );
    assert_eq!(
        poll.events[3].event.event_type,
        TraceEventType::FunctionInvocationFailed
    );
    assert_eq!(
        poll.events[3].event.data.error_type.as_deref(),
        Some("Unhandled")
    );
    let expected_digest = payload_digest_sha256(body.to_string().as_bytes());
    for entry in &poll.events {
        entry.event.validate().expect("valid cloudevent");
        assert_eq!(
            entry.event.data.payload_digest.as_deref(),
            Some(expected_digest.as_str())
        );
        let serialized = serde_json::to_string(&entry.event).unwrap();
        assert!(!serialized.contains("super-sensitive-payload"));
        assert!(!serialized.contains("SensitivePrefix_abc123"));
    }
}
