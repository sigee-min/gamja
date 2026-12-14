//! Deterministic Streams wire peer with a virtual clock and opaque, expiring iterators.
use super::*;
use function::{
    esm::{PollOutcome, table_stream::TableStreamPoller},
    ports::InternalService,
};
use tokio_util::sync::CancellationToken;

const ARN: &str = "arn:aws:dynamodb:us-east-1:acme:table/orders/stream/2026-01-01T00:00:00.000";

#[derive(Default)]
struct State {
    now: u64,
    shards: usize,
    high: [u64; 5],
    horizon: u64,
    hole: Option<u64>,
    read_gate: Option<Arc<(Notify, Notify)>>,
    tokens: Vec<(u64, usize, u64)>,
    latest: Vec<usize>,
    probes: Vec<u64>,
    denied: String,
    fail_latest: Option<usize>,
    fail_reads: Option<usize>,
    read_errors: usize,
    failures: Vec<Value>,
    closed: bool,
}

#[derive(Default)]
struct Bridge(Mutex<State>);

fn response(status: StatusCode, value: Value) -> FunctionResult<InternalCallResponse> {
    Ok(InternalCallResponse {
        status,
        headers: HeaderMap::new(),
        body: value.to_string().into(),
    })
}

#[async_trait]
impl InternalPlatformBridge for Bridge {
    async fn call(&self, req: InternalCallRequest) -> FunctionResult<InternalCallResponse> {
        let result = self.respond(&req)?;
        let gate = if req.headers["x-amz-target"] == "DynamoDBStreams_20120810.GetRecords" {
            self.0.lock().read_gate.take()
        } else {
            None
        };
        if let Some(gate) = gate {
            gate.0.notify_one();
            gate.1.notified().await;
        }
        Ok(result)
    }
}

impl Bridge {
    fn respond(&self, req: &InternalCallRequest) -> FunctionResult<InternalCallResponse> {
        assert_eq!(req.credentials.principal, ROLE);
        let body: Value = serde_json::from_slice(&req.body).unwrap();
        let target = req.headers["x-amz-target"].to_str().unwrap();
        let op = target.split_once('.').unwrap().1;
        let mut state = self.0.lock();
        if op == state.denied {
            return response(StatusCode::FORBIDDEN, json!({}));
        }
        if op == "SendMessage" {
            assert!(matches!(req.service, InternalService::Sqs));
            assert_eq!(body["QueueUrl"], "/acme/orders");
            state
                .failures
                .push(serde_json::from_str(body["MessageBody"].as_str().unwrap()).unwrap());
            return response(StatusCode::OK, json!({}));
        }
        assert!(matches!(req.service, InternalService::Table));
        assert!(target.starts_with("DynamoDBStreams_20120810."));
        let value = match op {
            "ListStreams" => json!({"Streams":[{"StreamArn":ARN}]}),
            "DescribeStream" => {
                assert_eq!(body["StreamArn"], ARN);
                let index = body["ExclusiveStartShardId"]
                    .as_str()
                    .map_or(0, |s| s.parse::<usize>().unwrap() + 1);
                let mut desc = json!({"Shards":[{"ShardId":index.to_string()}]});
                if index + 1 < state.shards {
                    desc["LastEvaluatedShardId"] = json!(index.to_string());
                }
                json!({"StreamDescription":desc})
            }
            "GetShardIterator" => {
                let id = body["ShardId"].as_str().unwrap().parse::<usize>().unwrap();
                let next = match body["ShardIteratorType"].as_str().unwrap() {
                    "LATEST" => {
                        if state.fail_latest == Some(id) {
                            return response(StatusCode::SERVICE_UNAVAILABLE, json!({}));
                        }
                        state.latest.push(id);
                        state.high[id] + 1
                    }
                    "TRIM_HORIZON" => state.horizon.max(1),
                    "AT_SEQUENCE_NUMBER" => {
                        let n = body["SequenceNumber"].as_str().unwrap().parse().unwrap();
                        state.probes.push(n);
                        if n < state.horizon || state.hole == Some(n) {
                            return response(
                                StatusCode::BAD_REQUEST,
                                json!({"__type":"com.amazonaws.dynamodb#TrimmedDataAccessException"}),
                            );
                        }
                        n
                    }
                    _ => panic!("unexpected iterator type"),
                };
                let now = state.now;
                state.tokens.push((now, id, next));
                json!({"ShardIterator":state.tokens.len().to_string(),"SequenceNumber":format!("{next:021}")})
            }
            "GetRecords" => {
                let token = body["ShardIterator"]
                    .as_str()
                    .unwrap()
                    .parse::<usize>()
                    .unwrap();
                let (at, id, start) = state.tokens[token - 1];
                assert!(state.now - at < 900);
                if state.fail_reads == Some(id) {
                    state.read_errors += 1;
                    return response(StatusCode::SERVICE_UNAVAILABLE, json!({}));
                }
                let high = state.high[id].min(start + body["Limit"].as_u64().unwrap() - 1);
                let records:Vec<_>=(start..=high).filter(|n| Some(*n) != state.hole).map(|n|json!({"eventID":format!("{id}/{n}"),"eventName":(["INSERT","MODIFY","REMOVE"][(n as usize-1)%3]),"eventSource":"aws:dynamodb","awsRegion":REGION,"eventVersion":"1.1","dynamodb":{"SequenceNumber":format!("{n:021}"),"NewImage":{"secret":"never forward"}}})).collect();
                let mut result = json!({"Records":records});
                if !state.closed {
                    result["NextShardIterator"] = json!(token.to_string());
                }
                result
            }
            _ => panic!("unexpected operation {op}"),
        };
        response(StatusCode::OK, value)
    }
}

fn service(bridge: &Arc<Bridge>, client: PlatformTableClient) -> Arc<TestService> {
    Arc::new(
        FunctionService::new(
            REGION,
            RuntimePolicyConfig::default(),
            PlatformFunctionMetadataStore::new(client).unwrap(),
            NoopBundles,
            MockRuntime::new(bridge.clone()),
            Arc::new(TestAsyncQueue::default()),
        )
        .unwrap(),
    )
}

async fn create(s: &Arc<TestService>, options: Value) -> String {
    seed_function(s.metadata(), "worker").await;
    let mut req = json!({"EventSourceArn":ARN,"FunctionName":"worker","StartingPosition":"TRIM_HORIZON","DestinationConfig":{"OnFailure":{"Destination":STD_QUEUE_ARN}}});
    req.as_object_mut()
        .unwrap()
        .extend(options.as_object().unwrap().clone());
    let (status, out) = http_call(s, Method::POST, ESM_PATH, "", Some(req.clone())).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{out}");
    assert_eq!(out["BatchSize"], req["BatchSize"].as_u64().unwrap_or(100));
    assert_eq!(
        out["State"],
        if req["Enabled"] == false {
            "Disabled"
        } else if req["StartingPosition"] == "LATEST" {
            "Creating"
        } else {
            "Enabled"
        }
    );
    out["UUID"].as_str().unwrap().to_owned()
}

async fn poll(s: &Arc<TestService>, uuid: &str, owner: &str) -> PollOutcome {
    poll_with_limit(s, uuid, owner, 4).await
}

async fn poll_with_limit(
    s: &Arc<TestService>,
    uuid: &str,
    owner: &str,
    limit: usize,
) -> PollOutcome {
    let mapping = s
        .metadata()
        .acquire_or_renew_esm_lease(EsmLeaseRequest {
            namespace: NS,
            uuid,
            owner,
            now_ms: model::time::now_ms(),
            ttl_ms: 60000,
        })
        .await
        .unwrap()
        .unwrap();
    let mut config = EsmSupervisorConfig::from_gateway(owner.into(), limit);
    config.initial_backoff = Duration::ZERO;
    TableStreamPoller::new(s.clone(), config)
        .poll_once(&mapping, &CancellationToken::new())
        .await
}

fn events(s: &Arc<TestService>) -> Vec<Vec<String>> {
    s.runtime()
        .invocations
        .lock()
        .iter()
        .map(|event| {
            event["Records"]
                .as_array()
                .unwrap()
                .iter()
                .map(|r| {
                    assert_eq!(r["eventSourceARN"], ARN);
                    assert_eq!(r["eventSource"], "aws:dynamodb");
                    r["eventID"].as_str().unwrap().to_owned()
                })
                .collect()
        })
        .collect()
}

#[tokio::test]
async fn latest_restarts_between_pages_and_before_first_settlement() {
    let dir = tempfile::tempdir().unwrap();
    let b = Arc::new(Bridge::default());
    let open = || {
        service(
            &b,
            esm_tables::ShardedEsmTables::open(dir.path(), Arc::default()).client(),
        )
    };
    let s = open();
    let id = create(&s, json!({"StartingPosition":"LATEST","Enabled":false})).await;
    let path = format!("{ESM_PATH}/{id}");
    let (_, out) = http_call(&s, Method::PUT, &path, "", Some(json!({"Enabled":true}))).await;
    assert_eq!(out["State"], "Creating");
    {
        let mut state = b.0.lock();
        state.shards = 4;
        state.high[0] = 3;
        state.fail_latest = Some(1);
    }
    assert!(matches!(
        poll(&s, &id, "one").await,
        PollOutcome::Error { .. }
    ));
    s.metadata()
        .release_esm_lease(NS, &id, "one")
        .await
        .unwrap();
    drop(s);
    let s = open();
    b.0.lock().fail_latest = None;
    b.0.lock().high[0] = 4;
    assert_eq!(poll(&s, &id, "two").await, PollOutcome::Idle);
    assert!(events(&s).is_empty());
    s.metadata()
        .release_esm_lease(NS, &id, "two")
        .await
        .unwrap();
    drop(s);
    let s = open();
    for options in [
        json!({"Enabled":false}),
        json!({"BatchSize":1000}),
        json!({"Enabled":true}),
    ] {
        let (status, out) = http_call(&s, Method::PUT, &path, "", Some(options)).await;
        assert_eq!(status, StatusCode::ACCEPTED, "{out}");
        assert_ne!(out["State"], "Creating");
    }
    {
        let mut state = b.0.lock();
        state.high[0] = 6;
        state.shards = 5;
        state.high[4] = 1;
        state.now = 901;
    }
    let outcome = poll(&s, &id, "three").await;
    assert!(
        matches!(outcome, PollOutcome::Processed { .. }),
        "{outcome:?}"
    );
    let mut calls = events(&s);
    calls.sort();
    assert_eq!(calls, vec![vec!["0/4", "0/5", "0/6"], vec!["4/1"]]);
    assert_eq!(b.0.lock().latest, vec![0, 1, 2, 3]);
    assert_eq!(poll(&s, &id, "three").await, PollOutcome::Idle);
    let (status, out) = http_call(&s, Method::DELETE, &path, "", None).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{out}");
    drop(s);
    let client = esm_tables::ShardedEsmTables::open(dir.path(), Arc::default()).client();
    let spec = contracts::table::platform_specs::function_esm_checkpoints_spec();
    let rows = client
        .tables()
        .query(&contracts::table::QueryReq {
            table_id: client.ensure_table(&spec).unwrap(),
            key_condition: contracts::table::KeyCondition {
                expression: "#pk = :pk".into(),
                expr_attr_names: [("#pk".into(), "esm_key".into())].into(),
                expr_attr_values: [(
                    ":pk".into(),
                    contracts::table::AttributeValue::S(format!("{NS}/{id}")),
                )]
                .into(),
            },
            index_name: None,
            filter: None,
            projection_expr: None,
            expr_attr_names: Default::default(),
            consistent_read: true,
            scan_index_forward: true,
            limit: 1,
            exclusive_start_key: None,
        })
        .unwrap();
    assert_eq!(rows.items.len(), 0);
}

fn outcome(error: bool, payload: Value) -> InvocationOutcome {
    InvocationOutcome {
        payload: payload.to_string().into(),
        function_error: error.then_some(function::ports::FunctionErrorKind::Unhandled),
        log_tail: None,
        executed_version: "$LATEST".into(),
    }
}

fn setup_stream() -> (Arc<Bridge>, Arc<TestService>) {
    let b = Arc::new(Bridge::default());
    b.0.lock().high[0] = 3;
    let s = service(
        &b,
        PlatformTableClient::from_unified(Arc::new(MemTable::new())),
    );
    (b, s)
}

#[tokio::test]
async fn partial_retries_lowest_suffix_without_bisection() {
    let (b, s) = setup_stream();
    let id=create(&s,json!({"MaximumRetryAttempts":1,"BisectBatchOnFunctionError":true,"FunctionResponseTypes":["ReportBatchItemFailures"]})).await;
    *s.runtime().handler.lock() = Arc::new(|_| {
        outcome(
            false,
            json!({"batchItemFailures":[{"itemIdentifier":format!("{:021}",3)},{"itemIdentifier":format!("{:021}",2)}]}),
        )
    });
    assert!(matches!(
        poll(&s, &id, "one").await,
        PollOutcome::Processed { .. }
    ));
    assert_eq!(
        events(&s),
        vec![vec!["0/1", "0/2", "0/3"], vec!["0/2", "0/3"]]
    );
    assert_eq!(b.0.lock().failures[0]["DDBStreamBatchInfo"]["batchSize"], 2);
    assert_eq!(poll(&s, &id, "one").await, PollOutcome::Idle);
}

#[tokio::test]
async fn bisection_isolates_poison_in_order() {
    let (b, s) = setup_stream();
    let id = create(
        &s,
        json!({"MaximumRetryAttempts":2,"BisectBatchOnFunctionError":true}),
    )
    .await;
    *s.runtime().handler.lock() = Arc::new(|event| {
        outcome(
            event["Records"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r["eventID"] == "0/2"),
            json!({}),
        )
    });
    let result = poll(&s, &id, "one").await;
    assert!(
        matches!(result, PollOutcome::Processed { .. }),
        "{result:?}"
    );
    assert_eq!(
        events(&s),
        vec![
            vec!["0/1", "0/2", "0/3"],
            vec!["0/1"],
            vec!["0/2", "0/3"],
            vec!["0/2"],
            vec!["0/3"]
        ]
    );
    let state = b.0.lock();
    assert_eq!(state.failures.len(), 1);
    assert_eq!(
        state.failures[0]["DDBStreamBatchInfo"]["startSequenceNumber"],
        "2"
    );
    assert!(!state.failures[0].to_string().contains("secret"));
}

#[tokio::test]
async fn retry_until_trim_then_continue() {
    let (b, s) = setup_stream();
    let id = create(&s, json!({})).await;
    let peer = b.clone();
    *s.runtime().handler.lock() = Arc::new(move |_| {
        let mut state = peer.0.lock();
        state.now += 1;
        if state.now == 2 {
            state.horizon = 3;
        }
        outcome(state.now <= 2, json!({}))
    });
    let result = poll(&s, &id, "one").await;
    assert!(
        matches!(result, PollOutcome::Processed { .. }),
        "{result:?}"
    );
    assert_eq!(s.metrics().esm_records_trimmed(), 2);
    assert_eq!(b.0.lock().probes, vec![1, 1]);
    assert!(matches!(
        poll(&s, &id, "one").await,
        PollOutcome::Processed { .. }
    ));
    assert_eq!(events(&s).last().unwrap(), &vec!["0/3"]);
    let state = b.0.lock();
    assert_eq!(state.failures.len(), 1);
    let info = &state.failures[0]["DDBStreamBatchInfo"];
    assert_eq!(
        (&info["startSequenceNumber"], &info["nextSequenceNumber"]),
        (&json!("1"), &json!("3"))
    );
}

#[tokio::test]
async fn denied_reads_never_advance_and_closed_shards_stay_drained() {
    let (b, s) = setup_stream();
    let id = create(&s, json!({})).await;
    for op in [
        "ListStreams",
        "DescribeStream",
        "GetShardIterator",
        "GetRecords",
    ] {
        b.0.lock().denied = op.into();
        let result = poll(&s, &id, "one").await;
        assert!(matches!(result, PollOutcome::Error { .. }));
    }
    assert!(events(&s).is_empty());
    b.0.lock().denied.clear();
    b.0.lock().closed = true;
    let result = poll(&s, &id, "one").await;
    assert!(
        matches!(result, PollOutcome::Processed { .. }),
        "{result:?}"
    );
    assert_eq!(poll(&s, &id, "one").await, PollOutcome::Idle);
    assert_eq!(events(&s), vec![vec!["0/1", "0/2", "0/3"]]);
}

#[tokio::test]
async fn stale_owner_cannot_settle_after_invocation() {
    let (_, s) = setup_stream();
    let id = create(&s, json!({})).await;
    s.runtime().use_gate.store(true, Ordering::SeqCst);
    let started = s.runtime().gate_started.notified();
    let run = {
        let s = s.clone();
        let id = id.clone();
        tokio::spawn(async move { poll(&s, &id, "old").await })
    };
    tokio::time::timeout(Duration::from_secs(5), started)
        .await
        .unwrap();
    s.metadata()
        .release_esm_lease(NS, &id, "old")
        .await
        .unwrap();
    s.runtime().gate_release.notify_one();
    assert!(matches!(run.await.unwrap(), PollOutcome::Error { .. }));
    s.runtime().use_gate.store(false, Ordering::SeqCst);
    assert!(matches!(
        poll(&s, &id, "new").await,
        PollOutcome::Processed { .. }
    ));
    assert_eq!(events(&s), vec![vec!["0/1", "0/2", "0/3"]; 2]);
}

#[tokio::test]
async fn trimmed_on_resume_routes_once_before_continuing() {
    let (b, s) = setup_stream();
    let id = create(&s, json!({})).await;
    assert!(matches!(
        poll(&s, &id, "one").await,
        PollOutcome::Processed { .. }
    ));
    {
        let mut peer = b.0.lock();
        peer.horizon = 6;
        peer.high[0] = 6;
    }
    assert!(matches!(
        poll(&s, &id, "one").await,
        PollOutcome::Processed { .. }
    ));
    assert_eq!(b.0.lock().failures.len(), 1);
    assert_eq!(s.metrics().esm_records_trimmed(), 2);
    assert!(matches!(
        poll(&s, &id, "one").await,
        PollOutcome::Processed { .. }
    ));
    assert_eq!(events(&s).last().unwrap(), &vec!["0/6"]);
}

#[tokio::test]
async fn stream_validation_is_source_specific() {
    let (_, s) = setup_stream();
    seed_function(s.metadata(), "worker").await;
    for options in [
        json!({"StartingPosition":null}),
        json!({"StartingPosition":"AT_TIMESTAMP"}),
        json!({"EventSourceArn":STD_QUEUE_ARN}),
        json!({"BatchSize":0}),
        json!({"BatchSize":1001}),
        json!({"MaximumRetryAttempts":-2}),
        json!({"MaximumRetryAttempts":10001}),
        json!({"MaximumBatchingWindowInSeconds":301}),
        json!({"ScalingConfig":{"MaximumConcurrency":2}}),
        json!({"DestinationConfig":{"OnFailure":{"Destination":ARN}}}),
    ] {
        let mut req =
            json!({"EventSourceArn":ARN,"FunctionName":"worker","StartingPosition":"TRIM_HORIZON"});
        req.as_object_mut()
            .unwrap()
            .extend(options.as_object().unwrap().clone());
        let (status, out) = http_call(&s, Method::POST, ESM_PATH, "", Some(req)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{options} {out}");
    }
}

#[tokio::test]
async fn zero_retries_routes_unknown_partial_identifier_as_one_failure() {
    let (b, s) = setup_stream();
    let id=create(&s,json!({"MaximumRetryAttempts":0,"BisectBatchOnFunctionError":true,"FunctionResponseTypes":["ReportBatchItemFailures"]})).await;
    *s.runtime().handler.lock() = Arc::new(|_| {
        outcome(
            false,
            json!({"batchItemFailures":[{"itemIdentifier":"not-in-batch"}]}),
        )
    });
    let result = poll(&s, &id, "one").await;
    assert!(
        matches!(result, PollOutcome::Processed { .. }),
        "{result:?}"
    );
    assert_eq!(poll(&s, &id, "one").await, PollOutcome::Idle);
    assert_eq!(events(&s).len(), 1);
    let state = b.0.lock();
    assert_eq!(state.failures.len(), 1);
    assert_eq!(state.failures[0]["DDBStreamBatchInfo"]["batchSize"], 3);
    assert_eq!(state.failures[0]["approximateInvokeCount"], 1);
}

#[tokio::test]
async fn denied_on_failure_uses_default_dlq_before_advancing() {
    let (b, s) = setup_stream();
    let id = create(&s, json!({"MaximumRetryAttempts":0})).await;
    b.0.lock().denied = "SendMessage".into();
    *s.runtime().handler.lock() = Arc::new(|_| outcome(true, json!({})));
    let result = poll(&s, &id, "one").await;
    assert!(
        matches!(result, PollOutcome::Processed { .. }),
        "{result:?}"
    );
    assert!(b.0.lock().failures.is_empty());
    assert_eq!(s.metrics().events_lost(), 0);
    assert_eq!(poll(&s, &id, "one").await, PollOutcome::Idle);
    assert_eq!(b.0.lock().probes, vec![4]);
}

async fn check_gap(restart: bool) {
    let b = Arc::new(Bridge::default());
    {
        let mut state = b.0.lock();
        state.high[0] = 5;
        state.hole = Some(3);
    }
    let client = PlatformTableClient::from_unified(Arc::new(MemTable::new()));
    let s = service(&b, client.clone());
    let size = if restart { 2 } else { 5 };
    let id = create(&s, json!({"BatchSize":size})).await;
    assert!(matches!(
        poll(&s, &id, "one").await,
        PollOutcome::Processed { .. }
    ));
    assert_eq!(events(&s), vec![vec!["0/1", "0/2"]]);
    let (s, owner) = if restart {
        assert!(b.0.lock().failures.is_empty());
        s.metadata()
            .release_esm_lease(NS, &id, "one")
            .await
            .unwrap();
        drop(s);
        let s = service(&b, client);
        assert!(matches!(
            poll(&s, &id, "two").await,
            PollOutcome::Processed { .. }
        ));
        assert_eq!(b.0.lock().probes, vec![3, 4]);
        assert!(events(&s).is_empty());
        (s, "two")
    } else {
        (s, "one")
    };
    assert_eq!(s.metrics().esm_records_trimmed(), 1);
    assert!(matches!(
        poll(&s, &id, owner).await,
        PollOutcome::Processed { .. }
    ));
    assert_eq!(events(&s).last().unwrap(), &vec!["0/4", "0/5"]);
    let state = b.0.lock();
    assert_eq!(state.failures.len(), 1);
    let info = &state.failures[0]["DDBStreamBatchInfo"];
    assert_eq!(info["startSequenceNumber"], "3");
    assert_eq!(info["endSequenceNumber"], "3");
    assert_eq!(info["nextSequenceNumber"], "4");
}

#[tokio::test]
async fn interior_gap_settles_only_retained_prefix() {
    check_gap(false).await;
}

#[tokio::test]
async fn restart_at_interior_gap_skips_only_missing_sequence() {
    check_gap(true).await;
}

#[tokio::test]
async fn sibling_read_errors_preserve_retry_budget_and_checkpoint() {
    let (b, s) = setup_stream();
    {
        let mut state = b.0.lock();
        state.shards = 2;
        state.fail_reads = Some(1);
    }
    let id = create(&s, json!({"MaximumRetryAttempts":1})).await;
    *s.runtime().handler.lock() = Arc::new(|_| outcome(true, json!({})));
    let result = tokio::time::timeout(Duration::from_secs(5), poll_with_limit(&s, &id, "one", 1))
        .await
        .unwrap();
    assert!(matches!(result, PollOutcome::Error { .. }));
    assert_eq!(b.0.lock().read_errors, 2);
    assert_eq!(events(&s), vec![vec!["0/1", "0/2", "0/3"]; 2]);

    // A fresh poll must resume past the discarded batch even while B fails.
    assert!(matches!(
        poll(&s, &id, "one").await,
        PollOutcome::Error { .. }
    ));
    assert_eq!(events(&s).len(), 2);
    let state = b.0.lock();
    assert_eq!(state.probes, [1, 4]);
    assert_eq!(state.failures.len(), 1);
    assert_eq!(state.failures[0]["DDBStreamBatchInfo"]["shardId"], "0");
    assert_eq!(state.failures[0]["approximateInvokeCount"], 2);
}

#[tokio::test]
async fn unlimited_retry_yields_the_only_slot_to_healthy_shard() {
    let (b, s) = setup_stream();
    {
        let mut state = b.0.lock();
        state.shards = 2;
        state.high[1] = 4;
    }
    let id = create(&s, json!({"BatchSize":1})).await;
    let drained = Arc::new(AtomicBool::new(false));
    *s.runtime().handler.lock() = Arc::new(move |event| {
        let id = &event["Records"][0]["eventID"];
        if id == "1/4" {
            drained.store(true, Ordering::SeqCst);
        }
        outcome(id == "0/1" && !drained.load(Ordering::SeqCst), json!({}))
    });
    let result = tokio::time::timeout(Duration::from_secs(5), poll_with_limit(&s, &id, "one", 1))
        .await
        .unwrap();
    assert!(matches!(result, PollOutcome::Processed { .. }));
    let ids: Vec<_> = events(&s).into_iter().flatten().collect();
    assert_eq!(
        ids,
        [
            "0/1", "1/1", "0/1", "1/2", "0/1", "1/3", "0/1", "1/4", "0/1"
        ]
    );
    assert_eq!(s.runtime().max_observed_in_flight.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn role_change_after_read_keeps_invocation_and_dispatch_pinned() {
    let (b, s) = setup_stream();
    let id = create(&s, json!({"MaximumRetryAttempts":0})).await;
    *s.runtime().handler.lock() = Arc::new(|_| outcome(true, json!({})));
    let gate = Arc::new((Notify::new(), Notify::new()));
    b.0.lock().read_gate = Some(gate.clone());
    let run = {
        let s = s.clone();
        tokio::spawn(async move { poll(&s, &id, "one").await })
    };
    tokio::time::timeout(Duration::from_secs(5), gate.0.notified())
        .await
        .unwrap();
    let mut record = s
        .metadata()
        .get_function(NS, "worker")
        .await
        .unwrap()
        .unwrap();
    record.settings.role_arn = "arn:aws:iam::acme:role/no-stream-access".into();
    s.metadata()
        .update_function_configuration(
            NS,
            "worker",
            function::record::ConfigurationUpdate {
                settings: record.settings,
                revision_id: "rev-2".into(),
                last_modified_ms: model::time::now_ms(),
            },
            &record.revision_id,
        )
        .await
        .unwrap();
    gate.1.notify_one();
    assert!(matches!(run.await.unwrap(), PollOutcome::Processed { .. }));
    assert_eq!(events(&s), vec![vec!["0/1", "0/2", "0/3"]]);
    assert_eq!(s.runtime().invocation_roles.lock().as_slice(), &[ROLE]);
    assert_eq!(b.0.lock().failures.len(), 1);
}

mod checkpoint_failure {
    use super::*;
    use contracts::table::*;
    use model::Result;

    struct Fault {
        inner: Arc<MemTable>,
        writes: Mutex<Vec<String>>,
        fail_at: usize,
    }

    impl TablePort for Fault {
        fn transact_write(&self, req: &TransactWriteReq) -> Result<TransactWriteResp> {
            for action in &req.items {
                if let TransactWriteAction::Put { item, .. } = action.as_ref()
                    && let Some(AttributeValue::S(next)) = item.get("next_sequence_number")
                {
                    let mut writes = self.writes.lock();
                    writes.push(next.clone());
                    if writes.len() == self.fail_at {
                        return Err(model::Error::backend_message(
                            "transient checkpoint failure",
                        ));
                    }
                }
            }
            self.inner.transact_write(req)
        }

        fn get_item(&self, req: &GetItemReq) -> Result<GetItemResp> {
            self.inner.get_item(req)
        }
        fn put_item(&self, req: &PutItemReq) -> Result<PutItemResp> {
            self.inner.put_item(req)
        }
        fn update_item(&self, req: &UpdateItemReq) -> Result<UpdateItemResp> {
            self.inner.update_item(req)
        }
        fn delete_item(&self, req: &DeleteItemReq) -> Result<DeleteItemResp> {
            self.inner.delete_item(req)
        }
        fn query(&self, req: &QueryReq) -> Result<QueryResp> {
            self.inner.query(req)
        }
        fn batch_get(&self, req: &BatchGetReq) -> Result<BatchGetResp> {
            self.inner.batch_get(req)
        }
        fn batch_write(&self, req: &BatchWriteReq) -> Result<BatchWriteResp> {
            self.inner.batch_write(req)
        }
        fn prepare_transact_item(&self, req: &PrepareTransactReq) -> Result<PrepareTransactResp> {
            self.inner.prepare_transact_item(req)
        }
        fn commit_transact(&self, req: &CommitTransactReq) -> Result<()> {
            self.inner.commit_transact(req)
        }
        fn abort_transact(&self, req: &AbortTransactReq) -> Result<()> {
            self.inner.abort_transact(req)
        }
        fn table_metrics(&self, id: TableId) -> Result<TableMetricsSnapshot> {
            self.inner.table_metrics(id)
        }
    }

    #[tokio::test]
    async fn bisected_partial_failure_resumes_only_uncommitted_work() {
        for (fail_at, expected) in [(2, ["2", "3", "3", "5"]), (1, ["2", "2", "3", "5"])] {
            let b = Arc::new(Bridge::default());
            b.0.lock().high[0] = 4;
            let inner = Arc::new(MemTable::new());
            let fault = Arc::new(Fault {
                inner: inner.clone(),
                writes: Mutex::default(),
                fail_at,
            });
            let s = service(&b, PlatformTableClient::new(fault.clone(), inner));
            let id = create(
                &s,
                json!({
                    "MaximumRetryAttempts": 1,
                    "BisectBatchOnFunctionError": true,
                    "FunctionResponseTypes": ["ReportBatchItemFailures"]
                }),
            )
            .await;
            *s.runtime().handler.lock() = Arc::new(|event| {
                let records = event["Records"].as_array().unwrap();
                if records.len() == 4 {
                    outcome(true, json!({}))
                } else if records[0]["eventID"] == "0/1" {
                    outcome(
                        false,
                        json!({"batchItemFailures":[{"itemIdentifier":format!("{:021}",2)}]}),
                    )
                } else {
                    outcome(false, json!({"batchItemFailures":[]}))
                }
            });
            let result = tokio::time::timeout(Duration::from_secs(5), poll(&s, &id, "one"))
                .await
                .unwrap();
            assert!(
                matches!(result, PollOutcome::Processed { .. }),
                "{result:?}"
            );
            assert_eq!(*fault.writes.lock(), expected);
            assert_eq!(poll(&s, &id, "one").await, PollOutcome::Idle);
            assert_eq!(
                events(&s),
                vec![
                    vec!["0/1", "0/2", "0/3", "0/4"],
                    vec!["0/1", "0/2"],
                    vec!["0/3", "0/4"]
                ]
            );
            let state = b.0.lock();
            assert_eq!(state.failures.len(), 1);
            assert_eq!(state.failures[0]["approximateInvokeCount"], 2);
            let info = &state.failures[0]["DDBStreamBatchInfo"];
            assert_eq!(info["startSequenceNumber"], "2");
            assert_eq!(info["endSequenceNumber"], "2");
            assert_eq!(state.probes.last(), Some(&5));
        }
    }
}
