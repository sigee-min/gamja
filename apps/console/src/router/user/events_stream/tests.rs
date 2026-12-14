use super::*;
use contracts::events::{
    LiveEventRing, TraceCloudEvent, TraceEventData, TraceEventType, payload_digest_sha256,
};
use http_body_util::BodyExt;
use std::collections::HashSet;
use std::sync::atomic::Ordering;

struct RingEventsSource {
    rings: Vec<(String, Arc<LiveEventRing>)>,
}

impl UserEventsSource for RingEventsSource {
    fn poll_all_nodes(
        &self,
        base_req: &LiveEventsPollRequest,
        cursors: &ResumePosition,
    ) -> Result<RingReplies> {
        let mut out = Vec::with_capacity(self.rings.len());
        for (node_id, ring) in &self.rings {
            let mut req = base_req.clone();
            req.after = cursors.get(node_id).cloned();
            out.push((node_id.clone(), Some(ring.poll(&req))));
        }
        Ok(out)
    }
}

struct StubAuthz {
    allowed_arns: HashSet<String>,
    force_error: bool,
}

impl FunctionAuthzEvaluator for StubAuthz {
    fn authorize_get_function<'a>(
        &'a self,
        _caller: &'a UserHttpAuth,
        function_arn: &'a str,
        _required: bool,
    ) -> Pin<Box<dyn Future<Output = ApiResult<bool>> + Send + 'a>> {
        let err = self.force_error;
        let allowed = self.allowed_arns.contains(function_arn);
        Box::pin(async move {
            if err {
                return Err(UserApiError::Core(Error::Unauthorized));
            }
            Ok(allowed)
        })
    }
}

fn test_caller() -> UserHttpAuth {
    UserHttpAuth {
        principal: "alice".to_owned(),
        cookie: String::new(),
        csrf_token: String::new(),
        signing_access_key: None,
        signing_credential: None,
        authz_principal: None,
    }
}

fn test_event(
    id: &str,
    account: &str,
    ns: &str,
    fn_name: &str,
    ty: TraceEventType,
) -> TraceCloudEvent {
    let mut data = TraceEventData::for_function(account, ns, fn_name, ty.default_status());
    data.region = Some("us-east-1".into());
    data.invocation_id = Some(format!("req-{id}"));
    data.payload_digest = Some(payload_digest_sha256(b"{\"secret\":\"hidden-value\"}"));
    TraceCloudEvent::new_at(
        id,
        "/gamja/function",
        ty,
        "2026-01-02T03:04:05.000Z",
        format!("{ns}/function/{fn_name}"),
        data,
    )
}

async fn next_frame_text(body: &mut BoxBody) -> Option<String> {
    let frame = body.frame().await?.ok()?;
    let data = frame.into_data().ok()?;
    Some(String::from_utf8_lossy(&data).into_owned())
}

fn allow_arns(ns: &str, fns: &[&str]) -> Arc<dyn FunctionAuthzEvaluator> {
    let allowed_arns = fns
        .iter()
        .map(|f| Arn::function("us-east-1", ns, f, None).to_gamja_arn())
        .collect();
    Arc::new(StubAuthz {
        allowed_arns,
        force_error: false,
    })
}

#[tokio::test]
async fn live_invocation_events_stream_started_and_succeeded() {
    let ring = Arc::new(LiveEventRing::new(64));
    let source: Arc<dyn UserEventsSource> = Arc::new(RingEventsSource {
        rings: vec![("node-1".into(), Arc::clone(&ring))],
    });
    let (stop_tx, stop_rx) = watch::channel(false);
    let resp = open_user_events_sse(
        test_caller(),
        StreamScope {
            account: "acct-a".into(),
            namespace: "acct-a".into(),
            types_glob: Some("gamja.function.invocation.*".into()),
            function_name: Some("resize".into()),
            last_event_id: None,
        },
        source,
        allow_arns("acct-a", &["resize"]),
        stop_rx,
        Arc::new(AtomicUsize::new(0)),
        UserEventsStreamConfig {
            poll_interval: Duration::from_millis(20),
            heartbeat_interval: Duration::from_secs(5),
            ..UserEventsStreamConfig::default()
        },
    )
    .await
    .unwrap();

    assert_eq!(
        resp.headers()
            .get(http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("text/event-stream; charset=utf-8")
    );
    let mut body = resp.into_body();
    assert_eq!(
        next_frame_text(&mut body).await.as_deref(),
        Some(": connected\n\n")
    );

    let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
    ring.push(test_event(
        "ev-start",
        "acct-a",
        "acct-a",
        "resize",
        TraceEventType::FunctionInvocationStarted,
    ));
    ring.push(test_event(
        "ev-ok",
        "acct-a",
        "acct-a",
        "resize",
        TraceEventType::FunctionInvocationSucceeded,
    ));

    let (f1, f2) = tokio::time::timeout_at(deadline, async {
        (
            next_frame_text(&mut body).await.unwrap(),
            next_frame_text(&mut body).await.unwrap(),
        )
    })
    .await
    .expect("both lifecycle frames must arrive within 1s of publication");
    assert!(f1.contains(r#""id":"ev-start""#));
    assert!(f1.contains("gamja.function.invocation.started"));
    assert!(!f1.contains("hidden-value"));
    assert!(f2.contains(r#""id":"ev-ok""#));
    assert!(f2.contains("gamja.function.invocation.succeeded"));
    assert!(!f2.contains("hidden-value"));

    let _ = stop_tx.send(true);
}

#[tokio::test]
async fn cross_account_and_namespace_events_are_never_delivered() {
    let ring = Arc::new(LiveEventRing::new(64));
    let source: Arc<dyn UserEventsSource> = Arc::new(RingEventsSource {
        rings: vec![("node-1".into(), Arc::clone(&ring))],
    });
    let (stop_tx, stop_rx) = watch::channel(false);
    let resp = open_user_events_sse(
        test_caller(),
        StreamScope {
            account: "acct-a".into(),
            namespace: "acct-a".into(),
            types_glob: None,
            function_name: None,
            last_event_id: None,
        },
        source,
        allow_arns("acct-a", &["fn-a"]),
        stop_rx,
        Arc::new(AtomicUsize::new(0)),
        UserEventsStreamConfig {
            poll_interval: Duration::from_millis(15),
            heartbeat_interval: Duration::from_secs(5),
            ..UserEventsStreamConfig::default()
        },
    )
    .await
    .unwrap();

    let mut body = resp.into_body();
    let _ = next_frame_text(&mut body).await;

    ring.push(test_event(
        "foreign-acct",
        "acct-b",
        "acct-b",
        "fn-b",
        TraceEventType::FunctionInvocationSucceeded,
    ));
    ring.push(test_event(
        "foreign-ns",
        "acct-a",
        "ns-other",
        "fn-a",
        TraceEventType::FunctionInvocationSucceeded,
    ));
    ring.push(test_event(
        "own-ok",
        "acct-a",
        "acct-a",
        "fn-a",
        TraceEventType::FunctionInvocationSucceeded,
    ));

    let f = tokio::time::timeout(Duration::from_secs(1), next_frame_text(&mut body))
        .await
        .unwrap()
        .unwrap();
    assert!(f.contains(r#""id":"own-ok""#));
    assert!(!f.contains("foreign-acct"));
    assert!(!f.contains("foreign-ns"));

    let _ = stop_tx.send(true);
}

#[tokio::test]
async fn explicit_filter_rejects_and_unfiltered_stream_skips_iam_denials() {
    let ring = Arc::new(LiveEventRing::new(64));
    let source: Arc<dyn UserEventsSource> = Arc::new(RingEventsSource {
        rings: vec![("node-1".into(), Arc::clone(&ring))],
    });

    // 1. Explicit ?function=secret without lambda:GetFunction fails upfront with 403.
    let (_tx1, rx1) = watch::channel(false);
    let err = open_user_events_sse(
        test_caller(),
        StreamScope {
            account: "acct-a".into(),
            namespace: "acct-a".into(),
            types_glob: None,
            function_name: Some("secret".into()),
            last_event_id: None,
        },
        Arc::clone(&source),
        allow_arns("acct-a", &["allowed"]),
        rx1,
        Arc::new(AtomicUsize::new(0)),
        UserEventsStreamConfig::default(),
    )
    .await
    .expect_err("must reject missing GetFunction upfront");
    assert!(matches!(err, UserApiError::Forbidden(_)));

    // An unfiltered stream delivers allowed events across an ordinary IAM denial.
    let (_tx2, rx2) = watch::channel(false);
    let resp = open_user_events_sse(
        test_caller(),
        StreamScope {
            account: "acct-a".into(),
            namespace: "acct-a".into(),
            types_glob: None,
            function_name: None,
            last_event_id: None,
        },
        Arc::clone(&source),
        allow_arns("acct-a", &["allowed"]),
        rx2,
        Arc::new(AtomicUsize::new(0)),
        UserEventsStreamConfig {
            poll_interval: Duration::from_millis(15),
            heartbeat_interval: Duration::from_secs(5),
            ..UserEventsStreamConfig::default()
        },
    )
    .await
    .unwrap();

    let mut body = resp.into_body();
    let _ = next_frame_text(&mut body).await;

    ring.push(test_event(
        "ev-allowed",
        "acct-a",
        "acct-a",
        "allowed",
        TraceEventType::FunctionInvocationSucceeded,
    ));
    ring.push(test_event(
        "ev-secret",
        "acct-a",
        "acct-a",
        "secret",
        TraceEventType::FunctionInvocationSucceeded,
    ));

    ring.push(test_event(
        "ev-next",
        "acct-a",
        "acct-a",
        "allowed",
        TraceEventType::FunctionInvocationSucceeded,
    ));

    let first = tokio::time::timeout(Duration::from_secs(1), next_frame_text(&mut body))
        .await
        .unwrap()
        .unwrap();
    assert!(first.contains(r#""id":"ev-allowed""#));

    let next = read_frame(&mut body).await;
    assert!(next.contains(r#""id":"ev-next""#));
    assert!(!next.contains("ev-secret"));
}

#[tokio::test]
async fn authz_error_fails_closed_and_ends_stream() {
    let ring = Arc::new(LiveEventRing::new(64));
    let source: Arc<dyn UserEventsSource> = Arc::new(RingEventsSource {
        rings: vec![("node-1".into(), Arc::clone(&ring))],
    });
    let (_tx, rx) = watch::channel(false);
    let resp = open_user_events_sse(
        test_caller(),
        StreamScope {
            account: "acct-a".into(),
            namespace: "acct-a".into(),
            types_glob: None,
            function_name: None,
            last_event_id: None,
        },
        source,
        Arc::new(StubAuthz {
            allowed_arns: HashSet::new(),
            force_error: true,
        }),
        rx,
        Arc::new(AtomicUsize::new(0)),
        UserEventsStreamConfig {
            poll_interval: Duration::from_millis(15),
            heartbeat_interval: Duration::from_secs(5),
            ..UserEventsStreamConfig::default()
        },
    )
    .await
    .unwrap();

    let mut body = resp.into_body();
    let _ = next_frame_text(&mut body).await;

    ring.push(test_event(
        "ev-err",
        "acct-a",
        "acct-a",
        "fn-a",
        TraceEventType::FunctionInvocationStarted,
    ));

    let closed = tokio::time::timeout(Duration::from_secs(1), next_frame_text(&mut body))
        .await
        .unwrap();
    assert!(closed.is_none());
}

async fn read_frame(body: &mut BoxBody) -> String {
    tokio::time::timeout(Duration::from_secs(1), next_frame_text(body))
        .await
        .unwrap()
        .unwrap()
}

fn frame_position(frame: &str) -> String {
    frame
        .lines()
        .find_map(|line| line.strip_prefix("id: "))
        .unwrap()
        .to_owned()
}

fn scope() -> StreamScope {
    StreamScope {
        account: "acct-a".into(),
        namespace: "acct-a".into(),
        types_glob: None,
        function_name: None,
        last_event_id: None,
    }
}

async fn open_test_stream(
    scope: StreamScope,
    source: Arc<dyn UserEventsSource>,
    authz: Arc<dyn FunctionAuthzEvaluator>,
    cfg: UserEventsStreamConfig,
) -> (watch::Sender<bool>, BoxBody) {
    let (stop, stopping) = watch::channel(false);
    let response = open_user_events_sse(
        test_caller(),
        scope,
        source,
        authz,
        stopping,
        Arc::new(AtomicUsize::new(0)),
        cfg,
    )
    .await
    .unwrap();
    let mut body = response.into_body();
    assert_eq!(read_frame(&mut body).await, ": connected\n\n");
    (stop, body)
}

fn success(id: &str) -> TraceCloudEvent {
    test_event(
        id,
        "acct-a",
        "acct-a",
        "fn-a",
        TraceEventType::FunctionInvocationSucceeded,
    )
}

#[tokio::test]
async fn reconnect_replays_pending_events_from_every_ring() {
    let a = Arc::new(LiveEventRing::new(4));
    let b = Arc::new(LiveEventRing::new(4));
    b.push(success("b-before-subscribe"));
    let source: Arc<dyn UserEventsSource> = Arc::new(RingEventsSource {
        rings: vec![
            ("node-a".into(), Arc::clone(&a)),
            ("node-b".into(), Arc::clone(&b)),
        ],
    });
    let authz = allow_arns("acct-a", &["fn-a"]);
    let (stop, mut body) = open_test_stream(
        scope(),
        Arc::clone(&source),
        Arc::clone(&authz),
        UserEventsStreamConfig::default(),
    )
    .await;

    // The first poll can already have queued all three events when the client disconnects.
    let first_seq = a.push(success("a-delivered"));
    a.push(success("a-pending"));
    b.push(success("b-pending"));
    let frame = read_frame(&mut body).await;
    assert!(frame.contains(r#""id":"a-delivered""#));
    let position = frame_position(&frame);
    drop(body);
    drop(stop);

    let (_stop, mut body) = open_test_stream(
        StreamScope {
            last_event_id: Some(position.clone()),
            ..scope()
        },
        Arc::clone(&source),
        Arc::clone(&authz),
        UserEventsStreamConfig::default(),
    )
    .await;
    assert!(read_frame(&mut body).await.contains(r#""id":"a-pending""#));
    assert!(read_frame(&mut body).await.contains(r#""id":"b-pending""#));

    for _ in 0..a.capacity() {
        a.push(success("a-new"));
    }
    assert!(a.latest_seq() - first_seq > a.capacity() as u64);
    let (_stop, mut body) = open_test_stream(
        StreamScope {
            last_event_id: Some(position),
            ..scope()
        },
        source,
        authz,
        UserEventsStreamConfig::default(),
    )
    .await;
    assert!(read_frame(&mut body).await.starts_with("event: resync"));
    for _ in 0..a.capacity() {
        assert!(read_frame(&mut body).await.contains(r#""id":"a-new""#));
    }
    assert!(read_frame(&mut body).await.contains(r#""id":"b-pending""#));
}

#[tokio::test]
async fn explicit_function_checks_the_configured_lambda_region_at_open_and_delivery() {
    let ring = Arc::new(LiveEventRing::new(16));
    let source = Arc::new(RingEventsSource {
        rings: vec![("node-a".into(), Arc::clone(&ring))],
    });
    let region = "eu-west-2";
    let authz = Arc::new(StubAuthz {
        allowed_arns: HashSet::from([
            Arn::function(region, "acct-a", "fn-a", None).to_gamja_arn(),
            Arn::function(region, "acct-a", "fn-a", Some("v1")).to_gamja_arn(),
        ]),
        force_error: false,
    });
    let (_stop, mut body) = open_test_stream(
        StreamScope {
            function_name: Some("fn-a".into()),
            ..scope()
        },
        source,
        authz,
        UserEventsStreamConfig {
            default_region: region.into(),
            ..UserEventsStreamConfig::default()
        },
    )
    .await;

    ring.push(success("different-region"));
    let mut event = success("matching-region");
    event.data.region = Some(region.into());
    event.data.function_arn =
        Some(Arn::function(region, "acct-a", "fn-a", Some("v1")).to_gamja_arn());
    ring.push(event);
    assert!(
        read_frame(&mut body)
            .await
            .contains(r#""id":"matching-region""#)
    );
}

#[tokio::test]
async fn both_stream_modes_skip_denied_aliases_and_deliver_allowed_resources() {
    for function_name in [None, Some("fn-a".to_owned())] {
        let ring = Arc::new(LiveEventRing::new(16));
        let source = Arc::new(RingEventsSource {
            rings: vec![("node-a".into(), Arc::clone(&ring))],
        });
        let region = "us-east-1";
        let authz = Arc::new(StubAuthz {
            allowed_arns: HashSet::from([
                Arn::function(region, "acct-a", "fn-a", None).to_gamja_arn(),
                Arn::function(region, "acct-a", "fn-a", Some("public")).to_gamja_arn(),
            ]),
            force_error: false,
        });
        let (_stop, mut body) = open_test_stream(
            StreamScope {
                function_name,
                ..scope()
            },
            source,
            authz,
            UserEventsStreamConfig {
                default_region: region.into(),
                ..UserEventsStreamConfig::default()
            },
        )
        .await;

        for alias in ["private", "public"] {
            let mut event = test_event(
                alias,
                "acct-a",
                "acct-a",
                "fn-a",
                TraceEventType::S3EventDispatched,
            );
            event.data.function_arn =
                Some(Arn::function(region, "acct-a", "fn-a", Some(alias)).to_aws_arn());
            ring.push(event);
        }
        ring.push(success("base"));

        assert!(read_frame(&mut body).await.contains(r#""id":"public""#));
        assert!(read_frame(&mut body).await.contains(r#""id":"base""#));
    }
}

#[tokio::test]
async fn oversized_resume_position_signals_resync_and_keeps_delivering() {
    let ring = Arc::new(LiveEventRing::new(16));
    let idle_ring = Arc::new(LiveEventRing::new(1));
    let mut rings = vec![("node-live".into(), Arc::clone(&ring))];
    rings.extend((0..128).map(|i| (format!("node-id-{i:04}"), Arc::clone(&idle_ring))));
    let source = Arc::new(RingEventsSource { rings });
    let (_stop, mut body) = open_test_stream(
        scope(),
        source,
        allow_arns("acct-a", &["fn-a"]),
        UserEventsStreamConfig::default(),
    )
    .await;

    ring.push(success("first"));
    let resync = read_frame(&mut body).await;
    assert!(resync.contains("event: resync"));
    assert!(resync.contains(r#""reason":"resume_position_too_large""#));
    assert_eq!(frame_position(&resync), RESYNC_POSITION);

    let first = read_frame(&mut body).await;
    assert!(first.contains(r#""id":"first""#));
    assert_eq!(frame_position(&first), RESYNC_POSITION);

    ring.push(success("second"));
    let second = read_frame(&mut body).await;
    assert!(second.contains(r#""id":"second""#));
    assert_eq!(frame_position(&second), RESYNC_POSITION);
    assert!(decode_position(RESYNC_POSITION).is_none());
}

struct ReplacingEventsSource(parking_lot::Mutex<RingEventsSource>);

impl UserEventsSource for ReplacingEventsSource {
    fn poll_all_nodes(
        &self,
        req: &LiveEventsPollRequest,
        cursors: &ResumePosition,
    ) -> Result<RingReplies> {
        self.0.lock().poll_all_nodes(req, cursors)
    }
}

#[tokio::test]
async fn replacing_nodes_keeps_resume_token_size_constant() {
    let ring = Arc::new(LiveEventRing::new(16));
    let source = Arc::new(ReplacingEventsSource(parking_lot::Mutex::new(
        RingEventsSource {
            rings: vec![("node-0".into(), Arc::clone(&ring))],
        },
    )));
    let (_stop, mut body) = open_test_stream(
        scope(),
        source.clone(),
        allow_arns("acct-a", &["fn-a"]),
        UserEventsStreamConfig::default(),
    )
    .await;

    ring.push(success("first"));
    let first_position = frame_position(&read_frame(&mut body).await);
    assert!(
        decode_position(&first_position)
            .unwrap()
            .contains_key("node-0")
    );

    for i in 1..=3 {
        let node = format!("node-{i}");
        let ring = Arc::new(LiveEventRing::new(16));
        ring.push(success(&node));
        source.0.lock().rings = vec![(node.clone(), ring)];
        assert!(read_frame(&mut body).await.starts_with("event: resync"));
        let frame = read_frame(&mut body).await;
        assert!(frame.contains(&format!(r#""id":"{node}""#)));
        let position = frame_position(&frame);
        assert_eq!(position.len(), first_position.len());
        let cursors = decode_position(&position).unwrap();
        assert_eq!(cursors.len(), 1);
        assert_eq!(cursors[&node].seq, 1);
    }
}

struct PendingPoll {
    source: RingEventsSource,
    entered: tokio::sync::Notify,
    release: parking_lot::Mutex<Option<tokio::sync::oneshot::Receiver<()>>>,
}

impl UserEventsSource for PendingPoll {
    fn poll_all_nodes(
        &self,
        req: &LiveEventsPollRequest,
        cursors: &ResumePosition,
    ) -> Result<RingReplies> {
        if !req.tail_only
            && let Some(release) = self.release.lock().take()
        {
            self.entered.notify_one();
            let _ = release.blocking_recv();
        }
        self.source.poll_all_nodes(req, cursors)
    }
}

#[tokio::test]
async fn heartbeat_keeps_its_cadence_while_agent_poll_is_pending() {
    let (release, receiver) = tokio::sync::oneshot::channel();
    let source = Arc::new(PendingPoll {
        source: RingEventsSource {
            rings: vec![("node-a".into(), Arc::new(LiveEventRing::new(16)))],
        },
        entered: tokio::sync::Notify::new(),
        release: parking_lot::Mutex::new(Some(receiver)),
    });
    let (_stop, mut body) = open_test_stream(
        scope(),
        source.clone(),
        allow_arns("acct-a", &["fn-a"]),
        UserEventsStreamConfig {
            poll_interval: Duration::from_millis(1),
            heartbeat_interval: Duration::from_millis(50),
            ..UserEventsStreamConfig::default()
        },
    )
    .await;
    tokio::time::timeout(Duration::from_secs(1), source.entered.notified())
        .await
        .unwrap();
    assert_eq!(read_frame(&mut body).await, ": heartbeat\n\n");
    assert_eq!(read_frame(&mut body).await, ": heartbeat\n\n");
    release.send(()).unwrap();
}

#[tokio::test]
async fn schedule_fired_survives_busy_single_agent_after_stream_opens() {
    struct BusyAgent {
        source: RingEventsSource,
        polls: AtomicUsize,
    }

    impl UserEventsSource for BusyAgent {
        fn poll_all_nodes(
            &self,
            req: &LiveEventsPollRequest,
            cursors: &ResumePosition,
        ) -> Result<RingReplies> {
            if self.polls.fetch_add(1, Ordering::Relaxed) == 1 {
                self.source.rings[0].1.push(TraceCloudEvent::schedule_fired(
                    "acct-a",
                    "acct-a",
                    "us-east-1",
                    "console-scheduled",
                    "schedule-1",
                    Some("req-1".into()),
                ));
                return Err(Error::ResourceExhausted("RPC workers are busy".into()));
            }
            self.source.poll_all_nodes(req, cursors)
        }
    }

    let ring = Arc::new(LiveEventRing::new(16));
    ring.push(success("before-connect"));
    let source = Arc::new(BusyAgent {
        source: RingEventsSource {
            rings: vec![("agent".into(), ring)],
        },
        polls: AtomicUsize::new(0),
    });
    let (_stop, mut body) = open_test_stream(
        scope(),
        source,
        allow_arns("acct-a", &["fn-a", "console-scheduled"]),
        UserEventsStreamConfig::default(),
    )
    .await;
    let frame = read_frame(&mut body).await;
    let event: TraceCloudEvent = serde_json::from_str(
        frame
            .lines()
            .find_map(|line| line.strip_prefix("data: "))
            .unwrap(),
    )
    .unwrap();
    assert_eq!(event.event_type, TraceEventType::ScheduleFired);
    assert_eq!(event.data.function_name, "console-scheduled");
    assert_eq!(event.data.invocation_id.as_deref(), Some("req-1"));
    assert_eq!(
        decode_position(&frame_position(&frame)).unwrap()["agent"].seq,
        2
    );
}

struct FlakyNodeEventsSource {
    rings: Vec<(String, Arc<LiveEventRing>)>,
    omitted_nodes: parking_lot::Mutex<HashSet<String>>,
}

impl UserEventsSource for FlakyNodeEventsSource {
    fn poll_all_nodes(
        &self,
        base_req: &LiveEventsPollRequest,
        cursors: &ResumePosition,
    ) -> Result<RingReplies> {
        let omitted = self.omitted_nodes.lock().clone();
        let mut out = Vec::with_capacity(self.rings.len());
        for (node_id, ring) in &self.rings {
            if omitted.contains(node_id) {
                out.push((node_id.clone(), None));
                continue;
            }
            let mut req = base_req.clone();
            req.after = cursors.get(node_id).cloned();
            out.push((node_id.clone(), Some(ring.poll(&req))));
        }
        Ok(out)
    }
}

#[tokio::test]
async fn transient_poll_failure_preserves_checkpoint_and_recovers_without_replay() {
    let a = Arc::new(LiveEventRing::new(16));
    let b = Arc::new(LiveEventRing::new(16));
    let source = Arc::new(FlakyNodeEventsSource {
        rings: vec![
            ("node-a".into(), Arc::clone(&a)),
            ("node-b".into(), Arc::clone(&b)),
        ],
        omitted_nodes: parking_lot::Mutex::new(HashSet::new()),
    });
    let (_stop, mut body) = open_test_stream(
        scope(),
        source.clone(),
        allow_arns("acct-a", &["fn-a"]),
        UserEventsStreamConfig {
            poll_interval: Duration::from_millis(15),
            heartbeat_interval: Duration::from_secs(5),
            ..UserEventsStreamConfig::default()
        },
    )
    .await;

    a.push(success("a-1"));
    b.push(success("b-1"));
    let f1 = read_frame(&mut body).await;
    let f2 = read_frame(&mut body).await;
    let combined = format!("{f1}\n{f2}");
    assert!(combined.contains(r#""id":"a-1""#));
    assert!(combined.contains(r#""id":"b-1""#));
    let initial_cursors = decode_position(&frame_position(&f2)).unwrap();
    let b_checkpoint = initial_cursors["node-b"].clone();
    assert_eq!(b_checkpoint.seq, 1);

    // Simulate a transient poll omission on node-b while node-a continues delivering.
    source.omitted_nodes.lock().insert("node-b".into());
    a.push(success("a-2"));
    b.push(success("b-2"));
    let a2 = read_frame(&mut body).await;
    assert!(
        a2.contains(r#""id":"a-2""#),
        "expected a-2 without spurious resync, got: {a2}"
    );
    let during_outage = decode_position(&frame_position(&a2)).unwrap();
    assert_eq!(during_outage.get("node-b"), Some(&b_checkpoint));

    // Recover node-b on the same ring: b-2 must arrive without replaying b-1 or resyncing.
    source.omitted_nodes.lock().remove("node-b");
    let b2 = read_frame(&mut body).await;
    assert!(
        b2.contains(r#""id":"b-2""#),
        "expected b-2 without replaying b-1, got: {b2}"
    );
    let after_recovery = decode_position(&frame_position(&b2)).unwrap();
    assert_eq!(after_recovery["node-b"].ring_id, b_checkpoint.ring_id);
    assert_eq!(after_recovery["node-b"].seq, 2);
}

#[tokio::test]
async fn omitted_checkpoints_evict_to_stay_within_token_budget() {
    let live = Arc::new(LiveEventRing::new(16));
    let idle = Arc::new(LiveEventRing::new(1));
    let mut rings = vec![("node-live".into(), Arc::clone(&live))];
    let mut omitted = HashSet::new();
    for i in 0..128 {
        let name = format!("node-omitted-{i:04}");
        omitted.insert(name.clone());
        rings.push((name, Arc::clone(&idle)));
    }
    let source = Arc::new(FlakyNodeEventsSource {
        rings,
        omitted_nodes: parking_lot::Mutex::new(HashSet::new()),
    });
    let (_stop, mut body) = open_test_stream(
        scope(),
        source.clone(),
        allow_arns("acct-a", &["fn-a"]),
        UserEventsStreamConfig {
            poll_interval: Duration::from_millis(15),
            heartbeat_interval: Duration::from_secs(5),
            ..UserEventsStreamConfig::default()
        },
    )
    .await;

    // Now all 128 idle nodes become omitted; eviction must trim them to fit the token budget.
    *source.omitted_nodes.lock() = omitted;
    live.push(success("after-evict"));
    let resync = read_frame(&mut body).await;
    assert!(resync.contains("event: resync"));
    assert!(resync.contains(r#""reason":"resume_position_unavailable""#));

    let frame = read_frame(&mut body).await;
    assert!(frame.contains(r#""id":"after-evict""#));
    let position = frame_position(&frame);
    assert!(position.len() <= MAX_LAST_EVENT_ID_BYTES);
    let cursors = decode_position(&position).unwrap();
    assert_eq!(cursors["node-live"].seq, 1);
    assert!(cursors.len() < 129);
}

#[tokio::test]
async fn reconnect_replays_pending_event_when_sequence_growth_overflows_checkpoint() {
    let live = Arc::new(LiveEventRing::new(16));
    for seq in 1..=11 {
        assert_eq!(live.push(success(&format!("live-{seq}"))), seq);
    }
    let idle = Arc::new(LiveEventRing::new(1));
    let tail_request = scope().poll_request(true);
    let mut cursors = ResumePosition::from([(
        "node-live".into(),
        cursor(live.poll(&tail_request).ring_id, 9),
    )]);
    let idle_cursor = cursor(idle.poll(&tail_request).ring_id, 0);
    let mut omitted: Vec<_> = (0..64).map(|i| format!("node-omitted-{i:02}")).collect();
    cursors.extend(
        omitted
            .iter()
            .map(|node| (node.clone(), idle_cursor.clone())),
    );
    // Fill the exact wire budget with valid checkpoints, leaving no room for another seq digit.
    let padding = MAX_LAST_EVENT_ID_BYTES / 4 * 3 - serde_json::to_vec(&cursors).unwrap().len();
    let omitted_count = omitted.len();
    for (i, node) in omitted.iter_mut().enumerate() {
        cursors.remove(node);
        node.push_str(
            &"x".repeat(padding / omitted_count + usize::from(i < padding % omitted_count)),
        );
        cursors.insert(node.clone(), idle_cursor.clone());
    }
    let position = encode_position(&mut cursors, &BTreeMap::new()).unwrap();
    assert_eq!(position.len(), MAX_LAST_EVENT_ID_BYTES);

    let mut rings = vec![("node-live".into(), live)];
    rings.extend(omitted.iter().map(|node| (node.clone(), Arc::clone(&idle))));
    let source: Arc<dyn UserEventsSource> = Arc::new(FlakyNodeEventsSource {
        rings,
        omitted_nodes: parking_lot::Mutex::new(omitted.into_iter().collect()),
    });
    let authz = allow_arns("acct-a", &["fn-a"]);
    let (stop, mut body) = open_test_stream(
        StreamScope {
            last_event_id: Some(position),
            ..scope()
        },
        Arc::clone(&source),
        Arc::clone(&authz),
        UserEventsStreamConfig::default(),
    )
    .await;

    let notice = read_frame(&mut body).await;
    assert!(notice.starts_with("event: resync"));
    assert!(notice.contains(r#""reason":"resume_position_unavailable""#));
    let delivered = read_frame(&mut body).await;
    assert!(delivered.contains(r#""id":"live-10""#));
    let position = frame_position(&delivered);
    let checkpoint = decode_position(&position).unwrap();
    assert_eq!(checkpoint["node-live"].seq, 10);
    assert_eq!(checkpoint.len(), cursors.len() - 1);
    drop(body);
    drop(stop);

    let (_stop, mut body) = open_test_stream(
        StreamScope {
            last_event_id: Some(position),
            ..scope()
        },
        source,
        authz,
        UserEventsStreamConfig::default(),
    )
    .await;
    assert!(read_frame(&mut body).await.contains(r#""id":"live-11""#));
}

#[tokio::test]
async fn failed_setup_and_disconnect_return_user_slots_independently_of_outbox() {
    struct Failing(Arc<AtomicUsize>);
    impl UserEventsSource for Failing {
        fn poll_all_nodes(
            &self,
            _: &LiveEventsPollRequest,
            _: &ResumePosition,
        ) -> Result<RingReplies> {
            assert_eq!(self.0.load(Ordering::SeqCst), 1);
            Err(Error::ResourceExhausted("setup".into()))
        }
    }
    let active = Arc::new(AtomicUsize::new(0));
    let (stop, rx) = watch::channel(false);
    let open = |source: Arc<dyn UserEventsSource>| {
        open_user_events_sse(
            test_caller(),
            scope(),
            source,
            allow_arns("acct-a", &[]),
            rx.clone(),
            active.clone(),
            UserEventsStreamConfig::default(),
        )
    };
    assert!(matches!(open(Arc::new(Failing(active.clone()))).await,
        Err(UserApiError::Core(Error::ResourceExhausted(msg))) if msg == "setup"));
    assert_eq!(active.load(Ordering::SeqCst), 0);
    let source = Arc::new(RingEventsSource { rings: vec![] });
    let mut responses = Vec::new();
    for _ in 0..128 {
        responses.push(open(source.clone()).await.unwrap());
    }
    assert!(matches!(
        open(source.clone()).await,
        Err(UserApiError::Core(Error::ResourceExhausted(_)))
    ));
    assert_eq!(active.load(Ordering::SeqCst), 128);
    #[cfg(feature = "admin")]
    let outbox = {
        struct Empty;
        impl crate::ops_proxy::ports::OpsEventsBackend for Empty {
            fn list_outbox(
                &self,
                _: u64,
                _: usize,
            ) -> Result<Vec<contracts::events::OutboxEventRecord>> {
                Ok(vec![])
            }
        }
        let hub = Arc::new(crate::router::sse_hub::OutboxSseHub::new(
            Arc::new(Empty),
            rx.clone(),
        ));
        let streams: Vec<_> = (0..128).map(|_| hub.subscribe(0).unwrap()).collect();
        assert!(matches!(hub.subscribe(0), Err(Error::ResourceExhausted(_))));
        streams
    };
    drop(responses);
    assert_eq!(active.load(Ordering::SeqCst), 0);
    let response = open(source).await.unwrap();
    assert_eq!(
        response.headers()["content-type"],
        "text/event-stream; charset=utf-8"
    );
    assert_eq!(response.headers()["cache-control"], "no-store");
    assert_eq!(response.headers()["x-content-type-options"], "nosniff");
    let mut body = response.into_body();
    assert_eq!(read_frame(&mut body).await, ": connected\n\n");
    stop.send(true).unwrap();
    assert!(body.frame().await.is_none());
    assert_eq!(active.load(Ordering::SeqCst), 0);
    drop(body);
    assert_eq!(active.load(Ordering::SeqCst), 0);
    #[cfg(feature = "admin")]
    drop(outbox);
}
