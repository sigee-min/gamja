//! Role-backed browser requests through Console, the signed gateway and sandbox worker.
#![allow(clippy::unwrap_used)]

#[path = "../../gw-function/tests/e2e_function/id_vault.rs"]
mod id_vault;
#[path = "../../gw-function/tests/e2e_function/schedule.rs"]
mod schedule;
#[path = "../../gw-function/tests/e2e_function/support.rs"]
pub mod support;

use crate::console_http::{MockIdp, oidc_trust, upsert_role};
use contracts::events::{
    LiveEventRing, LiveEventsRpcReq, LiveEventsRpcResp, TraceCloudEvent, TraceEventType,
};
use gateway_kit::http::{PeerRole, test_support::cluster_peer_http_client};
use http::{Method, StatusCode};
use schedule::{fire_slot, schedule_request};
use serde_json::{Value, json};
use std::{
    io::{BufRead, BufReader},
    sync::Arc,
    time::Duration,
};
use support::{
    EVENT_INVOKE_FUNCTIONS, FUNCTIONS, Fixture, PUBLIC_ORIGIN, REGION, ROLE, assert_status, zip,
};
use tokio::sync::{broadcast, mpsc};
use transport::{
    AgentEndpoint, AgentPool, AgentPoolConfig, LiveEventsRpcExtension, LiveEventsRpcHandler,
    MultiplexServices, ServerConfig, ServerHandle,
    http_client::{HttpClient, HttpRequest},
};

// Cargo only supplies CARGO_BIN_EXE for the package under test. Run the same
// sandbox entry point in this test executable, as in function's runtime_v8 tests.
const WORKER_ENV: &str = "GAMJA_SANDBOX_WORKER";

fn sandbox_worker() -> function::runtime::SandboxWorkerSpec {
    function::runtime::SandboxWorkerSpec {
        program: std::env::current_exe().unwrap(),
        args: [
            "--exact",
            "function_trace_tests::sandbox_worker_entry",
            "--nocapture",
        ]
        .map(String::from)
        .into(),
        denied_read_paths: Vec::new(),
        extra_env: vec![(WORKER_ENV.into(), "1".into())],
    }
}

#[test]
fn sandbox_worker_entry() {
    if std::env::var_os(WORKER_ENV).is_some() {
        assert_eq!(
            function::runtime::run_sandbox_worker_stdio(),
            std::process::ExitCode::SUCCESS
        );
    }
}

// Expose only the gateway fixture's published events through the agent poll RPC.
struct Events {
    ring: LiveEventRing,
    traces: parking_lot::Mutex<broadcast::Receiver<TraceCloudEvent>>,
}

impl LiveEventsRpcHandler for Events {
    fn handle(&self, req: LiveEventsRpcReq) -> model::Result<LiveEventsRpcResp> {
        let LiveEventsRpcReq::Poll(req) = req else {
            panic!("unexpected publish")
        };
        let mut traces = self.traces.lock();
        loop {
            match traces.try_recv() {
                Ok(event) => {
                    self.ring.push(event);
                }
                Err(broadcast::error::TryRecvError::Empty) => break,
                Err(e) => panic!("gateway trace lost: {e}"),
            }
        }
        Ok(LiveEventsRpcResp::Poll(self.ring.poll(&req)))
    }
}

fn agent(fixture: &Fixture) -> (ServerHandle, AgentPool) {
    let pki = fixture.cluster.as_ref().unwrap();
    let ca = pki.ca_pem().as_bytes();
    let (cert, key) = pki.leaf(PeerRole::Agent, "agent-1");
    let events = LiveEventsRpcExtension::new(Arc::new(Events {
        ring: LiveEventRing::new(16),
        traces: parking_lot::Mutex::new(fixture.traces.subscribe()),
    }));
    let server = transport::start_multiplex_tls(
        ServerConfig::mtls((std::net::Ipv4Addr::LOCALHOST, 0).into()),
        MultiplexServices::default()
            .with_extension(&events)
            .unwrap(),
        cert.as_bytes(),
        key.as_bytes(),
        ca,
    )
    .unwrap();
    let (cert, key) = pki.leaf(PeerRole::Console, "console-1");
    let pool = AgentPool::direct(
        AgentEndpoint::direct(server.address()),
        AgentPoolConfig::mtls(ca, cert.as_bytes(), key.as_bytes()).unwrap(),
    )
    .unwrap();
    (server, pool)
}

struct Browser {
    client: HttpClient,
    base: String,
    session: auth::ConsoleSession,
}

impl Browser {
    fn request(&self, method: Method, path: &str) -> HttpRequest {
        HttpRequest::new(method, format!("{}/{path}", self.base))
            .header("origin", PUBLIC_ORIGIN)
            .unwrap()
            .header("cookie", &format!("gamja_session={}", self.session.cookie))
            .unwrap()
    }

    async fn post(&self, route: &str, body: Value) -> Value {
        let req = self
            .request(Method::POST, &format!("functions/{route}"))
            .header("x-csrf-token", &self.session.csrf_token)
            .unwrap()
            .json(&body)
            .unwrap();
        let response = self.client.send(req).await.unwrap();
        assert_status(&response, StatusCode::OK);
        response.json().unwrap()
    }

    async fn subscribe(&self) -> mpsc::Receiver<TraceCloudEvent> {
        let req = self.request(Method::GET, "events/stream?function=scheduled");
        let client = self.client.clone();
        // Wait for the initial tail checkpoint before creating any events.
        let stream = tokio::task::spawn_blocking(move || {
            client
                .open_blocking_stream(req, Duration::from_secs(5))
                .unwrap()
        })
        .await
        .unwrap();
        assert_eq!(stream.status, StatusCode::OK);
        assert!(
            stream.headers["content-type"]
                .to_str()
                .unwrap()
                .starts_with("text/event-stream")
        );
        let (tx, rx) = mpsc::channel(16);
        tokio::task::spawn_blocking(move || {
            for line in BufReader::new(stream).lines() {
                if tx.is_closed() {
                    break;
                }
                if let Some(data) = line.unwrap().strip_prefix("data: ") {
                    let event: TraceCloudEvent = serde_json::from_str(data).unwrap();
                    event.validate().unwrap();
                    if tx.blocking_send(event).is_err() {
                        break;
                    }
                }
            }
        });
        rx
    }
}

async fn next_trace(
    events: &mut mpsc::Receiver<TraceCloudEvent>,
    request_id: &str,
) -> TraceCloudEvent {
    let event = tokio::time::timeout(Duration::from_secs(5), events.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(event.data.function_name, "scheduled");
    assert_eq!(event.data.invocation_id.as_deref(), Some(request_id));
    event
}

#[tokio::test]
async fn role_console_schedule_history_and_dead_letter_redrive() {
    let fixture = Fixture::start_clustered().await;
    let auth = fixture.authority();
    let idp = MockIdp::start("alice", &["operators"], "console").await;
    let cfg = idp.config("console");
    auth.reload_external_auth(cfg.providers.to_external_auth_state())
        .await
        .unwrap();
    let trust = oidc_trust(&cfg.providers.oidc.as_ref().unwrap().issuer, "operators");
    let policy = json!({"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"lambda:*","Resource":"*"}]});
    upsert_role(auth, "operator", &trust, &policy.to_string());
    auth.sync_authz_epoch().unwrap();
    let session = idp.login(auth).await;
    let (agent, pool) = agent(&fixture);
    // The test client represents the Edge mTLS hop. Console signs with the user's STS lease.
    let pki = fixture.cluster.as_ref().unwrap();
    let (cert, key) = pki.leaf(PeerRole::Edge, "edge-1");
    let client = cluster_peer_http_client(cert.as_bytes(), key.as_bytes(), pki.ca_pem().as_bytes());
    let server = crate::function_fixture::start_function_console(
        auth.clone(),
        pool,
        PUBLIC_ORIGIN.into(),
        REGION,
        format!("https://{}", fixture.addr()),
        None,
        client,
    )
    .await
    .unwrap();
    let browser = Browser {
        client: HttpClient::new(Default::default()).unwrap(),
        base: format!("http://{}/console/api/user", server.local_addr()),
        session,
    };
    let handler = "exports.handler = e => { if(e.fail) throw new Error('broken'); return e.id; };";
    assert_status(
        &fixture
            .create("scheduled", ROLE, 3, &[("index.js", handler)])
            .await,
        StatusCode::CREATED,
    );
    let mut events = browser.subscribe().await;
    check_schedule(&fixture, &browser, &mut events).await;
    check_redrive(&fixture, &browser, &mut events).await;
    drop(events);
    server.shutdown().await.unwrap();
    agent.shutdown().unwrap();
}

async fn check_schedule(
    fixture: &Fixture,
    browser: &Browser,
    events: &mut mpsc::Receiver<TraceCloudEvent>,
) {
    let created = browser.post("triggers/create", schedule_request()).await;
    let uuid = created["UUID"].as_str().unwrap();
    let request_id = fire_slot(fixture, uuid).await;
    // Dispatch and execution can race. A retry keeps the invocation ID but
    // gets a new history key, so match the successful attempt's start time.
    let mut fired = false;
    let mut started = None;
    let mut succeeded = None;
    while !fired || succeeded.is_none() {
        let event = next_trace(events, &request_id).await;
        match event.event_type {
            TraceEventType::ScheduleFired => {
                assert!(!fired);
                assert_eq!(event.data.schedule_id.as_deref(), Some(uuid));
                fired = true;
            }
            TraceEventType::FunctionInvocationStarted => {
                assert!(started.replace(event.data.started_ms.unwrap()).is_none());
            }
            TraceEventType::FunctionInvocationRetrying => {
                assert_eq!(started.take().unwrap(), event.data.started_ms.unwrap());
            }
            TraceEventType::FunctionInvocationSucceeded => {
                let start = started.take().unwrap();
                assert_eq!(event.data.started_ms, Some(start));
                succeeded = Some(start);
            }
            _ => panic!("unexpected schedule event: {event:?}"),
        }
    }
    let started_ms = succeeded.unwrap();
    let scope = json!({"function":"scheduled","status":"Succeeded"});
    // History is asynchronous. Wait for visibility through the same proxy used by the UI.
    let list = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let list = browser.post("invocations/list", scope.clone()).await;
            if !list["invocations"].as_array().unwrap().is_empty() {
                break list;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .unwrap();
    let detail = browser
        .post(
            "invocations/get",
            json!({"function":"scheduled","request_id":request_id,"started_ms":started_ms}),
        )
        .await;
    assert_eq!(detail["function_name"], "scheduled");
    assert_eq!(detail["request_id"], request_id);
    assert_eq!(detail["started_ms"], started_ms);
    assert_eq!(detail["status"], "Succeeded");
    assert_eq!(list["invocations"], json!([detail]));
}

async fn check_redrive(
    fixture: &Fixture,
    browser: &Browser,
    events: &mut mpsc::Receiver<TraceCloudEvent>,
) {
    let scope = json!({"function":"scheduled"});
    assert_status(
        &fixture
            .request(
                Method::PUT,
                &format!("{EVENT_INVOKE_FUNCTIONS}/scheduled/event-invoke-config"),
                Some(json!({"MaximumRetryAttempts":0})),
                &[],
            )
            .await,
        StatusCode::OK,
    );
    let failed = fixture
        .request(
            Method::POST,
            &format!("{FUNCTIONS}/scheduled/invocations"),
            Some(json!({"fail":true})),
            &[("x-amz-invocation-type", "Event")],
        )
        .await;
    assert_status(&failed, StatusCode::ACCEPTED);
    let id = failed.headers["x-amzn-requestid"].to_str().unwrap();
    assert_eq!(
        next_trace(events, id).await.event_type,
        TraceEventType::FunctionInvocationStarted
    );
    assert_eq!(
        next_trace(events, id).await.event_type,
        TraceEventType::FunctionInvocationDeadLettered
    );
    let dlq = browser.post("dead-letters/list", scope.clone()).await;
    let items = dlq["dead_letters"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["function_name"], "scheduled");
    assert_eq!(items[0]["request_id"], id);
    assert_eq!(items[0]["failure"]["last_error_type"], "Error");
    assert!(
        items[0]["failure"]["last_error_message"]
            .as_str()
            .unwrap()
            .contains("broken")
    );
    assert_status(
        &fixture
            .request(
                Method::PUT,
                &format!("{FUNCTIONS}/scheduled/code"),
                Some(json!({"ZipFile":zip(&[("index.js","exports.handler = e => e.fail;")])})),
                &[],
            )
            .await,
        StatusCode::OK,
    );
    let moved = browser
        .post(
            "dead-letters/redrive",
            json!({"function":"scheduled","max_messages":1}),
        )
        .await;
    assert_eq!(moved["redriven_count"], 1);
    assert_eq!(
        next_trace(events, id).await.event_type,
        TraceEventType::FunctionInvocationStarted
    );
    assert_eq!(
        next_trace(events, id).await.event_type,
        TraceEventType::FunctionInvocationSucceeded
    );
    assert_eq!(
        browser.post("dead-letters/list", scope).await["dead_letters"],
        json!([])
    );
}
