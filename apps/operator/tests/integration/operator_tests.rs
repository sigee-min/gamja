//! Deterministic unit and in-process integration tests for `gamja-operator`.
//!
//! Covers:
//! 1. Lease-based leader election (`tower-test` mocked API server): two replicas, single leader,
//!    and failover within one lease duration.
//! 2. `TokenRequest` (`tower-test` mocked API server): strictly for SA `gamja-stack` with the
//!    configured audience and 15-minute expiry, plus 404/403 error mapping and 1h idle eviction.
//! 3. End-to-end per-namespace web-identity exchange against an in-process `id-vault` STS:
//!    allowed namespace succeeds with `ASIA...` session credentials, and a role whose trust
//!    names another namespace fails with `IdentityError::Denied`.
//! 4. Config parsing/jitter and `:8080` `/healthz`, `/readyz`, `/metrics` HTTP endpoints.

#![forbid(unsafe_code)]
#![allow(clippy::expect_used)]

use crate::support::{
    ensure_auth_platform_tables, json_response, k8s_status, mint_token_response,
    replace_cluster_oidc_issuer, upsert_namespace_and_policy, upsert_web_identity_role,
};
use auth::{Authority, Config as AuthConfig, test_support::MockOidcIdp};
use base64::Engine as _;
use bytes::Bytes;
use contracts::table::{PlatformTableClient, TablePort};
use contracts_test_support::MemTable;
use gamja_operator::{
    ControllerContext, ControllerSpec, IDLE_EVICTION_SECS, IdentityError, NamespaceCredentials,
    OPERATOR_SERVICE_ACCOUNT, OperatorConfig, OperatorMetrics, OperatorRuntime,
    TOKEN_EXPIRATION_SECONDS, server::OperatorHttpServer,
};
use gateway_kit::http::{HttpServerConfig, serve_api_http};
use http::{Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full};
use id_vault::{
    IdVaultConfig, IdVaultService,
    crypto::StaticAutoUnseal,
    idp::InMemoryMailSender,
    tables::{VaultStore, ensure_vault_tables},
};
use k8s_openapi::api::{
    authentication::v1::{TokenRequest, TokenRequestStatus},
    coordination::v1::Lease,
};
use kube::{Client, client::Body as KubeBody};
use model::{
    Result,
    time::{now_ms, now_secs},
};
use parking_lot::Mutex;
use serde_json::json;
use std::{
    future::pending,
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{
    sync::{mpsc, watch},
    time::{Instant, sleep_until, timeout_at},
};
use tower_test::mock;
use transport::http_client::{HttpClient, HttpClientConfig, HttpRequest, TlsMode};

use model::time::ManualClock;

struct MockLeaseStore {
    lease: Option<Lease>,
    version: u64,
    last_replace: Option<Instant>,
}

impl MockLeaseStore {
    fn new() -> Arc<Mutex<Self>> {
        Arc::new(Mutex::new(Self {
            lease: None,
            version: 0,
            last_replace: None,
        }))
    }
}

async fn read_mock_request(req: Request<KubeBody>) -> (Method, String, Bytes) {
    let method = req.method().clone();
    let path = req.uri().path().to_owned();
    let body = req
        .into_body()
        .collect()
        .await
        .expect("collect mock request body")
        .to_bytes();
    (method, path, body)
}

fn spawn_mock_lease_api<F>(
    store: Arc<Mutex<MockLeaseStore>>,
    stall_after_renewal: Option<mpsc::UnboundedSender<()>>,
    mut response_latency: F,
) -> (Client, tokio::task::JoinHandle<()>)
where
    F: FnMut(&Method, usize) -> Duration + Send + 'static,
{
    let (mock_service, mut handle) = mock::pair::<Request<KubeBody>, Response<KubeBody>>();
    let client = Client::new(mock_service, "gamja-system");
    let task = tokio::spawn(async move {
        let (mut renewed, mut request_idx) = (false, 0usize);
        while let Some((req, send)) = handle.next_request().await {
            request_idx += 1;
            let (method, path, body_bytes) = read_mock_request(req).await;
            if method == Method::PUT {
                if renewed && let Some(stalled) = &stall_after_renewal {
                    stalled.send(()).expect("record stalled renewal");
                    // The other replica's connection can still access the Lease.
                    pending::<()>().await;
                }
                renewed = true;
            }
            let resp = handle_lease_request(&store, &method, &path, &body_bytes);
            let delay = response_latency(&method, request_idx);
            if delay.is_zero() {
                send.send_response(resp);
            } else {
                let deliver_at = Instant::now() + delay;
                tokio::spawn(async move {
                    sleep_until(deliver_at).await;
                    send.send_response(resp);
                });
            }
        }
    });
    (client, task)
}

fn spawn_uniform_lease_api(
    store: Arc<Mutex<MockLeaseStore>>,
    response_latency: Duration,
) -> (Client, tokio::task::JoinHandle<()>) {
    spawn_mock_lease_api(store, None, move |_, _| response_latency)
}

fn handle_lease_request(
    store: &Arc<Mutex<MockLeaseStore>>,
    method: &Method,
    path: &str,
    body: &[u8],
) -> Response<KubeBody> {
    let mut state = store.lock();
    match (method, path) {
        (
            &Method::GET,
            "/apis/coordination.k8s.io/v1/namespaces/gamja-system/leases/gamja-operator-leader",
        ) => {
            if let Some(lease) = &state.lease {
                json_response(StatusCode::OK, lease)
            } else {
                k8s_status(StatusCode::NOT_FOUND, "NotFound", "lease not found")
            }
        }
        (&Method::POST, "/apis/coordination.k8s.io/v1/namespaces/gamja-system/leases") => {
            if state.lease.is_some() {
                return k8s_status(StatusCode::CONFLICT, "AlreadyExists", "lease exists");
            }
            let mut lease: Lease = serde_json::from_slice(body).expect("valid Lease JSON");
            state.version += 1;
            lease.metadata.resource_version = Some(state.version.to_string());
            state.lease = Some(lease.clone());
            json_response(StatusCode::CREATED, &lease)
        }
        (
            &Method::PUT,
            "/apis/coordination.k8s.io/v1/namespaces/gamja-system/leases/gamja-operator-leader",
        ) => {
            let mut incoming: Lease = serde_json::from_slice(body).expect("valid Lease JSON");
            let current_rv = state
                .lease
                .as_ref()
                .and_then(|l| l.metadata.resource_version.as_deref());
            let incoming_rv = incoming.metadata.resource_version.as_deref();
            if current_rv != incoming_rv {
                return k8s_status(StatusCode::CONFLICT, "Conflict", "resourceVersion mismatch");
            }
            state.version += 1;
            incoming.metadata.resource_version = Some(state.version.to_string());
            state.lease = Some(incoming.clone());
            state.last_replace = Some(Instant::now());
            json_response(StatusCode::OK, &incoming)
        }
        _ => k8s_status(
            StatusCode::NOT_FOUND,
            "NotFound",
            &format!("unexpected path: {method} {path}"),
        ),
    }
}

struct PendingController(mpsc::UnboundedSender<bool>);

struct Reconciling(mpsc::UnboundedSender<bool>);

impl Drop for Reconciling {
    fn drop(&mut self) {
        let _ = self.0.send(false);
    }
}

#[async_trait::async_trait]
impl ControllerSpec for PendingController {
    fn kind(&self) -> &'static str {
        "PendingController"
    }

    async fn run(&self, _ctx: ControllerContext, _shutdown: watch::Receiver<bool>) -> Result<()> {
        let _reconciling = Reconciling(self.0.clone());
        self.0.send(true).expect("record controller start");
        pending().await
    }
}

fn base_operator_config(holder_identity: &str, bind: &str) -> OperatorConfig {
    let mut cfg = OperatorConfig::from_toml_str(
        "gamja_endpoint = \"https://sts.gamja.example.com\"\nlease_namespace = \"gamja-system\"",
    )
    .expect("operator config");
    cfg.holder_identity = holder_identity.to_owned();
    cfg.bind = bind.parse().expect("bind address");
    cfg
}

fn spawn_replica(
    runtime: OperatorRuntime,
    stop: watch::Receiver<bool>,
) -> (
    tokio::task::JoinHandle<Result<()>>,
    mpsc::UnboundedReceiver<bool>,
) {
    let (tx, rx) = mpsc::unbounded_channel();
    let task = tokio::spawn(async move {
        runtime
            .run_until(vec![Box::new(PendingController(tx))], stop)
            .await
    });
    (task, rx)
}

fn assert_lease_holder(store: &Arc<Mutex<MockLeaseStore>>, holder: &str, transitions: i32) {
    let lease = store.lock().lease.clone().expect("lease exists");
    let spec = lease.spec.expect("lease spec");
    assert_eq!(spec.holder_identity.as_deref(), Some(holder));
    assert_eq!(spec.lease_transitions, Some(transitions));
}

async fn stop_tasks(
    stop: &watch::Sender<bool>,
    runs: impl IntoIterator<Item = tokio::task::JoinHandle<Result<()>>>,
    apis: impl IntoIterator<Item = tokio::task::JoinHandle<()>>,
) {
    stop.send(true).expect("shutdown");
    for task in runs {
        timeout_at(Instant::now() + Duration::from_secs(1), task)
            .await
            .expect("shutdown while Kubernetes is stalled")
            .expect("operator task")
            .expect("operator result");
    }
    for api in apis {
        api.abort();
    }
}

fn runtime_with_clock(client: Client, holder: &str, clock_ms: u64) -> OperatorRuntime {
    OperatorRuntime::with_clock(
        client,
        base_operator_config(holder, "127.0.0.1:0"),
        HttpClient::new(HttpClientConfig::default()).expect("client"),
        ManualClock::arc(clock_ms),
    )
}

#[tokio::test(start_paused = true)]
async fn leader_election_single_leader_and_failover_within_one_lease() {
    for observation_latency in [Duration::from_secs(1), Duration::from_secs(2)] {
        assert_failover(observation_latency).await;
    }
}

async fn assert_failover(observation_latency: Duration) {
    let store = MockLeaseStore::new();
    let (stalled, mut renewal_stalled) = mpsc::unbounded_channel();
    let response_latency = Duration::from_secs(1);
    let (client_a, task_a) =
        spawn_mock_lease_api(store.clone(), Some(stalled), |_, _| Duration::ZERO);
    let started = Instant::now();
    let (reads, mut first_reads) = mpsc::unbounded_channel();
    let (client_b, task_b) = spawn_mock_lease_api(store.clone(), None, move |method, idx| {
        if idx <= 2 {
            assert_eq!(*method, Method::GET);
            reads
                .send(Instant::now() - started)
                .expect("record follower read");
        }
        if idx == 2 {
            observation_latency
        } else {
            response_latency
        }
    });
    let (stop_tx, stop_rx) = watch::channel(false);
    let (run_a, mut events_a) = spawn_replica(
        runtime_with_clock(client_a, "replica-a", 1_700_000_000_000),
        stop_rx.clone(),
    );
    assert_eq!(
        timeout_at(started + Duration::from_secs(1), events_a.recv())
            .await
            .expect("initial leader"),
        Some(true)
    );

    // The follower reads the old version just before renewal, then receives it after renewal.
    sleep_until(started + Duration::from_millis(2_900)).await;
    let (run_b, mut events_b) = spawn_replica(
        runtime_with_clock(client_b, "replica-b", 1_800_000_000_000),
        stop_rx,
    );
    assert_eq!(
        timeout_at(started + Duration::from_secs(11), renewal_stalled.recv())
            .await
            .expect("leader attempts its second renewal"),
        Some(())
    );
    assert_eq!(
        timeout_at(started + Duration::from_secs(13), events_a.recv())
            .await
            .expect("stalled leader cancels in-flight reconciliation"),
        Some(false)
    );
    let last_renewal = {
        let state = store.lock();
        assert_eq!(state.version, 2, "only the first renewal committed");
        let last_renewal = state.last_replace.expect("renewal commit time");
        assert_eq!(last_renewal - started, Duration::from_secs(3));
        assert_eq!(
            first_reads.try_recv().expect("follower read"),
            Duration::from_millis(2900)
        );
        assert_eq!(
            first_reads.try_recv().expect("follower read"),
            Duration::from_millis(5400)
        );
        last_renewal
    };
    assert!(
        events_b.try_recv().is_err(),
        "follower still honors Lease expiry"
    );
    assert_eq!(
        timeout_at(last_renewal + Duration::from_secs(15), events_b.recv())
            .await
            .expect("failover including the delayed acquisition GET and PUT response"),
        Some(true)
    );
    assert!(Instant::now() <= last_renewal + Duration::from_secs(15));
    if observation_latency == Duration::from_secs(2) {
        assert_eq!(Instant::now() - last_renewal, Duration::from_millis(13_400));
    }
    assert!(events_a.try_recv().is_err(), "old leader must stay stopped");

    assert_lease_holder(&store, "replica-b", 1);
    stop_tasks(&stop_tx, [run_a, run_b], [task_a, task_b]).await;
}

#[tokio::test(start_paused = true)]
async fn leader_election_recovers_after_committed_write_times_out_past_combined_deadline() {
    let store = MockLeaseStore::new();
    // 1.3s GET + 1.3s committed write = 2.6s, exceeding the combined 2.5s API deadline.
    let response_latency = Duration::from_millis(1_300);
    let (client_a, task_a) = spawn_uniform_lease_api(store.clone(), response_latency);
    let (client_b, task_b) = spawn_uniform_lease_api(store.clone(), response_latency);
    let (stop_a_tx, stop_a_rx) = watch::channel(false);
    let (stop_b_tx, stop_b_rx) = watch::channel(false);
    let started = Instant::now();
    let (run_a, mut events_a) = spawn_replica(
        runtime_with_clock(client_a, "replica-a", 1_700_000_000_000),
        stop_a_rx,
    );

    // Replica B starts right after replica A's initial POST commits at 1.3s, before its 2.6s response.
    sleep_until(started + Duration::from_millis(1_500)).await;
    assert_eq!(store.lock().version, 1, "initial create already committed");
    let (run_b, mut events_b) = spawn_replica(
        runtime_with_clock(client_b, "replica-b", 1_800_000_000_000),
        stop_b_rx,
    );

    // At 2.5s the combined deadline fires before the POST response arrives; replica A still has no term.
    sleep_until(started + Duration::from_millis(2_500)).await;
    assert!(events_a.try_recv().is_err());
    assert!(events_b.try_recv().is_err());

    // On re-read, replica A adopts its committed Lease without blindly rewriting it.
    assert_eq!(
        timeout_at(started + Duration::from_secs(5), events_a.recv())
            .await
            .expect("replica A adopts committed create past combined deadline"),
        Some(true)
    );
    assert_eq!(
        store.lock().version,
        1,
        "adopting committed create must not rewrite the Lease"
    );
    assert!(events_b.try_recv().is_err(), "replica B stays follower");

    // Replica A keeps renewing cleanly past a full lease duration without flapping.
    sleep_until(started + Duration::from_secs(16)).await;
    assert!(
        events_a.try_recv().is_err(),
        "active leader keeps reconciling without dropping leadership"
    );
    assert!(events_b.try_recv().is_err(), "replica B stays follower");
    let (last_renewal, pre_failover_version) = {
        let state = store.lock();
        assert!(state.version >= 2, "leader renewed its Lease");
        (
            state.last_replace.expect("renewal commit time"),
            state.version,
        )
    };

    // Shut down replica A so replica B must fail over with a 1.3s GET + 1.3s PUT (> 2.5s deadline).
    stop_a_tx.send(true).expect("shutdown replica A");
    assert_eq!(
        timeout_at(Instant::now() + Duration::from_secs(1), events_a.recv())
            .await
            .expect("replica A stops reconciling"),
        Some(false)
    );
    timeout_at(Instant::now() + Duration::from_secs(1), run_a)
        .await
        .expect("replica A shutdown")
        .expect("replica A task")
        .expect("replica A result");

    assert_eq!(
        timeout_at(last_renewal + Duration::from_secs(15), events_b.recv())
            .await
            .expect("replica B adopts committed takeover write past combined deadline"),
        Some(true)
    );
    assert_eq!(
        store.lock().version,
        pre_failover_version + 1,
        "adopting committed takeover must not rewrite the Lease"
    );
    assert_lease_holder(&store, "replica-b", 1);
    stop_tasks(&stop_b_tx, [run_b], [task_a, task_b]).await;
}

#[tokio::test(start_paused = true)]
async fn leader_election_does_not_extend_unadoptable_lease_without_active_leader() {
    let store = MockLeaseStore::new();
    // Replica A's GET (1.3s) + POST (1.3s) commits v1 past the 2.5s deadline, then its
    // subsequent GETs time out past the local fencing deadline (5.8s) before recovering at 10s.
    let (client_a, task_a) = spawn_mock_lease_api(store.clone(), None, |method, idx| {
        if idx <= 2 {
            Duration::from_millis(1_300)
        } else if *method == Method::GET && idx <= 5 {
            Duration::from_secs(3)
        } else {
            Duration::ZERO
        }
    });
    let (client_b, task_b) = spawn_uniform_lease_api(store.clone(), Duration::ZERO);
    let (stop_tx, stop_rx) = watch::channel(false);
    let started = Instant::now();
    let (run_a, mut events_a) = spawn_replica(
        runtime_with_clock(client_a, "replica-a", 1_700_000_000_000),
        stop_rx.clone(),
    );

    // Keep the follower's seven-second observation window open through
    // the original writer's recovery GET at 10s.
    sleep_until(started + Duration::from_millis(4_500)).await;
    assert_eq!(store.lock().version, 1, "replica A committed v1");
    let (run_b, mut events_b) = spawn_replica(
        runtime_with_clock(client_b, "replica-b", 1_800_000_000_000),
        stop_rx,
    );

    // At 10.0s replica A reads its own unadoptable v1 (past 5.8s deadline) and must not renew it.
    sleep_until(started + Duration::from_secs(11)).await;
    assert_eq!(
        store.lock().version,
        1,
        "replica A must not extend an unadoptable Lease with no active local leader"
    );
    assert!(events_a.try_recv().is_err());

    // Replica B observes v1 expire at 11.5s and takes over cleanly.
    assert_eq!(
        timeout_at(started + Duration::from_secs(13), events_b.recv())
            .await
            .expect("replica B takes over unextended Lease"),
        Some(true)
    );
    assert!(events_a.try_recv().is_err(), "replica A never reconciled");

    assert_lease_holder(&store, "replica-b", 1);
    assert_eq!(store.lock().version, 2);
    stop_tasks(&stop_tx, [run_a, run_b], [task_a, task_b]).await;
}

#[tokio::test]
async fn token_request_targets_gamja_stack_with_audience_and_maps_errors() {
    #[derive(Clone)]
    struct RecordedTokenRequest {
        path: String,
        audiences: Vec<String>,
        expiration_seconds: Option<i64>,
    }

    let recorded: Arc<Mutex<Vec<RecordedTokenRequest>>> = Arc::new(Mutex::new(Vec::new()));
    let recorded_srv = recorded.clone();
    let (mock_service, mut handle) = mock::pair::<Request<KubeBody>, Response<KubeBody>>();
    let kube_client = Client::new(mock_service, "gamja-system");

    let api_task = tokio::spawn(async move {
        while let Some((req, send)) = handle.next_request().await {
            let method = req.method().clone();
            let path = req.uri().path().to_owned();
            let body_bytes = req
                .into_body()
                .collect()
                .await
                .expect("read body")
                .to_bytes();

            assert_eq!(method, Method::POST);
            let parsed: TokenRequest = serde_json::from_slice(&body_bytes).expect("TokenRequest");
            recorded_srv.lock().push(RecordedTokenRequest {
                path: path.clone(),
                audiences: parsed.spec.audiences.clone(),
                expiration_seconds: parsed.spec.expiration_seconds,
            });

            if path.contains("/namespaces/missing-sa/") {
                send.send_response(k8s_status(
                    StatusCode::NOT_FOUND,
                    "NotFound",
                    "serviceaccounts \"gamja-stack\" not found",
                ));
            } else if path.contains("/namespaces/untrusted-ns/") {
                send.send_response(k8s_status(
                    StatusCode::FORBIDDEN,
                    "Forbidden",
                    "cannot create resource serviceaccounts/token",
                ));
            } else {
                let mut reply = parsed;
                reply.status = Some(TokenRequestStatus {
                    token: "mock-projected-token".to_owned(),
                    expiration_timestamp: k8s_openapi::apimachinery::pkg::apis::meta::v1::Time(
                        k8s_openapi::jiff::Timestamp::UNIX_EPOCH,
                    ),
                });
                send.send_response(json_response(StatusCode::CREATED, &reply));
            }
        }
    });

    // Local stub STS server returning 403 AccessDenied so TokenRequest succeeds first and we can
    // inspect the exact TokenRequest payload sent to Kubernetes.
    let sts_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind stub STS");
    let sts_endpoint = format!("http://{}", sts_listener.local_addr().expect("addr"));
    let (stop_tx, stop_rx) = watch::channel(false);
    let sts_task = tokio::spawn(serve_api_http(
        sts_listener,
        None,
        HttpServerConfig::api(4, Duration::from_secs(5), Duration::from_millis(200)),
        stop_rx,
        |_req, _| async move {
            Response::builder()
                .status(StatusCode::FORBIDDEN)
                .header(header::CONTENT_TYPE, "text/xml")
                .body(Full::new(Bytes::from_static(
                    b"<ErrorResponse><Error><Code>AccessDenied</Code><Message>denied</Message></Error></ErrorResponse>",
                )))
                .expect("resp")
        },
    ));

    let clock = ManualClock::arc(1_700_000_000_000);
    let creds = NamespaceCredentials::with_clock(
        kube_client,
        HttpClient::new(HttpClientConfig::default()).expect("http client"),
        sts_endpoint,
        "custom-gamja-sts",
        clock.clone(),
    );

    // 1. Valid namespace sends TokenRequest strictly for SA `gamja-stack` with configured audience.
    let err = creds
        .credentials_for("tenant-a", "arn:gamja:iam::acme:role/Stack")
        .await
        .expect_err("stub STS denies");
    assert!(matches!(err, IdentityError::Denied { .. }), "{err:?}");

    // Both callers queue behind the same Kubernetes request for each denial.
    const ROLE: &str = "arn:gamja:iam::acme:role/Stack";
    for (namespace, expected) in [
        (
            "missing-sa",
            IdentityError::MissingServiceAccount {
                namespace: "missing-sa".to_owned(),
                service_account: OPERATOR_SERVICE_ACCOUNT.to_owned(),
            },
        ),
        (
            "untrusted-ns",
            IdentityError::NamespaceNotEnrolled {
                namespace: "untrusted-ns".to_owned(),
            },
        ),
    ] {
        let (first, second) = tokio::join!(
            creds.credentials_for(namespace, ROLE),
            creds.credentials_for(namespace, ROLE),
        );
        assert_eq!(first.expect_err("TokenRequest denied"), expected);
        assert_eq!(second.expect_err("shared TokenRequest denial"), expected);
    }

    // Verify all TokenRequests targeted SA `gamja-stack` with audience `custom-gamja-sts` and 15m expiry.
    let seen = recorded.lock().clone();
    assert_eq!(seen.len(), 3);
    assert_eq!(
        seen[0].path,
        format!("/api/v1/namespaces/tenant-a/serviceaccounts/{OPERATOR_SERVICE_ACCOUNT}/token")
    );
    for req in &seen {
        assert!(
            req.path.ends_with(&format!(
                "/serviceaccounts/{OPERATOR_SERVICE_ACCOUNT}/token"
            )),
            "unexpected path: {}",
            req.path
        );
        assert_eq!(req.audiences, vec!["custom-gamja-sts".to_owned()]);
        assert_eq!(req.expiration_seconds, Some(TOKEN_EXPIRATION_SECONDS));
    }

    // 4. Cached providers are evicted after 1 hour idle.
    assert_eq!(creds.cached_len(), 3);
    clock.advance_secs(IDLE_EVICTION_SECS - 1);
    assert_eq!(creds.evict_idle(), 0);
    clock.advance_secs(1);
    assert_eq!(creds.evict_idle(), 3);
    assert_eq!(creds.cached_len(), 0);

    let _ = stop_tx.send(true);
    let _ = sts_task.await;
    api_task.abort();
}

#[tokio::test]
async fn web_identity_against_in_process_id_vault_sts_enforces_namespace_trust() -> Result<()> {
    use Enrollment::*;
    for case in [
        Primary,
        Unbound,
        OtherNamespace,
        OtherRole,
        ForeignAccount,
        Allowed,
    ] {
        Box::pin(namespace_exchange(case)).await?;
    }
    Ok(())
}

// Plan the canonical owner image privately, then publish the checked
// projection to the shared table under the signed request's live predicates.
fn publish_driver_bucket(
    tables: &PlatformTableClient,
    allow: auth::sigv4::stack::StackAllow,
) -> Result<String> {
    use contracts::{
        containers::{Container, Kind, ownership::read_active_owner},
        stack_rpc::bucket::Projection,
        table::{
            ConditionExpr, TransactWriteAction, TransactWriteReq,
            platform_specs::auth_resource_policies_spec,
        },
    };
    let bucket = Container {
        kind: Kind::Bucket,
        name: allow.context().name.clone(),
        id: "orders".into(),
        dataset: 7,
        revision: 1,
        slot: 0,
        read_only: false,
        creation_token: None,
    };
    let memory = Arc::new(MemTable::default());
    let auth = contracts::table::platform_specs::auth_policies_spec();
    let live = tables.ensure_table(&auth)?;
    let upstream = tables.tables().clone();
    let directory = PlatformTableClient::from_unified(memory.clone()).ensure_table(&auth)?;
    let staging = contracts_test_support::HookedTable::new(memory.clone())
        .on_get(move |local, req| {
            if req.table_id != directory {
                local.get_item(req)
            } else {
                upstream.get_item(&contracts::table::GetItemReq {
                    table_id: live,
                    ..req.clone()
                })
            }
        })
        .platform_client(memory);
    let source = staging.ensure_table(&auth_resource_policies_spec())?;
    let store = auth::authz::AuthzStore::new(staging.clone(), Default::default())?;
    let id = bucket.bucket_instance_id();
    let owner = store.record_bucket_owner(&bucket.name, allow.caller().namespace(), &id)?;
    let mut image = None;
    read_active_owner(source, &bucket.name, |req| {
        let mut full = req.clone();
        full.projection_expr = None;
        let row = staging.tables().get_item(&full)?;
        image = row.item.clone();
        Ok(row)
    })?;
    let table_id = tables.ensure_table(&auth_resource_policies_spec())?;
    let action = TransactWriteAction::Put {
        table_id,
        item: image.expect("owner image"),
        condition: Some(ConditionExpr {
            expression: "attribute_not_exists(pk)".into(),
            expr_attr_names: Default::default(),
            expr_attr_values: Default::default(),
        }),
    };
    let projection = Projection::activation(
        &bucket,
        owner.creation_token.expect("token"),
        action,
        allow.guards(),
    )?;
    let (_, write) = projection.activate(&bucket, table_id, allow.guards())?;
    let (actions, deadline) =
        allow
            .guards()
            .guard(vec![write], allow.context().lease.expires_at_ms, |spec| {
                tables.ensure_table(&spec)
            })?;
    assert!(now_ms() < deadline);
    tables
        .tables()
        .transact_write(&TransactWriteReq::untokenized(actions))?;
    Ok(id)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Enrollment {
    Publication,
    Lifecycle,
    Primary,
    Unbound,
    OtherNamespace,
    OtherRole,
    ForeignAccount,
    Allowed,
}

mod publication;
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn public_lease_survives_retry_and_agent_restart() -> Result<()> {
    Box::pin(namespace_exchange(Enrollment::Publication)).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gamjastack_lifecycle_and_secret_redaction() -> Result<()> {
    // Capture the actual public-client and Agent logs without installing a
    // process-global subscriber in other concurrently running tests.
    const CHILD: &str = "GAMJA_STACK_CAPTURE_LOGS";
    if std::env::var_os(CHILD).is_some() {
        return Box::pin(namespace_exchange(Enrollment::Lifecycle)).await;
    }
    let output = std::process::Command::new(std::env::current_exe()?)
        .args([
            "--exact",
            "operator_tests::gamjastack_lifecycle_and_secret_redaction",
            "--nocapture",
        ])
        .env(CHILD, "1")
        .output()?;
    let log = String::from_utf8_lossy(&output.stderr);
    let stdout = String::from_utf8_lossy(&output.stdout);
    for marker in ["sentinel-first", "sentinel-second"] {
        for needle in [
            marker.to_owned(),
            base64::engine::general_purpose::STANDARD.encode(marker),
        ] {
            assert!(
                !log.contains(&needle) && !stdout.contains(&needle),
                "secret leaked into logs"
            );
        }
    }
    assert!(
        output.status.success() && stdout.contains("1 passed"),
        "{stdout}{log}"
    );
    Ok(())
}

async fn namespace_exchange(case: Enrollment) -> Result<()> {
    let allowed = matches!(case, Enrollment::Allowed | Enrollment::Publication);
    use contracts::ops::auth::OperatorBinding;
    // 1. Start a local Ed25519 OIDC discovery + JWKS endpoint representing Kubernetes' OIDC issuer.
    let idp = MockOidcIdp::builder()
        .ed25519([0x37u8; 32], "k8s-key-1")
        .audience("gamja-sts")
        .jwks_path("/openid/v1/jwks")
        .start()
        .await;
    let issuer = idp.issuer.clone();
    let signing_key = idp.signing_key();

    // 2. Open an in-process IdVaultService trusting the mock K8s OIDC issuer.
    let agent = matches!(case, Enrollment::Publication | Enrollment::Lifecycle)
        .then(publication::Agent::start)
        .transpose()?;
    let (ids, table_port, platform_tables) = if let Some(agent) = &agent {
        let remote = Arc::new(agent.vault.pooled_platform_table());
        (
            ensure_vault_tables(remote.as_ref(), remote.as_ref())?,
            remote.clone() as Arc<dyn TablePort>,
            PlatformTableClient::from_unified(remote),
        )
    } else {
        let mem = Arc::new(MemTable::default());
        (
            ensure_vault_tables(mem.as_ref(), mem.as_ref())?,
            mem.clone() as Arc<dyn TablePort>,
            PlatformTableClient::from_unified(mem),
        )
    };
    let mut auth_cfg = AuthConfig::new("http://127.0.0.1:8084")?;
    auth_cfg.network.allow_insecure_loopback = true;
    auth_cfg.authz.security_max_staleness_secs = 3600;
    if case == Enrollment::Primary {
        auth_cfg.providers.oidc = Some(idp.oidc_config());
    }
    let setup = agent
        .as_ref()
        .map(|a| PlatformTableClient::from_unified(a.inner.node.table_router().expect("router")));
    ensure_auth_platform_tables(setup.unwrap_or_else(|| platform_tables.clone())).await?;
    let authority = Authority::new(platform_tables.clone(), auth_cfg).await?;
    let ext = authority.active_external_auth();
    authority.publish_registration(0, &ext).await?;
    if case != Enrollment::Primary {
        let bindings = if case == Enrollment::Unbound {
            vec![]
        } else {
            vec![OperatorBinding {
                cluster_uid: "cluster-a".into(),
                namespace: if case == Enrollment::OtherNamespace {
                    "tenant-b"
                } else {
                    "tenant-a"
                }
                .into(),
                service_account: OPERATOR_SERVICE_ACCOUNT.into(),
                audience: "gamja-sts".into(),
                account: "acme".into(),
                role_arn: if case == Enrollment::OtherRole {
                    "arn:gamja:iam::acme:role/TenantBRole"
                } else {
                    "arn:gamja:iam::acme:role/TenantARole"
                }
                .into(),
            }]
        };
        replace_cluster_oidc_issuer(&authority, issuer.clone(), bindings).await?;
    }
    let unseal = Arc::new(StaticAutoUnseal::from_bytes([0x22u8; 32]));
    let svc = IdVaultService::new(
        VaultStore::new(table_port, ids),
        authority,
        unseal,
        IdVaultConfig {
            issuer: "https://id.gamja.test".to_owned(),
            region: "us-east-1".to_owned(),
            admin_token: Some("adm-tok".to_owned().into()),
            allow_loopback_webhooks: true,
            ..IdVaultConfig::default()
        },
        Some(Arc::new(InMemoryMailSender::default())),
    );
    let svc = match &agent {
        Some(agent) => svc.with_stack_pool(agent.vault.clone()),
        None => svc,
    };
    svc.bootstrap_auto_unseal()?;

    let mut actions = vec!["s3:*"];
    if agent.is_some() {
        actions.extend(["stack:*", "sqs:*"]);
    }
    if case == Enrollment::Lifecycle {
        actions.extend([
            "secretsmanager:CreateSecret",
            "secretsmanager:GetSecretValue",
            "secretsmanager:PutSecretValue",
            "secretsmanager:DescribeSecret",
            "secretsmanager:DeleteSecret",
        ]);
    }
    upsert_namespace_and_policy(&svc, "acme", "stack-rw", &actions)?;
    for (role_name, allowed_ns) in [("TenantARole", "tenant-a"), ("TenantBRole", "tenant-b")] {
        upsert_web_identity_role(
            &svc,
            "acme",
            role_name,
            json!(format!("system:serviceaccount:{allowed_ns}:gamja-stack")),
            "stack-rw",
        )?;
    }
    svc.authority.sync_authz_epoch()?;

    // 3. Serve the in-process IdVaultService over loopback HTTP for WebIdentityProvider.
    let sts_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let sts_endpoint = format!("http://{}", sts_listener.local_addr()?);
    let (sts_stop, sts_stopping) = watch::channel(false);
    let sts_svc = svc.clone();
    let sts_task = tokio::spawn(serve_api_http(
        sts_listener,
        None,
        HttpServerConfig::api(4, Duration::from_secs(5), Duration::from_millis(200)),
        sts_stopping,
        move |req, peer| {
            let svc = sts_svc.clone();
            async move {
                id_vault::http::handle_hyper_request(svc, req, peer.map(|a| a.ip()), None).await
            }
        },
    ));

    // 4. Mock Kubernetes API server that mints a real EdDSA JWT for the requested namespace's SA.
    let (mock_service, mut handle) = mock::pair::<Request<KubeBody>, Response<KubeBody>>();
    let kube_client = Client::new(mock_service, "gamja-system");
    let issuer_for_k8s = issuer.clone();
    let k8s_task = tokio::spawn(async move {
        while let Some((req, send)) = handle.next_request().await {
            let path = req.uri().path().to_owned();
            let ns = path
                .strip_prefix("/api/v1/namespaces/")
                .and_then(|rest| rest.split('/').next())
                .expect("namespace segment");
            let body_bytes = req.into_body().collect().await.expect("body").to_bytes();
            let token_req: TokenRequest =
                serde_json::from_slice(&body_bytes).expect("TokenRequest");
            send.send_response(mint_token_response(
                &issuer_for_k8s,
                &signing_key,
                now_secs(),
                ns,
                OPERATOR_SERVICE_ACCOUNT,
                token_req,
            ));
        }
    });

    // 5. Allowed namespace receives valid ASIA... session credentials; mismatched namespace is denied.
    let creds = Arc::new(NamespaceCredentials::new(
        kube_client.clone(),
        HttpClient::new(HttpClientConfig::default())?,
        sts_endpoint.clone(),
        "gamja-sts",
    ));

    let session = creds
        .credentials_for("tenant-a", "arn:gamja:iam::acme:role/TenantARole")
        .await
        .expect("allowed namespace must receive STS session credentials");
    assert!(
        session.access_key_id.starts_with("ASIA"),
        "expected ASIA temporary key, got {}",
        session.access_key_id
    );
    assert!(session.session_token.is_some());
    if let Some(agent) = agent {
        let other = NamespaceCredentials::new(
            kube_client,
            HttpClient::new(HttpClientConfig::default())?,
            sts_endpoint.clone(),
            "gamja-sts",
        );
        Box::pin(publication::exercise(
            agent,
            &svc,
            &creds,
            &other,
            &sts_endpoint,
            case == Enrollment::Lifecycle,
        ))
        .await?;
        let _ = sts_stop.send(true);
        idp.shutdown().await;
        k8s_task.abort();
        return Ok(());
    }
    use auth::sigv4::{SigV4Request, SigV4Signer, stack::StackVerifier};
    use contracts::stack_rpc::{self, mutation::ServiceReply};
    use stack::engine::*;
    use transport::public_client::PublicClient;

    struct Attempt(StackTarget);
    #[async_trait::async_trait]
    impl MutationFence for Attempt {
        fn target(&self) -> &StackTarget {
            &self.0
        }
        fn lease(&self) -> Lease {
            Lease {
                holder: "one".into(),
                token: "attempt".into(),
                expires_at_ms: u64::MAX,
            }
        }
        async fn checkpoint(&self) -> std::result::Result<(), StateError> {
            Ok(())
        }
    }
    let account = if case == Enrollment::ForeignAccount {
        "foreign"
    } else {
        "acme"
    };
    let fence = Arc::new(Attempt(StackTarget::new(account, "catalog", "branch/test")));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let endpoint = format!("http://{}", listener.local_addr()?);
    let (stop, stopping) = watch::channel(false);
    let (seen, mut decisions) = mpsc::unbounded_channel();
    let owner = svc.clone();
    let expected = fence.clone();
    let server = tokio::spawn(serve_api_http(
        listener,
        None,
        HttpServerConfig::api(4, Duration::from_secs(5), Duration::from_millis(200)),
        stopping,
        move |req, _| {
            let svc = owner.clone();
            let tables = platform_tables.clone();
            let expected = expected.clone();
            let seen = seen.clone();
            async move {
                let (parts, body) = req.into_parts();
                let bytes = body.collect().await.expect("driver body").to_bytes();
                let result = svc
                    .authority
                    .authorize_stack(
                        SigV4Request {
                            method: parts.method.as_str(),
                            path: parts.uri.path(),
                            query: parts.uri.query().unwrap_or_default(),
                            headers: &parts.headers,
                            body: &bytes,
                        },
                        &StackVerifier {
                            region: "us-east-1",
                            services: &["s3"],
                            max_clock_skew_secs: 300,
                            sync_deadline_ms: u64::MAX,
                        },
                        auth::authz::AuthzRequest::new(
                            contracts::iam_actions::s3::CREATE_BUCKET,
                            "arn:aws:s3:::orders",
                        ),
                        |_, _| async { Ok(None) },
                    )
                    .await;
                seen.send(result.is_ok()).expect("record admission");
                let Ok(allow) = result else {
                    return Response::builder()
                        .status(StatusCode::FORBIDDEN)
                        .body(Full::new(Bytes::new()))
                        .expect("denial");
                };
                assert!(allow.guards().is_operator());
                assert_eq!(&allow.context().target, expected.target());
                assert_eq!(allow.context().lease, expected.lease());
                assert_eq!(allow.context().operation_id, "ab".repeat(32));
                let id = publish_driver_bucket(&tables, allow).expect("commit ownership");
                Response::new(Full::new(Bytes::from(
                    stack_rpc::encode(&ServiceReply::Published(id)).expect("receipt"),
                )))
            }
        },
    ));
    let client = PublicClient::new(
        &endpoint,
        "us-east-1",
        creds
            .for_namespace("tenant-a", "arn:gamja:iam::acme:role/TenantARole")
            .expect("provider"),
        Arc::new(SigV4Signer),
        HttpClient::new(HttpClientConfig::default())?,
    )
    .expect("edge client");
    let drivers = stack_client::DriverSet::standard(Arc::new(client));
    let node = ResourceNode::new(
        ResourceAddr::new(ResourceKind::Bucket, "orders"),
        "orders",
        json!({"name":"orders"}),
        vec![],
        DeletionPolicy::Delete,
        false,
    )
    .expect("bucket");
    let published = drivers
        .get(ResourceKind::Bucket)
        .expect("standard driver")
        .create(&node, &[], &Digest("ab".repeat(32)), fence.as_ref())
        .await;
    assert_eq!(decisions.try_recv(), Ok(allowed), "{case:?}");
    let row = svc.authority.authz_store().get_bucket_owner("orders")?;
    if allowed {
        let owner = row.expect("owner must be durable");
        assert_eq!(owner.owner_namespace, "acme");
        assert_eq!(
            owner.active_instance("orders")?.id(),
            published.expect("signed create").0
        );
    } else {
        assert!(published.is_err());
        assert!(row.is_none());
    }
    let _ = stop.send(true);
    server.await.expect("driver server").expect("shutdown");

    let denied = creds
        .credentials_for("tenant-a", "arn:gamja:iam::acme:role/TenantBRole")
        .await
        .expect_err("role trusting another namespace must be denied");
    assert!(
        matches!(denied, IdentityError::Denied { .. }),
        "expected IdentityError::Denied, got {denied:?}"
    );

    let _ = sts_stop.send(true);
    let _ = sts_task.await;
    idp.shutdown().await;
    k8s_task.abort();
    Ok(())
}

#[tokio::test]
async fn config_validation_jitter_and_probe_metrics_endpoints() -> Result<()> {
    let cfg = OperatorConfig::from_toml_str(
        r#"
        gamja_endpoint = "https://sts.gamja.example.com"
        region = "us-east-1"
        sts_audience = "gamja-sts"
        "#,
    )?;
    assert_eq!(cfg.bind.to_string(), "127.0.0.1:8080");
    assert!(cfg.probe_tls_dir.is_none());
    assert!(
        OperatorConfig::from_toml_str(
            "gamja_endpoint = \"https://sts.gamja.example.com\"\nbind = \"0.0.0.0:8080\""
        )
        .is_err()
    );
    assert_eq!(cfg.resync_interval_s, 300);
    assert_eq!(cfg.max_concurrent_reconciles, 8);
    assert_eq!(cfg.lease_name, "gamja-operator-leader");
    assert_eq!(cfg.lease_duration_s, 15);
    assert_eq!(cfg.renew_period_s, 5);
    for seed in 0..32u64 {
        let d = cfg.jittered_resync_interval(seed);
        assert!(d >= Duration::from_secs(270) && d <= Duration::from_secs(330));
    }

    for endpoint in [
        "https://sts.gamja.example.com:8443/",
        "https://sts.gamja.example.com:65535",
        "http://127.1.2.3:8443",
        "http://[::1]:8443/",
    ] {
        OperatorConfig::from_toml_str(&format!("gamja_endpoint = {endpoint:?}"))?;
    }
    for endpoint in [
        "",
        "http://gamja.example.com",
        "http://localhost",
        "http://127.0.0.1.example.com",
        "https://",
        "https://sts.gamja.example.com/sts",
        "https://sts.gamja.example.com/?q=1",
        "https://sts.gamja.example.com/#fragment",
        "https://user@sts.gamja.example.com",
        "https://sts.gamja.example.com:0",
        "https://sts.gamja.example.com:65536",
    ] {
        assert!(
            OperatorConfig::from_toml_str(&format!("gamja_endpoint = {endpoint:?}")).is_err(),
            "{endpoint:?} must fail startup config validation"
        );
    }
    assert!(
        OperatorConfig::from_toml_str(
            r#"
            gamja_endpoint = "https://gamja.example.com"
            lease_duration_s = 10
            renew_period_s = 10
            "#
        )
        .is_err()
    );

    // Verify /healthz, /readyz, and /metrics (with reconcile_total and reconcile_duration_seconds).
    let metrics = Arc::new(OperatorMetrics::new());
    let server = OperatorHttpServer::start(
        SocketAddr::new(cfg.bind.ip(), 0),
        cfg.probe_tls_dir.as_deref(),
        metrics.clone(),
    )
    .await?;
    let base = format!("http://{}", server.addr());
    let http = HttpClient::new(HttpClientConfig::default())?;

    let health = http
        .send(HttpRequest::get(format!("{base}/healthz")))
        .await?;
    assert_eq!(health.status, StatusCode::OK);

    let not_ready = http
        .send(HttpRequest::get(format!("{base}/readyz")))
        .await?;
    assert_eq!(not_ready.status, StatusCode::SERVICE_UNAVAILABLE);

    metrics.set_ready(true);
    metrics.set_leader(true);
    metrics.record_reconcile("GamjaStack", "ok", Duration::from_millis(42));

    let ready = http
        .send(HttpRequest::get(format!("{base}/readyz")))
        .await?;
    assert_eq!(ready.status, StatusCode::OK);

    let prom = http
        .send(HttpRequest::get(format!("{base}/metrics")))
        .await?;
    assert_eq!(prom.status, StatusCode::OK);
    let text = String::from_utf8(prom.body.to_vec()).expect("utf8 metrics");
    assert!(text.contains("reconcile_total{kind=\"GamjaStack\",result=\"ok\"} 1"));
    assert!(text.contains("reconcile_duration_seconds_bucket{kind=\"GamjaStack\",le=\"0.05\"} 1"));
    assert!(text.contains("reconcile_duration_seconds_count{kind=\"GamjaStack\"} 1"));
    assert!(text.contains("gamja_operator_leader 1"));

    server.shutdown().await?;
    let _ = now_ms();
    Ok(())
}

#[test]
fn scrape_escapes_counter_and_cumulative_histogram_labels() {
    let metrics = OperatorMetrics::new();
    for millis in [5, 10, 11000] {
        metrics.record_reconcile("a\"\\\n", "b\n", Duration::from_millis(millis));
    }
    let text = metrics.render_prometheus();
    for line in [
        r#"reconcile_total{kind="a\"\\\n",result="b\n"} 3"#,
        r#"reconcile_duration_seconds_bucket{kind="a\"\\\n",le="0.005"} 1"#,
        r#"reconcile_duration_seconds_bucket{kind="a\"\\\n",le="0.01"} 2"#,
        r#"reconcile_duration_seconds_bucket{kind="a\"\\\n",le="+Inf"} 3"#,
        r#"reconcile_duration_seconds_sum{kind="a\"\\\n"} 11.015000"#,
        r#"reconcile_duration_seconds_count{kind="a\"\\\n"} 3"#,
    ] {
        assert!(text.lines().any(|actual| actual == line), "{line}");
    }
}

#[test]
fn reconcile_classifies_typed_denials_and_preserves_state_fallbacks() {
    use gamja_operator::reconcile::{APPLY, DENIED, PLAN, deploy_error, engine_error_reason};
    use stack::{
        deploy::DeployError,
        engine::{
            DriverError, EngineError, FailedChange, PhysicalId, PhysicalName, PlanError,
            ResourceAddr, ResourceKind, StateError,
        },
    };
    let addr = ResourceAddr::new(ResourceKind::Queue, "work");
    let immutable = PlanError::ImmutableChange {
        addr: ResourceAddr::new(ResourceKind::Bucket, "orders"),
        fields: vec!["/physical".into()],
    };
    let not_owned = PlanError::NotOwned {
        addr: ResourceAddr::new(ResourceKind::Bucket, "foreign"),
        physical: PhysicalName("foreign-live".into()),
        existing_id: PhysicalId("2:1".into()),
    };
    for (err, expected_reason, expected_msg) in [
        (
            DeployError::ApplyFailed(FailedChange {
                addr: addr.clone(),
                error: "neutral failure text".into(),
                access_denied: true,
            }),
            DENIED,
            DENIED.to_owned(),
        ),
        (
            DeployError::ApplyFailed(FailedChange {
                addr: addr.clone(),
                error: "AccessDenied: forbidden".into(),
                access_denied: false,
            }),
            APPLY,
            format!("mutation failed for {addr}"),
        ),
        (
            DeployError::ApplyFailed(FailedChange {
                addr: addr.clone(),
                error: "ordinary failure".into(),
                access_denied: false,
            }),
            APPLY,
            format!("mutation failed for {addr}"),
        ),
        (
            DeployError::Engine(EngineError::Driver {
                addr: addr.clone(),
                source: DriverError::AccessDenied {
                    action: "sqs:CreateQueue".into(),
                    arn: "arn:gamja:sqs:us-east-1:acme:work".into(),
                },
            }),
            DENIED,
            "driver error for `queue.work`: AccessDenied for sqs:CreateQueue on arn:gamja:sqs:us-east-1:acme:work".into(),
        ),
        (
            DeployError::State(StateError::Unauthorized("401".into())),
            APPLY,
            "state store error: 401".into(),
        ),
        (
            DeployError::State(StateError::AccessDenied("403".into())),
            APPLY,
            "state store error: 403".into(),
        ),
        (
            DeployError::Engine(EngineError::PlanErrors(vec![
                immutable.clone(),
                not_owned.clone(),
            ])),
            "ImmutableChange",
            format!("{immutable}; {not_owned}"),
        ),
    ] {
        let got = deploy_error(err);
        assert_eq!(got.reason, expected_reason);
        assert_eq!(got.message, expected_msg);
    }
    let driver_denied = EngineError::Driver {
        addr,
        source: DriverError::AccessDenied {
            action: "sqs:CreateQueue".into(),
            arn: "arn:gamja:sqs:us-east-1:acme:work".into(),
        },
    };
    assert_eq!(engine_error_reason(&driver_denied, APPLY), DENIED);
    for (err, fallback, expected) in [
        (
            EngineError::State(StateError::Unauthorized("401".into())),
            PLAN,
            PLAN,
        ),
        (
            EngineError::State(StateError::AccessDenied("403".into())),
            APPLY,
            APPLY,
        ),
        (
            EngineError::PlanErrors(vec![not_owned, immutable]),
            APPLY,
            "NotOwned",
        ),
        (EngineError::PlanErrors(vec![]), APPLY, PLAN),
    ] {
        assert_eq!(engine_error_reason(&err, fallback), expected);
    }
}

#[tokio::test]
async fn identity_cache_refreshes_ties_and_expires_at_one_hour() -> Result<()> {
    let (service, _handle) = mock::pair::<Request<KubeBody>, Response<KubeBody>>();
    let clock = ManualClock::arc(0);
    let cache = NamespaceCredentials::with_clock(
        Client::new(service, "gamja-system"),
        HttpClient::new(HttpClientConfig::default())?,
        "http://127.0.0.1:8080",
        "gamja-sts",
        clock.clone(),
    );
    let get = |ns: &str| {
        cache
            .for_namespace(ns, "arn:gamja:iam::acme:role/Stack")
            .expect("provider")
    };
    let first = get("first");
    let second = get("second");
    for idx in 2..1024 {
        get(&format!("tenant-{idx}"));
    }
    for _ in 0..1024 {
        assert!(Arc::ptr_eq(&first, &get("first")));
    }
    get("overflow");
    assert_eq!(cache.cached_len(), 1024);
    assert!(Arc::ptr_eq(&first, &get("first")));
    assert!(!Arc::ptr_eq(&second, &get("second")));
    clock.advance_secs(3599);
    assert!(Arc::ptr_eq(&first, &get("first")));
    clock.advance_secs(1);
    assert_eq!(cache.evict_idle(), 1023);
    clock.advance_secs(3598);
    assert_eq!(cache.evict_idle(), 0);
    clock.advance_secs(1);
    assert!(!Arc::ptr_eq(&first, &get("first")));
    assert_eq!(cache.cached_len(), 1);
    Ok(())
}

fn probe_runtime(client: Client, bind: &str) -> Result<OperatorRuntime> {
    Ok(OperatorRuntime::new(
        client,
        base_operator_config("operator", bind),
        HttpClient::new(HttpClientConfig::default())?,
    ))
}

#[tokio::test(start_paused = true)]
async fn http_startup_rejection_prevents_election() -> Result<()> {
    let store = MockLeaseStore::new();
    let (client, task) = spawn_uniform_lease_api(store.clone(), Duration::ZERO);
    let runtime = probe_runtime(client, "0.0.0.0:0")?;
    let metrics = runtime.metrics();
    let (_stop, shutdown) = watch::channel(false);
    let err = tokio::time::timeout(Duration::from_secs(1), runtime.run_until(vec![], shutdown))
        .await
        .expect("runtime exits")
        .unwrap_err();
    assert!(matches!(err, model::Error::InvalidArgument(_)));
    assert!(!metrics.is_ready());
    assert_eq!(store.lock().version, 0);
    task.abort();
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn http_failure_revokes_term_and_normal_shutdown_drains() -> Result<()> {
    for fail in [true, false] {
        let store = MockLeaseStore::new();
        let (client, task) = spawn_uniform_lease_api(store.clone(), Duration::ZERO);
        let runtime = probe_runtime(client, "127.0.0.1:0")?;
        let metrics = runtime.metrics();
        let addr = "127.0.0.1:0".parse().unwrap();
        let (fail_tx, fail_rx) = tokio::sync::oneshot::channel();
        let server = if fail {
            OperatorHttpServer::spawn(addr, move |_stopping| async move {
                fail_rx.await.unwrap();
                Err(model::Error::backend_message("injected accept failure"))
            })
            .await?
        } else {
            runtime.start_http_server().await?
        };
        let (stop, shutdown) = watch::channel(false);
        let (tx, mut events) = mpsc::unbounded_channel();
        let run = tokio::spawn(runtime.run_with_server(
            vec![Box::new(PendingController(tx))],
            shutdown,
            server,
        ));
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), events.recv())
                .await
                .unwrap(),
            Some(true)
        );
        assert!(metrics.is_ready() && metrics.is_leader());
        if fail {
            fail_tx.send(()).unwrap();
        } else {
            stop.send(true).unwrap();
        }
        let result = tokio::time::timeout(Duration::from_secs(1), run)
            .await
            .expect("runtime exits")
            .unwrap();
        if fail {
            assert!(
                result
                    .unwrap_err()
                    .to_string()
                    .contains("injected accept failure")
            );
        } else {
            result?;
        }

        assert!(!metrics.is_ready() && !metrics.is_leader());
        assert_eq!(events.try_recv(), Ok(false));
        tokio::time::advance(Duration::from_secs(10)).await;
        assert_eq!(store.lock().version, 1);
        task.abort();
    }
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn delayed_follower_snapshot_cannot_preempt_a_renewing_leader() -> Result<()> {
    for (lease_duration_s, renew_period_s) in [(3, 1), (15, 5)] {
        let store = MockLeaseStore::new();
        let (client_a, task_a) = spawn_uniform_lease_api(store.clone(), Duration::ZERO);
        let (service, mut api) = mock::pair::<Request<KubeBody>, Response<KubeBody>>();
        let client_b = Client::new(service, "gamja-system");
        let config = base_operator_config("replica-b", "127.0.0.1:0");
        let a = OperatorRuntime::new(
            client_a,
            OperatorConfig {
                lease_duration_s,
                renew_period_s,
                holder_identity: "replica-a".into(),
                ..config.clone()
            },
            HttpClient::new(HttpClientConfig::default())?,
        );
        let b = OperatorRuntime::new(
            client_b,
            config,
            HttpClient::new(HttpClientConfig::default())?,
        );
        let (stop, shutdown) = watch::channel(false);
        let (tx_a, mut events_a) = mpsc::unbounded_channel();
        let (tx_b, mut events_b) = mpsc::unbounded_channel();
        let start = Instant::now();
        let run_b =
            tokio::spawn(b.run_until(vec![Box::new(PendingController(tx_b))], shutdown.clone()));
        let (get, reply) = api.next_request().await.unwrap();
        assert_eq!(get.method(), Method::GET);
        sleep_until(start + Duration::from_millis(1700)).await;
        let run_a = tokio::spawn(a.run_until(vec![Box::new(PendingController(tx_a))], shutdown));
        assert_eq!(events_a.recv().await, Some(true));
        sleep_until(start + Duration::from_millis(1800)).await;
        assert_eq!(store.lock().version, 1);
        reply.send_response(handle_lease_request(
            &store,
            get.method(),
            get.uri().path(),
            &[],
        ));
        let (get, reply) = api.next_request().await.unwrap();
        assert_eq!(get.method(), Method::GET);
        assert_eq!(store.lock().version, 1);
        reply.send_response(handle_lease_request(
            &store,
            get.method(),
            get.uri().path(),
            &[],
        ));
        // A replacement before the incumbent's first renewal would overlap its term.
        assert!(
            timeout_at(start + Duration::from_millis(2700), api.next_request())
                .await
                .is_err()
        );
        assert!(events_a.try_recv().is_err() && events_b.try_recv().is_err());
        stop.send(true).unwrap();
        run_a.await.unwrap()?;
        run_b.await.unwrap()?;
        task_a.abort();
    }
    Ok(())
}

struct LocalService;

impl transport::http_client::HostResolver for LocalService {
    fn resolve<'a>(
        &'a self,
        host: &'a str,
        port: u16,
        https: bool,
    ) -> transport::http_client::ResolveFuture<'a> {
        assert!(https);
        assert_eq!(host, "test-operator.storage.svc");
        Box::pin(async move { Ok(vec![SocketAddr::from((Ipv4Addr::LOCALHOST, port))]) })
    }
}

fn render_operator(
    namespace: &str,
    extra: &[&str],
) -> std::result::Result<Vec<serde_json::Value>, Box<dyn std::error::Error>> {
    use serde::Deserialize;
    use serde_json::Value;
    let output = std::process::Command::new("helm")
        .args([
            "template",
            "test",
            "../../tools/deploy/helm/charts/operator",
            "--namespace",
            namespace,
            "--kube-version",
            "1.33.0",
            "--set",
            "config.gamjaEndpoint=https://sts.gamja.example.com",
            "--set",
            "serviceMonitor.enabled=true",
            "--set",
            "config.clusterUID=cluster-a",
        ])
        .args(extra)
        .output()?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let docs = serde_yaml_ng::Deserializer::from_slice(&output.stdout)
        .map(Value::deserialize)
        .collect::<std::result::Result<Vec<_>, _>>()?;
    Ok(docs)
}

#[tokio::test(start_paused = true)]
async fn recreate_fences_old_15_5_get_before_new_3_1_term()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    let docs = render_operator(
        "gamja-system",
        &[
            "--set",
            "leaderElection.leaseDurationSeconds=3,leaderElection.renewPeriodSeconds=1",
        ],
    )?;
    let deployment = docs.iter().find(|d| d["kind"] == "Deployment").unwrap();
    let config_map = docs
        .iter()
        .find(|d| d["data"]["operator.toml"].is_string())
        .unwrap();
    let volumes = deployment["spec"]["template"]["spec"]["volumes"]
        .as_array()
        .unwrap();
    let mount = volumes.iter().find(|v| v["name"] == "config").unwrap();
    assert_eq!(mount["configMap"]["name"], config_map["metadata"]["name"]);
    let defaults = render_operator("gamja-system", &[])?;
    assert!(!defaults.iter().any(
        |d| d["kind"] == "ConfigMap" && d["metadata"]["name"] == config_map["metadata"]["name"]
    ));
    let config = config_map["data"]["operator.toml"].as_str().unwrap();
    let mut config = OperatorConfig::from_toml_str(config)?;
    config.holder_identity = "new".into();
    config.bind = "127.0.0.1:0".parse()?;
    config.probe_tls_dir = None;
    let store = MockLeaseStore::new();
    let (client, api) = spawn_uniform_lease_api(store.clone(), Duration::ZERO);
    let runtime = OperatorRuntime::new(
        client,
        config,
        HttpClient::new(HttpClientConfig::default())?,
    );
    let (stop, shutdown) = watch::channel(false);
    let (tx, mut events) = mpsc::unbounded_channel();

    let start = Instant::now();
    sleep_until(start + Duration::from_millis(1700)).await;
    let run = tokio::spawn(runtime.run_until(vec![Box::new(PendingController(tx))], shutdown));
    assert_eq!(events.recv().await, Some(true));
    sleep_until(start + Duration::from_millis(1800)).await;
    assert_eq!(store.lock().version, 1);

    // Under RollingUpdate the GET from zero survives and the conditional
    // PUT succeeds at 2s while the new controller is live. Recreate discards
    // that GET. A rollback starts a fresh 15/5 process after the 3/1 holder exits.
    let get_start = if deployment["spec"]["strategy"]["type"] == "Recreate" {
        sleep_until(start + Duration::from_secs(2)).await;
        assert!(events.try_recv().is_err());
        stop.send(true)?;
        run.await??;
        let end = Instant::now();
        tokio::time::advance(Duration::from_millis(100)).await;
        end
    } else {
        start
    };

    let (client, old_api) = spawn_uniform_lease_api(store.clone(), Duration::ZERO);
    let leases = kube::Api::<Lease>::namespaced(client, "gamja-system");
    let name = "gamja-operator-leader";
    // Model a pre-upgrade 15/5 follower. Its snapshot may arrive up to
    // 2.5s after GET start, but the TTL runs from the start of that GET.
    let observed = leases.get(name).await?;
    assert!(Instant::now() < get_start + Duration::from_millis(2500));
    assert_eq!(observed.metadata.resource_version.as_deref(), Some("1"));
    let ttl = observed.spec.unwrap().lease_duration_seconds.unwrap();
    assert_eq!(ttl, 2);
    let expires = get_start + Duration::from_secs(ttl.cast_unsigned().into());
    sleep_until(expires).await;
    let mut current = leases.get(name).await?;
    assert_eq!(
        current.metadata.resource_version,
        observed.metadata.resource_version
    );
    let spec = current.spec.as_mut().unwrap();
    spec.holder_identity = Some("old".into());
    spec.lease_duration_seconds = Some(10);
    let controller_stopped = events.try_recv();
    let replaced = leases.replace(name, &Default::default(), &current).await?;
    assert_eq!(replaced.metadata.resource_version.as_deref(), Some("2"));
    assert_eq!(
        replaced.spec.unwrap().holder_identity.as_deref(),
        Some("old")
    );
    assert_eq!(store.lock().last_replace, Some(expires));

    assert_eq!(controller_stopped, Ok(false), "overlapping terms");
    api.abort();
    old_api.abort();
    Ok(())
}

#[tokio::test]
async fn rendered_operator_probes_and_scrape_reach_the_runtime()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    let docs = render_operator("storage", &[])?;
    let doc = |kind: &str| {
        docs.iter()
            .find(|d| d["kind"] == kind)
            .expect("rendered resource")
    };
    let config = docs
        .iter()
        .find_map(|d| d["data"]["operator.toml"].as_str())
        .expect("operator.toml");
    let mut cfg = OperatorConfig::from_toml_str(config)?;
    assert_eq!(cfg.bind.to_string(), "0.0.0.0:8080");
    let pod = &doc("Deployment")["spec"]["template"]["spec"];
    let container = &pod["containers"][0];
    let secret = doc("Secret");
    let mount = &container["volumeMounts"][0];
    assert_eq!(
        mount["mountPath"],
        cfg.probe_tls_dir.as_deref().unwrap().to_str().unwrap()
    );
    assert_eq!(mount["name"], pod["volumes"][0]["name"]);
    assert_eq!(
        pod["volumes"][0]["secret"]["secretName"],
        secret["metadata"]["name"]
    );
    let dir = tempfile::tempdir()?;
    for name in ["ca.crt", "tls.crt", "tls.key"] {
        let pem = base64::engine::general_purpose::STANDARD
            .decode(secret["data"][name].as_str().unwrap())?;
        model::fs::atomic_write(&dir.path().join(name), &pem, Some(0o600))?;
    }
    let monitor = &doc("ServiceMonitor")["spec"]["endpoints"][0];
    let ca_ref = &monitor["tlsConfig"]["ca"]["configMap"];
    let ca = docs
        .iter()
        .find(|d| d["kind"] == "ConfigMap" && d["metadata"]["name"] == ca_ref["name"])
        .unwrap();
    let pem = ca["data"][ca_ref["key"].as_str().unwrap()]
        .as_str()
        .unwrap();
    let http = HttpClient::new(HttpClientConfig {
        tls: TlsMode::Custom(pki::tls::client_tls_ca(pem.as_bytes())?),
        resolver: Some(Arc::new(LocalService)),
        ..Default::default()
    })?;
    let port = &container["ports"][0];
    let service = &doc("Service")["spec"]["ports"][0];
    assert_eq!(service["port"], cfg.bind.port());
    assert_eq!(port["containerPort"], cfg.bind.port());
    assert_eq!(port["name"], service["targetPort"]);
    assert_eq!(monitor["port"], service["name"]);
    assert_eq!(monitor["scheme"], "https");
    assert_eq!(monitor["path"], "/metrics");
    // Isolate the pod's mount and port in the host test process.
    cfg.probe_tls_dir = Some(dir.path().to_owned());
    cfg.bind.set_port(0);
    let (client, api) = spawn_uniform_lease_api(MockLeaseStore::new(), Duration::ZERO);
    let runtime = OperatorRuntime::new(client, cfg, HttpClient::new(HttpClientConfig::default())?);
    let server = runtime.start_http_server().await?;
    let plaintext = format!("http://127.0.0.1:{}/healthz", server.addr().port());
    let origin = format!(
        "https://{}:{}",
        monitor["tlsConfig"]["serverName"].as_str().unwrap(),
        server.addr().port()
    );
    let (stop, shutdown) = watch::channel(false);
    let task = tokio::spawn(runtime.run_with_server(vec![], shutdown, server));
    assert!(
        HttpClient::new(HttpClientConfig::default())?
            .send(HttpRequest::get(plaintext))
            .await
            .is_err()
    );
    for (kind, path) in [("livenessProbe", "/healthz"), ("readinessProbe", "/readyz")] {
        let probe = &container[kind]["httpGet"];
        assert_eq!(probe["scheme"], "HTTPS");
        assert_eq!(probe["port"], port["name"]);
        assert_eq!(probe["path"], path);
        assert_eq!(
            http.send(HttpRequest::get(format!("{origin}{path}")))
                .await?
                .status,
            StatusCode::OK
        );
    }
    let response = http
        .send(HttpRequest::get(format!("{origin}/metrics")))
        .await?;
    assert_eq!(response.status, StatusCode::OK);
    assert!(std::str::from_utf8(&response.body)?.contains("gamja_operator_leader"));
    stop.send(true)?;
    task.await??;
    api.abort();
    Ok(())
}

async fn assert_secret_ownership(client: &transport::public_client::PublicClient) {
    use gamja_operator::secret_resolver::{Failure, Resolver, Version};
    let a = Resolver {
        client,
        namespace: "tenant-a",
        cluster_uid: "cluster-a",
        uid: "cr-a",
    };
    let (mock_service, mut handle) = mock::pair::<Request<KubeBody>, Response<KubeBody>>();
    let kube = Client::new(mock_service, "wrong-default");
    let secret = json!({"secretKeyRef":{"name":"shop","key":"token"}});
    let input: stack::spec::StackSpec = serde_json::from_value(json!({
        "apiVersion":"stack.gamja.io/v1alpha1","name":"shop",
        "outputs":{"exportSecrets":{"PRIMARY":secret,"SECONDARY":secret}}
    }))
    .expect("secret references");
    let mut journal = std::collections::BTreeMap::new();
    #[derive(Default)]
    struct Records(Vec<String>);
    #[async_trait::async_trait]
    impl gamja_operator::secret_resolver::Checkpoint for Records {
        async fn save(
            &mut self,
            state: &std::collections::BTreeMap<String, Option<Version>>,
        ) -> std::result::Result<(), Failure> {
            self.0
                .push(serde_json::to_string(state).expect("serialize checkpoint"));
            Ok(())
        }
    }
    let mut checkpoints = Records::default();
    for (value, rev) in [
        ("secret-marker-one", 1),
        ("secret-marker-one", 1),
        ("secret-marker-two", 2),
    ] {
        let read = async {
            let (req, send) = handle.next_request().await.expect("one secret read");
            assert_eq!(req.uri().path(), "/api/v1/namespaces/tenant-a/secrets/shop");
            send.send_response(json_response(
                StatusCode::OK,
                &json!({
                    "apiVersion":"v1","kind":"Secret","metadata":{"name":"shop"},
                    "data":{"token":base64::engine::general_purpose::STANDARD.encode(value)}
                }),
            ));
        };
        let resolve = a.resolve(
            kube.clone(),
            stack::spec::validate(&input).expect("valid stack"),
            &mut journal,
            &mut checkpoints,
        );
        let (_, result) = tokio::join!(read, resolve);
        let output = result.expect("resolve references");
        let refs = &output.as_spec().outputs.export_secrets;
        assert_eq!(refs["PRIMARY"], refs["SECONDARY"]);
        stack::spec::ResolvedStackSpec::try_from(output).expect("only ARN references");
        assert_eq!(journal.len(), 1);
        assert_eq!(
            journal["k8s/tenant-a/shop/token"]
                .as_ref()
                .expect("checkpoint")
                .revision,
            rev
        );
    }
    let checkpoints = checkpoints.0;
    assert_eq!(checkpoints.len(), 3);
    assert!(checkpoints[0].contains("null"));
    assert!(!checkpoints.join("").contains("secret-marker"));
    // An ordinary secret remains unmanaged even if its bytes are identical.
    let unmanaged = "k8s/tenant-a/existing/token";
    let req = Request::post("/")
        .header("content-type", "application/x-amz-json-1.1")
        .header("x-amz-target", "secretsmanager.CreateSecret")
        .body(Bytes::from(
            json!({"Name":unmanaged,"SecretString":"identical"}).to_string(),
        ))
        .expect("request");
    client
        .call(transport::public_client::ServiceId::SecretsManager, req)
        .await
        .expect("ordinary create");
    assert_eq!(
        a.sync(unmanaged, None, b"identical").await,
        Err(Failure::Rejected)
    );
    let b = Resolver { uid: "cr-b", ..a };
    let c = Resolver {
        cluster_uid: "cluster-b",
        ..a
    };
    for (name, other) in [
        ("k8s/tenant-a/db/password", b),
        ("k8s/tenant-a/db/token", c),
    ] {
        let (left, right) = tokio::join!(
            a.sync(name, None, b"initial"),
            other.sync(name, None, b"initial")
        );
        let (winner, loser, first) = match (left, right) {
            (Ok(v), Err(_)) => (&a, &other, v),
            (Err(_), Ok(v)) => (&other, &a, v),
            (x, y) => panic!("expected one exclusive claim: {x:?} {y:?}"),
        };
        assert_eq!(first.1.revision, 1);
        assert_eq!(
            winner
                .sync(name, None, b"initial")
                .await
                .expect("recover create"),
            first
        );
        assert!(loser.sync(name, Some(&first.1), b"initial").await.is_err());
        assert!(loser.remove(name, &first.1).await.is_err());
        let next = winner
            .sync(name, Some(&first.1), b"rotated")
            .await
            .expect("rotate");
        assert_eq!(next.1.revision, 2);
        assert_eq!(
            winner
                .sync(name, Some(&first.1), b"rotated")
                .await
                .expect("recover rotation"),
            next
        );
        assert_eq!(winner.remove(name, &first.1).await, Err(Failure::Changed));
        let stale = Version {
            incarnation: "old".into(),
            revision: 2,
        };
        assert_eq!(winner.remove(name, &stale).await, Err(Failure::Changed));
        winner.remove(name, &next.1).await.expect("delete");
        winner
            .remove(name, &next.1)
            .await
            .expect("recover deletion");
        assert!(winner.sync(name, Some(&next.1), b"rotated").await.is_err());
    }
}

#[tokio::test(start_paused = true)]
async fn controller_watch_pipeline_subscribes_requeues_and_cancels_cleanly() -> Result<()> {
    use gamja_operator::{
        preview_controller::PreviewController, stack_controller::StackController,
    };
    use serde_json::Value;
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct WatchGuard(Arc<Mutex<BTreeMap<String, usize>>>, String);
    impl Drop for WatchGuard {
        fn drop(&mut self) {
            *self.0.lock().entry(self.1.clone()).or_default() -= 1;
        }
    }
    let watch_line = |v: Value| {
        Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "application/json")
            .body(KubeBody::from(format!("{v}\n").into_bytes()))
            .expect("watch line")
    };
    let expired = || {
        watch_line(
            json!({"type":"ERROR","object":{"kind":"Status","apiVersion":"v1","status":"Failure","reason":"Expired","code":410}}),
        )
    };

    for (is_preview, plural, kind) in [
        (false, "gamjastacks", "GamjaStack"),
        (true, "gamjapreviews", "GamjaPreview"),
    ] {
        let make_cr = |ns: &str, name: &str, uid: &str, sec: &str| {
            let outputs = if sec.is_empty() {
                json!({})
            } else {
                json!({"exportSecrets":{"TOKEN":{"secretKeyRef":{"name":sec,"key":"token"}}}})
            };
            let stack =
                json!({"apiVersion":"stack.gamja.io/v1alpha1","name":name,"outputs":outputs});
            let spec = if is_preview {
                json!({"stack":stack,"appServiceAccount":"preview-app"})
            } else {
                stack
            };
            json!({"apiVersion":"stack.gamja.io/v1alpha1","kind":kind,"metadata":{"uid":uid,"resourceVersion":"1","name":name,"namespace":ns,"generation":1},"spec":spec})
        };
        let list_json = |rv: &str, items: Vec<Value>| json!({"apiVersion":"stack.gamja.io/v1alpha1","kind":format!("{kind}List"),"metadata":{"resourceVersion":rv},"items":items});
        let sec_obj = |name: &str, rv: &str, own: bool| {
            let mut m = json!({"name":name,"namespace":"tenant-a","resourceVersion":rv});
            if own {
                m["ownerReferences"] = json!([{"apiVersion":"stack.gamja.io/v1alpha1","kind":kind,"name":"shop","uid":"u1","controller":true}]);
            }
            json!({"apiVersion":"v1","kind":"Secret","metadata":m})
        };
        let cr_prefix = format!("/apis/stack.gamja.io/v1alpha1/namespaces/tenant-a/{plural}/");
        let cr_path = format!("{cr_prefix}shop");
        let (pp, sp, cm) = (
            format!("/apis/stack.gamja.io/v1alpha1/{plural}"),
            "/api/v1/namespaces/tenant-a/secrets",
            "/api/v1/namespaces/tenant-a/configmaps",
        );
        let (rec_tx, mut rec_rx) = mpsc::unbounded_channel::<String>();
        let (prim_tx, prim_rx) = mpsc::unbounded_channel::<Response<KubeBody>>();
        let (sec_tx, sec_rx) = mpsc::unbounded_channel::<Response<KubeBody>>();
        let (cm_tx, cm_rx) = mpsc::unbounded_channel::<Response<KubeBody>>();
        let cm_sib = cm_tx.clone();
        let (evt_tx, mut evt_rx) = mpsc::unbounded_channel::<&'static str>();
        let (prim_state_tx, mut prim_state_rx) = watch::channel((0usize, String::new()));
        let uid_by_path = Arc::new(Mutex::new(BTreeMap::<String, String>::new()));
        let rec_log = Arc::new(Mutex::new(Vec::<(String, String, usize, String)>::new()));
        let (prim_rx, sec_rx, cm_rx) = (
            Arc::new(tokio::sync::Mutex::new(prim_rx)),
            Arc::new(tokio::sync::Mutex::new(sec_rx)),
            Arc::new(tokio::sync::Mutex::new(cm_rx)),
        );
        let cur_list = Arc::new(Mutex::new(list_json(
            "1",
            vec![make_cr("tenant-a", "shop", "u1", "source")],
        )));
        let once_list = Arc::new(Mutex::new(None::<Value>));
        let sec_list = Arc::new(Mutex::new(
            json!({"apiVersion":"v1","kind":"SecretList","metadata":{"resourceVersion":"1"},"items":[]}),
        ));
        let err_next = Arc::new(AtomicUsize::new(0));
        let hold_next = Arc::new(AtomicUsize::new(0));
        let p2_gate = Arc::new(tokio::sync::Notify::new());
        let (list_hold_tx, list_hold_rx) = watch::channel(false);
        let (gap_cm_tx, gap_cm_rx) = watch::channel(true);
        let gap_secs = Arc::new(Mutex::new(BTreeMap::<String, Value>::new()));
        let lm = Arc::new(std::array::from_fn::<_, 4, _>(|_| AtomicUsize::new(0)));
        let starts = Arc::new(Mutex::new(BTreeMap::<String, usize>::new()));
        let active = Arc::new(Mutex::new(BTreeMap::<String, usize>::new()));
        let (st, ac, cl) = (starts.clone(), active.clone(), cur_list.clone());
        let (ol, sl, gs) = (once_list.clone(), sec_list.clone(), gap_secs.clone());
        let (ef, hf) = (err_next.clone(), hold_next.clone());
        let (pg, lmt) = (p2_gate.clone(), lm.clone());
        let (pst, up, rl) = (prim_state_tx.clone(), uid_by_path.clone(), rec_log.clone());
        let cp = cr_prefix.clone();
        let service = tower::service_fn(move |req: Request<KubeBody>| {
            let (st, ac, cl, ol, sl) = (st.clone(), ac.clone(), cl.clone(), ol.clone(), sl.clone());
            let (gs, ef, hf, pg, lm) = (gs.clone(), ef.clone(), hf.clone(), pg.clone(), lm.clone());
            let (pst, up, rl) = (pst.clone(), up.clone(), rl.clone());
            let (mut lhr, mut gcr) = (list_hold_rx.clone(), gap_cm_rx.clone());
            let (prx, srx, crx, rtx, etx) = (
                prim_rx.clone(),
                sec_rx.clone(),
                cm_rx.clone(),
                rec_tx.clone(),
                evt_tx.clone(),
            );
            let cm_sib = cm_sib.clone();
            let (pp, cp) = (pp.clone(), cp.clone());
            async move {
                let path = req.uri().path().to_owned();
                let query = req.uri().query().unwrap_or_default();
                let watch = query.contains("watch=true");
                if req.method() == Method::GET && path == pp {
                    if watch {
                        *st.lock().entry(path.clone()).or_default() += 1;
                        *ac.lock().entry(path.clone()).or_default() += 1;
                        let _g = WatchGuard(ac, path);
                        let rv = query
                            .split('&')
                            .find_map(|p| p.strip_prefix("resourceVersion="))
                            .unwrap_or_default()
                            .to_owned();
                        pst.send_modify(|(g, cur_rv)| {
                            *g += 1;
                            *cur_rv = rv;
                        });
                        let _ = etx.send("prim");
                        return Ok::<_, std::convert::Infallible>(
                            prx.lock().await.recv().await.unwrap_or_else(|| {
                                k8s_status(StatusCode::GONE, "Expired", "closed")
                            }),
                        );
                    }
                    if query.contains("continue=p2") && ef.swap(0, Ordering::SeqCst) > 0 {
                        let _ = etx.send("p2-err");
                        return Ok(k8s_status(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "InternalError",
                            "interrupted",
                        ));
                    }
                    if query.contains("continue=p2") && hf.swap(0, Ordering::SeqCst) > 0 {
                        let _ = etx.send("p2-hold");
                        pg.notified().await;
                        return Ok(json_response(StatusCode::OK, &cl.lock().clone()));
                    }
                    let body = ol.lock().take().unwrap_or_else(|| cl.lock().clone());
                    return Ok(json_response(StatusCode::OK, &body));
                }
                if req.method() == Method::GET && path.starts_with("/api/v1/namespaces/") {
                    if watch {
                        *st.lock().entry(path.clone()).or_default() += 1;
                        *ac.lock().entry(path.clone()).or_default() += 1;
                        let _g = WatchGuard(ac, path.clone());
                        if path == sp {
                            return Ok(srx.lock().await.recv().await.unwrap_or_else(|| {
                                k8s_status(StatusCode::GONE, "Expired", "closed")
                            }));
                        }
                        if path == cm {
                            return Ok(crx.lock().await.recv().await.unwrap_or_else(|| {
                                k8s_status(StatusCode::GONE, "Expired", "closed")
                            }));
                        }
                        pending::<()>().await;
                    }
                    struct Lg(Arc<[AtomicUsize; 4]>, bool);
                    impl Drop for Lg {
                        fn drop(&mut self) {
                            self.0[0].fetch_sub(1, Ordering::SeqCst);
                            if !self.1 {
                                self.0[2].fetch_add(1, Ordering::SeqCst);
                            }
                        }
                    }
                    lm[3].fetch_add(1, Ordering::SeqCst);
                    let cur = lm[0].fetch_add(1, Ordering::SeqCst) + 1;
                    lm[1].fetch_max(cur, Ordering::SeqCst);
                    let mut g = Lg(lm, false);
                    if path.contains("/fail-") {
                        g.1 = true;
                        return Ok(k8s_status(StatusCode::INTERNAL_SERVER_ERROR, "X", "fail"));
                    }
                    if path.contains("/hold-") {
                        let _ = lhr.wait_for(|h| !*h).await;
                    } else if path.contains("/gap-") && path.ends_with("/configmaps") {
                        let _ = gcr.wait_for(|h| !*h).await;
                    }
                    g.1 = true;
                    let body = if path == sp {
                        let _ = etx.send("sec-list");
                        let b = sl.lock().clone();
                        if b["metadata"]["resourceVersion"] == "2"
                            && b["items"].as_array().is_some_and(|a| a.len() >= 9_999)
                        {
                            let _ = cm_sib.send(watch_line(json!({"type":"ADDED","object":{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"sib-live","namespace":"tenant-a","resourceVersion":"9","ownerReferences":[{"apiVersion":"stack.gamja.io/v1alpha1","kind":kind,"name":"sib-cm","uid":"sc","controller":true}]}}})));
                        }
                        b
                    } else {
                        if path == cm {
                            let _ = etx.send("cm-list");
                        }
                        gs.lock().get(&path).cloned().unwrap_or_else(|| {
                            json!({"apiVersion":"v1","kind":if path.ends_with("/secrets"){"SecretList"}else{"ConfigMapList"},"metadata":{"resourceVersion":"1"},"items":[]})
                        })
                    };
                    return Ok(json_response(StatusCode::OK, &body));
                }
                let gap = path.contains("/namespaces/gap-");
                let nf = gap || (path.starts_with(&cp) && !path.contains("/shop"));
                if req.method() == Method::GET && (path.starts_with(&cp) || gap) {
                    let (g, rv) = pst.borrow().clone();
                    let uid = up.lock().get(&path).cloned().unwrap_or_default();
                    rl.lock().push((path.clone(), uid, g, rv));
                    let _ = rtx.send(path);
                    let (st, r) = if nf {
                        (StatusCode::NOT_FOUND, "NotFound")
                    } else {
                        (StatusCode::INTERNAL_SERVER_ERROR, "InternalError")
                    };
                    return Ok(k8s_status(st, r, "test"));
                }
                Ok(k8s_status(StatusCode::NOT_FOUND, "NotFound", &path))
            }
        });
        let client = Client::new(service, "gamja-system");
        let ctx = ControllerContext {
            client: client.clone(),
            config: Arc::new(OperatorConfig::from_toml_str(
                "gamja_endpoint = \"https://sts.gamja.example.com\"",
            )?),
            credentials: Arc::new(NamespaceCredentials::new(
                client,
                HttpClient::new(HttpClientConfig::default())?,
                "https://sts.gamja.example.com",
                "gamja-sts",
            )),
            metrics: Arc::new(OperatorMetrics::new()),
        };
        let (stop_tx, stop_rx) = watch::channel(false);
        let controller: Box<dyn ControllerSpec> = if is_preview {
            Box::new(PreviewController::new("cluster-a"))
        } else {
            Box::new(StackController {
                cluster_uid: "cluster-a".into(),
            })
        };
        let run_task = tokio::spawn(async move { controller.run(ctx, stop_rx).await });
        let mut wait_ev = async |want: &str| {
            while let Ok(Some(ev)) =
                tokio::time::timeout(Duration::from_secs(3), evt_rx.recv()).await
            {
                if ev == want {
                    return;
                }
            }
            panic!("{kind} timed out waiting for {want}");
        };
        let mut wait_prim = async |want_rv: &str, after_gen: usize| {
            tokio::time::timeout(
                Duration::from_secs(3),
                prim_state_rx.wait_for(|(g, rv)| *g > after_gen && rv == want_rv),
            )
            .await
            .unwrap_or_else(|_| panic!("{kind} timed out waiting for prim rv={want_rv}"))
            .expect("prim watch state closed")
            .0
        };
        let expect_rec = async |rx: &mut mpsc::UnboundedReceiver<String>, ms: u64, msg: &str| {
            assert_eq!(
                tokio::time::timeout(Duration::from_millis(ms), rx.recv())
                    .await
                    .expect(msg),
                Some(cr_path.clone()),
                "{kind} {msg}"
            );
        };
        let counts = |m: &Arc<Mutex<BTreeMap<String, usize>>>| {
            let m = m.lock();
            (
                m.get(sp).copied().unwrap_or(0),
                m.get(cm).copied().unwrap_or(0),
            )
        };
        let check_counts =
            |map: &Arc<Mutex<BTreeMap<String, usize>>>, s: usize, c: usize, msg: &str| {
                assert_eq!(counts(map), (s, c), "{kind} {msg}");
            };

        // 1. Initial list, escalated backoff (+1s/+2s/+4s -> next +8s), namespaced watches only.
        wait_ev("prim").await;
        expect_rec(&mut rec_rx, 5000, "initial").await;
        for ms in [1100, 2100, 4100] {
            assert!(rec_rx.try_recv().is_err());
            tokio::time::advance(Duration::from_millis(ms)).await;
            expect_rec(&mut rec_rx, 500, "backoff").await;
        }
        check_counts(&starts, 1, 1, "initial starts");
        check_counts(&active, 1, 1, "initial active");
        assert!(
            !starts
                .lock()
                .keys()
                .any(|p| p == "/api/v1/secrets" || p == "/api/v1/configmaps")
        );

        // 2. Repeated unchanged relists keep watches alive with zero restarts or reconciles.
        for _ in 0..2 {
            prim_tx.send(expired()).expect("relist");
            wait_ev("prim").await;
            tokio::time::advance(Duration::from_millis(100)).await;
            assert!(
                rec_rx.try_recv().is_err(),
                "{kind} unchanged relist reconciled"
            );
            check_counts(&starts, 1, 1, "watch restarted on relist");
        }
        // The failure count survives a relist: the pending +8s retry is followed by +16s, not +1s.
        tokio::time::advance(Duration::from_millis(7900)).await;
        expect_rec(&mut rec_rx, 500, "backoff after relist").await;
        let early = tokio::time::timeout(Duration::from_millis(1500), rec_rx.recv()).await;
        assert!(early.is_err(), "{kind} relist reset backoff");

        // 3. Interrupted relist discards staged tenant-b and keeps tenant-a alive for Secret events.
        err_next.store(1, Ordering::SeqCst);
        *once_list.lock() = Some(
            json!({"apiVersion":"stack.gamja.io/v1alpha1","kind":format!("{kind}List"),"metadata":{"resourceVersion":"3","continue":"p2"},"items":[make_cr("tenant-b","rogue","ux","source")]}),
        );
        prim_tx.send(expired()).expect("interrupted relist");
        wait_ev("p2-err").await;
        assert!(
            !starts.lock().keys().any(|p| p.contains("tenant-b")),
            "{kind} rogue tenant watch"
        );
        check_counts(&active, 1, 1, "dropped on interrupted relist");
        wait_ev("prim").await;
        check_counts(&starts, 1, 1, "restarted after interrupted relist");
        let sec_ev = |t, n, rv, own| {
            sec_tx
                .send(watch_line(json!({"type":t,"object":sec_obj(n,rv,own)})))
                .expect(n);
        };
        for (ev, rv) in [("ADDED", "2"), ("MODIFIED", "3")] {
            sec_ev(ev, "source", rv, false);
            expect_rec(&mut rec_rx, 500, "secret wake").await;
        }
        sec_ev("MODIFIED", "shop-gamja", "4", true);
        assert_eq!(
            tokio::time::timeout(Duration::from_millis(200), rec_rx.recv())
                .await
                .is_ok(),
            is_preview,
            "{kind} owned secret policy"
        );

        // 4. Staged ref change keeps before snapshot coherent until InitDone, then rewires edges.
        let cm_before = counts(&starts).1;
        hold_next.store(1, Ordering::SeqCst);
        *once_list.lock() = Some(
            json!({"apiVersion":"stack.gamja.io/v1alpha1","kind":format!("{kind}List"),"metadata":{"resourceVersion":"4","continue":"p2"},"items":[make_cr("tenant-a","shop","u1","source-2")]}),
        );
        *cur_list.lock() = list_json("4", vec![]);
        prim_tx.send(expired()).expect("changed refs");
        wait_ev("p2-hold").await;
        sec_ev("MODIFIED", "source", "5", false);
        expect_rec(&mut rec_rx, 500, "before-snapshot secret wake").await;
        sec_ev("ADDED", "source-2", "6", false);
        assert!(
            tokio::time::timeout(Duration::from_millis(150), rec_rx.recv())
                .await
                .is_err(),
            "{kind} staged secret woke prematurely"
        );
        p2_gate.notify_one();
        wait_ev("prim").await;
        expect_rec(&mut rec_rx, 500, "changed refs wake").await;
        assert_eq!(
            counts(&starts).1,
            cm_before,
            "{kind} cm restarted on ref change"
        );
        sec_ev("MODIFIED", "source", "7", false);
        assert!(
            tokio::time::timeout(Duration::from_millis(150), rec_rx.recv())
                .await
                .is_err(),
            "{kind} old secret still triggers"
        );
        sec_ev("ADDED", "source-2", "8", false);
        expect_rec(&mut rec_rx, 500, "new secret wake").await;

        // 5. Missed delete on Secret watch relist wakes shop.
        *sec_list.lock() = json!({"apiVersion":"v1","kind":"SecretList","metadata":{"resourceVersion":"7"},"items":[]});
        sec_tx.send(expired()).expect("sec relist");
        wait_ev("sec-list").await;
        expect_rec(&mut rec_rx, 3000, "missed secret delete").await;

        // 6. Same-name new UID retires u1 backoff (+1s fresh); obsolete DELETE(u1) is ignored.
        let send_cr = |ev, n, u, s, st: Option<Value>| {
            let mut o = make_cr("tenant-a", n, u, s);
            if let Some(v) = st {
                o["status"] = v;
            }
            prim_tx
                .send(watch_line(json!({"type":ev,"object":o})))
                .expect(ev);
        };
        for (ev, uid) in [("ADDED", "u2"), ("DELETED", "u1")] {
            send_cr(ev, "shop", uid, "source-2", None);
            wait_ev("prim").await;
            if ev == "ADDED" {
                expect_rec(&mut rec_rx, 500, "u2 wake").await;
            }
        }
        tokio::time::advance(Duration::from_millis(100)).await;
        check_counts(&active, 1, 1, "obsolete delete stopped watch");
        tokio::time::advance(Duration::from_millis(1000)).await;
        expect_rec(&mut rec_rx, 500, "u2 fresh +1s backoff").await;

        // 7. Status storm, live same-gen rewire, shared refs, retry isolation, oracle relist.
        let next = async |rx: &mut mpsc::UnboundedReceiver<String>, ms, m| {
            tokio::time::timeout(Duration::from_millis(ms), rx.recv())
                .await
                .expect(m)
                .expect(m)
        };
        let (s0, c0) = counts(&starts);
        for i in 0..8 {
            send_cr("MODIFIED", "shop", "u2", "source-2", Some(json!({"p": i})));
            wait_ev("prim").await;
        }
        tokio::time::advance(Duration::from_millis(100)).await;
        assert!(rec_rx.try_recv().is_err(), "{kind} status storm woke");
        check_counts(&starts, s0, c0, "status storm churn");
        send_cr("MODIFIED", "shop", "u2", "source-3", None);
        wait_ev("prim").await;
        expect_rec(&mut rec_rx, 500, "live same-gen rewire").await;
        tokio::time::advance(Duration::from_millis(1500)).await;
        assert!(rec_rx.try_recv().is_err(), "{kind} u2 backoff reset");
        sec_ev("MODIFIED", "source-2", "8", false);
        assert!(
            tokio::time::timeout(Duration::from_millis(150), rec_rx.recv())
                .await
                .is_err()
        );
        let (s1, c1) = counts(&starts);
        let (shop_b, shop_c) = (format!("{cr_prefix}shop-b"), format!("{cr_prefix}shop-c"));
        send_cr("ADDED", "shop-b", "u3", "source-3", None);
        wait_ev("prim").await;
        assert_eq!(next(&mut rec_rx, 500, "shared add").await, shop_b);
        check_counts(&starts, s1, c1, "second CR churn");
        sec_ev("MODIFIED", "source-3", "9", false);
        let mut both = [
            next(&mut rec_rx, 500, "w1").await,
            next(&mut rec_rx, 500, "w2").await,
        ];
        both.sort();
        assert_eq!(both, [cr_path.clone(), shop_b.clone()], "{kind} shared");
        tokio::time::advance(Duration::from_millis(2100)).await;
        assert_eq!(next(&mut rec_rx, 500, "b retry").await, shop_b);
        // ConfigMap owner transfer wakes both prior and new owner.
        let own_cm = |rv: &str, owner: &str, uid: &str| json!({"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"shared-cm","namespace":"tenant-a","resourceVersion":rv,"ownerReferences":[{"apiVersion":"stack.gamja.io/v1alpha1","kind":kind,"name":owner,"uid":uid,"controller":true}]}});
        cm_tx
            .send(watch_line(
                json!({"type":"ADDED","object":own_cm("10","shop","u2")}),
            ))
            .expect("cm own");
        assert_eq!(next(&mut rec_rx, 500, "cm own").await, cr_path);
        cm_tx
            .send(watch_line(
                json!({"type":"MODIFIED","object":own_cm("11","shop-b","u3")}),
            ))
            .expect("cm xfer");
        let mut xfer = [
            next(&mut rec_rx, 500, "xfer1").await,
            next(&mut rec_rx, 500, "xfer2").await,
        ];
        xfer.sort();
        assert_eq!(xfer, [cr_path.clone(), shop_b.clone()], "{kind} owner xfer");
        send_cr("DELETED", "shop-b", "u3", "source-3", None);
        wait_ev("prim").await;
        tokio::time::advance(Duration::from_millis(100)).await;
        check_counts(&active, 1, 1, "non-last delete stopped watch");
        let (s2, c2) = counts(&starts);
        *cur_list.lock() = list_json("9", vec![make_cr("tenant-a", "shop", "u2", "source-3")]);
        prim_tx.send(expired()).expect("oracle relist");
        wait_ev("prim").await;
        tokio::time::advance(Duration::from_millis(100)).await;
        assert!(rec_rx.try_recv().is_err(), "{kind} oracle diff");
        check_counts(&starts, s2, c2, "oracle churn");
        tokio::time::advance(Duration::from_millis(4500)).await;
        assert!(rec_rx.try_recv().is_err(), "{kind} deleted u3 retried");
        // Relist same-name UID replacement retires u2 backoff and ignores obsolete DELETE(u2).
        *cur_list.lock() = list_json("12", vec![make_cr("tenant-a", "shop", "u2r", "source-3")]);
        prim_tx.send(expired()).expect("relist uid replace");
        wait_ev("prim").await;
        assert_eq!(next(&mut rec_rx, 500, "u2r wake").await, cr_path);
        send_cr("DELETED", "shop", "u2", "source-3", None);
        wait_ev("prim").await;
        check_counts(&active, 1, 1, "relist stale delete stopped watch");
        tokio::time::advance(Duration::from_millis(1000)).await;
        assert_eq!(next(&mut rec_rx, 500, "u2r fresh +1s").await, cr_path);

        list_hold_tx.send(true).expect("hold");
        lmt[1].store(0, Ordering::SeqCst);
        let send_ns = |ev, ns: &str, u: &str| {
            let o = make_cr(ns, "app", u, "");
            let _ = prim_tx.send(watch_line(json!({"type":ev,"object":o})));
        };
        for i in 0..12 {
            send_ns("ADDED", &format!("hold-{i:02}"), &format!("h{i}"));
            wait_ev("prim").await;
        }
        send_ns("ADDED", "fail-00", "f0");
        wait_ev("prim").await;
        for c in 0..4 {
            for ev in ["ADDED", "DELETED"] {
                send_ns(ev, "churn-00", &format!("c{c}"));
                wait_ev("prim").await;
            }
        }
        let yield_n = async |n| {
            for _ in 0..n {
                tokio::task::yield_now().await;
            }
        };
        yield_n(32).await;
        let peak = lmt[1].load(Ordering::SeqCst);
        assert!(peak > 0 && peak <= 16, "{kind} peak={peak}");
        sec_ev("MODIFIED", "source-3", "20", false);
        assert_eq!(next(&mut rec_rx, 500, "active").await, cr_path);
        let mut emit = async |b: String| {
            let body = KubeBody::from(b.into_bytes());
            prim_tx.send(Response::new(body)).unwrap();
            wait_ev("prim").await;
        };
        let pw = |s: &mut String, ev: &str, ns: &str, n: &str, u: &str, sec: &str| {
            use std::fmt::Write as _;
            let o = make_cr(ns, n, u, sec);
            let _ = writeln!(s, "{{\"type\":\"{ev}\",\"object\":{o}}}");
        };
        let push = |s: &mut String, ev: &str, ns: &str, u: &str| pw(s, ev, ns, "app", u, "");
        let gs_path = |ns: &str| format!("/api/v1/namespaces/{ns}/secrets");
        let set_gap = |ns: &str, name: &str, rv: &str, own: bool| {
            let mut m = json!({"name":name,"namespace":ns,"resourceVersion":rv});
            if own {
                m["ownerReferences"] = json!([{"apiVersion":"stack.gamja.io/v1alpha1","kind":kind,"name":"app","uid":"g0","controller":true}]);
            }
            let it = if name.is_empty() {
                json!([])
            } else {
                json!([{"apiVersion":"v1","kind":"Secret","metadata":m}])
            };
            gap_secs.lock().insert(gs_path(ns), json!({"apiVersion":"v1","kind":"SecretList","metadata":{"resourceVersion":rv},"items":it}));
        };
        let l0 = lmt[3].load(Ordering::SeqCst);
        let mut ab = String::new();
        for (ns, s, n, o) in [
            ("gap-rot", "src", "src", false),
            ("gap-del", "src", "src", false),
            ("gap-none", "", "app-gamja", true),
        ] {
            set_gap(ns, n, "1", o);
            pw(&mut ab, "ADDED", ns, "app", "g0", s);
        }
        emit(ab).await;
        for _ in 0..3 {
            next(&mut rec_rx, 1000, "gap init").await;
        }
        assert_eq!(lmt[3].load(Ordering::SeqCst), l0, "{kind} gap early");
        set_gap("gap-rot", "src", "2", false);
        set_gap("gap-del", "", "2", false);
        assert!(rec_rx.try_recv().is_err(), "{kind} gap woke while held");
        let hold_del = make_cr("hold-00", "app", "h0", "");
        emit(format!("{{\"type\":\"DELETED\",\"object\":{hold_del}}}")).await;
        yield_n(32).await;
        assert!(lmt[2].load(Ordering::SeqCst) >= 2, "{kind} cancel");
        list_hold_tx.send(false).expect("release");
        let wait_ns = async |ns: &str| {
            let w = gs_path(ns);
            for _ in 0..4096 {
                if starts.lock().contains_key(&w) {
                    return;
                }
                tokio::task::yield_now().await;
            }
            panic!("{kind} missed {w}");
        };
        for ns in [
            "hold-01", "hold-02", "hold-03", "hold-04", "hold-05", "hold-06", "hold-07", "hold-08",
            "hold-09", "hold-10", "hold-11", "gap-rot", "gap-del", "gap-none",
        ] {
            wait_ns(ns).await;
        }
        let gp = |s: &str| {
            let (ns, n) = s.split_once('/').unwrap();
            format!("/apis/stack.gamja.io/v1alpha1/namespaces/{ns}/{plural}/{n}")
        };
        let drain_eq =
            async |rx: &mut mpsc::UnboundedReceiver<String>, want: &[&str], msg: &str| {
                let want: BTreeSet<_> = want.iter().map(|s| gp(s)).collect();
                let mut got = BTreeSet::new();
                while got.len() < want.len()
                    && let Ok(Some(p)) =
                        tokio::time::timeout(Duration::from_millis(500), rx.recv()).await
                {
                    got.insert(p);
                }
                assert_eq!(got, want, "{kind} {msg}");
            };
        let w = ["gap-rot/app", "gap-del/app", "gap-none/app"];
        drain_eq(&mut rec_rx, &w[..2 + usize::from(is_preview)], "gap").await;
        let (mut ab, mut db) = (String::new(), String::new());
        push(&mut ab, "DELETED", "gap-del", "g0");
        push(&mut ab, "DELETED", "gap-none", "g0");
        for i in 0..129 {
            let (n, u) = (format!("a{i:03}"), format!("x{i}"));
            pw(&mut ab, "ADDED", "gap-rot", &n, &u, "src");
            pw(&mut db, "DELETED", "gap-rot", &n, &u, "src");
        }
        pw(&mut ab, "ADDED", "gap-rot", "zzz", "xz", "src");
        emit(ab).await;
        for _ in 0..130 {
            next(&mut rec_rx, 2000, "stale init").await;
        }
        yield_n(128).await;
        emit(db).await;
        yield_n(64).await;
        while rec_rx.try_recv().is_ok() {}
        gap_cm_tx.send(false).expect("gap cm");
        drain_eq(&mut rec_rx, &["gap-rot/app", "gap-rot/zzz"], "gap stale").await;
        let mut gd = String::new();
        push(&mut gd, "DELETED", "gap-rot", "g0");
        pw(&mut gd, "DELETED", "gap-rot", "zzz", "xz", "src");
        emit(gd).await;
        while rec_rx.try_recv().is_ok() {}
        let bad = |p: &String| p.contains("churn-00") || p.contains("hold-00");
        assert!(!starts.lock().keys().any(bad), "{kind} stale");
        let live_n = |pfx: &str| {
            active
                .lock()
                .iter()
                .filter(|(k, v)| k.starts_with(pfx) && **v > 0)
                .count()
        };
        let wait_n = async |pfx: &str, want: usize, t: std::time::Instant| {
            while live_n(pfx) != want {
                assert!(t.elapsed() < Duration::from_secs(60), "{kind} {pfx}");
                tokio::task::yield_now().await;
            }
        };
        for n in [64usize, 65, 1000, 10_000] {
            lmt[1].store(0, Ordering::SeqCst);
            let (before, t0) = (lmt[3].load(Ordering::SeqCst), std::time::Instant::now());
            let (ns0, ns1) = (format!("s{n}-00000"), format!("s{n}-00001"));
            let r0 = format!("r{n}-0");
            let (mut b, mut d) = (String::new(), String::new());
            for i in 0..n {
                let (ns, u) = (format!("s{n}-{i:05}"), format!("u{n}-{i}"));
                push(&mut b, "ADDED", &ns, &u);
                push(&mut d, "DELETED", &ns, if i == 0 { &r0 } else { &u });
            }
            push(&mut b, "ADDED", &ns0, &r0);
            push(&mut b, "DELETED", &ns0, &format!("u{n}-0"));
            push(&mut b, "DELETED", &ns1, &format!("u{n}-1"));
            emit(b).await;
            let tp = std::time::Instant::now();
            let ev = json!({"type":"MODIFIED","object":sec_obj("source-3",&format!("p{n}"),false)});
            let _ = sec_tx.send(watch_line(ev));
            assert_eq!(next(&mut rec_rx, 5000, "concurrent primary").await, cr_path);
            let pfx = format!("/api/v1/namespaces/s{n}-");
            wait_n(&pfx, (n - 1) * 2, t0).await;
            let p = lmt[1].load(Ordering::SeqCst);
            assert!(p <= 16, "{kind} n={n} peak={p}");
            let cnt = |ns: &str| active.lock().get(&gs_path(ns)).copied().unwrap_or(0);
            assert_eq!((cnt(&ns1), cnt(&ns0)), (0, 1), "{kind} n={n}");
            let ls = lmt[3].load(Ordering::SeqCst) - before;
            let (ms, pu) = (t0.elapsed().as_secs_f64() * 1e3, tp.elapsed().as_micros());
            println!("{kind} n={n} p={p} l={ls} ms={ms:.1} prim_us={pu}");
            emit(d).await;
            wait_n(&pfx, 0, std::time::Instant::now()).await;
        }
        // 8. Last live delete stops watches; zero-secret CR keeps owner CM watch & catches missed delete.
        let (s2, c2) = counts(&starts);
        send_cr("DELETED", "shop", "u2r", "source-3", None);
        wait_ev("prim").await;
        tokio::time::advance(Duration::from_millis(100)).await;
        check_counts(&active, 0, 0, "last live delete leaked watch");
        send_cr("ADDED", "shop-c", "u4", "", None);
        wait_ev("prim").await;
        assert_eq!(next(&mut rec_rx, 500, "zero sec").await, shop_c);
        check_counts(&starts, s2 + 1, c2 + 1, "zero-secret CR re-subscribe");
        let ocm = json!({"type":"ADDED","object":{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"shop-c-gamja","namespace":"tenant-a","resourceVersion":"2","ownerReferences":[{"apiVersion":"stack.gamja.io/v1alpha1","kind":kind,"name":"shop-c","uid":"u4","controller":true}]}}});
        cm_tx.send(watch_line(ocm)).expect("owned cm");
        assert_eq!(next(&mut rec_rx, 500, "cm add").await, shop_c);
        cm_tx.send(expired()).expect("cm relist");
        wait_ev("cm-list").await;
        assert_eq!(next(&mut rec_rx, 3000, "missed cm del").await, shop_c);
        *cur_list.lock() = list_json("10", vec![]);
        prim_tx.send(expired()).expect("empty relist");
        wait_ev("prim").await;
        tokio::time::advance(Duration::from_millis(100)).await;
        check_counts(&active, 0, 0, "watch leaked after last removal");
        tokio::time::advance(Duration::from_secs(5)).await;
        assert!(
            rec_rx.try_recv().is_err(),
            "{kind} leaked retry after missed delete"
        );
        // 9. Resumable relist diffs & bounded dependent fanout at 1, 100, and 10,000 objects.
        let rel_list = |ok: &str, n: usize, rv: &str, upd: bool| {
            let o = |nm: &str, v: &str, ow: &str| json!({"apiVersion":"v1","kind":ok,"metadata":{"name":nm,"namespace":"tenant-a","resourceVersion":v,"ownerReferences":[{"apiVersion":"stack.gamja.io/v1alpha1","kind":kind,"name":ow,"uid":"ou","controller":true}]}});
            let mut it: Vec<_> = (0..n.saturating_sub(3)).map(|i| json!({"apiVersion":"v1","kind":ok,"metadata":{"name":format!("p-{i:05}"),"namespace":"tenant-a","resourceVersion":"1"}})).collect();
            it.extend((ok == "Secret").then(|| json!({"apiVersion":"v1","kind":ok,"metadata":{"name":"hot","namespace":"tenant-a","resourceVersion":rv}})));
            it.push(if upd {
                o("own-r", rv, "own-b")
            } else {
                o("own-r", "1", "own-a")
            });
            it.extend((!upd).then(|| o("del-r", "1", "del-a")));
            json!({"apiVersion":"v1","kind":format!("{ok}List"),"metadata":{"resourceVersion":rv},"items":it})
        };
        let wait_l = async |w| {
            while lmt[3].load(Ordering::SeqCst) < w {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        let ck = cm.to_owned();
        for n in [1usize, 100, 10_000] {
            let (mut ab, mut db, mut want) = (String::new(), String::new(), BTreeSet::new());
            *sec_list.lock() = rel_list("Secret", n, "1", false);
            gap_secs
                .lock()
                .insert(ck.clone(), rel_list("ConfigMap", 1, "1", false));
            for i in 0..(n + 4) {
                let (nm, s) = match ["own-a", "own-b", "del-a", "sib-cm"].get(i) {
                    Some(k) => ((*k).into(), ""),
                    None => (format!("r{i:05}"), "hot"),
                };
                pw(&mut ab, "ADDED", "tenant-a", &nm, &nm, s);
                pw(&mut db, "DELETED", "tenant-a", &nm, &nm, s);
                want.extend((nm != "sib-cm").then(|| format!("{cr_prefix}{nm}")));
            }
            let l0 = lmt[3].load(Ordering::SeqCst);
            let _ = prim_tx.send(Response::new(KubeBody::from(ab.as_bytes().to_vec())));
            for _ in 0..(n + 4) {
                next(&mut rec_rx, 5000, "relist init").await;
            }
            wait_l(l0 + 2).await;
            while counts(&active) != (1, 1) {
                tokio::task::yield_now().await;
            }
            yield_n(32).await;
            while rec_rx.try_recv().is_ok() {}
            *sec_list.lock() = rel_list("Secret", n, "2", true);
            gap_secs
                .lock()
                .insert(ck.clone(), rel_list("ConfigMap", 1, "2", true));
            let (l1, do_cm) = (lmt[3].load(Ordering::SeqCst), !is_preview || n < 10_000);
            sec_tx.send(expired()).expect("sec relist");
            wait_l(l1 + 1).await;
            if do_cm {
                cm_tx.send(expired()).expect("cm relist");
            }
            let (mut got, sib, mut sib_pos) = (BTreeSet::new(), format!("{cr_prefix}sib-cm"), None);
            want.extend((n == 10_000).then(|| sib.clone()));
            while got.len() < want.len() {
                let p = next(&mut rec_rx, 10_000, "relist drain").await;
                if p == sib {
                    sib_pos.get_or_insert(got.len());
                }
                got.insert(p);
            }
            assert_eq!(got, want, "{kind} n={n} relist coverage");
            if n == 10_000 {
                assert!(sib_pos.is_some_and(|p| p < n / 2), "{kind} sib={sib_pos:?}");
                *sec_list.lock() = rel_list("Secret", n, "3", true);
                let l3 = lmt[3].load(Ordering::SeqCst);
                sec_tx.send(expired()).expect("restart relist");
                wait_l(l3 + 1).await;
                next(&mut rec_rx, 5000, "mid-drain").await;
                pw(&mut db, "ADDED", "tenant-a", "reborn", "rb1", "");
                let _ = prim_tx.send(Response::new(KubeBody::from(db.into_bytes())));
                let reborn = format!("{cr_prefix}reborn");
                while next(&mut rec_rx, 5000, "reborn").await != reborn {}
                yield_n(64).await;
                while let Ok(p) = rec_rx.try_recv() {
                    assert_eq!(p, reborn, "{kind} stale");
                }
                send_cr("DELETED", "reborn", "rb1", "", None);
            } else {
                let _ = prim_tx.send(Response::new(KubeBody::from(db.into_bytes())));
            }
            while counts(&active) != (0, 0) {
                tokio::task::yield_now().await;
            }
        }
        gap_secs.lock().remove(cm);
        let r_ms = Duration::from_millis;
        let p_of = |t: &str, a: usize, b, s| {
            let f = |i| make_cr("tenant-a", &format!("{t}-{i:05}"), &format!("{t}{i}"), s);
            (a..b).map(f).collect::<Vec<_>>()
        };
        let [kp, rp] = ["shop-keep", "shop-rep"].map(|n| format!("{cr_prefix}{n}"));
        let wait_a = async |w| {
            while counts(&active) != w {
                tokio::task::yield_now().await;
            }
        };
        let dr = async |rx: &mut mpsc::UnboundedReceiver<String>, t: &str, a, b, ex: bool| {
            let mut w: BTreeSet<_> = (a..b).map(|i| format!("{cr_prefix}{t}-{i:05}")).collect();
            ex.then(|| w.extend([kp.clone(), rp.clone()]));
            let mut g = BTreeSet::new();
            while g.len() < w.len() {
                g.insert(next(rx, 10_000, "dr").await);
            }
            assert_eq!(g, w, "{kind} {t} {}", b - a);
        };
        let rel = |rv: u32, it: Vec<Value>| {
            let mut m = uid_by_path.lock();
            for obj in &it {
                if let (Some(n), Some(u)) = (
                    obj["metadata"]["name"].as_str(),
                    obj["metadata"]["uid"].as_str(),
                ) {
                    m.insert(format!("{cr_prefix}{n}"), u.to_owned());
                }
            }
            drop(m);
            *cur_list.lock() = list_json(&rv.to_string(), it);
            prim_tx.send(expired()).expect("rel");
        };
        let pg = |r: u32, it| {
            *once_list.lock() = Some(list_json(&r.to_string(), it));
            once_list.lock().as_mut().unwrap()["metadata"]["continue"] = json!("p2");
        };
        for (rv, n) in [(20u32, 1usize), (30, 100), (40, 10_000)] {
            let mut base = p_of("pm", 0, n, "hot");
            base.push(make_cr("tenant-a", "shop-keep", "k1", "ks1"));
            base.push(make_cr("tenant-a", "shop-rep", "r1", "hot"));
            let g0 = prim_state_tx.borrow().0;
            rel(rv, base.clone());
            wait_prim(&rv.to_string(), g0).await;
            dr(&mut rec_rx, "pm", 0, n, true).await;
            wait_a((1, 1)).await;
            yield_n(32).await;
            while rec_rx.try_recv().is_ok() {}
            tokio::time::advance(Duration::from_millis(1100)).await;
            dr(&mut rec_rx, "", 0, 0, true).await;
            let sc = counts(&starts);
            let g1 = prim_state_tx.borrow().0;
            rel(rv + 1, base);
            wait_prim(&(rv + 1).to_string(), g1).await;
            tokio::time::advance(Duration::from_millis(1000)).await;
            assert!(rec_rx.try_recv().is_err() && counts(&starts) == sc);
            tokio::time::advance(Duration::from_millis(1200)).await;
            dr(&mut rec_rx, "", 0, 0, true).await;
            let mut ov = p_of("pm", 0, n / 2, "hot");
            ov.extend(p_of("qm", n / 2, n, "hot"));
            ov.push(make_cr("tenant-a", "shop-keep", "k1", "ks2"));
            ov.push(make_cr("tenant-a", "shop-rep", "r2", "hot"));
            let g2 = prim_state_tx.borrow().0;
            if n == 10_000 {
                hold_next.store(1, Ordering::SeqCst);
                pg(rv + 2, p_of("pm", 0, 1, "hot"));
                rel(rv + 2, ov);
                wait_ev("p2-hold").await;
                sec_ev("MODIFIED", "ks1", "90", false);
                assert_eq!(next(&mut rec_rx, 500, "sib").await, kp);
                p2_gate.notify_one();
            } else {
                rel(rv + 2, ov);
            }
            wait_prim(&(rv + 2).to_string(), g2).await;
            dr(&mut rec_rx, "qm", n / 2, n, true).await;
            sec_ev("MODIFIED", "ks1", "91", false);
            tokio::time::advance(Duration::from_millis(100)).await;
            assert!(rec_rx.try_recv().is_err());
            sec_ev("MODIFIED", "ks2", "92", false);
            assert_eq!(next(&mut rec_rx, 500, "new").await, kp);
            tokio::time::advance(Duration::from_millis(1100)).await;
            assert!(next(&mut rec_rx, 500, "r2").await == rp && rec_rx.try_recv().is_err());
            let g3 = prim_state_tx.borrow().0;
            err_next.store(1, Ordering::SeqCst);
            let bad = make_cr("tenant-bad", "rogue", "bx", "hot");
            let rep = make_cr("tenant-a", "shop-rep", "r3", "hot");
            pg(rv + 3, vec![bad, rep]);
            prim_tx.send(expired()).expect("err");
            wait_ev("p2-err").await;
            wait_prim(&(rv + 2).to_string(), g3).await;
            let mut sr = std::iter::from_fn(|| rec_rx.try_recv().ok()).any(|p| p == rp);
            sec_ev("MODIFIED", "ks2", "93", false);
            while next(&mut rec_rx, 500, "post-err").await != kp {
                sr = true;
            }
            assert!(sr || next(&mut rec_rx, 2500, "r2+2s").await == rp);
            let t = tokio::time::timeout(r_ms(1500), rec_rx.recv()).await;
            assert!(t.is_err() && !starts.lock().keys().any(|p| p.contains("tenant-bad")));
            // Force r2's pre-commit retry before rv+4 commits, then verify only dm-* starts post-commit.
            let (g_pre, pre_len) = (prim_state_tx.borrow().0, rec_log.lock().len());
            let (old_rv, dm_rv) = ((rv + 2).to_string(), (rv + 4).to_string());
            hold_next.store(1, Ordering::SeqCst);
            pg(rv + 4, p_of("dm", 0, 1, "ds"));
            rel(rv + 4, p_of("dm", 0, n, "ds"));
            wait_ev("p2-hold").await;
            assert_eq!(next(&mut rec_rx, 6500, "pre-commit r2").await, rp);
            assert_eq!(
                rec_log.lock()[pre_len..],
                [(rp.clone(), "r2".into(), g_pre, old_rv)],
                "{kind} pre-commit r2 marker"
            );
            let rel_idx = rec_log.lock().len();
            p2_gate.notify_one();
            let commit_gen = wait_prim(&dm_rv, g_pre).await;
            dr(&mut rec_rx, "dm", 0, n, false).await;
            tokio::time::advance(Duration::from_millis(8500)).await;
            assert!(rec_rx.try_recv().is_err(), "{kind} stale post-commit start");
            let dm_pfx = format!("{cr_prefix}dm-");
            assert!(
                rec_log.lock()[rel_idx..].iter().all(|(p, u, g, r)| {
                    p.starts_with(&dm_pfx)
                        && u.starts_with("dm")
                        && (*g < commit_gen || r == &dm_rv)
                }),
                "{kind} post-commit start log"
            );
            sec_ev("MODIFIED", "ks2", "94", false);
            sec_ev("MODIFIED", "hot", "95", false);
            yield_n(64).await;
            let si = counts(&starts);
            yield_n(64).await;
            tokio::time::advance(Duration::from_millis(50)).await;
            assert!(rec_rx.try_recv().is_err() && counts(&starts) == si);
        }
        let g99 = prim_state_tx.borrow().0;
        rel(99, vec![]);
        wait_prim("99", g99).await;
        wait_a((0, 0)).await;
        // Queued cancellation after same-name recreation leaves no active watches or stale starts.
        send_cr("ADDED", "shop-q", "uq1", "source", None);
        wait_ev("prim").await;
        wait_a((1, 1)).await;
        send_cr("DELETED", "shop-q", "uq1", "source", None);
        wait_ev("prim").await;
        send_cr("ADDED", "shop-q", "uq2", "source", None);
        wait_ev("prim").await;
        wait_a((1, 1)).await;
        sec_ev("MODIFIED", "source", "99", false);
        // Shutdown during staging + overflow discards tenant-c and shut-* without starting watchers.
        hold_next.store(1, Ordering::SeqCst);
        *once_list.lock() = Some(
            json!({"apiVersion":"stack.gamja.io/v1alpha1","kind":format!("{kind}List"),"metadata":{"resourceVersion":"13","continue":"p2"},"items":[make_cr("tenant-c","held","uh","source")]}),
        );
        prim_tx.send(expired()).expect("staged shutdown");
        wait_ev("p2-hold").await;
        let mut sb = String::new();
        for i in 0..100 {
            push(&mut sb, "ADDED", &format!("shut-{i:03}"), &format!("sh{i}"));
        }
        prim_tx
            .send(Response::new(KubeBody::from(sb.into_bytes())))
            .unwrap();
        stop_tx.send(true).expect("shutdown");
        tokio::time::timeout(Duration::from_secs(1), run_task)
            .await
            .expect("exit")
            .expect("join")?;
        let bad_s = |p: &String| p.contains("tenant-c") || p.contains("shut-");
        assert!(!starts.lock().keys().any(bad_s), "{kind} shut leaked");
        assert!(
            active.lock().values().all(|&n| n == 0),
            "{kind} active watches after shutdown"
        );
    }
    Ok(())
}
