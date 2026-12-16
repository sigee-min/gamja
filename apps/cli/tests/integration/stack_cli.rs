//! Run the binary as an external principal. Only the fixture edge has mTLS.
use super::*;
use http_body_util::{BodyExt, Full};
use hyper::{
    Request, Response,
    body::{Bytes, Incoming},
    service::service_fn,
};
use hyper_util::rt::TokioIo;
use stack::{engine::JournalEntry, registry::Registry};
use std::sync::atomic::Ordering::SeqCst;

use contracts::{
    headers::{RESOURCE_INCARNATION, RESOURCE_REVISION, STACK_MUTATION},
    stack_rpc::{
        self, Operation,
        mutation::{Action, LiveBinding, MutationContext, ServiceReply},
    },
};
use parking_lot::Mutex;
use std::collections::BTreeMap;

// The registry and authorization plane run in the MSA fixture. Control bucket
// incarnations and receipts here so each crash boundary is deterministic.
#[derive(Default)]
struct Traffic {
    buckets: Mutex<BTreeMap<String, (String, String)>>,
    writes: AtomicUsize,
    puts: AtomicUsize,
    interrupt: AtomicBool,
    released: tokio::sync::Notify,
    killed: tokio::sync::Notify,
}

impl Traffic {
    fn bucket(&self, parts: http::request::Parts, body: Bytes) -> Response<Full<Bytes>> {
        let name = parts.uri.path().trim_start_matches('/');
        let mut buckets = self.buckets.lock();
        if parts.method == Method::HEAD {
            let mut reply = Response::builder();
            if let Some((id, _)) = buckets.get(name) {
                reply = reply
                    .header(RESOURCE_INCARNATION, id)
                    .header(contracts::headers::BUCKET_OWNER_GENERATION, "1")
                    .header(RESOURCE_REVISION, "1");
            } else {
                reply = reply.status(404);
            }
            return reply.body(Full::default()).unwrap();
        }
        let context =
            MutationContext::decode(parts.headers[STACK_MUTATION].to_str().unwrap(), &body)
                .unwrap();
        assert_eq!(context.name, name);
        let reply = match context.action {
            Action::Create => {
                assert_eq!(parts.method, Method::PUT);
                let id = format!("{}:1", self.puts.fetch_add(1, SeqCst) + 1);
                assert!(
                    buckets
                        .insert(name.to_owned(), (id.clone(), context.operation_id))
                        .is_none()
                );
                ServiceReply::Published(id)
            }
            Action::Recover => {
                assert_eq!(parts.method, Method::GET);
                assert_eq!(parts.uri.query(), Some("location"));
                let (id, operation) = &buckets[name];
                assert_eq!(&context.operation_id, operation);
                ServiceReply::Recovered {
                    incarnation: id.clone(),
                    revision: 1,
                    binding: LiveBinding::Bucket { generation: 1 },
                }
            }
            Action::Delete(id) => {
                assert_eq!(parts.method, Method::DELETE);
                assert_eq!(buckets.remove(name).unwrap().0, id);
                ServiceReply::Published(id)
            }
            Action::Update(_) => panic!("unexpected bucket update"),
        };
        Response::new(Full::new(stack_rpc::encode(&reply).unwrap().into()))
    }
}

async fn forward(
    edge: EdgePeerClient,
    id: SocketAddr,
    traffic: Arc<Traffic>,
    request: Request<Incoming>,
) -> Result<Response<Full<Bytes>>, std::convert::Infallible> {
    let (parts, body) = request.into_parts();
    let body = body.collect().await.unwrap().to_bytes();
    let registry = contracts::public_api::is_stack_path(parts.uri.path());
    let signature = parts.headers["authorization"].to_str().unwrap();
    assert!(signature.starts_with("AWS4-HMAC-SHA256 "));
    assert!(signature.contains(if registry {
        "/stack/aws4_request"
    } else {
        "/s3/aws4_request"
    }));
    if !registry {
        return Ok(traffic.bucket(parts, body));
    }

    let call: stack_rpc::Call<Registry> = stack_rpc::decode(&body).unwrap();
    if !matches!(call.op, Operation::GetDeployment { .. }) {
        traffic.writes.fetch_add(1, SeqCst);
    }
    let releasing = matches!(call.op, Operation::ReleaseLease { .. });
    // Cut the journal between a durable resource mutation and its acknowledgement.
    if traffic.interrupt.load(SeqCst)
        && let Operation::Journal { entries, .. } = call.op
        && matches!(entries.first(), Some(JournalEntry::Committed { .. }))
    {
        return Ok(Response::builder()
            .status(409)
            .body(Full::default())
            .unwrap());
    }
    let mut req = HttpRequest::new(parts.method, format!("https://{id}{}", parts.uri)).body(body);
    req.headers = parts.headers;
    let reply = edge.send(req).await.unwrap();
    if releasing && traffic.interrupt.swap(false, SeqCst) {
        assert_eq!(reply.status, 200);
        traffic.released.notify_one();
        // Hold the response until the test kills the process. The registry
        // already released the fence so recovery needs no wall-clock delay.
        traffic.killed.notified().await;
    }
    let mut response = Response::new(Full::new(reply.body));
    *response.status_mut() = reply.status;
    *response.headers_mut() = reply.headers;
    response.headers_mut().remove("transfer-encoding");
    Ok(response)
}

const SPEC: &str = r#"apiVersion = "stack.gamja.io/v1alpha1"
name = "checkout"
account = "root"
[buckets.stack-temp]
deletionPolicy = "delete"
[buckets.stack-keep]
deletionPolicy = "retain"
"#;

pub(super) async fn lifecycle(
    edge: &EdgePeerClient,
    id: SocketAddr,
    (ak, sk): (String, String),
    limited: (&str, &str),
) {
    let assume = b"Action=AssumeRole&Version=2011-06-15&RoleArn=arn:gamja:iam::root:role/stack-cli&RoleSessionName=integration";
    let (status, xml) = edge
        .sigv4(id, "sts", &ak, &sk, "POST", "/sts", None, assume)
        .await;
    assert_eq!(status, 200);
    let doc = xmltree::Element::parse(xml.as_slice()).unwrap();
    let credentials = doc
        .get_child("AssumeRoleResult")
        .unwrap()
        .get_child("Credentials")
        .unwrap();
    let field = |name: &str| {
        credentials
            .get_child(name)
            .unwrap()
            .get_text()
            .unwrap()
            .into_owned()
    };
    let (ak, sk, token) = (
        field("AccessKeyId"),
        field("SecretAccessKey"),
        field("SessionToken"),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let traffic = Arc::new(Traffic::default());
    let (peer, counters) = (edge.clone(), traffic.clone());
    let proxy = tokio::spawn(async move {
        loop {
            let (socket, _) = listener.accept().await.unwrap();
            let (edge, traffic) = (peer.clone(), counters.clone());
            tokio::spawn(async move {
                let handler =
                    service_fn(move |req| forward(edge.clone(), id, traffic.clone(), req));
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(socket), handler)
                    .await;
            });
        }
    });
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("gamja.toml");
    fs::write(&file, SPEC).unwrap();
    let profiles = dir.path().join("contexts.toml");
    let config = format!(
        "[contexts.ci]\naccess_key_id='{ak}'\nsecret_access_key='{sk}'\nsession_token='{token}'\n"
    );
    model::fs::atomic_write(&profiles, config.as_bytes(), Some(0o600)).unwrap();
    let command = |args: &str| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_gamja"));
        cmd.current_dir(dir.path())
            .args(args.split_whitespace())
            .env_clear()
            .env("GAMJA_ENDPOINT", format!("http://{addr}"))
            .env("GAMJA_CONTEXTS_FILE", &profiles)
            .args(["--context", "ci"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        cmd
    };
    let run = |args: &'static str, expected| {
        let cmd = command(args);
        let secret = sk.clone();
        let session = token.clone();
        async move {
            let out = tokio::process::Command::from(cmd).output().await.unwrap();
            let logs = format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            assert!(!logs.contains(&secret) && !logs.contains(&session));
            assert_eq!(out.status.code(), Some(expected), "{args} {logs}");
            if expected == 1 {
                logs
            } else {
                String::from_utf8(out.stdout).unwrap()
            }
        }
    };
    let mut denied = command("stack apply --yes");
    denied
        .env("AWS_ACCESS_KEY_ID", limited.0)
        .env("AWS_SECRET_ACCESS_KEY", limited.1);
    let out = tokio::process::Command::from(denied)
        .output()
        .await
        .unwrap();
    assert!(!String::from_utf8_lossy(&out.stderr).contains(limited.1));
    assert_eq!(out.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("AccessDenied"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(traffic.puts.load(SeqCst), 0);
    let writes = traffic.writes.load(SeqCst);
    let initial = run("stack plan --format json --out plan.json", 2).await;
    assert_eq!(traffic.writes.load(SeqCst), writes);
    assert_eq!(
        initial,
        fs::read_to_string(dir.path().join("plan.json")).unwrap()
    );
    let schema: Value = serde_json::from_str(include_str!("stack-plan.schema.json")).unwrap();
    let plan: Value = serde_json::from_str(&initial).unwrap();
    jsonschema::validate(&schema, &plan).unwrap();
    run("stack apply --yes --plan plan.json", 0).await;
    let writes = traffic.writes.load(SeqCst);
    assert!(
        run("stack apply --plan plan.json --yes", 1)
            .await
            .contains("PlanStale")
    );
    assert_eq!(traffic.writes.load(SeqCst), writes);
    run("stack plan --out plan.json", 0).await;
    let status: Value = serde_json::from_str(&run("stack status", 0).await).unwrap();
    assert_eq!(status["summary"]["manager"], "cli");
    assert_eq!(status["inventory"].as_array().unwrap().len(), 2);
    assert_eq!(status["lastAppliedDigest"], plan["specDigest"]);
    // A different publisher takes ownership without changing the graph.
    use stack::{
        engine::{self, StackTarget},
        lower::{MainTarget, lower},
        spec,
    };
    use stack_client::{DriverSet, StackRegistryClient};
    use transport::public_client::{PublicClient, credentials::ProfileProvider};
    let public = Arc::new(
        PublicClient::new(
            &format!("http://{addr}"),
            "us-east-1",
            Arc::new(ProfileProvider::new(profiles.clone(), Some("ci".into()))),
            Arc::new(auth::sigv4::SigV4Signer),
            HttpClient::new(HttpClientConfig::default()).unwrap(),
        )
        .unwrap(),
    );
    let operator = StackRegistryClient::public(public.clone(), vec![]).managed(
        "operator:cluster/shop/checkout".into(),
        true,
        false,
    );
    let graph = lower(
        &spec::validate(&spec::parse_toml(SPEC).unwrap()).unwrap(),
        &MainTarget {
            account: "root",
            region: public.region(),
        },
    )
    .unwrap();
    let target = StackTarget::new("root", "checkout", "main");
    let drivers = DriverSet::standard(public);
    assert!(
        Box::pin(engine::apply(
            &target,
            &graph,
            &operator,
            &drivers,
            &Default::default()
        ))
        .await
        .unwrap()
        .is_success()
    );
    assert!(
        run("stack apply --yes", 1)
            .await
            .contains("ManagedElsewhere")
    );
    assert!(
        run("stack destroy --yes", 1)
            .await
            .contains("ManagedElsewhere")
    );
    run("stack apply --take-over --yes", 0).await;
    assert_eq!(
        operator.get(&target).await.unwrap().0.manager.as_deref(),
        Some("cli")
    );
    traffic.buckets.lock().remove("stack-temp").unwrap();
    let writes = traffic.writes.load(SeqCst);
    let drift = run("stack drift --format json", 2).await;
    assert!(drift.contains("driftedDeleted"));
    assert!(
        run("stack apply --yes --plan plan.json", 1)
            .await
            .contains("PlanStale")
    );
    assert_eq!(traffic.writes.load(SeqCst), writes);
    assert_eq!(traffic.puts.load(SeqCst), 2);
    traffic.interrupt.store(true, SeqCst);
    let mut child = tokio::process::Command::from(command("stack apply --yes"))
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    tokio::select! {
        _ = traffic.released.notified() => child.kill().await.unwrap(),
        result = child.wait() => panic!("unexpected exit before crash point {result:?}"),
    }
    traffic.killed.notify_one();
    let interrupted: Value = serde_json::from_str(&run("stack status", 0).await).unwrap();
    assert_eq!(interrupted["pending"], 1);
    assert_eq!(traffic.puts.load(SeqCst), 3);
    run("stack apply --yes", 0).await;
    run("stack drift", 0).await;
    run("deploy --yes", 0).await;
    assert_eq!(traffic.puts.load(SeqCst), 3);
    // Local edits must not change committed deletion policy.
    fs::write(&file, SPEC.replace("retain", "delete")).unwrap();
    run("stack destroy --yes", 0).await;
    assert!(!traffic.buckets.lock().contains_key("stack-temp"));
    assert!(traffic.buckets.lock().contains_key("stack-keep"));
    let status: Value = serde_json::from_str(&run("stack status", 0).await).unwrap();
    assert_eq!(status["summary"]["generation"], 0);
    assert_eq!(status["inventory"], json!([]));
    proxy.abort();
}
