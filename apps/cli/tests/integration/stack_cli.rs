//! Run the binary as an external principal. Only the fixture edge has mTLS.
use super::*;
use http_body_util::{BodyExt, Full};
use hyper::{
    Request, Response,
    body::{Bytes, Incoming},
    service::service_fn,
};
use hyper_util::rt::TokioIo;
use stack::{
    engine::{DriftReport, JournalEntry, Plan},
    registry::{Registry, Row},
};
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
    branches: Mutex<BTreeMap<String, Value>>,
    writes: AtomicUsize,
    observations: AtomicUsize,
    retiring: AtomicBool,
    puts: AtomicUsize,
    indexed: AtomicBool,
    interrupt: AtomicBool,
    released: tokio::sync::Notify,
    killed: tokio::sync::Notify,
}

impl Traffic {
    fn branch(&self, body: &[u8]) -> Response<Full<Bytes>> {
        use contracts::branch_stack::BranchRequest as B;
        let mut bs = self.branches.lock();
        let reply = match serde_json::from_slice::<B>(body).unwrap() {
            B::GetBranch(n) => bs.get(&n).cloned(),
            B::CreateBranch(r) => {
                self.writes.fetch_add(1, SeqCst);
                let id = format!("sb-{}", bs.len() + 1);
                let members: Vec<_> = r.members.iter().enumerate().map(|(i, m)| json!({"service": m.service, "resource": m.resource, "shard_id": 0, "resource_id": format!("r-{i}"), "branch_id": format!("stk/{id}/{}/{i:02}", m.service), "base_timestamp_ms": 1, "base_generation": 1})).collect();
                let v = json!({"stack_id": id, "name": r.name, "account": "root", "region": "us-east-1", "arn": format!("arn:gamja:branch:us-east-1:root:stack/{id}"), "as_of_ms": 1, "state": "Ready", "step": 0, "members": members, "created_at_ms": 1, "updated_at_ms": 1, "owner_principal": "cli"});
                bs.insert(r.name, v.clone());
                Some(v)
            }
            other => panic!("unexpected branch request: {other:?}"),
        };
        let (st, b) = reply.map_or((404, vec![]), |v| (200, serde_json::to_vec(&v).unwrap()));
        Response::builder()
            .status(st)
            .body(Full::new(b.into()))
            .unwrap()
    }

    fn bucket(&self, parts: http::request::Parts, body: Bytes) -> Response<Full<Bytes>> {
        let name = parts.uri.path().trim_start_matches('/');
        let mut buckets = self.buckets.lock();
        if parts.uri.query() == Some("policy") {
            assert_eq!(parts.method, Method::GET);
            let policy = json!({"Statement":[{"Sid":"private-before","Resource":"*","Effect":"Allow","Action":"s3:*"}]});
            return Response::builder()
                .header(RESOURCE_INCARNATION, &buckets[name].0)
                .header(RESOURCE_REVISION, "1")
                .body(Full::new(policy.to_string().into()))
                .unwrap();
        }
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
        let index = parts.uri.query() == Some("gamja-auto-index");
        if index && parts.method == Method::GET {
            let enabled = self.indexed.load(SeqCst);
            let value = json!({"bucket":name,"policy_id":format!("bucket.{name}"),"target_table":format!("rag.{name}"),
                "enabled":enabled,"revision":u64::from(enabled),"incarnation":enabled.then_some("01ARZ3NDEKTSV4RRFFQ69G5FAV"),
                "state":"ready","indexed":1,"pending":0,"failed":0,"generation":0,"provider_fingerprint":"","max_object_bytes":1});
            return Response::new(Full::new(value.to_string().into()));
        }
        let context =
            MutationContext::decode(parts.headers[STACK_MUTATION].to_str().unwrap(), &body)
                .unwrap();
        assert_eq!(context.name, name);
        let reply = match context.action {
            Action::Create | Action::DisableRetain(_) if index => {
                assert_eq!(parts.method, Method::PUT);
                let enabled = context.action == Action::Create;
                assert_ne!(self.indexed.swap(enabled, SeqCst), enabled);
                ServiceReply::Published(buckets[name].0.clone())
            }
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
            Action::Update(_) | Action::DisableRetain(_) => panic!("unexpected bucket update"),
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
    let branch = contracts::public_api::is_branch_path(parts.uri.path());
    let signature = parts.headers["authorization"].to_str().unwrap();
    assert!(signature.starts_with("AWS4-HMAC-SHA256 "));
    assert!(signature.contains(if registry {
        "/stack/aws4_request"
    } else if branch {
        "/branch/aws4_request"
    } else {
        "/s3/aws4_request"
    }));
    if branch {
        return Ok(traffic.branch(&body));
    }
    if !registry {
        return Ok(traffic.bucket(parts, body));
    }

    let call: stack_rpc::Call<Registry> = stack_rpc::decode(&body).unwrap();
    // Count the first page of each engine read, excluding branch resolution.
    let observing = match &call.op {
        Operation::GetDeployment {
            state_only, cursor, ..
        } => *state_only && cursor.is_none(),
        _ => {
            traffic.writes.fetch_add(1, SeqCst);
            false
        }
    };
    if observing {
        traffic.observations.fetch_add(1, SeqCst);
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
    let mut reply = edge.send(req).await.unwrap();
    if observing && traffic.retiring.load(SeqCst) {
        let mut data: stack_rpc::Reply<Registry> = stack_rpc::decode(&reply.body).unwrap();
        let Ok(stack_rpc::Response::Deployment { rows, .. }) = &mut data else {
            panic!("expected deployment read");
        };
        rows.push(Row::Retirement(serde_json::from_value(json!({
            "addr":{"kind":"bucket","logical":"stack-temp"},
            "old":{"id":"99:1","digest":"0".repeat(64),"physical":"stack-old","deletion":"delete","deps":[],"bindings":[]}
        })).unwrap()));
        reply.body = stack_rpc::encode(&data).unwrap().into();
        reply.headers.remove("content-length");
    }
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
    let run = async |args: &str, expected| {
        let out = tokio::process::Command::from(command(args))
            .output()
            .await
            .unwrap();
        let logs = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(!logs.contains(&sk) && !logs.contains(&token));
        assert_eq!(out.status.code(), Some(expected), "{args} {logs}");
        if expected == 1 {
            logs
        } else {
            String::from_utf8(out.stdout).unwrap()
        }
    };
    let wp = || (traffic.writes.load(SeqCst), traffic.puts.load(SeqCst));
    let report = async |target: &str, code| {
        let before = wp();
        let plain = run(&format!("stack drift {target} --format json"), code).await;
        let plan: Plan = serde_json::from_str(&plain).unwrap();
        assert_eq!(plain, serde_json::to_string_pretty(&plan).unwrap());
        let reads = traffic.observations.load(SeqCst);
        let raw = run(&format!("stack drift {target} --report"), code).await;
        assert_eq!(traffic.observations.load(SeqCst), reads + 1);
        assert_eq!(wp(), before);
        assert!(!raw.contains("private-before") && !raw.contains("private-after"));
        let value: Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(value, json!(DriftReport::from_plan(plan)));
        assert_eq!(value["hasDrift"], code != 0);
        value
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
    let plan_path = dir.path().join("plan.json");
    assert_eq!(initial, fs::read_to_string(&plan_path).unwrap());
    let schema: Value = serde_json::from_str(include_str!("stack-plan.schema.json")).unwrap();
    let plan: Value = serde_json::from_str(&initial).unwrap();
    jsonschema::validate(&schema, &plan).unwrap();
    let changed = report("", 2).await;
    let explicit = run("stack drift --report --format json", 2).await;
    assert_eq!(changed, serde_json::from_str::<Value>(&explicit).unwrap());
    assert_eq!(changed["plan"], plan);
    assert_eq!(changed["drifted"], plan["changes"]);
    for args in [
        "stack plan --report",
        "stack drift --report --format text",
        "stack drift --format text --report",
    ] {
        run(args, 1).await;
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&plan_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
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
    verify_driver_diffs(&drivers);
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
    let failure = run("stack drift --report", 1).await;
    assert!(failure.contains("apply required") && !failure.contains("hasDrift"));
    assert_eq!(traffic.puts.load(SeqCst), 3);
    run("stack apply --yes", 0).await;
    run("stack drift", 0).await;
    report("", 0).await;
    traffic.retiring.store(true, SeqCst);
    let recovery = report("", 2).await;
    assert_eq!(recovery["drifted"], json!([]));
    assert_eq!(recovery["plan"]["recoveryEntries"], 1);
    assert_eq!(recovery["plan"]["retire"], json!([]));
    let old = ("99:1".into(), String::new());
    traffic.buckets.lock().insert("stack-old".into(), old);
    let retirement = report("", 2).await;
    assert_eq!(retirement["drifted"], json!([]));
    assert_eq!(retirement["plan"]["recoveryEntries"], 0);
    assert_eq!(retirement["plan"]["retire"].as_array().unwrap().len(), 1);
    traffic.buckets.lock().remove("stack-old");
    traffic.retiring.store(false, SeqCst);
    fs::write(&file, format!("{SPEC}[[buckets.stack-keep.policy.Statement]]\nSid='private-after'\nEffect='Allow'\nAction='s3:*'\nResource='*'\n")).unwrap();
    let sensitive = report("", 1).await;
    assert_ne!(sensitive["plan"]["errors"], json!([]));
    let field = &sensitive["drifted"][0]["fields"][0];
    assert_eq!(field["path"], "/buckets/stack-keep/policy");
    assert_eq!(field["before"], "[redacted]");
    assert_eq!(field["after"], "[redacted]");
    fs::write(&file, SPEC).unwrap();
    run("deploy --yes", 0).await;
    assert_eq!(traffic.puts.load(SeqCst), 3);
    // Brand-new CoW branch: read-only plan (0 writes), reviewed first apply, interactive confirm.
    let py = "import pty,os,sys\np,f=pty.fork()\nif p==0:os.execvpe(sys.argv[1],sys.argv[1:],os.environ)\nos.write(f,b'yes\\n')\nwhile True:\n try:\n  if not os.read(f,4096):break\n except OSError:break\nsys.exit(os.waitstatus_to_exitcode(os.waitpid(p,0)[1]))";
    let w0 = wp();
    run("stack plan --target branch/pr-1 --format json --out p", 0).await;
    assert_eq!(wp(), w0);
    run("stack apply --target branch/pr-1 --yes --plan p", 0).await;
    run("stack plan --target branch/pr-1 --format json", 0).await;
    report("--target branch/pr-1", 0).await;
    let mut p = tokio::process::Command::new("python3");
    p.args(["-c", py, env!("CARGO_BIN_EXE_gamja")])
        .args(command("stack apply --target branch/pr-2").get_args())
        .current_dir(dir.path())
        .env_clear()
        .env("GAMJA_ENDPOINT", format!("http://{addr}"))
        .env("GAMJA_CONTEXTS_FILE", &profiles);
    assert!(p.status().await.unwrap().success() && traffic.branches.lock().len() == 2);
    // Main and existing CoW branch: reject tampered plans (zero writes), accept reformatted replay.
    let extra = format!("{SPEC}[buckets.stack-extra]\ndeletionPolicy = \"delete\"\n");
    fs::write(&file, extra).unwrap();
    let branch = report("--target branch/pr-1", 2).await;
    let name = branch["drifted"][0]["physical"].as_str().unwrap();
    let foreign = ("98:1".into(), String::new());
    traffic.buckets.lock().insert(name.into(), foreign);
    assert_ne!(
        report("--target branch/pr-1", 1).await["plan"]["errors"],
        json!([])
    );
    traffic.buckets.lock().remove(name);
    let t = dir.path().join("t.json");
    for (p_cmd, a_cmd) in [
        (
            "stack plan --target branch/pr-1 --format json --out t.json",
            "stack apply --target branch/pr-1 --yes --plan t.json",
        ),
        (
            "stack plan --format json --out t.json",
            "stack apply --yes --plan t.json",
        ),
    ] {
        let base: Value = serde_json::from_str(&run(p_cmd, 2).await).unwrap();
        jsonschema::validate(&schema, &base).unwrap();
        let (w0, next_gen) = (wp(), base["baseGeneration"].as_u64().unwrap() + 1);
        let ret = json!([{"addr":{"kind":"bucket","logical":"x"},"old":{"id":"1","digest":"0".repeat(64),"physical":"p","deletion":"delete","deps":[],"bindings":[]}}]);
        let flds =
            json!([{"path":"/x","before":"[redacted]","after":"[redacted]","immutable":false}]);
        for (ptr, val) in [
            ("/changes", json!([])),
            ("/baseGeneration", json!(next_gen)),
            ("/detach", json!([[{"kind": "bucket", "logical": "x"}]])),
            ("/recoveryEntries", json!(1)),
            ("/retire", ret),
            ("/changes/0/action", json!("noOp")),
            ("/changes/0/fields", flds),
        ] {
            let mut v = base.clone();
            *v.pointer_mut(ptr).unwrap() = val;
            assert_eq!(v["planDigest"], base["planDigest"]);
            fs::write(&t, serde_json::to_vec(&v).unwrap()).unwrap();
            assert!(run(a_cmd, 1).await.contains("PlanStale"), "{a_cmd} {ptr}");
            assert_eq!(wp(), w0);
        }
        fs::write(&t, serde_json::to_vec(&base).unwrap()).unwrap();
        run(a_cmd, 0).await;
    }
    fs::write(
        &file,
        format!("{SPEC}[buckets.stack-keep.autoIndex]\nenabled=true\n"),
    )
    .unwrap();
    run("stack apply --yes", 0).await;
    assert!(traffic.indexed.load(SeqCst));
    // Local edits must not change committed deletion policy.
    fs::write(&file, SPEC.replace("retain", "delete")).unwrap();
    let output = run("stack destroy --yes", 0).await;
    assert!(output.contains("rag.stack-keep"));
    assert!(!traffic.indexed.load(SeqCst));
    assert!(!traffic.buckets.lock().contains_key("stack-temp"));
    assert!(traffic.buckets.lock().contains_key("stack-keep"));
    let status: Value = serde_json::from_str(&run("stack status", 0).await).unwrap();
    assert_eq!(status["summary"]["generation"], 0);
    assert_eq!(status["inventory"], json!([]));
    proxy.abort();
}

fn verify_driver_diffs(drivers: &stack::engine::DriverRegistry) {
    use stack::engine::{DeletionPolicy, ResourceAddr, ResourceNode};
    let cases = r#"bucket|b|bp|{}|{"name":"bp","extra":1}|[]
bucket|b|bp|{}|{"name":"old"}|[["/buckets/b/name","old","bp",true]]
bucketPolicy|p|bp|{"V":1}|{"V":1}|[]
bucketPolicy|p|bp|{"V":2}|{"V":1}|[["/buckets/p/policy",{"V":1},{"V":2},false]]
table|t|tp|{"throughput":5,"stream":"NEW"}|{"name":"tp","throughput":5,"stream":"NEW","x":9}|[]
table|t|tp|{"throughput":9,"stream":"OLD"}|{"name":"tp","throughput":5,"stream":"NEW"}|[["/tables/t/stream","NEW","OLD",false],["/tables/t/throughput",5,9,true]]
queue|q|qp|{"fifo":false,"attributes":{"D":"1"}}|{"name":"qp","fifo":false,"attributes":{"D":"1","Arn":"x"}}|[]
queue|q|qp|{"fifo":true,"attributes":{"D":"2"}}|{"fifo":false,"attributes":{"D":"1"}}|[["/queues/q/attributes/D","1","2",false],["/queues/q/fifo",false,true,true],["/queues/q/name",null,"qp",true]]
kvCluster|k|kp|{"engine":"valkey","port":6379,"tls":true,"tags":{"a":"1"}}|{"engine":"valkey","port":6379,"tls":true,"tags":{"a":"1"}}|[]
kvCluster|k|kp|{"engine":"valkey","port":6380,"tls":false,"tags":{}}|{"engine":"valkey","port":6379,"tls":true,"tags":{}}|[["/kv/k/port",6379,6380,true],["/kv/k/tls",true,false,false]]
rdbDatabase|db|db|{"extensions":["uuid","pg_trgm"]}|{"extensions":["pg_trgm","uuid"]}|[]
rdbDatabase|db|db|{"extensions":["pg_trgm","uuid"]}|{"extensions":["pg_trgm"]}|[["/rdb/db/extensions",["pg_trgm"],["pg_trgm","uuid"],false]]
rdbDatabase|db|db|{"extensions":["pg_trgm"]}|{"extensions":["pg_trgm","uuid"]}|[["/rdb/db/extensions",["pg_trgm","uuid"],["pg_trgm"],true]]
rdbRole|db:app|app|{"login":true,"memberOf":["b","a"],"password":{"secretArn":"s"}}|{"login":true,"memberOf":["a","b"],"hasPassword":true,"applied":{"passwordSecretArn":"s","versionId":"v1"},"currentVersionId":"v1"}|[]
rdbRole|db:app|app|{"login":true,"memberOf":[],"password":{"secretArn":"s"}}|{"login":true,"memberOf":[],"hasPassword":true,"applied":null,"currentVersionId":"v2"}|[["/rdb/db/roles/app/password","unbound",{"passwordSecretArn":"s","versionId":"v2"},false]]
iamPolicy|pol|pol|{"S":1}|{"S":1}|[]
iamPolicy|pol|pol|{"S":2}|{"S":1}|[["/iam/policies/pol",{"S":1},{"S":2},false]]
iamRole|r|r|{"trust":{"document":{"t":1}},"policies":["a"],"inlinePolicy":null}|{"trust_policy_json":{"t":1},"attached_policies":["a"],"inline_policy_json":null,"max_session_secs":3600,"enabled":true,"allow_console_admin":false,"permission_boundary":null}|[]
iamRole|r|r|{"trust":{"document":{"t":1}},"policies":[],"inlinePolicy":null,"maxSessionS":900}|{"trust_policy_json":{"t":1},"attached_policies":[],"inline_policy_json":null,"max_session_secs":3600,"enabled":true,"allow_console_admin":false,"permission_boundary":null}|[["/iam/roles/r/max_session_secs",3600,900,false]]
function|f|f|{"runtime":"py","handler":"h","memoryMb":128,"timeoutS":3,"role":"r","env":{"A":"1"}}|{"Runtime":"py","Handler":"h","MemorySize":128,"Timeout":3,"Role":"r","Environment":{"Variables":{"A":"1"}},"CodeSha256":"p","pin":"p"}|[]
function|f|f|{"runtime":"py","handler":"h","memoryMb":128,"timeoutS":3,"role":"r","env":{"A":"2"}}|{"Runtime":"py","Handler":"h","MemorySize":128,"Timeout":3,"Role":"r","Environment":{"Variables":{"A":"1"}},"CodeSha256":"o","pin":"n"}|[["/functions/f/CodeSha256","o","n",false],["/functions/f/Environment",{"Variables":{"A":"1"}},{"Variables":{"A":"2"}},false]]
trigger|tr|tr|{"source":{"sqs":{"arn":"a"}},"function":"f","enabled":true,"onFailure":null}|{"kind":"sqs","sourceArn":"a","function":"f","batchSize":10,"enabled":true,"onFailure":null}|[]
trigger|tr|tr|{"source":{"sqs":{"arn":"a"}},"function":"f","enabled":false,"onFailure":null}|{"kind":"sqs","sourceArn":"a","function":"f","batchSize":10,"enabled":true,"onFailure":null}|[["/triggers/tr/enabled",true,false,false]]
autoIndex|ai|ai|{"enabled":true}|{"enabled":true}|[]
autoIndex|ai|ai|{"enabled":false}|{"enabled":true}|[["/buckets/ai/autoIndex/enabled",true,false,false]]"#;
    let j = |s: &str| serde_json::from_str::<Value>(s).unwrap();
    for line in cases.lines() {
        let c: Vec<_> = line.split('|').collect();
        let k = serde_json::from_value(json!(c[0])).unwrap();
        let d = drivers.get(k).unwrap();
        assert_eq!(d.kind(), k);
        let a = ResourceAddr::new(k, c[1]);
        let n = ResourceNode::new(a, c[2], j(c[3]), vec![], DeletionPolicy::Delete, false).unwrap();
        let got: Value = d
            .diff(&n, &j(c[4]))
            .changes
            .into_iter()
            .map(|f| json!([f.path, f.before, f.after, f.immutable]))
            .collect();
        assert_eq!(got, j(c[5]), "{} {}", c[0], c[1]);
    }
}
