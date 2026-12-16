#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

#[path = "e2e_function/async_invoke.rs"]
mod async_invoke;
#[path = "e2e_function/cluster.rs"]
mod cluster;
#[path = "e2e_function/defenses.rs"]
mod defenses;
#[path = "e2e_function/esm_authz.rs"]
mod esm_authz;
#[path = "e2e_function/execution_credentials.rs"]
mod execution_credentials;
#[path = "e2e_function/id_vault.rs"]
mod id_vault;
#[path = "e2e_function/plane_isolation.rs"]
mod plane_isolation;
#[path = "e2e_function/s3_code.rs"]
mod s3_code;
#[path = "e2e_function/schedule.rs"]
mod schedule;
#[path = "e2e_function/support.rs"]
mod support;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use function::aws::wire::{
    X_AMZ_EXECUTED_VERSION, X_AMZ_FUNCTION_ERROR, X_AMZ_LOG_RESULT, X_AMZN_ERROR_TYPE,
};
use http::{Method, StatusCode};
use serde_json::json;
use support::{FUNCTIONS, Fixture, PassRole, ROLE, UNTRUSTED_ROLE, assert_status, json_body, zip};

fn sandbox_worker() -> function::runtime::SandboxWorkerSpec {
    function::runtime::SandboxWorkerSpec {
        program: std::path::PathBuf::from(env!("CARGO_BIN_EXE_gamja-gw-function")),
        args: vec!["_sandbox-worker".into()],
        denied_read_paths: Vec::new(),
        extra_env: Vec::new(),
    }
}

const SIMPLE: &str = "exports.handler = () => true;";
const OK: StatusCode = StatusCode::OK;
const CREATED: StatusCode = StatusCode::CREATED;
const NO_CONTENT: StatusCode = StatusCode::NO_CONTENT;

fn bind_execution_role(f: &Fixture) {
    use contracts::table::{
        AttributeValue::S, GetItemReq, KeyScalar, PlatformTableClient, PutItemReq, ReturnValues,
        TableKey, TablePort, platform_specs::auth_policies_spec,
    };
    let table_id = PlatformTableClient::from_unified(f.table().clone())
        .ensure_table(&auth_policies_spec())
        .unwrap();
    let mut item = f
        .table()
        .get_item(&GetItemReq {
            table_id,
            key: TableKey {
                pk: KeyScalar::String("ns:root".into()),
                sk: Some(KeyScalar::String("role/lambda-exec".into())),
            },
            consistent_read: true,
            projection_expr: None,
            expr_attr_names: Default::default(),
        })
        .unwrap()
        .item
        .unwrap();
    item.insert("stack_owner".into(), S(format!("{ROLE}/1")));
    f.table()
        .put_item(&PutItemReq {
            table_id,
            item,
            condition: None,
            return_values: ReturnValues::None,
        })
        .unwrap();
}

#[tokio::test]
async fn signed_function_publication_checks_revision_and_cleans_up() {
    use contracts::{
        headers::STACK_MUTATION,
        stack_rpc::{
            self,
            mutation::{Action, Kind, ServiceReply},
        },
    };
    let mut fixture = Fixture::start(PassRole::Lambda).await;
    let (_server, owner) = fixture.connect_stack().await;
    let f = &fixture;
    bind_execution_role(f);
    let send = async |method: Method,
                      path: &str,
                      body: Option<serde_json::Value>,
                      action: Action,
                      revision: Option<&str>,
                      op: u8| {
        let mut req = f.prepare(method, path, body);
        let mut c = gateway_kit::http::test_support::stack::context(
            if path.ends_with("/code") {
                Kind::FunctionCode
            } else {
                Kind::Function
            },
            action,
            &req.body,
        );
        c.operation_id = format!("{op:064x}");
        c.expected_revision = None;
        if let Some(r) = revision {
            c.dependencies.insert("RevisionId".into(), r.into());
        }
        if !matches!(c.action, Action::Delete(_)) {
            c.dependencies.insert(
                ROLE.into(),
                format!("{ROLE}/{}", if op == 0 { 2 } else { 1 }),
            );
        }
        req.headers.insert(
            STACK_MUTATION,
            c.encode(&req.body).unwrap().parse().unwrap(),
        );
        f.sign(&mut req, path);
        f.send(req).await
    };
    let path = format!("{FUNCTIONS}/orders");
    let revision = async || {
        let resp = f.request(Method::GET, &path, None, &[]).await;
        assert_status(&resp, OK);
        json_body(&resp)["Configuration"]["RevisionId"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    let create = || {
        Some(json!({
            "FunctionName":"orders","Runtime":"nodejs22.x","Handler":"index.handler","Role":ROLE,
            "Timeout":3,"Code":{"ZipFile":zip(&[("index.js",SIMPLE)])}
        }))
    };
    let rejected = send(Method::POST, FUNCTIONS, create(), Action::Create, None, 0).await;
    assert_status(&rejected, StatusCode::CONFLICT);
    f.assert_no_lambda_rows_or_blobs();
    let created = send(Method::POST, FUNCTIONS, create(), Action::Create, None, 1).await;
    assert_status(&created, OK);
    let ServiceReply::Published(id) = stack_rpc::decode(&created.body).unwrap() else {
        panic!("missing function ID")
    };
    use contracts::stack_rpc::function::Observation;
    use function::aws::types::FunctionConfiguration;
    use std::sync::atomic::Ordering;
    let read = gateway_kit::http::test_support::stack::function_plan(f.access_key()).unwrap();
    let header = read.encode().unwrap();
    let observe = async |path: &str, header: &str| {
        let mut req = f.prepare(Method::GET, path, None);
        req.headers.insert(STACK_MUTATION, header.parse().unwrap());
        f.sign(&mut req, path);
        f.send(req).await
    };
    let live = async || {
        let response = observe(&path, &header).await;
        assert_status(&response, OK);
        stack_rpc::decode::<Option<Observation<FunctionConfiguration>>>(&response.body).unwrap()
    };
    let first = revision().await;
    let ordinary = f.request(Method::GET, &path, None, &[]).await;
    let writes = owner.attempts.load(Ordering::SeqCst);
    for _ in 0..2 {
        let row = live().await.unwrap();
        assert_eq!(row.instance_id, id);
        assert_eq!(row.target, read.target);
        assert_eq!(row.logical, read.logical);
        assert_eq!(
            serde_json::to_value(row.configuration).unwrap(),
            json_body(&ordinary)["Configuration"]
        );
    }
    assert_eq!(
        ordinary.body,
        f.request(Method::GET, &path, None, &[]).await.body
    );
    assert_eq!(owner.attempts.load(Ordering::SeqCst), writes);
    let mut signed = f.prepare(Method::GET, &path, None);
    signed
        .headers
        .insert(STACK_MUTATION, header.parse().unwrap());
    f.sign(&mut signed, &path);
    let verifier = gateway_kit::sigv4::GatewaySigV4Authorizer::new(
        "us-east-1",
        &["lambda"],
        300,
        Some(f.authority().clone()),
    );
    let raw = auth::sigv4::SigV4Request {
        method: "GET",
        path: &path,
        query: "",
        headers: &signed.headers,
        body: &[],
    };
    let arn = contracts::authz::Arn::function("us-east-1", "root", "orders", None).to_gamja_arn();
    let check =
        || auth::authz::AuthzRequest::new(contracts::iam_actions::lambda::GET_FUNCTION, &arn);
    assert!(verifier.authorize_function_read(raw, check()).await.is_ok());
    let stale_verifier = verifier.with_sync_tracker(std::sync::Arc::new(
        gateway_kit::SecuritySyncTracker::unsynced(1000),
    ));
    assert!(
        stale_verifier
            .authorize_function_read(raw, check())
            .await
            .is_err()
    );
    let mut mixed = f.prepare(Method::GET, &path, None);
    mixed
        .headers
        .insert(STACK_MUTATION, header.parse().unwrap());
    mixed
        .headers
        .insert(http::header::COOKIE, "session=other".parse().unwrap());
    f.sign(&mut mixed, &path);
    assert_status(&f.send(mixed).await, StatusCode::FORBIDDEN);
    let mut wrong = read.clone();
    wrong.logical = "foreign".into();
    assert_status(
        &observe(&path, &wrong.encode().unwrap()).await,
        StatusCode::CONFLICT,
    );
    let mut stale = read.clone();
    stale.lease.token = "stale".into();
    assert_status(
        &observe(&path, &stale.encode().unwrap()).await,
        StatusCode::FORBIDDEN,
    );
    for (target, purpose) in [
        (path.clone(), "bad"),
        (format!("{FUNCTIONS}/other"), header.as_str()),
        (format!("{path}?Qualifier=1"), &header),
        (format!("{path}:alias"), &header),
    ] {
        let denied = observe(&target, purpose).await;
        assert_status(&denied, StatusCode::FORBIDDEN);
        assert!(!String::from_utf8_lossy(&denied.body).contains("Configuration"));
    }
    let key=f.create_scoped_key("write-only",json!({
        "Version":"2012-10-17",
        "Statement":[{"Effect":"Allow","Action":"lambda:UpdateFunctionConfiguration","Resource":"*"}]
    })).await;
    let mut req = f.prepare(Method::GET, &path, None);
    req.headers.insert(
        STACK_MUTATION,
        gateway_kit::http::test_support::stack::function_plan(&key.access_key)
            .unwrap()
            .encode()
            .unwrap()
            .parse()
            .unwrap(),
    );
    assert_status(
        &f.send_with_key(&key, &path, req).await,
        StatusCode::FORBIDDEN,
    );
    for (op, rev, status) in [
        (2, "stale", StatusCode::PRECONDITION_FAILED),
        (3, &*first, OK),
    ] {
        let response = send(
            Method::PUT,
            &format!("{path}/configuration"),
            Some(json!({"Timeout":4,"RevisionId":rev})),
            Action::Update(id.clone()),
            Some(rev),
            op,
        )
        .await;
        assert_status(&response, status);
    }
    let second = revision().await;
    assert_ne!(first, second);
    let updated = live().await.unwrap();
    assert_eq!(updated.instance_id, id);
    assert_eq!(updated.configuration.revision_id, second);
    assert_eq!(updated.configuration.timeout, 4);
    let code=send(Method::PUT,&format!("{path}/code"),Some(json!({"ZipFile":zip(&[("index.js","exports.handler = () => false;")]),"RevisionId":second})),Action::Update(id.clone()),Some(&second),4).await;
    assert_status(&code, OK);
    let third = revision().await;
    assert_ne!(second, third);
    let stale = send(
        Method::DELETE,
        &path,
        None,
        Action::Delete(id.clone()),
        Some(&second),
        5,
    )
    .await;
    assert_status(&stale, StatusCode::PRECONDITION_FAILED);
    assert_eq!(revision().await, third);
    let replace = async {
        assert_status(
            &send(
                Method::DELETE,
                &path,
                None,
                Action::Delete(id.clone()),
                Some(&third),
                6,
            )
            .await,
            OK,
        );
        assert!(live().await.is_none());
        let created = send(Method::POST, FUNCTIONS, create(), Action::Create, None, 7).await;
        assert_status(&created, OK);
    };
    let racing = async {
        let mut rows = vec![];
        for _ in 0..10 {
            if let Some(row) = live().await {
                rows.push(row);
            }
        }
        rows
    };
    let ((), rows) = tokio::join!(replace, racing);
    let next = live().await.unwrap();
    assert_ne!(next.instance_id, id);
    assert_eq!(next.configuration.timeout, 3);
    for row in rows {
        let (revision, timeout) = if row.instance_id == id {
            (&third, 4)
        } else {
            assert_eq!(row.instance_id, next.instance_id);
            (&next.configuration.revision_id, 3)
        };
        assert_eq!(&row.configuration.revision_id, revision);
        assert_eq!(row.configuration.timeout, timeout);
    }
    assert_status(
        &send(
            Method::DELETE,
            &path,
            None,
            Action::Delete(next.instance_id),
            Some(&next.configuration.revision_id),
            8,
        )
        .await,
        OK,
    );
    f.service.reconcile_pending_cleanups().await.unwrap();
    f.assert_no_lambda_rows_or_blobs();
}

#[tokio::test]
async fn signed_function_requires_exact_target_and_publication_owner() {
    use contracts::{
        headers::STACK_MUTATION,
        stack_rpc::{
            Lease, StackTarget,
            mutation::{Action, Kind, MutationContext},
        },
        table::{PlatformTableClient, platform_specs::*},
    };
    let fixture = Fixture::start(PassRole::Lambda).await;
    PlatformTableClient::from_unified(fixture.table().clone())
        .ensure_tables(&[
            auth_policies_spec(),
            auth_resource_policies_spec(),
            shield_quarantine_spec(),
            auth_sessions_spec(),
        ])
        .unwrap();
    // This fixture has no agent pool. A valid request reaches publication
    // and must fail closed there, without staging a bundle or writing a row.
    for (ns, name, action, status) in [
        ("foreign", "orders", Action::Create, StatusCode::FORBIDDEN),
        ("root", "another", Action::Create, StatusCode::FORBIDDEN),
        ("root", "orders", Action::Recover, StatusCode::FORBIDDEN),
        (
            "root",
            "orders",
            Action::Create,
            StatusCode::INTERNAL_SERVER_ERROR,
        ),
    ] {
        let mut req=fixture.prepare(Method::POST,FUNCTIONS,Some(json!({
            "FunctionName":"orders","Runtime":"nodejs22.x","Handler":"index.handler","Role":ROLE,
            "Timeout":3,"Code":{"ZipFile":zip(&[("index.js", SIMPLE)])}
        })));
        let c = MutationContext {
            target: StackTarget::new(ns, "shop", "main"),
            lease: Lease {
                holder: "worker".into(),
                token: "one".into(),
                expires_at_ms: u64::MAX,
            },
            kind: Kind::Function,
            logical: "orders".into(),
            name: name.into(),
            action,
            expected_revision: None,
            operation_id: "ab".repeat(32),
            dependencies: [(ROLE.into(), format!("{ROLE}/1"))].into(),
            payload: model::ChunkId::from_bytes(&req.body).0,
        };
        req.headers.insert(
            STACK_MUTATION,
            c.encode(&req.body).unwrap().parse().unwrap(),
        );
        fixture.sign(&mut req, FUNCTIONS);
        assert_status(&fixture.send(req).await, status);
        fixture.assert_no_lambda_rows_or_blobs();
    }
}

#[tokio::test]
async fn rejects_missing_and_invalid_sigv4_and_requires_the_correct_pass_role_condition() {
    let permitted = Fixture::start(PassRole::Lambda).await;
    let missing = permitted.prepare(Method::GET, FUNCTIONS, None);
    let response = permitted.send(missing).await;
    assert_status(&response, StatusCode::FORBIDDEN);

    let mut invalid = permitted.prepare(Method::GET, FUNCTIONS, None);
    permitted.sign(&mut invalid, FUNCTIONS);
    // The authorization signature is well-formed but binds a different request method.
    invalid.method = Method::DELETE;
    let response = permitted.send(invalid).await;
    assert_status(&response, StatusCode::FORBIDDEN);

    for pass_role in [PassRole::Missing, PassRole::Ec2] {
        let denied = Fixture::start(pass_role).await;
        let response = denied
            .create("denied", ROLE, 3, &[("index.js", SIMPLE)])
            .await;
        assert_status(&response, StatusCode::FORBIDDEN);
        assert_eq!(response.headers[X_AMZN_ERROR_TYPE], "AccessDeniedException");
        denied.assert_no_lambda_rows_or_blobs();
    }
    assert_status(
        &permitted
            .create("permitted", ROLE, 3, &[("index.js", SIMPLE)])
            .await,
        CREATED,
    );
}

#[tokio::test]
async fn lifecycle_runs_v8_with_zip_modules_and_cleans_all_rows_and_blobs() {
    let fixture = Fixture::start(PassRole::Lambda).await;
    let function = format!("{FUNCTIONS}/example");
    let invocations = format!("{function}/invocations");
    let response = fixture.create("example", ROLE, 3, &[
        ("index.js", "const helper = require('./helper'); exports.handler = e => { console.log('v1 called'); return helper(e.text); };"),
        ("helper.js", "module.exports = text => ({ version: 1, text: text.toUpperCase() });"),
    ]).await;
    assert_status(&response, CREATED);
    let arn = json_body(&response)["FunctionArn"]
        .as_str()
        .unwrap()
        .to_owned();
    let response = fixture.request(Method::GET, &function, None, &[]).await;
    assert_status(&response, OK);
    assert_eq!(json_body(&response)["Configuration"]["FunctionArn"], arn);
    let response = fixture
        .request(Method::GET, &format!("{function}/configuration"), None, &[])
        .await;
    assert_status(&response, OK);
    assert_eq!(json_body(&response)["Handler"], "index.handler");
    let response = fixture.request(Method::GET, FUNCTIONS, None, &[]).await;
    assert_status(&response, OK);
    assert_eq!(
        json_body(&response)["Functions"][0]["FunctionName"],
        "example"
    );

    let payload = Some(json!({"text":"hello"}));
    let response = fixture
        .request(
            Method::POST,
            &invocations,
            payload.clone(),
            &[
                ("x-amz-invocation-type", "RequestResponse"),
                ("x-amz-log-type", "Tail"),
            ],
        )
        .await;
    assert_status(&response, OK);
    assert_eq!(json_body(&response), json!({"version":1,"text":"HELLO"}));
    assert_eq!(response.headers[X_AMZ_EXECUTED_VERSION], "$LATEST");
    let logs = STANDARD
        .decode(response.headers[X_AMZ_LOG_RESULT].as_bytes())
        .unwrap();
    assert!(String::from_utf8(logs).unwrap().contains("v1 called"));
    let response = fixture
        .request(
            Method::POST,
            &invocations,
            None,
            &[("x-amz-invocation-type", "DryRun")],
        )
        .await;
    assert_status(&response, NO_CONTENT);
    assert!(response.body.is_empty());

    let response = fixture
        .request(Method::POST, &format!("{function}/versions"), None, &[])
        .await;
    assert_status(&response, CREATED);
    assert_eq!(json_body(&response)["Version"], "1");
    let response = fixture
        .request(
            Method::POST,
            &format!("{function}/aliases"),
            Some(json!({
                "Name":"prod", "FunctionVersion":"1",
            })),
            &[],
        )
        .await;
    assert_status(&response, CREATED);
    let response = fixture.request(Method::PUT, &format!("{function}/code"), Some(json!({
        "ZipFile": zip(&[("index.js", "exports.handler = e => ({version: 2, text: e.text});")]),
    })), &[]).await;
    assert_status(&response, OK);
    let response = fixture
        .request(
            Method::POST,
            &format!("{invocations}?Qualifier=prod"),
            payload.clone(),
            &[],
        )
        .await;
    assert_status(&response, OK);
    assert_eq!(response.headers[X_AMZ_EXECUTED_VERSION], "1");
    assert_eq!(json_body(&response), json!({"version":1,"text":"HELLO"}));
    let response = fixture
        .request(Method::POST, &invocations, payload, &[])
        .await;
    assert_status(&response, OK);
    assert_eq!(response.headers[X_AMZ_EXECUTED_VERSION], "$LATEST");
    assert_eq!(json_body(&response), json!({"version":2,"text":"hello"}));

    let tags = format!(
        "/2017-03-31/tags/{}",
        model::encoding::uri_encode(arn.as_bytes())
    );
    let response = fixture
        .request(
            Method::POST,
            &tags,
            Some(json!({"Tags":{"env":"test"}})),
            &[],
        )
        .await;
    assert_status(&response, NO_CONTENT);
    let response = fixture.request(Method::GET, &tags, None, &[]).await;
    assert_status(&response, OK);
    assert_eq!(json_body(&response)["Tags"], json!({"env":"test"}));
    let response = fixture
        .request(Method::DELETE, &format!("{tags}?tagKeys=env"), None, &[])
        .await;
    assert_status(&response, NO_CONTENT);
    let response = fixture.request(Method::GET, &tags, None, &[]).await;
    assert_status(&response, OK);
    assert_eq!(json_body(&response)["Tags"], json!({}));

    let response = fixture.request(Method::DELETE, &function, None, &[]).await;
    assert_status(&response, NO_CONTENT);
    let response = fixture.request(Method::GET, &function, None, &[]).await;
    assert_status(&response, StatusCode::NOT_FOUND);
    fixture.assert_no_lambda_rows_or_blobs();
}

#[tokio::test]
async fn execution_role_signs_internal_http_and_enforces_s3_policy_and_trust() {
    let fixture = Fixture::start(PassRole::Lambda).await;
    let source = r#"exports.handler = async () => {
        const allowed = await gamja.fetchInternal("s3", "/allowed-bucket/item.txt");
        const denied = await gamja.fetchInternal("s3", "/denied-bucket/secret.txt");
        return { allowed: [allowed.status, await allowed.text()], denied: [denied.status, await denied.text()] };
    };"#;
    assert_status(
        &fixture
            .create("trusted", ROLE, 5, &[("index.js", source)])
            .await,
        CREATED,
    );
    let response = fixture
        .request(
            Method::POST,
            &format!("{FUNCTIONS}/trusted/invocations"),
            None,
            &[],
        )
        .await;
    assert_status(&response, OK);
    assert_eq!(
        json_body(&response),
        json!({"allowed":[200,"secret-allowed-data"],"denied":[403,"AccessDenied"]})
    );

    assert_status(
        &fixture
            .create("untrusted", UNTRUSTED_ROLE, 5, &[("index.js", SIMPLE)])
            .await,
        CREATED,
    );
    let response = fixture
        .request(
            Method::POST,
            &format!("{FUNCTIONS}/untrusted/invocations"),
            None,
            &[],
        )
        .await;
    assert_status(&response, StatusCode::FORBIDDEN);
    assert_eq!(response.headers[X_AMZN_ERROR_TYPE], "AccessDeniedException");
}

#[tokio::test]
async fn public_fetch_rejects_plaintext_and_cluster_internal_destinations() {
    let fixture = Fixture::start(PassRole::Lambda).await;
    let source = r#"exports.handler = async () => {
        const blocked = [];
        for (const url of [
            "http://example.com",
            "https://127.0.0.1:8087/2015-03-31/functions",
            "https://169.254.169.254/latest/meta-data/",
            "https://gamja-agent:7000/",
        ]) {
            try { await fetch(url); blocked.push(false); }
            catch (_) { blocked.push(true); }
        }
        return blocked;
    };"#;
    assert_status(
        &fixture
            .create("fetch-test", ROLE, 3, &[("index.js", source)])
            .await,
        CREATED,
    );
    let response = fixture
        .request(
            Method::POST,
            &format!("{FUNCTIONS}/fetch-test/invocations"),
            None,
            &[],
        )
        .await;
    assert_status(&response, OK);
    assert_eq!(json_body(&response), json!([true, true, true, true]));
}

#[tokio::test]
async fn timed_out_invocation_releases_the_only_isolate_permit() {
    let fixture = Fixture::start(PassRole::Lambda).await;
    assert_status(
        &fixture
            .create(
                "loop",
                ROLE,
                1,
                &[("index.js", "exports.handler = () => { while (true) {} };")],
            )
            .await,
        CREATED,
    );
    assert_status(
        &fixture
            .create("healthy", ROLE, 3, &[("index.js", SIMPLE)])
            .await,
        CREATED,
    );
    let response = fixture
        .request(
            Method::POST,
            &format!("{FUNCTIONS}/loop/invocations"),
            None,
            &[],
        )
        .await;
    assert_status(&response, OK);
    assert_eq!(response.headers[X_AMZ_FUNCTION_ERROR], "Unhandled");
    assert_eq!(json_body(&response)["errorType"], "Sandbox.Timedout");
    let response = fixture
        .request(
            Method::POST,
            &format!("{FUNCTIONS}/healthy/invocations"),
            None,
            &[],
        )
        .await;
    assert_status(&response, OK);
    assert_eq!(json_body(&response), true);
}
