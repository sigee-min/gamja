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
