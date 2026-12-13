//! Live user and admin Console listeners with a cookie-authenticated object reader.
use crate::common::{Session, TlsClusterHarness};
use contracts::{ObjectService, headers::CONSOLE_SESSION_COOKIE, iam_actions::s3};
use model::{DatasetId, Result};
use serde_json::{Value, json};
use std::time::Duration;
use transport::http_client::{HttpClient, HttpRequest};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn denied_download_replays_as_allow_after_admin_grant() -> Result<()> {
    let password = "console-denials-pw-123";
    let h = TlsClusterHarness::start(password, None, true).await?;
    let admin = Session::login_local(&h.origin, password).await;
    let (issuer, idp) = crate::start_tenant_idp().await;
    let auth = h.node.user.authority().unwrap();
    auth.reload_external_auth(auth::ExternalAuthState {
        oidc: Some(auth::OidcConfig::new(&issuer, "console-client")),
        ..Default::default()
    })
    .await?;

    let roles = "/auth/v1/authz/roles";
    let role = |statements: Vec<Value>| {
        json!({
            "namespace": "root", "name": "reader",
            "trust_policy_json": crate::trust_oidc_tags_policy(),
            "inline_policy_json": json!({"Version":"2012-10-17","Statement":statements}).to_string(),
            "enabled": true, "max_session_secs": 3600
        }).to_string()
    };
    let list = json!({"Effect":"Allow","Action":s3::LIST_BUCKET,"Resource":"*"});
    admin.post_j(roles, &role(vec![list.clone()])).await;
    auth.sync_authz_epoch()?;

    let login = auth.oidc_start().await?;
    let redirect = HttpClient::new(Default::default())?
        .send(HttpRequest::get(login.authorization_url))
        .await
        .unwrap();
    assert_eq!(redirect.status, 302);
    let params: std::collections::BTreeMap<_, _> =
        url::Url::parse(redirect.headers["location"].to_str().unwrap())
            .unwrap()
            .query_pairs()
            .into_owned()
            .collect();
    let session = auth
        .oidc_callback(&params["state"], &params["code"], &login.pending_cookie)
        .await?;
    let reader = Session {
        client: Session::anon(),
        origin: h.origin.clone(),
        cookie: format!("{CONSOLE_SESSION_COOKIE}={}", session.cookie),
        csrf: session.csrf_token,
        principal: session.principal,
        access_key_id: None,
        session_token: None,
    };
    let version = h.objects.head_object(DatasetId(11), "hello.txt")?.version;
    let download = format!(
        "/console/api/user/objects/download?share=bucket-a&path=hello.txt&version={version}"
    );
    let response = reader.get(&download).await;
    assert_eq!(response.status, 403);
    let error: Value = response.json().unwrap();
    assert_eq!(error["code"], "AccessDenied");
    let id = error["request_id"].as_str().unwrap();
    assert!(
        auth.denial_writer()
            .wait_drained(Duration::from_secs(5))
            .await
    );
    let path = format!("/auth/v1/denials/{id}");
    let detail = reader.get_j(&path).await;
    assert_eq!(detail["request_id"], id);
    assert_eq!(detail["is_owner"], true);
    assert_eq!(detail["deny_reason"], "implicit_deny");
    assert_eq!(detail["action"], s3::GET_OBJECT);
    assert_eq!(detail["resource"], "arn:gamja:s3:::bucket-a/hello.txt");
    let replay = format!("{path}/replay");
    assert!(
        reader.post_j(&replay, "").await["decision"]
            .get("deny")
            .is_some()
    );

    // Apply the UI's exact-action, exact-resource suggestion through admin IAM only.
    let grant = json!({"Effect":"Allow","Action":detail["action"],"Resource":detail["resource"]});
    admin.post_j(roles, &role(vec![list, grant])).await;
    auth.sync_authz_epoch()?;
    assert_eq!(reader.post_j(&replay, "").await["decision"], "allow");
    assert_eq!(reader.get_j(&path).await["deny_reason"], "implicit_deny");
    assert_eq!(reader.get(&download).await.text().unwrap(), "s3-obj");
    idp.abort();
    h.shutdown().await
}
