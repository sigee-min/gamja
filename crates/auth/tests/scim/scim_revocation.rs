#![allow(clippy::unwrap_used, clippy::expect_used)]
use crate::common;

use auth::{
    Authority, ScimConfig,
    static_key::CreateStaticKeyRequest,
    sts::{IssueUserStsRequest, UserStsScope},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use common::{Http, TestSaml, form_body, free_addr, loopback_cfg, mem_tables, seed_role};
use contracts::iam_actions::s3 as s3_actions;
use serde_json::{Value, json};
use transport::http_client::{HttpClient, HttpRequest};

async fn saml_login(
    cli: &HttpClient,
    origin: &str,
    saml: &TestSaml,
    issuer: &str,
    subject: &str,
    assertion_id: &str,
) -> (String, String) {
    let acs = format!("{origin}/auth/saml/acs");
    let sp_ent = format!("{origin}/auth/saml/metadata");
    let start = cli
        .send(HttpRequest::get(format!("{origin}/auth/saml/start")))
        .await
        .unwrap();
    assert_eq!(start.status, 302);
    let pending_cookie = start.headers["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let relay_state = url::Url::parse(start.headers["location"].to_str().unwrap())
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "RelayState")
        .unwrap()
        .1
        .into_owned();
    let xml = saml.signed_response(
        assertion_id,
        &format!("_{relay_state}"),
        issuer,
        &acs,
        &sp_ent,
        subject,
        &["team-devs"],
    );
    let body = form_body(&[
        ("SAMLResponse", &STANDARD.encode(xml)),
        ("RelayState", &relay_state),
    ]);
    let resp: Value = cli
        .send(
            HttpRequest::post(&acs)
                .header("cookie", &pending_cookie)
                .unwrap()
                .header("content-type", "application/x-www-form-urlencoded")
                .unwrap()
                .body(body),
        )
        .await
        .unwrap()
        .json()
        .unwrap();
    (
        resp["cookie"].as_str().unwrap().to_owned(),
        resp["csrf_token"].as_str().unwrap().to_owned(),
    )
}

async fn assert_sts_and_sa_active(
    auth: &Authority,
    sts_ak: &str,
    sts_tok: &str,
    sa_ak: &str,
    expected_active: bool,
) {
    let sts_session = auth.signing_session(sts_ak).await.unwrap();
    assert_eq!(
        sts_session.is_some(),
        expected_active,
        "STS signing_session active mismatch for {sts_ak}"
    );
    assert_eq!(
        auth.lookup(sts_ak).await.unwrap().is_some(),
        expected_active,
        "STS lookup active mismatch for {sts_ak}"
    );
    assert_eq!(
        auth.authorize(
            sts_ak,
            Some(sts_tok),
            s3_actions::GET_OBJECT,
            "arn:aws:s3:::team-a/doc.txt",
        )
        .await
        .unwrap(),
        expected_active,
        "STS authorize active mismatch for {sts_ak}"
    );

    let sa_session = auth.signing_session(sa_ak).await.unwrap();
    assert_eq!(
        sa_session.is_some(),
        expected_active,
        "SA signing_session active mismatch for {sa_ak}"
    );
    assert_eq!(
        auth.lookup(sa_ak).await.unwrap().is_some(),
        expected_active,
        "SA lookup active mismatch for {sa_ak}"
    );
    assert_eq!(
        auth.authorize(
            sa_ak,
            None,
            s3_actions::GET_OBJECT,
            "arn:aws:s3:::team-a/doc.txt",
        )
        .await
        .unwrap(),
        expected_active,
        "SA authorize active mismatch for {sa_ak}"
    );
}

#[tokio::test]
async fn scim_deactivation_and_deletion_immediately_revoke_cached_sts_and_service_accounts() {
    let (saml, issuer) = (TestSaml::new(), "https://idp.corp.local/saml");
    let (addr, origin) = free_addr();
    let mut cfg = loopback_cfg(&origin, Some("super-secret-admin-pass"));
    cfg.providers.saml = Some(saml.saml_config(issuer, None));
    cfg.providers.scim = ScimConfig {
        enabled: true,
        static_bearer_token: Some(zeroize::Zeroizing::new(
            "scim-static-test-token-0123456789".into(),
        )),
        max_users: 64,
        max_groups: 32,
        max_tokens: 8,
    };
    let auth = Authority::new(mem_tables(), cfg).await.unwrap();
    seed_role(
        &auth,
        "root",
        "team-dev",
        &json!({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": "*",
                "Action": "sts:AssumeRoleWithWebIdentity",
                "Condition": {
                    "StringEquals": {
                        "gamja:issuer": issuer,
                        "gamja:claim/groups": ["team-devs"]
                    }
                }
            }]
        })
        .to_string(),
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:ListBucket","s3:GetObject","s3:PutObject","s3:DeleteObject","iam:CreateAccessKey"],"Resource":["arn:aws:s3:::team-a","arn:aws:s3:::team-a/*","*"]}]}"#,
        false,
    );
    let server = auth.clone().serve(addr).await.unwrap();
    let cli = HttpClient::new(Default::default()).unwrap();
    let h = Http {
        cli: cli.clone(),
        base: origin.clone(),
        origin: origin.clone(),
    };
    let bearer = "scim-static-test-token-0123456789";

    let admin_login = h
        .post_json(
            "/auth/local/login",
            None,
            json!({"username":"admin","password":"super-secret-admin-pass"}),
        )
        .await;
    let admin_cookie = admin_login["cookie"].as_str().unwrap();
    let admin_csrf = admin_login["csrf_token"].as_str().unwrap();

    // Provision active SCIM users alice and bob.
    let alice_scim: Value = cli
        .send(
            HttpRequest::post(format!("{origin}/scim/v2/Users"))
                .bearer_auth(bearer)
                .unwrap()
                .json(&json!({
                    "userName": "alice@corp.io",
                    "externalId": "alice@corp.io",
                    "displayName": "Alice",
                    "active": true,
                    "emails": [{"value": "alice@corp.io", "primary": true}]
                }))
                .unwrap(),
        )
        .await
        .unwrap()
        .json()
        .unwrap();
    let alice_scim_id = alice_scim["id"].as_str().unwrap().to_owned();

    let bob_resp = cli
        .send(
            HttpRequest::post(format!("{origin}/scim/v2/Users"))
                .bearer_auth(bearer)
                .unwrap()
                .json(&json!({
                    "userName": "bob@corp.io",
                    "externalId": "bob@corp.io",
                    "displayName": "Bob",
                    "active": true,
                    "emails": [{"value": "bob@corp.io", "primary": true}]
                }))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bob_resp.status, 201);

    // Log in alice and bob via SAML SSO.
    let (alice_cookie, alice_csrf) =
        saml_login(&cli, &origin, &saml, issuer, "alice@corp.io", "_alice1").await;
    let (bob_cookie, bob_csrf) =
        saml_login(&cli, &origin, &saml, issuer, "bob@corp.io", "_bob1").await;

    let sa_policy = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:*","Resource":"*"}]}"#;

    // Issue STS tokens and Service Accounts for alice, bob, and local admin.
    let alice_sts = auth
        .issue_user_sts(IssueUserStsRequest {
            cookie: &alice_cookie,
            csrf: &alice_csrf,
            duration_seconds: 1800,
            scope: UserStsScope::S3,
            role_session_name: Some("alice-cli"),
        })
        .await
        .unwrap();
    let alice_sa = auth
        .create_static_key(
            &alice_cookie,
            &alice_csrf,
            CreateStaticKeyRequest {
                name: "alice-worker".into(),
                description: "alice workload".into(),
                namespace: None,
                role_arn: None,
                policy_json: Some(sa_policy.into()),
                expires_at: None,
            },
        )
        .await
        .unwrap();

    let bob_sts = auth
        .issue_user_sts(IssueUserStsRequest {
            cookie: &bob_cookie,
            csrf: &bob_csrf,
            duration_seconds: 1800,
            scope: UserStsScope::S3,
            role_session_name: Some("bob-cli"),
        })
        .await
        .unwrap();
    let bob_sa = auth
        .create_static_key(
            &bob_cookie,
            &bob_csrf,
            CreateStaticKeyRequest {
                name: "bob-worker".into(),
                description: "bob workload".into(),
                namespace: None,
                role_arn: None,
                policy_json: Some(sa_policy.into()),
                expires_at: None,
            },
        )
        .await
        .unwrap();

    let admin_sts = auth
        .issue_user_sts(IssueUserStsRequest {
            cookie: admin_cookie,
            csrf: admin_csrf,
            duration_seconds: 1800,
            scope: UserStsScope::S3,
            role_session_name: Some("admin-cli"),
        })
        .await
        .unwrap();
    let admin_sa = auth
        .create_static_key(
            admin_cookie,
            admin_csrf,
            CreateStaticKeyRequest {
                name: "admin-worker".into(),
                description: "admin workload".into(),
                namespace: None,
                role_arn: None,
                policy_json: Some(sa_policy.into()),
                expires_at: None,
            },
        )
        .await
        .unwrap();

    // Warm the STS signing session cache for all three principals.
    assert_sts_and_sa_active(
        &auth,
        &alice_sts.credentials.access_key_id,
        &alice_sts.credentials.session_token,
        &alice_sa.access_key,
        true,
    )
    .await;
    assert_sts_and_sa_active(
        &auth,
        &bob_sts.credentials.access_key_id,
        &bob_sts.credentials.session_token,
        &bob_sa.access_key,
        true,
    )
    .await;
    assert_sts_and_sa_active(
        &auth,
        &admin_sts.credentials.access_key_id,
        &admin_sts.credentials.session_token,
        &admin_sa.access_key,
        true,
    )
    .await;

    // 1. Deactivate alice via SCIM PATCH -> immediate rejection with zero TTL grace window.
    let patch_resp = cli
        .send(
            HttpRequest::patch(format!("{origin}/scim/v2/Users/{alice_scim_id}"))
                .bearer_auth(bearer)
                .unwrap()
                .json(&json!({
                    "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
                    "Operations": [{"op": "replace", "path": "active", "value": false}]
                }))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(patch_resp.status, 200);

    assert_sts_and_sa_active(
        &auth,
        &alice_sts.credentials.access_key_id,
        &alice_sts.credentials.session_token,
        &alice_sa.access_key,
        false,
    )
    .await;
    // Unrelated SCIM user and LocalAdmin remain active.
    assert_sts_and_sa_active(
        &auth,
        &bob_sts.credentials.access_key_id,
        &bob_sts.credentials.session_token,
        &bob_sa.access_key,
        true,
    )
    .await;
    assert_sts_and_sa_active(
        &auth,
        &admin_sts.credentials.access_key_id,
        &admin_sts.credentials.session_token,
        &admin_sa.access_key,
        true,
    )
    .await;

    // 2. Re-activate alice via SCIM PUT, re-warm cache, then deactivate via Console API.
    let put_resp = cli
        .send(
            HttpRequest::put(format!("{origin}/scim/v2/Users/{alice_scim_id}"))
                .bearer_auth(bearer)
                .unwrap()
                .json(&json!({
                    "userName": "alice@corp.io",
                    "externalId": "alice@corp.io",
                    "displayName": "Alice",
                    "active": true,
                    "emails": [{"value": "alice@corp.io", "primary": true}]
                }))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(put_resp.status, 200);
    // Reactivation restores the service account but never a previous STS generation.
    assert!(
        auth.signing_session(&alice_sts.credentials.access_key_id)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        auth.lookup(&alice_sts.credentials.access_key_id)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        !auth
            .authorize(
                &alice_sts.credentials.access_key_id,
                Some(&alice_sts.credentials.session_token),
                s3_actions::GET_OBJECT,
                "arn:aws:s3:::team-a/doc.txt",
            )
            .await
            .unwrap()
    );
    let alice_sts = auth
        .issue_user_sts(IssueUserStsRequest {
            cookie: &alice_cookie,
            csrf: &alice_csrf,
            duration_seconds: 1800,
            scope: UserStsScope::S3,
            role_session_name: Some("alice-cli-put"),
        })
        .await
        .unwrap();
    assert_sts_and_sa_active(
        &auth,
        &alice_sts.credentials.access_key_id,
        &alice_sts.credentials.session_token,
        &alice_sa.access_key,
        true,
    )
    .await;

    auth.set_scim_user_active(admin_cookie, admin_csrf, &alice_scim_id, false)
        .await
        .unwrap();
    assert_sts_and_sa_active(
        &auth,
        &alice_sts.credentials.access_key_id,
        &alice_sts.credentials.session_token,
        &alice_sa.access_key,
        false,
    )
    .await;

    // 3. Re-activate alice, re-warm cache, then DELETE alice via SCIM -> immediate permanent revocation.
    auth.set_scim_user_active(admin_cookie, admin_csrf, &alice_scim_id, true)
        .await
        .unwrap();
    // Reactivation restores the service account but never a previous STS generation.
    assert!(
        auth.signing_session(&alice_sts.credentials.access_key_id)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        auth.lookup(&alice_sts.credentials.access_key_id)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        !auth
            .authorize(
                &alice_sts.credentials.access_key_id,
                Some(&alice_sts.credentials.session_token),
                s3_actions::GET_OBJECT,
                "arn:aws:s3:::team-a/doc.txt",
            )
            .await
            .unwrap()
    );
    let alice_sts = auth
        .issue_user_sts(IssueUserStsRequest {
            cookie: &alice_cookie,
            csrf: &alice_csrf,
            duration_seconds: 1800,
            scope: UserStsScope::S3,
            role_session_name: Some("alice-cli-reactivate"),
        })
        .await
        .unwrap();
    assert_sts_and_sa_active(
        &auth,
        &alice_sts.credentials.access_key_id,
        &alice_sts.credentials.session_token,
        &alice_sa.access_key,
        true,
    )
    .await;

    let del_resp = cli
        .send(
            HttpRequest::delete(format!("{origin}/scim/v2/Users/{alice_scim_id}"))
                .bearer_auth(bearer)
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(del_resp.status, 204);

    assert_sts_and_sa_active(
        &auth,
        &alice_sts.credentials.access_key_id,
        &alice_sts.credentials.session_token,
        &alice_sa.access_key,
        false,
    )
    .await;
    assert_sts_and_sa_active(
        &auth,
        &bob_sts.credentials.access_key_id,
        &bob_sts.credentials.session_token,
        &bob_sa.access_key,
        true,
    )
    .await;
    assert_sts_and_sa_active(
        &auth,
        &admin_sts.credentials.access_key_id,
        &admin_sts.credentials.session_token,
        &admin_sa.access_key,
        true,
    )
    .await;

    server.shutdown().await.unwrap();
}
