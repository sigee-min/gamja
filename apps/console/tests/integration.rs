#![allow(
    clippy::unwrap_used,
    clippy::disallowed_methods,
    clippy::disallowed_types
)]
#[path = "integration/access_denials.rs"]
mod access_denials;
#[path = "integration/browser.rs"]
mod browser;
mod common;
#[path = "integration/console_http_handlers.rs"]
mod console_http_handlers;
#[path = "integration/sse_edge.rs"]
mod sse_edge;
#[path = "integration/sse_h2.rs"]
mod sse_h2;
#[path = "integration/ts_wire_contract.rs"]
mod ts_wire_contract;

use auth::test_support::{MockOidcIdp, sign_rs256};
use common::{
    DirectHarness, Session, TlsClusterHarness, j, principal_hook_tag, route_url,
    seeded_docs_vec_table, start_mock_webhook_server,
};
use contracts::{
    events::HookDlqEntry,
    security_shield::{ShieldPolicy, ShieldStatusReply},
    table::{AttributeValue, Item, PutItemReq, ReturnValues},
};
use model::Result;
use pki::now_secs;
use serde_json::Value;
use std::{
    net::SocketAddr,
    sync::{Arc, Mutex},
};

const TENANT_RW_ROLE_ARN: &str = "arn:gamja:iam::root:role/tenant-rw";
const TENANT_RO_VOL_ROLE_ARN: &str = "arn:gamja:iam::root:role/tenant-ro-vol";

fn trust_oidc_tags_policy() -> String {
    serde_json::json!({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": "*",
            "Action": ["sts:AssumeRoleWithWebIdentity", "sts:TagSession"]
        }]
    })
    .to_string()
}

fn tenant_template_policy(volume_actions: serde_json::Value) -> String {
    serde_json::json!({
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": [
                    "s3:ListAllMyBuckets",
                    "system:Status",
                    "storage:Status",
                    "webdav:List",
                    "tables-console:List",
                    "volumes:List",
                    "cluster:HooksManage",
                    "sts:AssumeRole"
                ],
                "Resource": "*"
            },
            {
                "Effect": "Allow",
                "Action": "s3:*",
                "Resource": [
                    "arn:aws:s3:::bucket-${aws:PrincipalTag/tenant_suffix}",
                    "arn:aws:s3:::bucket-${aws:PrincipalTag/tenant_suffix}/*"
                ]
            },
            {
                "Effect": "Allow",
                "Action": "webdav:*",
                "Resource": [
                    "arn:gamja:webdav:::share/share-${aws:PrincipalTag/tenant_suffix}",
                    "arn:gamja:webdav:::share/share-${aws:PrincipalTag/tenant_suffix}/*"
                ]
            },
            {
                "Effect": "Allow",
                "Action": "registry:*",
                "Resource": [
                    "arn:gamja:registry:us-east-1:root:repository/team-${aws:PrincipalTag/tenant_suffix}",
                    "arn:gamja:registry:us-east-1:root:repository/team-${aws:PrincipalTag/tenant_suffix}/*"
                ]
            },
            {
                "Effect": "Allow",
                "Action": ["tables-console:*", "dynamodb:*", "gamjavector:*"],
                "Resource": "arn:aws:dynamodb:*:*:table/team_${aws:PrincipalTag/tenant_suffix}_*"
            },
            {
                "Effect": "Allow",
                "Action": volume_actions,
                "Resource": "arn:gamja:volumes::${aws:PrincipalTag/tenant_id}:volume/*"
            },
            {
                "Effect": "Allow",
                "Action": [
                    "branch:*",
                    "storage:ProjectionList",
                    "storage:ProjectionManage",
                    "storage:AutoRagList",
                    "storage:AutoRagManage",
                    "rag:GetEmbeddingProvider"
                ],
                "Resource": [
                    "arn:gamja:branch:*:*:stack/*",
                    "arn:gamja:storage:::projection/*",
                    "arn:gamja:storage:::autorag/*",
                    "arn:gamja:rag:*:*:provider/offline"
                ]
            }
        ]
    })
    .to_string()
}

const TEST_SAML_CERT_B64: &str = "MIIC5jCCAc6gAwIBAgIUCntG2JQrVu62BmHaufSz13RgYtIwDQYJKoZIhvcNAQELBQAwEzERMA8GA1UEAwwIbW9jay1pZHAwHhcNMjYxMTI3MTcxOTAzWhcNMjcxMTI3MTcxOTAzWjATMREwDwYDVQQDDAhtb2NrLWlkcDCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBANIHwL5pXVLjMrz4GxAz8ty1sstuXF1HQb5Cbm3pCLUA41ztLhIz78ZcsjZhfzWnaawQhTFmKSQYk1ts84F+lc0TRuiXyTSQtr8xpSKlNWFEgrrpQJLu0/S3lxZkbAVUEcJd9PYRNeD83zsGYGw7p9BQ/INFFE0RUFmMYcA+4FZ4jK9LsKUmN17RadSFL1hhK5cH+zII9LMXFmLKLUMVR9OZNwBpCTC3UbK7o7AYz13etU1/Bkl+CGCDqEAPuRtwIsi6OZrCf4gR9amtzLLaVUPTzN/vR39bD9nFzFH+X7A8IrR9kFTJRK/zEDq0S11DFKeefeYFuzKwrBClWB/J1lkCAwEAAaMyMDAwHQYDVR0OBBYEFDEfON5PLk+a9Md8J/Ayey9/lqMSMA8GA1UdEwEB/wQFMAMBAf8wDQYJKoZIhvcNAQELBQADggEBAIF7cc5R+x9kqnH8XrDK9exg7ZVE/MHIHPX/jPJYOQPQipMwC1vHakqk2pjMBTJRwBOt4rpBuSB4vETDjNL1p55HYBXQfCcF88hj+EwfLIn7V6HlB2jBYw3OuxsLfOpKC2oErG4z8YaNp5rbm/+PAfEV/b7HNn+3EFN9SfLDOByqUJ67lHHby6VuLzug7JxIEbzSUloKdOlUvaPTl67KfvycvcdJHKrY25KMfJPIxmWC/PlZUM+wMqQ+uxukrEquNQmfFuQtuvp6TqNWPgbw0qbr8PX3G29w3zCZ6o7WnQ+eQQPCoOeg9P1rJfKn/eylfAJ0kuaMrVeLXLdu1nafS5M=";

fn sign_tenant_jwt(iss: &str, sub: &str, tenant_id: &str, tenant_suffix: &str) -> String {
    let now = now_secs();
    let claims = serde_json::json!({
        "iss": iss,
        "sub": sub,
        "aud": "gamja-sts",
        "iat": now - 5,
        "nbf": now - 5,
        "exp": now + 3600,
        "https://aws.amazon.com/tags": {
            "principal_tags": {
                "tenant_id": tenant_id,
                "tenant_suffix": tenant_suffix
            },
            "transitive_tag_keys": ["tenant_id", "tenant_suffix"]
        }
    });
    sign_rs256("rsa-test-1", &claims)
}

async fn check_anon(origin: &str, cases: &[(&str, u16)]) {
    let anon = Session::anon();
    for &(p, c) in cases {
        assert_eq!(
            anon.send(transport::http_client::HttpRequest::get(route_url(
                origin, p
            )))
            .await
            .unwrap()
            .status,
            c,
            "{p}"
        );
    }
}

struct TenantClusterFixture {
    h: TlsClusterHarness,
    hurl: String,
    wh_srv: tokio::task::JoinHandle<()>,
    idp: MockOidcIdp,
    adm: Session,
    a: Session,
    b: Session,
}

async fn start_tenant_idp() -> MockOidcIdp {
    MockOidcIdp::builder()
        .rs256("rsa-test-1")
        .subject("tenant-a")
        .audience("console-client")
        .groups(&[])
        .extra_claim("gamja_role", serde_json::json!("team-a"))
        .extra_claim("email", serde_json::json!("tenant-a@example.com"))
        .start()
        .await
}

impl TenantClusterFixture {
    async fn start() -> Result<Self> {
        let (wh_addr, wh_srv) = start_mock_webhook_server(Arc::new(Mutex::new(Vec::new()))).await;
        let hurl = format!("http://{wh_addr}/hook");
        let h = TlsClusterHarness::start("console-pw-w25-123", Some(hurl.clone()), true).await?;
        let idp = start_tenant_idp().await;
        let iss = idp.issuer.clone();

        let adm = Session::login_local(&h.origin, "console-pw-w25-123").await;
        let trust = trust_oidc_tags_policy();
        let mut rw = j(&tenant_template_policy(serde_json::json!("volumes:*")));
        rw["Statement"].as_array_mut().unwrap().push(serde_json::json!({
            "Effect":"Allow","Action":"iam:PassRole","Resource":"arn:gamja:iam::tenant-a:role/embed",
            "Condition":{"StringEquals":{"iam:PassedToService":"bedrock.amazonaws.com"}}
        }));
        let rw_pol = rw.to_string();
        let ro_pol = tenant_template_policy(serde_json::json!("volumes:Get"));
        let worker_pol = serde_json::json!({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": ["s3:*", "dynamodb:*"], "Resource": "*"}]
        })
        .to_string();
        adm.run_cases(&format!(
            r#"
PUT /console/api/admin/auth/config | 200 | {{"replace_issuers":[{{"name":"k8s-prod","issuer_url":"{iss}","audiences":["gamja-sts"],"allowed_algorithms":["RS256"],"enabled":true}}]}} | {{"revision":0}}
PUT /console/api/admin/auth/config | 400 | {{"settings":{{"expected_revision":0,"change":{{"scim":{{"enabled":true}}}}}},"replace_issuers":[]}}
GET /console/api/admin/auth/config | 200 | - | {{"revision":0,"scim":{{"enabled":false}},"workload_oidc_issuers":[{{"name":"k8s-prod"}}]}}
PUT /console/api/admin/auth/config | 200 | {{"settings":{{"expected_revision":0,"change":{{"oidc":{{"enabled":true,"preset":"custom","issuer_url":"{iss}","client_id":"console-client","client_secret":"s"}}}}}}}} | {{"workload_oidc_issuers":[{{"name":"k8s-prod"}}]}}
GET /console/api/admin/auth/config | 200 | - | {{"workload_oidc_issuers":[{{"issuer_url":"{iss}"}}]}}
POST /auth/v1/authz/roles | 200 | {}
POST /auth/v1/authz/roles | 200 | {}
POST /auth/v1/authz/roles | 200 | {}
"#,
            serde_json::json!({
                "namespace": "root",
                "name": "tenant-rw",
                "trust_policy_json": trust,
                "inline_policy_json": rw_pol,
                "max_session_secs": 3600,
                "enabled": true
            }),
            serde_json::json!({
                "namespace": "root",
                "name": "tenant-ro-vol",
                "trust_policy_json": trust,
                "inline_policy_json": ro_pol,
                "max_session_secs": 3600,
                "enabled": true
            }),
            serde_json::json!({
                "namespace": "root",
                "name": "k8s-irsa-worker",
                "trust_policy_json": trust,
                "inline_policy_json": worker_pol,
                "max_session_secs": 3600,
                "enabled": true
            }),
        ))
        .await;

        let jwt_a = sign_tenant_jwt(&iss, "tenant-a", "tenant-a", "a");
        let jwt_b = sign_tenant_jwt(&iss, "tenant-b", "tenant-b", "b");
        let a = Session::login_web_identity_role(&h, TENANT_RW_ROLE_ARN, &jwt_a, "tenant-a").await;
        let b =
            Session::login_web_identity_role(&h, TENANT_RO_VOL_ROLE_ARN, &jwt_b, "tenant-b").await;
        for (eid, hid, p) in [
            ("dlq-a", "hook-a", &a.principal),
            ("dlq-b", "hook-b", &b.principal),
        ] {
            h.dlq.lock().unwrap().push(
                serde_json::from_str::<HookDlqEntry>(&format!(
                    r#"{{"incarnation":1,"entry_id":"{eid}","hook_id":"u.{}.{hid}","event":{{"specversion":"1.0","id":"{eid}","source":"gamja/s3","type":"object.created","time_ms":1700000001000,"subject":"bucket-a/hello.txt","severity":"info","data":{{}}}},"attempts":2,"last_error":"502","last_http_status":502,"failed_at_ms":1700000001500}}"#,
                    principal_hook_tag(p)
                ))
                .unwrap(),
            );
        }

        Ok(Self {
            h,
            hurl,
            wh_srv,
            idp,
            adm,
            a,
            b,
        })
    }

    async fn shutdown(self) -> Result<()> {
        self.wh_srv.abort();
        self.idp.shutdown().await;
        self.h.shutdown().await
    }
}

// All pairs stay live until every HTTP and metrics listener has been checked.
#[tokio::test]
async fn console_direct_table_search_hooks_sse_and_unconfigured_autopilot() -> Result<()> {
    let tsvc = seeded_docs_vec_table();
    let h = DirectHarness::start("pw-direct-123", None, Some(tsvc), None).await?;
    let adm = Session::login_local(&h.origin, "pw-direct-123").await;
    let hits = Arc::new(Mutex::new(Vec::new()));
    let (haddr, hsrv) = start_mock_webhook_server(hits.clone()).await;

    adm.run_cases(&format!(
        r#"
POST /console/api/tables/docs-vec/hybrid-search | 200 | {{"dense_index":"emb_idx","dense_vector":[0.1,0.2,0.3],"sparse_index":"bm25_body","text_query":"nvme","payload_filter":{{"Eq":{{"attribute":"tenant","value":{{"Keyword":"acme"}}}}}},"top_k":5,"explain":true}} | {{"items":[{{"dense_rank":1}}],"plan":{{"execution_path":"PayloadPreFilterExact"}}}}
POST /console/api/tables/docs-vec/multivec-search | 200 | {{"index_name":"mv_colbert","query_vectors":[[0.5,0.5],[0.1,0.9]],"top_k":5,"explain":true}} | {{"plan":{{"execution_path":"MultiVectorMaxSim"}}}}
GET /console/api/autopilot/status | 200 | - | {{"enabled":false,"configured":false,"standalone":true,"mode":"disabled"}}
GET /console/api/autopilot/prescriptions | 200 | - | {{"configured":false}}
POST /console/api/autopilot/decide | 503 | {{}}
POST /console/api/autopilot/ask | 503 | {{"question":"why?"}}
POST /console/api/autopilot/tickets | 503 | {{"cluster":"p","zone":"a","subject":"n1","event_type":"io.gamja.disk.io_slow","severity":"warning","summary":"s"}}
POST /console/api/autopilot/approvals/card-1/approve | 503 | {{}}
POST /console/api/autopilot/approvals/card-1/reject | 503 | {{"reason":"no"}}
POST /console/api/autopilot/mode | 503 | {{"mode":"auto_approve"}}
POST /console/api/hooks | 503 | {{"id":"slack-test","name":"Slack","preset":"slack","url":"http://{haddr}/hook","secret":"whsec_super_secret_4321","enabled":true,"dedup_window_secs":0,"filter":{{"event_types":[],"min_severity":"info","subjects":[]}}}}
POST /console/api/hooks/test | 503 | {{"hook_id":"slack-test"}}
POST /console/api/hooks/slack-test/delete | 503 | {{}}
POST /console/api/hooks/test | 200 | {{"hook":{{"id":"slack-test","name":"Slack","preset":"slack","url":"http://{haddr}/hook","secret":"whsec_super_secret_4321","enabled":true,"dedup_window_secs":0,"filter":{{"event_types":[],"min_severity":"info","subjects":[]}}}}}} | {{"ok":true}}
"#
    ))
    .await;

    let sse_resp = adm.get("/console/api/events/stream?once=1").await;
    let sse = sse_resp.text().unwrap();
    assert!(
        hits.lock().unwrap()[0]
            .0
            .as_deref()
            .is_some_and(|s| s.starts_with("sha256="))
            && (sse.contains("cloudevent") || sse.contains(": connected"))
    );
    hsrv.abort();
    h.shutdown().await
}

#[tokio::test]
async fn console_live_autopilot_proxy_admin_audit_telemetry_bands_and_outage() -> Result<()> {
    let cap = Arc::new(Mutex::new(Vec::new()));
    let mut h = DirectHarness::start("console-pw-auth-123", None, None, Some(cap.clone())).await?;
    let adm = Session::login_local(&h.origin, "console-pw-auth-123").await;

    adm.run_cases(
        r#"
GET /console/api/autopilot/status | 200 | - | {"fast_model":"qwen2.5-7b"}
GET /console/api/autopilot/prescriptions | 200 | - | {"total":1}
POST /console/api/autopilot/decide | 200 | {"subject":"rg-1","kind":"quorum"} | {"prescription":{"prescription_id":"rx-000002"}}
POST /console/api/autopilot/tickets | 200 | {"cluster":"p","zone":"a","subject":"n1","event_type":"io.gamja.disk.io_slow","severity":"critical","summary":"p99"} | {"pending_count":1}
POST /console/api/autopilot/ask | 200 | {"question":"slow?"} | {"answer":"Standalone gamja-autopilot diagnosed NVMe queue depth."}
POST /console/api/autopilot/approvals/card-000001/approve | 200 | {} | {"card":{"decided_by":"admin"}}
POST /console/api/autopilot/approvals/card-000002/reject | 200 | {"reason":"false"} | {"card":{"status":"rejected"}}
POST /console/api/autopilot/mode | 200 | {"mode":"advisory"} | {"tier2_approval_mode":"advisory"}
POST /console/api/autopilot/approvals/bad$id/approve | 400 | {}
"#,
    )
    .await;
    assert!(
        cap.lock().unwrap().len() == 8
            && cap.lock().unwrap().iter().all(|(_, _, a, _)| a.is_none())
    );

    adm.run_cases("GET /console/api/ops/telemetry | 503").await;

    if let Some(ap_h) = h.ap_handle.take() {
        ap_h.abort();
        let _ = ap_h.await;
    }
    adm.run_cases("GET /console/api/autopilot/status | 503")
        .await;
    h.shutdown().await
}

#[tokio::test]
async fn console_external_auth_oidc_saml_scim_and_role_authz() -> Result<()> {
    let cap = Arc::new(Mutex::new(Vec::new()));
    let idp = MockOidcIdp::builder()
        .rs256("rsa-test-1")
        .subject("viewer-user")
        .audience("console-client")
        .groups(&[])
        .extra_claim("gamja_role", serde_json::json!("viewer"))
        .extra_claim("email", serde_json::json!("viewer-user@example.com"))
        .start()
        .await;
    let iss = idp.issuer.clone();
    let h = TlsClusterHarness::start_with_autopilot("console-pw-auth-123", None, false, Some(cap))
        .await?;
    let adm = Session::login_local(&h.origin, "console-pw-auth-123").await;
    let saml = format!(
        r#"<EntityDescriptor xmlns=\"urn:oasis:names:tc:SAML:2.0:metadata\" entityID=\"https://idp.example.com/saml\"><IDPSSODescriptor protocolSupportEnumeration=\"urn:oasis:names:tc:SAML:2.0:protocol\"><KeyDescriptor use=\"signing\"><KeyInfo xmlns=\"http://www.w3.org/2000/09/xmldsig#\"><X509Data><X509Certificate>{}</X509Certificate></X509Data></KeyInfo></KeyDescriptor><SingleSignOnService Binding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect\" Location=\"http://127.0.0.1:9443/sso\"/></IDPSSODescriptor></EntityDescriptor>"#,
        TEST_SAML_CERT_B64
    );

    assert_eq!(
        adm.req(
            transport::http_client::Method::PUT,
            "/console/api/admin/auth/config",
            Some(&h.origin),
            None,
            Some("{}")
        )
        .await
        .status,
        401
    );
    let trust = trust_oidc_tags_policy();
    let viewer_pol = serde_json::json!({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": ["s3:ListBucket", "s3:ListAllMyBuckets"], "Resource": "*"}]
    })
    .to_string();
    let admin_pol = serde_json::json!({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]
    })
    .to_string();
    adm.run_cases(&format!(
        r#"
GET /auth/rbac | 404
GET /auth/directory | 404
POST /auth/mapping | 404 | {{}}
GET /console/api/admin/auth/config | 200 | - | {{"oidc":{{"enabled":false}},"scim":{{"scim_endpoint":"{}/scim/v2"}}}}
POST /console/api/admin/auth/oidc/test | 400 | {{"issuer_url":"ftp://bad"}}
POST /console/api/admin/auth/oidc/test | 200 | {{"issuer_url":"{iss}"}} | {{"jwks_uri":"{iss}/jwks"}}
PUT /console/api/admin/auth/config | 200 | {{"replace_issuers":[{{"name":"k8s-prod","issuer_url":"{iss}","audiences":["gamja-sts"],"allowed_algorithms":["RS256"],"enabled":true}}]}} | {{"revision":0}}
PUT /console/api/admin/auth/config | 200 | {{"settings":{{"expected_revision":0,"change":{{"oidc":{{"enabled":true,"preset":"okta","issuer_url":"{iss}","client_id":"console-client","client_secret":"oidc-secret-9876"}}}}}}}} | {{"revision":1}}
PUT /console/api/admin/auth/config | 200 | {{"settings":{{"expected_revision":1,"change":{{"saml":{{"enabled":true,"idp_metadata_xml":"{saml}","sp_entity_id":"urn:gamja:c1"}}}}}}}} | {{"revision":2}}
PUT /console/api/admin/auth/config | 200 | {{"settings":{{"expected_revision":2,"change":{{"scim":{{"enabled":true}}}}}}}} | {{"oidc":{{"client_secret_masked":"****9876"}}}}
PUT /console/api/admin/auth/config | 200 | {{"settings":{{"expected_revision":3,"change":{{"oidc":{{"enabled":true,"preset":"okta","issuer_url":"{iss}","client_id":"console-client","client_secret":null}}}}}}}} | {{"revision":4}}
PUT /console/api/admin/auth/config | 200 | {{"settings":{{"expected_revision":4,"change":{{"saml":{{"enabled":true,"idp_metadata_xml":"{saml}","sp_entity_id":"urn:gamja:c2"}}}}}}}} | {{"oidc":{{"client_secret_masked":"****9876"}},"saml":{{"sp_entity_id":"urn:gamja:c2"}}}}
POST /auth/v1/authz/roles | 200 | {}
POST /auth/v1/authz/roles | 200 | {}
"#,
        h.origin,
        serde_json::json!({
            "namespace": "root",
            "name": "viewer",
            "trust_policy_json": trust,
            "inline_policy_json": viewer_pol,
            "max_session_secs": 3600,
            "enabled": true
        }),
        serde_json::json!({
            "namespace": "root",
            "name": "cluster-admin",
            "trust_policy_json": trust,
            "inline_policy_json": admin_pol,
            "allow_console_admin": true,
            "max_session_secs": 3600,
            "enabled": true
        }),
    ))
    .await;

    let scim_tok = adm
        .post_j("/console/api/admin/auth/scim/rotate", "{}")
        .await["token"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(scim_tok.starts_with("scim_"));
    for (tok, c) in [("bad", 401), (scim_tok.as_str(), 200)] {
        assert_eq!(
            adm.client
                .send(
                    transport::http_client::HttpRequest::get(format!("{}/scim/v2/Users", h.origin))
                        .header("Authorization", &format!("Bearer {tok}"))
                        .unwrap(),
                )
                .await
                .unwrap()
                .status,
            c
        );
    }

    let auth = h.node.authority().unwrap();
    auth.withdraw_changed_registration(6, &Default::default())
        .await?;
    // Public Console PUT boundary must reject caller-supplied SCIM bearer tokens or bootstrap_secrets
    // and leave the rotated SCIM token intact.
    let attacker_tok = "scim_attacker_supplied_token_0123456789";
    adm.run_cases(&format!(
        r#"
PUT /console/api/admin/auth/config | 400 | {{"settings":{{"expected_revision":6,"change":{{"scim":{{"enabled":true,"static_bearer_token":"{attacker_tok}"}}}}}}}}
PUT /console/api/admin/auth/config | 400 | {{"settings":{{"expected_revision":6,"change":{{"scim":{{"enabled":true}}}},"bootstrap_secrets":{{"scim_static_bearer_token":"{attacker_tok}"}}}}}}
PUT /console/api/admin/auth/config | 200 | {{"settings":{{"expected_revision":7,"change":{{"scim":{{"enabled":true}}}}}}}}
"#
    ))
    .await;
    for (tok, c) in [(attacker_tok, 401), (scim_tok.as_str(), 200)] {
        assert_eq!(
            adm.client
                .send(
                    transport::http_client::HttpRequest::get(format!("{}/scim/v2/Users", h.origin))
                        .header("Authorization", &format!("Bearer {tok}"))
                        .unwrap(),
                )
                .await
                .unwrap()
                .status,
            c
        );
    }

    let viewer_jwt = sign_tenant_jwt(&iss, "viewer-user", "viewer", "v");
    let viewer = Session::login_web_identity_role(
        &h,
        "arn:gamja:iam::root:role/viewer",
        &viewer_jwt,
        "viewer-user",
    )
    .await;
    viewer
        .run_cases(
            r#"
GET /console/api/autopilot/status | 403
GET /console/api/autopilot/prescriptions | 403
POST /console/api/autopilot/decide | 403 | {}
POST /console/api/autopilot/tickets | 403 | {"subject":"n1","event_type":"t","summary":"s"}
POST /console/api/autopilot/ask | 403 | {"question":"s"}
POST /console/api/autopilot/approvals/c1/approve | 403 | {}
POST /console/api/autopilot/approvals/c1/reject | 403 | {"reason":"no"}
POST /console/api/autopilot/mode | 403 | {"mode":"manual_only"}
GET /console/api/admin/auth/config | 403
PUT /console/api/admin/auth/config | 403 | {}
POST /console/api/admin/auth/oidc/test | 403 | {"issuer_url":"http://x"}
POST /console/api/admin/auth/scim/rotate | 403
GET /console/api/admin/branches?kind=bucket&target=%20 | 403
GET /console/api/ops/telemetry?window=1d | 403
GET /console/api/user/tables | 403
"#,
        )
        .await;

    let oadm_jwt = sign_tenant_jwt(&iss, "oidc-sre-admin", "root", "adm");
    let oadm = Session::login_web_identity_role(
        &h,
        "arn:gamja:iam::root:role/cluster-admin",
        &oadm_jwt,
        "oidc-sre-admin",
    )
    .await;
    oadm.run_cases("GET /console/api/autopilot/status | 200\nPOST /console/api/autopilot/mode | 200 | {\"mode\":\"advisory\"} | {\"tier2_approval_mode\":\"advisory\"}\nGET /console/api/snapshot | 200").await;

    idp.shutdown().await;
    h.shutdown().await
}

#[tokio::test]
async fn console_user_space_anon_csrf_origin_and_webhook_dlq_isolation() -> Result<()> {
    let fx = TenantClusterFixture::start().await?;
    check_anon(
        &fx.h.origin,
        &[
            ("/console/api/user/endpoints", 401),
            ("/console/api/user/tables", 401),
            ("/console/api/user/volumes", 401),
            ("/console/api/user/webhooks", 401),
            ("/console/api/admin/branches", 401),
            ("/console/api/admin/projections", 401),
            ("/console/api/admin/autorag", 401),
        ],
    )
    .await;
    for (p, body) in [
        (
            "/console/api/user/sts/credentials",
            r#"{"duration_secs":900}"#,
        ),
        (
            "/console/api/user/stack-branches",
            r#"{"name":"test","members":[{"service":"s3","resource":"bucket-a"}],"as_of":{"kind":"latest"}}"#,
        ),
        (
            "/console/api/user/projections/create",
            r#"{"projection_id":"p1","export_path":"/s3/a","source":{"kind":"s3_bucket","bucket":"bucket-a","prefix":""}}"#,
        ),
        (
            "/console/api/user/autorag/create",
            r#"{"policy_id":"r1","source_bucket":"bucket-a","target_table":"team_a_rag"}"#,
        ),
    ] {
        assert!(
            matches!(
                fx.adm
                    .post_raw(p, Some(&fx.h.origin), Some("bad"), body)
                    .await,
                401 | 403
            ) && matches!(
                fx.adm
                    .post_raw(p, Some("https://evil.example"), Some(&fx.adm.csrf), body)
                    .await,
                401 | 403
            )
        );
    }

    let mk_h = |id: &str, et: &str, subjects_json: &str| {
        format!(
            r#"{{"id":"{id}","name":"{id}","preset":"webhook","url":"{}","enabled":true,"dedup_window_secs":0,"filter":{{"event_types":["{et}"],"min_severity":"info","subjects":{subjects_json}}}}}"#,
            fx.hurl
        )
    };
    let spoof_scope = format!(
        r#"{{"id":"spoof","name":"spoof","preset":"webhook","url":"{}","enabled":true,"dedup_window_secs":0,"filter":{{"event_types":["object.created"],"min_severity":"info","subjects":["bucket-a/*"],"tenant_scope":"{}"}}}}"#,
        fx.hurl, fx.b.principal
    );
    fx.b.run_cases(&format!(
        "POST /console/api/user/webhooks | 200 | {} | {{\"id\":\"hook-b\",\"filter\":{{\"subjects\":[\"bucket-b/*\"],\"tenant_scope\":\"{}\"}}}}",
        mk_h("hook-b", "object.*", "[]"),
        fx.b.principal
    ))
    .await;
    let mut c = format!("POST /console/api/user/webhooks | 403 | {spoof_scope}\n");
    for l in "bad|cluster.degraded|[]|403\nu.0000000000000000.x|object.created|[]|403\ncross-b|object.created|[\"bucket-b/*\"]|403\nwild-star|object.created|[\"*\"]|403\nwild-prefix|object.created|[\"bucket-*\"]|403\nno-tables|table.item.put|[]|403\nbad-bkt|object.created|[\"BAD/k\"]|403\ncross-f|file.write|[\"share-b/*\"]|403\nmix-i|object.created\",\"file.write|[]|403\nmix-e|object.created\",\"file.write|[\"bucket-a/*\"]|403\npt|table.item.put|[\"_gamja.shield.quarantine\"]|403\nct|table.item.put|[\"team_b_docs/*\"]|403\ner|registry.push|[]|403\ncr|registry.push|[\"team-b/app:latest\"]|403\nbr|registry.push|[\"BAD:latest\"]|403\nvb|snapshot.create|[\"bad$id/snap\"]|403\nvi|volume.attach|[]|400\nh-or|object.created|[\"bucket-a\"]|200|[\"bucket-a\"]\nh-f|file.*|[]|200|[\"share-a/*\"]\nh-fr|files.write|[\"share-a\"]|200|[\"share-a\"]\nh-r|registry.push|[\"team-a/app:latest\"]|200|[\"team-a/app:latest\"]\nh-rp|registry.push|[\"team-a/*:latest\"]|200|[\"team-a/*:latest\"]".lines() {
        let mut p = l.split('|');
        let (id, et, sj, st, e) = (p.next().unwrap(), p.next().unwrap(), p.next().unwrap(), p.next().unwrap(), p.next().unwrap_or(""));
        c.push_str(&format!("POST /console/api/user/webhooks | {st} | {}{}\n", mk_h(id, et, sj), if e.is_empty() { String::new() } else { format!(r#" | {{"filter":{{"subjects":{e}}}}}"#) }));
        if !e.is_empty() { c.push_str(&format!("POST /console/api/user/webhooks/{id}/delete | 200 | {{}}\n")); }
    }
    fx.a.run_cases(&c).await;
    fx.a.run_cases(&format!(
        r#"
POST /console/api/user/webhooks | 200 | {} | {{"id":"hook-a","filter":{{"subjects":["bucket-a/*"],"tenant_scope":"{}"}}}}
POST /console/api/user/webhooks | 200 | {} | {{"id":"hook-a-prefix","filter":{{"subjects":["bucket-a/logs/*"],"tenant_scope":"{}"}}}}
POST /console/api/user/webhooks/hook-a-prefix/delete | 200 | {{}}
GET /console/api/user/webhooks | 200 | - | {{"hooks":[{{"id":"hook-a","filter":{{"subjects":["bucket-a/*"]}}}}]}}
GET /console/api/user/webhooks/dlq | 200 | - | {{"entries":[{{"entry_id":"dlq-a"}}]}}
GET /console/api/admin/branches | 401|403
GET /console/api/admin/projections | 401|403
GET /console/api/admin/autorag | 401|403
GET /console/api/admin/shield/status | 401|403
POST /console/api/user/webhooks/test | 200 | {{"hook_id":"hook-a"}}
POST /console/api/user/webhooks/hook-b/delete | 403|404 | {{}}
POST /console/api/user/webhooks/dlq/dlq-b/replay | 403 | {{}}
POST /console/api/user/webhooks/dlq/dlq-a/replay | 200 | {{}} | {{"status":"delivered"}}
POST /console/api/user/webhooks/hook-a/delete | 200 | {{}}
"#,
        mk_h("hook-a", "object.*", "[]"),
        fx.a.principal,
        mk_h("hook-a-prefix", "object.created", r#"["bucket-a/logs/*"]"#),
        fx.a.principal,
    ))
    .await;
    let base = seeded_docs_vec_table().list_tables()[0].clone();
    for (id, n) in [(99u64, "team_b_t00"), (100, "team_a_t00")] {
        let mut t = base.clone();
        (t.id, t.name) = (contracts::table::TableId(id), n.into());
        fx.h.tables.create_table(&t)?;
    }
    fx.a.run_cases(&format!("POST /console/api/user/webhooks | 200 | {} | {{\"filter\":{{\"subjects\":[\"team_a_t00/*\"]}}}}\nPOST /console/api/user/webhooks/ht/delete | 200 | {{}}", mk_h("ht", "table.*", "[]"))).await;
    for i in 0..63 {
        contracts::containers::Directory::create(
            fx.h.catalog.as_ref(),
            serde_json::from_str(&format!(r#"{{"kind":"bucket","name":"ov-{i:02}"}}"#)).unwrap(),
        )?;
    }
    fx.adm.run_cases(&format!("POST /console/api/user/objects/copy | 404 | {{\"source_bucket\":\"ov-62\",\"source_key\":\"k\",\"dest_bucket\":\"ov-62\",\"dest_key\":\"k2\"}}\nPOST /console/api/user/webhooks | 403 | {}\nGET /console/api/user/webhooks | 200 | - | {{\"hooks\":[]}}", mk_h("ob", "object.*", "[]"))).await;
    let rc = registry::console::Console::new(
        fx.h.objects.clone(),
        contracts::table::PlatformTableClient::from_unified(fx.h.tables.clone()),
        registry::Config::stateless(model::DatasetId::SYSTEM),
    )?;
    let (wh, hr) = (
        "/console/api/user/webhooks",
        mk_h("hr", "registry.push", "[]"),
    );
    for (p, r, st, n) in [
        ("aa-", 0..64, 403, 0),
        ("team-a/r", 0..1, 200, 1),
        ("team-a/r", 1..64, 200, 64),
        ("team-a/r", 64..65, 403, 0),
    ] {
        for i in r {
            contracts::registry::Registry::create_repository(&rc, &format!("{p}{i:02}"))?;
        }
        let resp = fx.a.post(wh, &hr).await;
        assert_eq!(resp.status.as_u16(), st);
        if st == 200 {
            let exp: Vec<_> = (0..n).map(|i| format!("team-a/r{i:02}:*")).collect();
            assert_eq!(
                j(resp.text().unwrap())["filter"]["subjects"],
                serde_json::json!(exp)
            );
            fx.a.post_j(&format!("{wh}/hr/delete"), "{}").await;
        } else {
            assert_eq!(fx.a.get_j(wh).await["hooks"], serde_json::json!([]));
        }
    }
    fx.shutdown().await
}

#[tokio::test]
async fn console_user_space_sts_credentials_presign_and_authority_revoke() -> Result<()> {
    let fx = TenantClusterFixture::start().await?;
    fx.a.run_cases(
        r#"
POST /console/api/user/sts/credentials | 400 | {"duration_secs":60,"scope":"all"}
POST /console/api/user/objects/presign | 400 | {"bucket":"bucket-a","key":"hello.txt","method":"GET","expires_secs":10}
"#,
    )
    .await;

    let s3_sts = fx
        .adm
        .post_j(
            "/console/api/user/sts/credentials",
            r#"{"duration_secs":3600,"scope":"s3","role_session_name":"ci"}"#,
        )
        .await;
    let s3_ak = s3_sts["access_key_id"].as_str().unwrap().to_owned();
    let s3_sk = s3_sts["secret_access_key"].as_str().unwrap().to_owned();
    let s3_tok = s3_sts["session_token"].as_str().unwrap().to_owned();
    let ddb_sts = fx
        .adm
        .post_j(
            "/console/api/user/sts/credentials",
            r#"{"duration_secs":1800,"scope":"dynamodb","role_session_name":"ci-ddb"}"#,
        )
        .await;
    let ddb_ak = ddb_sts["access_key_id"].as_str().unwrap().to_owned();

    let authority = fx.h.node.authority().unwrap();
    let s3_sess = authority
        .signing_session(&s3_ak)
        .await?
        .expect("Console S3 STS key must validate in Authority::signing_session");
    let ddb_sess = authority
        .signing_session(&ddb_ak)
        .await?
        .expect("Console DynamoDB STS key must validate in Authority::signing_session");
    let bearer_a_ak = fx.a.access_key_id.clone().unwrap();
    let bearer_a_sess = authority
        .signing_session(&bearer_a_ak)
        .await?
        .expect("WebIdentity RoleSession key must validate in Authority::signing_session");
    assert!(
        s3_ak.starts_with("ASIA")
            && s3_sess.credential.secret_key.expose_secret() == s3_sk
            && s3_sess.credential.session_token.as_deref() == Some(s3_tok.as_str())
            && s3_sess.allows("s3:GetObject", "arn:aws:s3:::bucket-a/hello.txt")?
            && bearer_a_sess.allows("s3:GetObject", "arn:aws:s3:::bucket-a/hello.txt")?
            && !bearer_a_sess.allows("s3:GetObject", "arn:aws:s3:::bucket-b/hello.txt")?
            && !bearer_a_sess.allows(
                "dynamodb:GetItem",
                "arn:aws:dynamodb:us-east-1:0:table/team_b_docs"
            )?
            && bearer_a_sess.allows(
                "dynamodb:GetItem",
                "arn:aws:dynamodb:us-east-1:0:table/team_a_docs"
            )?
            && !ddb_sess.allows("s3:GetObject", "arn:aws:s3:::bucket-a/hello.txt")?
            && fx
                .a
                .post_j(
                    "/console/api/user/objects/presign",
                    r#"{"bucket":"bucket-a","key":"hello.txt","method":"GET","expires_secs":300}"#
                )
                .await["url"]
                .as_str()
                .unwrap()
                .contains("X-Amz-Signature=")
    );

    let s_live =
        fx.a.get_j("/console/api/user/objects/summary?bucket=bucket-a")
            .await;
    assert!(s_live["soft_bytes"].is_null() && s_live["hard_bytes"].is_null());
    assert!(s_live["storage_profile_id"] == "cold-rf1" && s_live["rf1_warning"].is_string());
    // Recreating bucket-a yields a new incarnation; stale binding "11:1" must not match.
    let c = fx.h.catalog.as_ref();
    contracts::containers::Directory::delete(
        c,
        contracts::containers::Kind::Bucket,
        "bucket-a",
        1,
    )?;
    contracts::containers::Directory::create(
        c,
        serde_json::from_value(serde_json::json!({"kind":"bucket","name":"bucket-a"})).unwrap(),
    )?;
    let s_recreated =
        fx.a.get_j("/console/api/user/objects/summary?bucket=bucket-a")
            .await;
    assert!(
        s_recreated.get("storage_profile_id").is_none() && s_recreated.get("rf1_warning").is_none()
    );

    fx.adm
        .run_cases(&format!(
            r#"POST /auth/revoke | 204 | {{"access_key_id":"{s3_ak}"}}"#
        ))
        .await;
    assert!(authority.signing_session(&s3_ak).await?.is_none());
    fx.adm
        .run_cases(
            r#"POST /console/api/user/sts/credentials | 200 | {"duration_secs":900,"scope":"s3"}"#,
        )
        .await;
    fx.shutdown().await
}

#[tokio::test]
async fn console_security_shield_policy_worm_and_quarantine_enforcement() -> Result<()> {
    let fx = TenantClusterFixture::start().await?;
    let bearer_a_ak = fx.a.access_key_id.clone().unwrap();
    let authority = fx.h.node.authority().unwrap();

    let pol_raw = r#"{"enabled":true,"compression_ratio_floor":0.95,"min_burst_ops":24,"min_burst_bytes":524288,"window_secs":20,"auto_worm_freeze":true,"auto_quarantine_principal":true,"worm_retain_secs":3600,"exempt_principals":["svc:backup"],"exempt_buckets":["cold-archive"]}"#;
    let new_pol: ShieldPolicy = serde_json::from_str(pol_raw).unwrap();
    assert_eq!(
        fx.adm
            .post_raw(
                "/console/api/admin/shield/policy",
                Some(&fx.h.origin),
                None,
                &serde_json::to_string(&ShieldPolicy::default()).unwrap()
            )
            .await,
        401
    );
    fx.adm
        .run_cases(&format!(
            r#"
POST /console/api/admin/shield/policy | 200 | {{"expected_policy_revision":0,"policy":{pol_raw}}}
POST /console/api/admin/shield/worm/seal | 200 | {{"lock_id":"worm-42","scope":"bucket:bucket-a","snapshot_id":"snap-42","base_generation":42,"retain_secs":3600,"principal_id":"{}","reason":"burst"}}
POST /console/api/admin/shield/worm/restore | 200 | {{"lock_id":"worm-42","target_scope":"bucket:bucket-a","target_generation":42,"reason":"clean"}}
"#,
            fx.a.principal
        ))
        .await;
    fx.a.run_cases(&format!(
        r#"POST /console/api/admin/shield/quarantine | 401|403 | {{"principal_id":"{}","reason":"x"}}"#,
        fx.b.principal
    ))
    .await;

    fx.adm
        .run_cases(&format!(
            r#"POST /console/api/admin/shield/quarantine | 200 | {{"principal_id":"{}","reason":"burst","incident_id":"inc-1","worm_lock_id":"worm-42"}}"#,
            fx.a.principal
        ))
        .await;
    // The admin binary persists the quarantine in the controller-backed shield table; the user
    // binary observes it through its own canonical security sync (1s jittered cadence).
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let blk = loop {
        let resp =
            fx.a.post(
                "/console/api/user/objects/presign",
                r#"{"bucket":"bucket-a","key":"hello.txt","method":"GET","expires_secs":300}"#,
            )
            .await;
        if resp.status == 403 || std::time::Instant::now() >= deadline {
            break resp;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    };
    assert!(
        fx.adm
            .get("/console/api/admin/shield/status")
            .await
            .json::<ShieldStatusReply>()
            .unwrap()
            .policy
            == new_pol
            && blk.status == 403
            && blk.text().unwrap().contains(contracts::QUARANTINED_MSG)
            && authority
                .signing_session(&bearer_a_ak)
                .await?
                .is_some_and(|s| s.is_quarantined()
                    && !s
                        .allows("s3:PutObject", "arn:aws:s3:::bucket-a/hello.txt")
                        .unwrap())
    );
    fx.adm
        .run_cases(&format!(
            r#"POST /console/api/admin/shield/unquarantine | 200 | {{"principal_id":"{}"}}"#,
            fx.a.principal
        ))
        .await;
    assert!(
        authority
            .signing_session(&bearer_a_ak)
            .await?
            .is_some_and(|s| {
                !s.is_quarantined()
                    && s.allows("s3:PutObject", "arn:aws:s3:::bucket-a/hello.txt")
                        .unwrap()
            })
    );
    // The user binary drops the quarantine on its next canonical security sync pass.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        let resp =
            fx.a.post(
                "/console/api/user/objects/presign",
                r#"{"bucket":"bucket-a","key":"hello.txt","method":"GET","expires_secs":300}"#,
            )
            .await;
        if resp.status != 403 || std::time::Instant::now() >= deadline {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    fx.a.run_cases(
        r#"POST /console/api/user/objects/presign | 200 | {"bucket":"bucket-a","key":"hello.txt","method":"GET","expires_secs":300}"#,
    )
    .await;
    fx.shutdown().await
}

#[tokio::test]
async fn console_binary_cli_and_shutdown() -> Result<()> {
    use std::{
        io::{BufRead, BufReader},
        process::{Child, Command, Stdio},
    };
    struct Server(Child);
    impl Drop for Server {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    let pw = "pw-isolation-123";
    let env_load = |extra: &[(&str, &str)]| {
        gamja_console::ConsoleConfig::from_env_with(|k| {
            [
                ("GAMJA_AGENT", "127.0.0.1:7000"),
                ("GAMJA_TLS_DIR", "/tmp/pki"),
            ]
            .iter()
            .chain(extra)
            .find(|(ek, _)| *ek == k)
            .map(|(_, v)| (*v).into())
        })
    };
    let pem =
        format!("-----BEGIN CERTIFICATE-----\n{TEST_SAML_CERT_B64}\n-----END CERTIFICATE-----\n");
    let c = env_load(&[
        ("GAMJA_NFS_PORT", "2050"),
        ("GAMJA_CONSOLE_INTERVAL_SECS", "10"),
        ("GAMJA_ADMIN_BOOTSTRAP_PASSWORD", "env-secret-pw"),
        ("GAMJA_SCIM_ENABLED", "false"),
        ("GAMJA_SAML_ENTITY_ID", "https://idp.local/m"),
        ("GAMJA_SAML_SSO_URL", "https://idp.local/s"),
        ("GAMJA_SAML_LABEL", "Corp"),
        ("GAMJA_SAML_IDP_CERT_PEM", &pem),
    ])?;
    assert!(
        (c.nfs_public_port, c.interval_seconds) == (2050, 10)
            && c.auth.scim.as_ref().is_some_and(|s| !s.enabled)
            && c.auth
                .saml
                .as_ref()
                .is_some_and(|s| s.core.label.as_deref() == Some("Corp"))
            && !format!("{c:?}").contains("env-secret-pw")
    );
    assert!(
        env_load(&[
            ("GAMJA_ADMIN_BOOTSTRAP_PASSWORD", "a"),
            ("GAMJA_ADMIN_BOOTSTRAP_PASSWORD_FILE", "/tmp/p")
        ])
        .is_err()
    );
    assert!(env_load(&[("GAMJA_ADMIN_BOOTSTRAP_PASSWORD_FILE", "rel/p")]).is_err());
    let h = DirectHarness::start(pw, None, None, None).await?;
    let dir = h._dir.path();
    let config = dir.join("console.toml");
    let bad = dir.join("invalid.toml");
    std::fs::write(&bad, "function_region = ''")?;
    std::fs::write(
        &config,
        format!(
            r#"
bind = "127.0.0.1:0"
metrics_bind = "127.0.0.1:0"
public_origin = "{}"
allow_insecure_loopback = true
[auth]
bootstrap_admin_password = "{pw}"
[bootstrap]
node_id = "console-test"
agent_addr = "{}"
tls_dir = "{}"
"#,
            h.origin,
            h.rpc_server.address(),
            dir.join("direct-tls").display()
        ),
    )?;

    for (path, binary, description) in [
        (
            env!("CARGO_BIN_EXE_gamja-console-admin"),
            "gamja-console-admin",
            "Admin Console: cluster operations, IAM administration, and 4-layer\nguarded cluster admin gateway",
        ),
        (
            env!("CARGO_BIN_EXE_gamja-console-user"),
            "gamja-console-user",
            "User Portal: storage/files/registry browsers, resumable uploads,\nuser tables/volumes/webhooks, and session IAM/STS endpoints",
        ),
    ] {
        let cli = || {
            let mut cmd = Command::new(path);
            cmd.env_clear()
                .env("GAMJA_LOG_FORMAT", "json")
                .current_dir(dir);
            cmd
        };
        let usage = format!(
            "Usage:
  {binary} serve [config.toml]
  {binary} check-config [config.toml]
  {binary} probe <http://127.0.0.1:9090/readyz|livez>

Stateless Gamja {description} (:8080 HTTP + :9090 probes/metrics).
Connects to gamja-controller (:7443) or directly to gamja-agent (:7000).\n"
        );
        for args in [&[][..], &["help"], &["--help"], &["-h"]] {
            let out = cli().args(args).output()?;
            assert!(out.status.success());
            assert_eq!(out.stdout, usage.as_bytes());
            assert!(out.stderr.is_empty());
        }
        for action in ["serve", "check-config"] {
            let out = cli().arg(action).arg(&bad).output()?;
            assert_eq!(out.status.code(), Some(1));
            let log: Value = serde_json::from_slice(&out.stderr).unwrap();
            assert_eq!(log["component"], binary);
            assert!(
                log["message"]
                    .as_str()
                    .unwrap()
                    .contains("invalid Lambda region")
            );
        }
        let out = cli().arg("check-config").arg(&config).output()?;
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            out.stdout,
            format!("{binary} configuration is valid.\n").as_bytes()
        );

        let mut server = Server(
            cli()
                .arg("serve")
                .arg(&config)
                .stderr(Stdio::piped())
                .spawn()?,
        );
        let mut logs = BufReader::new(server.0.stderr.take().unwrap()).lines();
        for field in ["http", "metrics"] {
            let log = logs
                .by_ref()
                .map(|line| serde_json::from_str::<Value>(&line.unwrap()).unwrap())
                .find(|v| v["component"] == binary && v["fields"][field].is_string())
                .expect("missing listening address");
            let addr: SocketAddr = log["fields"][field].as_str().unwrap().parse().unwrap();
            assert!(addr.ip().is_loopback() && addr.port() != 0);
            if field == "http" {
                std::net::TcpStream::connect(addr)?;
            } else {
                let probe = cli()
                    .arg("probe")
                    .arg(format!("http://{addr}/livez"))
                    .output()?;
                assert!(
                    probe.status.success(),
                    "{}",
                    String::from_utf8_lossy(&probe.stderr)
                );
            }
        }
        assert!(
            Command::new("kill")
                .arg("-TERM")
                .arg(server.0.id().to_string())
                .status()?
                .success()
        );
        assert!(server.0.wait()?.success());
    }
    h.shutdown().await
}

// Fail-closed `404` surface isolation between `gamja-console-user` and `gamja-console-admin`
// (#717): neither binary serves or delegates the other surface, even for a root-admin session.

/// Every route family the user binary must reject with `404` (#717 block list).
const USER_BLOCKED: &[&str] = &[
    "/console/api/snapshot",
    "/console/api/cluster/snapshot",
    "/console/api/admin/branches",
    "/console/api/admin/platform-tables",
    "/console/api/admin/auth/config",
    "/console/api/admin/shield/status",
    "/console/api/ops/doctor",
    "/console/api/ops/telemetry",
    "/console/api/autopilot/status",
    "/console/api/events/stream",
    "/console/api/events/outbox",
    "/console/api/hooks",
    "/console/api/hooks/h1/test",
    "/console/api/tables/orders/search",
    "/console/api/placement/preview",
    "/console/api/operations",
    "/auth/v1/authz/roles",
    "/auth/v1/authz/policies",
    "/scim/v2/Users",
    "/scim/v2/Groups",
    "/auth/scim/v2/Users",
    "/auth/admin/disable",
];

/// User Portal routes the admin binary must reject with `404`.
const ADMIN_BLOCKED: &[&str] = &[
    "/console/api/user/endpoints",
    "/console/api/user/catalog",
    "/console/api/user/tables",
    "/console/api/user/stack-branches",
    "/console/api/user/uploads/command",
    "/console/api/user/objects/summary",
];

async fn status_at(
    sess: &Session,
    addr: SocketAddr,
    method: transport::http_client::Method,
    path: &str,
) -> u16 {
    let mut req =
        transport::http_client::HttpRequest::new(method.clone(), format!("https://{addr}{path}"))
            .header("Cookie", &sess.cookie)
            .unwrap()
            .header("Origin", &sess.origin)
            .unwrap()
            .header("X-CSRF-Token", &sess.csrf)
            .unwrap();
    if method == transport::http_client::Method::POST {
        req = req
            .header("content-type", "application/json")
            .unwrap()
            .body("{}".to_owned());
    }
    sess.client.send(req).await.unwrap().status.as_u16()
}

#[tokio::test]
async fn direct_consoles_bind_their_routes_and_404_the_other_surface() -> Result<()> {
    use transport::http_client::{HttpRequest, Method};
    let pw = "pw-isolation-123";
    let h = DirectHarness::start(pw, None, None, None).await?;
    let adm = Session::login_local(&h.origin, pw).await;
    let (user_addr, admin_addr) = (h.node.user.http_addr(), h.node.admin.http_addr());
    let snapshot = adm.get_j("/console/api/cluster/snapshot").await;
    let none = serde_json::json!({"15m": [], "1h": [], "6h": []});
    assert_eq!(snapshot["read_write_series"], none);
    adm.run_cases(
        r#"
GET /console/api/admin/shield/policy | 404
GET /console/api/admin/shield/status | 503
HEAD /console/api/ops/doctor | 404
POST /console/api/hooks/delete | 404
POST /console/api/hooks//delete | 404
POST /console/api/admin/ops/preview | 400 | not-json
GET /console/api/admin/branches | 400
GET /console/api/admin/autorag/dlq | 400
GET /console/api/admin/autorag/p1/dlq | 400
GET /console/api/ops/telemetry | 503
GET /console/api/ops/telemetry?window=5m | 503
GET /console/api/ops/telemetry?window=1d | 400
GET /console/api/ops/telemetry?window= | 400
GET /console/api/snapshot | 200 | - | {}
GET /console/api/admin/unknown | 404
GET /auth/v1/authz/roles | 200 | - | {}
"#,
    )
    .await;
    let anon = Session::anon();
    for p in [
        "/console/api/admin/shield/policy",
        "/console/api/admin/autorag/dlq",
        "/console/api/admin/branches",
        "/console/api/admin/branches?kind=bucket&target=%20",
        "/console/api/ops/telemetry?window=1d",
        "/console/api/events/outbox?since_seq=bad&limit=bad",
        "/console/api/events/stream?once=typo",
    ] {
        let r = anon
            .send(HttpRequest::get(format!("{}{p}", h.origin)))
            .await
            .unwrap();
        assert_eq!(r.status.as_u16(), 401, "anon GET {p}");
    }
    adm.run_cases(
        "GET /console/api/user/unknown | 404
HEAD /console/api/user/stack-branches | 404
HEAD /console/api/user/endpoints | 404
GET /console/api/user/objects/copy | 404
GET /console/api/user/objects/summary | 400
GET /console/api/user/kv/containers | 404
POST /console/api/user/kv/containers/extra | 404
GET /console/api/user/autorag/bucket/get | 400
DELETE /console/api/user/autorag/bucket/get | 404
GET /console/api/user/rdb | 404
POST /console/api/user/rdb/unknown | 404
POST /console/api/user/tables/orders/items/delete | 400 | not-json
GET /console/api/user/endpoints | 200 | - | {}
GET /console/api/user/catalog | 200 | - | {}",
    )
    .await;
    for l in "GET /console/api/user/rdb 401\nGET /console/api/user/rdb/config 401\nPOST /console/api/user/rdb/unknown 401\nPOST /console/api/user/kv/containers 401\nGET /console/api/user/tables 401\nGET /console/api/user/volumes 401\nGET /console/api/user/webhooks 401\nGET /console/api/user/autorag/dlq 401\nGET /console/api/user/events/stream 401\nGET /console/api/user/objects/summary?bucket=b1 401\nGET /console/api/snapshot 404\nGET /auth/v1/authz/roles 404".lines() {
        let mut s = l.split(' ');
        let (m, p, exp) = (s.next().unwrap(), s.next().unwrap(), s.next().unwrap().parse::<u16>().unwrap());
        let mut r = HttpRequest::new(m.parse().unwrap(), format!("https://{user_addr}{p}"));
        if m == "POST" { r = r.header("origin", &h.origin).unwrap(); }
        assert_eq!(anon.send(r).await.unwrap().status.as_u16(), exp, "{m} {p}");
    }
    let bad_put = HttpRequest::post(route_url(&h.origin, "/console/api/user/tables/o/items/put"))
        .header("origin", &h.origin)
        .unwrap()
        .header("cookie", &adm.cookie)
        .unwrap()
        .header("x-csrf-token", &adm.csrf)
        .unwrap()
        .header("x-gamja-as-of", "123")
        .unwrap()
        .json(&serde_json::json!({}))
        .unwrap();
    let bad_get = HttpRequest::get(route_url(&h.origin, "/console/api/user/tables"))
        .header("cookie", &adm.cookie)
        .unwrap()
        .header("x-gamja-as-of", "123")
        .unwrap();
    for r in [bad_put, bad_get] {
        assert_eq!(adm.client.send(r).await.unwrap().status.as_u16(), 400);
    }

    for (addr, blocked) in [(user_addr, USER_BLOCKED), (admin_addr, ADMIN_BLOCKED)] {
        for path in blocked {
            for method in [Method::GET, Method::POST] {
                assert_eq!(
                    status_at(&adm, addr, method.clone(), path).await,
                    404,
                    "{addr} must fail closed with 404 on {method} {path}"
                );
            }
        }
    }

    // Both binaries serve the shared session routes.
    for addr in [user_addr, admin_addr] {
        assert_eq!(
            status_at(&adm, addr, Method::GET, "/auth/session").await,
            200
        );
        assert_ne!(
            status_at(&adm, addr, Method::POST, "/auth/v1/authz/capabilities").await,
            404
        );
    }
    let ops = "/console/api/admin/ops";
    let op = r#"{"op":{"action":"seal_segment","target_node_id":"direct-agent-1","dry_run":true}"#;
    let preview = adm
        .post_j(&format!("{ops}/preview"), &format!("{op}}}"))
        .await;
    assert_eq!(preview["impact"], serde_json::json!({"dry_run": true}));
    let token = &preview["confirmation_token"];
    let run = format!(r#"{op},"confirmation_token":{token},"confirm_target":"direct-agent-1"}}"#);
    for (from, to, previewed, ran) in [
        ("true", "false", 200, 401),
        ("direct-agent-1", "node-9", 200, 401),
        ("true", r#"true,"segment":null"#, 400, 400),
        ("true", r#"true,"scheme":null"#, 400, 400),
    ] {
        let (op, run) = (op.replace(from, to), run.replace(from, to));
        let preview = format!("POST {ops}/preview | {previewed} | {op}}}");
        adm.run_cases(&format!("{preview}\nPOST {ops} | {ran} | {run}"))
            .await;
    }
    assert_eq!(adm.post_j(ops, &run).await["detail"], "feature not active");
    h.shutdown().await
}
