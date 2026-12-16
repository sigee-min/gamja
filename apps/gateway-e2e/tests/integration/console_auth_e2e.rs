//! Real-service Console External Auth E2E suites executing against live `gamja-controller`
//! (Raft), `gamja-agent` (platform tables), and `gamja-console-admin`.
//!
//! Replaces the deleted `InMemoryAuthConfigBackend`, `FlakySyncBackend`, and
//! `ConcurrentWriteAfterUpsertBackend` doubles with real Raft persistence and
//! deterministic mTLS forwarding-proxy fault injection.

use crate::console_stateful::{ConsoleCluster, ConsoleSession, forward_controller_req};
use contracts::{
    SecretString,
    controller::PeerRole,
    ops::{
        ControllerExternalAuthUpsertReq, ExternalAuthBootstrapSecrets, ExternalAuthConfig,
        ExternalAuthSection, ExternalAuthUpsertReq, OidcExternalAuthUpsertReq, OidcPreset,
        SamlExternalAuthUpsertReq, ScimExternalAuthUpsertReq, ScimRotateTokenResp,
        WorkloadOidcIssuerConfig,
        auth::{OperatorBinding, PrimaryDecision},
    },
};
use model::{Error, Result};
use serde_json::json;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use transport::ControllerHttpResponse as Chr;

const TEST_SAML_CERT_B64: &str = "MIIC5jCCAc6gAwIBAgIUCntG2JQrVu62BmHaufSz13RgYtIwDQYJKoZIhvcNAQELBQAwEzERMA8GA1UEAwwIbW9jay1pZHAwHhcNMjYxMTI3MTcxOTAzWhcNMjcxMTI3MTcxOTAzWjATMREwDwYDVQQDDAhtb2NrLWlkcDCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBANIHwL5pXVLjMrz4GxAz8ty1sstuXF1HQb5Cbm3pCLUA41ztLhIz78ZcsjZhfzWnaawQhTFmKSQYk1ts84F+lc0TRuiXyTSQtr8xpSKlNWFEgrrpQJLu0/S3lxZkbAVUEcJd9PYRNeD83zsGYGw7p9BQ/INFFE0RUFmMYcA+4FZ4jK9LsKUmN17RadSFL1hhK5cH+zII9LMXFmLKLUMVR9OZNwBpCTC3UbK7o7AYz13etU1/Bkl+CGCDqEAPuRtwIsi6OZrCf4gR9amtzLLaVUPTzN/vR39bD9nFzFH+X7A8IrR9kFTJRK/zEDq0S11DFKeefeYFuzKwrBClWB/J1lkCAwEAAaMyMDAwHQYDVR0OBBYEFDEfON5PLk+a9Md8J/Ayey9/lqMSMA8GA1UdEwEB/wQFMAMBAf8wDQYJKoZIhvcNAQELBQADggEBAIF7cc5R+x9kqnH8XrDK9exg7ZVE/MHIHPX/jPJYOQPQipMwC1vHakqk2pjMBTJRwBOt4rpBuSB4vETDjNL1p55HYBXQfCcF88hj+EwfLIn7V6HlB2jBYw3OuxsLfOpKC2oErG4z8YaNp5rbm/+PAfEV/b7HNn+3EFN9SfLDOByqUJ67lHHby6VuLzug7JxIEbzSUloKdOlUvaPTl67KfvycvcdJHKrY25KMfJPIxmWC/PlZUM+wMqQ+uxukrEquNQmfFuQtuvp6TqNWPgbw0qbr8PX3G29w3zCZ6o7WnQ+eQQPCoOeg9P1rJfKn/eylfAJ0kuaMrVeLXLdu1nafS5M=";

fn sample_saml_xml() -> String {
    format!(
        r#"<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://idp.example.test/saml"><IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><KeyDescriptor use="signing"><KeyInfo xmlns="http://www.w3.org/2000/09/xmldsig#"><X509Data><X509Certificate>{TEST_SAML_CERT_B64}</X509Certificate></X509Data></KeyInfo></KeyDescriptor><SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example.test/sso"/></IDPSSODescriptor></EntityDescriptor>"#
    )
}

fn settings_json(expected_revision: u64, change: ExternalAuthSection) -> serde_json::Value {
    serde_json::to_value(ExternalAuthUpsertReq::Settings {
        expected_revision,
        change,
    })
    .unwrap()
}

fn scim_json(revision: u64, enabled: bool) -> serde_json::Value {
    settings_json(
        revision,
        ExternalAuthSection::Scim(ScimExternalAuthUpsertReq { enabled }),
    )
}

/// Covers `workload_oidc_config_seeds_hot_reloads_and_preserves_across_scim_rotate` and
/// `boot_sync_restores_oidc_saml_scim_and_secrets_after_console_restart` against real
/// `ControllerNode`, `AgentNode`, and restarted `ConsoleAdminNode` instances.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn console_auth_workload_oidc_hot_reload_and_restart_persistence() -> Result<()> {
    let cluster = ConsoleCluster::start("console-auth-restart", 14)?;
    let password = "Auth-Restart-Pass-1234!";

    let (admin1, origin1) = cluster
        .start_admin("console-auth-1", password, None, |cfg| {
            cfg.allow_insecure_loopback = false;
            cfg.auth.workload_oidc_issuers = vec![WorkloadOidcIssuerConfig {
                operator_bindings: vec![],
                name: "k8s-initial".into(),
                issuer_url: "https://k8s-init.example.test".into(),
                audiences: vec!["gamja-sts".into()],
                allowed_algorithms: Vec::new(),
                jwks_uri_override: None,
                enabled: true,
            }];
        })
        .await?;
    let auth1 = admin1.authority().expect("auth1");
    let adm1 = ConsoleSession::login_local(
        cluster.edge_client.clone(),
        admin1.http_addr(),
        &origin1,
        password,
    )
    .await?;

    // Seeded issuer is live; insecure HTTP replacement fails closed and preserves seeded issuer.
    let initial: ExternalAuthConfig =
        serde_json::from_value(adm1.get_ok("/console/api/admin/auth/config").await?).unwrap();
    assert_eq!(initial.workload_oidc_issuers[0].name, "k8s-initial");
    assert_eq!(
        adm1.put(
            "/console/api/admin/auth/config",
            &json!({"replace_issuers":[{"name":"bad-http","issuer_url":"http://127.0.0.1:8088","audiences":["gamja-sts"],"allowed_algorithms":[],"enabled":true}]}),
        )
        .await?
        .status,
        400
    );
    assert_eq!(
        auth1.list_workload_oidc_issuers().await?[0].name,
        "k8s-initial"
    );

    // Hot-reload trimmed workload issuers and verify SCIM rotation preserves them.
    let saved: ExternalAuthConfig = serde_json::from_value(
        adm1.put_ok(
            "/console/api/admin/auth/config",
            &json!({"replace_issuers":[
                {"name":" k8s-prod ","issuer_url":" https://kubernetes.default.svc.cluster.local ","audiences":[" gamja-sts "],"allowed_algorithms":["RS256","ES256"],"jwks_uri_override":" https://10.96.0.1:443/openid/v1/jwks ","enabled":true},
                {"name":"k8s-staging","issuer_url":"https://oidc.eks.us-east-1.amazonaws.com/id/EXAMPLED539D4633E53DE1B716D3041E","audiences":[],"allowed_algorithms":["EdDSA"],"jwks_uri_override":"   ","enabled":false}
            ]}),
        )
        .await?,
    )
    .unwrap();
    let _rot1: ScimRotateTokenResp = serde_json::from_value(
        adm1.post_ok("/console/api/admin/auth/scim/rotate", &json!({}))
            .await?,
    )
    .unwrap();
    let stored = auth1.list_workload_oidc_issuers().await?;
    assert_eq!(saved.workload_oidc_issuers.len(), 2);
    assert_eq!(saved.workload_oidc_issuers[0].name, "k8s-prod");
    assert_eq!(
        saved.workload_oidc_issuers[0].jwks_uri_override.as_deref(),
        Some("https://10.96.0.1:443/openid/v1/jwks")
    );
    assert!(saved.workload_oidc_issuers[1].jwks_uri_override.is_none());
    assert!(!stored[1].enabled && stored.len() == 2);
    let after_rot: ExternalAuthConfig =
        serde_json::from_value(adm1.get_ok("/console/api/admin/auth/config").await?).unwrap();
    assert_eq!(after_rot.workload_oidc_issuers.len(), 2);

    // Clearing issuers empties both Authority and GET config.
    let cleared: ExternalAuthConfig = serde_json::from_value(
        adm1.put_ok(
            "/console/api/admin/auth/config",
            &json!({"replace_issuers":[]}),
        )
        .await?,
    )
    .unwrap();
    assert!(cleared.workload_oidc_issuers.is_empty());
    assert!(auth1.list_workload_oidc_issuers().await?.is_empty());

    // Persist OIDC (with client_secret), SAML, SCIM, workload issuer, and rotated SCIM token in Raft.
    let mut rev = after_rot.revision;
    let oidc_req = OidcExternalAuthUpsertReq {
        enabled: true,
        preset: OidcPreset::Okta,
        issuer_url: "https://idp.example.test".into(),
        client_id: "console-app".into(),
        client_secret: Some(SecretString::new("oidc-boot-secret-7777")),
        ..Default::default()
    };
    let r = adm1
        .put_ok(
            "/console/api/admin/auth/config",
            &settings_json(rev, ExternalAuthSection::Oidc(oidc_req.clone())),
        )
        .await?;
    rev = r["revision"].as_u64().unwrap();
    let r = adm1
        .put_ok(
            "/console/api/admin/auth/config",
            &settings_json(
                rev,
                ExternalAuthSection::Saml(SamlExternalAuthUpsertReq {
                    enabled: true,
                    idp_metadata_url: None,
                    idp_metadata_xml: Some(sample_saml_xml()),
                    sp_entity_id: Some("urn:gamja:console".into()),
                }),
            ),
        )
        .await?;
    rev = r["revision"].as_u64().unwrap();
    let r = adm1
        .put_ok("/console/api/admin/auth/config", &scim_json(rev, true))
        .await?;
    rev = r["revision"].as_u64().unwrap();
    adm1.put_ok(
        "/console/api/admin/auth/config",
        &serde_json::to_value(ExternalAuthUpsertReq::ReplaceIssuers(vec![
            WorkloadOidcIssuerConfig {
                operator_bindings: vec![],
                name: "k8s".into(),
                issuer_url: "https://k8s.example.test".into(),
                audiences: vec!["gamja-sts".into()],
                allowed_algorithms: vec!["RS256".into()],
                jwks_uri_override: None,
                enabled: true,
            },
        ]))
        .unwrap(),
    )
    .await?;
    let rotated: ScimRotateTokenResp = serde_json::from_value(
        adm1.post_ok("/console/api/admin/auth/scim/rotate", &json!({}))
            .await?,
    )
    .unwrap();
    let expected_rev = rev + 1;
    admin1.shutdown().await?;

    // Fresh ConsoleAdminNode #2 boots against the SAME ControllerNode & AgentNode:
    // boot sync restores OIDC secret, SAML SP entity ID, SCIM token, and workload issuers.
    let (admin2, origin2) = cluster
        .start_admin("console-auth-2", password, None, |cfg| {
            cfg.allow_insecure_loopback = false;
        })
        .await?;
    let auth2 = admin2.authority().expect("auth2");
    let restored = auth2.active_external_auth();
    assert_eq!(
        restored
            .oidc
            .as_ref()
            .and_then(|o| o.client_secret.as_deref())
            .map(String::as_str),
        Some("oidc-boot-secret-7777")
    );
    assert_eq!(
        restored
            .saml
            .as_ref()
            .and_then(|s| s.core.sp_entity_id.as_deref()),
        Some("urn:gamja:console")
    );
    assert!(restored.scim.enabled);
    assert_eq!(
        restored
            .scim
            .static_bearer_token
            .as_deref()
            .map(String::as_str),
        Some(rotated.token.as_str())
    );
    assert_eq!(auth2.list_workload_oidc_issuers().await?.len(), 1);
    assert!(
        cluster
            .controller
            .store()
            .external_auth_config()
            .workload_oidc_issuers
            .is_empty()
    );

    // Follow-up edit on restarted Console with `client_secret: None` preserves both secrets
    // and never leaks plaintext secrets in the HTTP response.
    let adm2 = ConsoleSession::login_local(
        cluster.edge_client.clone(),
        admin2.http_addr(),
        &origin2,
        password,
    )
    .await?;
    let mut follow_up = oidc_req;
    follow_up.client_secret = None;
    let saved_val = adm2
        .put_ok(
            "/console/api/admin/auth/config",
            &settings_json(expected_rev, ExternalAuthSection::Oidc(follow_up)),
        )
        .await?;
    let saved_json = saved_val.to_string();
    assert_eq!(saved_val["oidc"]["client_secret_masked"], "****7777");
    assert!(!saved_json.contains("oidc-boot-secret-7777"));
    assert!(!saved_json.contains(&rotated.token));
    let after_edit = auth2.active_external_auth();
    assert_eq!(
        after_edit
            .oidc
            .as_ref()
            .and_then(|o| o.client_secret.as_deref())
            .map(String::as_str),
        Some("oidc-boot-secret-7777")
    );
    assert_eq!(
        after_edit
            .scim
            .static_bearer_token
            .as_deref()
            .map(String::as_str),
        Some(rotated.token.as_str())
    );

    admin2.shutdown().await?;
    cluster.shutdown().await;
    Ok(())
}

/// Covers `first_controller_save_preserves_static_oidc_and_scim_secrets_across_sync_and_restart`
/// and `stale_second_console_blank_save_preserves_controller_rotated_oidc_and_scim_secrets`
/// against live `ControllerNode` and multiple `ConsoleAdminNode` peers.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn console_auth_static_secrets_baseline_and_stale_peer_console() -> Result<()> {
    let cluster = ConsoleCluster::start("console-auth-static", 15)?;
    let password = "Auth-Static-Pass-1234!";
    let static_oidc_secret = "static-oidc-client-secret-4321";
    let static_scim_token = "scim_static_bearer_token_00001234";

    let configure_static = |cfg: &mut gamja_console::ConsoleConfig| {
        cfg.allow_insecure_loopback = false;
        cfg.auth.oidc = Some(
            serde_json::from_value(json!({
                "issuer": "https://idp.example.test",
                "client_id": "console-static"
            }))
            .unwrap(),
        );
        cfg.auth.scim = Some(
            serde_json::from_value(json!({
                "enabled": true
            }))
            .unwrap(),
        );
    };

    // Both Console A and Console B boot with static OIDC + SCIM while Controller is uninitialized.
    let (admin_a, origin_a) = cluster
        .start_admin("console-static-a", password, None, configure_static)
        .await?;
    let (admin_b, origin_b) = cluster
        .start_admin("console-static-b", password, None, configure_static)
        .await?;
    let auth_a = admin_a.authority().expect("auth_a");
    let auth_b = admin_b.authority().expect("auth_b");
    let adm_a = ConsoleSession::login_local(
        cluster.edge_client.clone(),
        admin_a.http_addr(),
        &origin_a,
        password,
    )
    .await?;
    let adm_b = ConsoleSession::login_local(
        cluster.edge_client.clone(),
        admin_b.http_addr(),
        &origin_b,
        password,
    )
    .await?;

    // Uninitialized Controller leaves static credentials live and blocks GET/PUT/rotate with 409 Conflict.
    assert_eq!(
        adm_a.get("/console/api/admin/auth/config").await?.status,
        409
    );
    assert_eq!(
        adm_a
            .put("/console/api/admin/auth/config", &scim_json(0, false))
            .await?
            .status,
        409
    );
    assert_eq!(
        adm_a
            .post("/console/api/admin/auth/scim/rotate", &json!({}))
            .await?
            .status,
        409
    );
    assert_eq!(
        auth_a
            .active_external_auth()
            .oidc
            .as_ref()
            .unwrap()
            .client_id,
        "console-static"
    );
    assert!(
        cluster
            .controller
            .store()
            .external_auth_runtime_config()
            .is_uninitialized()
    );

    // Initialize Controller baseline via real ControllerClient + primary transition protocol (rev 1).
    let baseline_req = OidcExternalAuthUpsertReq {
        enabled: true,
        preset: OidcPreset::Okta,
        issuer_url: "https://idp.example.test".into(),
        client_id: "console-static".into(),
        client_secret: None,
        admin_claim: "groups".into(),
        admin_value: "admins".into(),
    };
    let ctrl_cli = cluster.controller_client(PeerRole::Console, "auth-baseline")?;
    let mut base_upsert = ControllerExternalAuthUpsertReq {
        primary_decision: None,
        expected_revision: 0,
        change: ExternalAuthSection::Oidc(baseline_req.clone()),
        bootstrap_secrets: Some(ExternalAuthBootstrapSecrets {
            oidc_client_secret: Some(SecretString::new(static_oidc_secret)),
            scim_static_bearer_token: Some(SecretString::new(static_scim_token)),
        }),
    };
    let current = ctrl_cli.get_external_auth_runtime()?;
    let candidate = base_upsert
        .clone()
        .merge(current.clone(), model::time::now_ms())?;
    let digest = current
        .primary_change(&candidate)?
        .expect("initial primary digest");
    let proof = auth_a.begin_primary_transition(0, digest).await?;
    base_upsert.primary_decision = Some(PrimaryDecision::Commit(proof));
    ctrl_cli.upsert_external_auth(&base_upsert)?;
    let committed = ctrl_cli.get_external_auth_runtime()?;
    auth_a.finish_primary(&committed).await?;

    // Console A updates SCIM (preserving static OIDC + SCIM secrets), then rotates both secrets.
    let saved = adm_a
        .put_ok("/console/api/admin/auth/config", &scim_json(1, true))
        .await?;
    assert_eq!(saved["oidc"]["client_secret_masked"], "****4321");
    assert_eq!(saved["scim"]["token_masked"], "****1234");
    assert!(!saved.to_string().contains(static_oidc_secret));
    assert!(!saved.to_string().contains(static_scim_token));

    let mut replace_oidc = baseline_req.clone();
    replace_oidc.client_secret = Some(SecretString::new("rotated-oidc-secret-8888"));
    let replaced = adm_a
        .put_ok(
            "/console/api/admin/auth/config",
            &settings_json(2, ExternalAuthSection::Oidc(replace_oidc)),
        )
        .await?;
    assert_eq!(replaced["oidc"]["client_secret_masked"], "****8888");
    let rotated: ScimRotateTokenResp = serde_json::from_value(
        adm_a
            .post_ok("/console/api/admin/auth/scim/rotate", &json!({}))
            .await?,
    )
    .unwrap();

    // Console B still holds stale static credentials locally until it interacts with Controller.
    assert_eq!(
        auth_b
            .active_external_auth()
            .oidc
            .as_ref()
            .unwrap()
            .client_id,
        "console-static"
    );
    assert!(
        auth_b
            .active_external_auth()
            .oidc
            .as_ref()
            .and_then(|o| o.client_secret.as_deref())
            .is_none()
    );

    // Console B's stale revision edit gets 409 Conflict; after fetching revision, a blank save
    // preserves Controller's rotated OIDC secret and SCIM token and converges Console B immediately.
    let mut blank_edit = baseline_req.clone();
    blank_edit.admin_value = "platform-admins".into();
    assert_eq!(
        adm_b
            .put(
                "/console/api/admin/auth/config",
                &settings_json(3, ExternalAuthSection::Oidc(blank_edit.clone())),
            )
            .await?
            .status,
        409
    );
    let rev = adm_b.get_ok("/console/api/admin/auth/config").await?["revision"]
        .as_u64()
        .unwrap();
    let saved_b = adm_b
        .put_ok(
            "/console/api/admin/auth/config",
            &settings_json(rev, ExternalAuthSection::Oidc(blank_edit)),
        )
        .await?;
    assert_eq!(saved_b["oidc"]["client_secret_masked"], "****8888");
    assert_eq!(saved_b["scim"]["token_masked"], rotated.token_masked);

    let snap = cluster.controller.store().external_auth_runtime_config();
    assert_eq!(
        snap.oidc_client_secret.as_ref().map(|s| s.expose_secret()),
        Some("rotated-oidc-secret-8888")
    );
    assert_eq!(
        snap.scim_static_bearer_token
            .as_ref()
            .map(|s| s.expose_secret()),
        Some(rotated.token.as_str())
    );
    let b_active = auth_b.active_external_auth();
    assert_eq!(
        b_active
            .oidc
            .as_ref()
            .and_then(|o| o.client_secret.as_deref())
            .map(String::as_str),
        Some("rotated-oidc-secret-8888")
    );
    assert_eq!(
        b_active
            .scim
            .static_bearer_token
            .as_deref()
            .map(String::as_str),
        Some(rotated.token.as_str())
    );

    // Fresh Console C with NO static secrets reloads both rotated secrets from Controller on boot.
    let (admin_c, _origin_c) = cluster
        .start_admin("console-static-c", password, None, |cfg| {
            cfg.allow_insecure_loopback = false;
        })
        .await?;
    let c_active = admin_c.authority().unwrap().active_external_auth();
    assert_eq!(
        c_active
            .oidc
            .as_ref()
            .and_then(|o| o.client_secret.as_deref())
            .map(String::as_str),
        Some("rotated-oidc-secret-8888")
    );
    assert_eq!(
        c_active
            .scim
            .static_bearer_token
            .as_deref()
            .map(String::as_str),
        Some(rotated.token.as_str())
    );

    admin_c.shutdown().await?;
    admin_b.shutdown().await?;
    admin_a.shutdown().await?;
    cluster.shutdown().await;
    Ok(())
}

/// Covers `primary_commit_with_lost_reply_recovers_once_on_admin_restart` and
/// `first_enrollment_requires_a_stable_controller_primary_across_replacement` against live
/// `ControllerNode` + `AgentNode` + `ConsoleAdminNode`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn console_auth_primary_lost_reply_recovery_and_enrollment_stability() -> Result<()> {
    let cluster = ConsoleCluster::start("console-auth-primary", 16)?;
    let password = "Auth-Primary-Pass-1234!";

    // Proxy commits the first OIDC primary upsert to real ControllerNode, then returns 502 (lost reply).
    let drop_next_reply = Arc::new(AtomicBool::new(true));
    let drop_flag = Arc::clone(&drop_next_reply);
    let (proxy_srv, proxy_seed) =
        cluster.start_controller_proxy(Arc::new(move |req, http, seed| {
            let drop_flag = Arc::clone(&drop_flag);
            Box::pin(async move {
                let resp = forward_controller_req(&http, &seed, &req).await;
                if drop_flag.swap(false, Ordering::SeqCst) {
                    return Chr::json(
                        502,
                        transport::http_json::encode_status_error_body(502, "lost settings reply"),
                    );
                }
                resp
            })
        }))?;

    let (writer, writer_origin) = cluster
        .start_admin(
            "console-primary-writer",
            password,
            Some(proxy_seed),
            |cfg| {
                cfg.allow_insecure_loopback = false;
            },
        )
        .await?;
    let writer_auth = writer.authority().unwrap().clone();
    let writer_sess = ConsoleSession::login_local(
        cluster.edge_client.clone(),
        writer.http_addr(),
        &writer_origin,
        password,
    )
    .await?;

    // Enrollment with operator_bindings fails before any Controller primary baseline exists.
    let mut issuer = WorkloadOidcIssuerConfig {
        name: "cluster".into(),
        issuer_url: "https://primary.example.test".into(),
        audiences: vec!["sts".into()],
        enabled: true,
        operator_bindings: vec![OperatorBinding {
            cluster_uid: "cluster-1".into(),
            namespace: "shop".into(),
            service_account: "gamja-stack".into(),
            audience: "sts".into(),
            account: "acme".into(),
            role_arn: "arn:gamja:iam::acme:role/Stack".into(),
        }],
        ..Default::default()
    };
    let enroll_status = writer_sess
        .put(
            "/console/api/admin/auth/config",
            &serde_json::to_value(ExternalAuthUpsertReq::ReplaceIssuers(vec![issuer.clone()]))
                .unwrap(),
        )
        .await?
        .status;
    assert!(
        enroll_status.as_u16() >= 400,
        "unexpected status {enroll_status}"
    );

    // Primary OIDC upsert commits on ControllerNode, but proxy drops reply -> pending_primary remains on AgentNode.
    let oidc_upsert = settings_json(
        0,
        ExternalAuthSection::Oidc(OidcExternalAuthUpsertReq {
            enabled: true,
            preset: OidcPreset::Okta,
            issuer_url: "https://primary.example.test".into(),
            client_id: "console-app".into(),
            client_secret: Some(SecretString::new("test-secret")),
            ..Default::default()
        }),
    );
    let lost = writer_sess
        .put("/console/api/admin/auth/config", &oidc_upsert)
        .await?;
    assert!(
        lost.status.as_u16() >= 500,
        "expected 5xx on lost reply, got {}",
        lost.status
    );

    let pending = writer_auth
        .pending_primary()
        .await?
        .expect("pending primary persisted on AgentNode");
    let committed = cluster.controller.store().external_auth_runtime_config();
    assert_eq!(
        committed.primary_decision,
        Some(PrimaryDecision::Commit(pending.clone()))
    );
    writer.shutdown().await?;
    proxy_srv.shutdown()?;

    // Restarted ConsoleAdminNode sees the durable pending_primary, recovers it once on next admin write,
    // and rejects duplicate `finish_primary`.
    let (restarted, restarted_origin) = cluster
        .start_admin("console-primary-restarted", password, None, |cfg| {
            cfg.allow_insecure_loopback = false;
        })
        .await?;
    let restarted_auth = restarted.authority().unwrap().clone();
    assert_eq!(restarted_auth.pending_primary().await?, Some(pending));
    let restarted_sess = ConsoleSession::login_local(
        cluster.edge_client.clone(),
        restarted.http_addr(),
        &restarted_origin,
        password,
    )
    .await?;
    restarted_sess
        .put_ok(
            "/console/api/admin/auth/config",
            &scim_json(committed.config.revision, false),
        )
        .await?;
    assert!(restarted_auth.pending_primary().await?.is_none());
    assert!(restarted_auth.finish_primary(&committed).await.is_err());

    // Enrolling an issuer whose URL collides with primary OIDC fails; concurrent primary change during
    // `replace_admin_issuers` fails with Conflict; distinct issuer URL succeeds with operator_bindings intact.
    assert!(
        restarted_sess
            .put(
                "/console/api/admin/auth/config",
                &serde_json::to_value(ExternalAuthUpsertReq::ReplaceIssuers(vec![issuer.clone()]))
                    .unwrap(),
            )
            .await?
            .status
            .as_u16()
            >= 400
    );
    assert!(
        restarted_auth
            .list_workload_oidc_issuers()
            .await?
            .is_empty()
    );

    let ctrl_cli = cluster.controller_client(PeerRole::Console, "enroll-race")?;
    let observed_rev = restarted_sess
        .get_ok("/console/api/admin/auth/config")
        .await?["revision"]
        .as_u64()
        .unwrap();
    let stale = restarted_auth
        .replace_admin_issuers(vec![issuer.clone()], || {
            let ctrl_cli = ctrl_cli.clone();
            async move {
                let observed = ctrl_cli.get_external_auth_runtime()?;
                ctrl_cli.upsert_external_auth(&ControllerExternalAuthUpsertReq {
                    primary_decision: None,
                    expected_revision: observed_rev,
                    change: ExternalAuthSection::Scim(ScimExternalAuthUpsertReq { enabled: true }),
                    bootstrap_secrets: None,
                })?;
                Ok(observed)
            }
        })
        .await;
    assert!(matches!(stale, Err(Error::Conflict(_))));
    assert!(
        restarted_auth
            .list_workload_oidc_issuers()
            .await?
            .is_empty()
    );

    issuer.issuer_url = "https://second.example.test".into();
    let saved: ExternalAuthConfig = serde_json::from_value(
        restarted_sess
            .put_ok(
                "/console/api/admin/auth/config",
                &serde_json::to_value(ExternalAuthUpsertReq::ReplaceIssuers(vec![issuer.clone()]))
                    .unwrap(),
            )
            .await?,
    )
    .unwrap();
    assert_eq!(
        saved.workload_oidc_issuers[0].operator_bindings,
        issuer.operator_bindings
    );

    restarted.shutdown().await?;
    cluster.shutdown().await;
    Ok(())
}

/// Covers `post_save_concurrent_write_applies_authoritative_settings_and_credentials_together`
/// and `concurrent_consoles_preserve_issuer_and_reject_stale_settings` against live
/// `ControllerNode`, `AgentNode`, and two concurrent `ConsoleAdminNode` peers.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn console_auth_concurrent_writes_preserve_authoritative_state_and_issuers() -> Result<()> {
    let cluster = ConsoleCluster::start("console-auth-conc", 17)?;
    let password = "Auth-Conc-Pass-1234!";

    // Console B connects directly to real ControllerNode.
    let (admin_b, origin_b) = cluster
        .start_admin("console-conc-b", password, None, |cfg| {
            cfg.allow_insecure_loopback = false;
        })
        .await?;
    let auth_b = admin_b.authority().unwrap().clone();
    let sess_b = Arc::new(
        ConsoleSession::login_local(
            cluster.edge_client.clone(),
            admin_b.http_addr(),
            &origin_b,
            password,
        )
        .await?,
    );

    // Phase 1: Console A runs behind a forwarding proxy that injects B's concurrent issuer
    // replacement after A's rev 0 -> 1 SCIM upsert commits and before returning to A.
    let inject_phase: Arc<parking_lot::Mutex<Option<u8>>> =
        Arc::new(parking_lot::Mutex::new(Some(1)));
    let phase_hook = Arc::clone(&inject_phase);
    let peer_b = Arc::clone(&sess_b);
    let (proxy_srv, proxy_seed) =
        cluster.start_controller_proxy(Arc::new(move |req, http, seed| {
            let phase_hook = Arc::clone(&phase_hook);
            let peer_b = Arc::clone(&peer_b);
            Box::pin(async move {
                let resp = forward_controller_req(&http, &seed, &req).await;
                let phase = phase_hook.lock().take();
                match phase {
                    Some(1) => {
                        let saved = peer_b
                            .put_ok(
                                "/console/api/admin/auth/config",
                                &serde_json::to_value(ExternalAuthUpsertReq::ReplaceIssuers(vec![
                                    WorkloadOidcIssuerConfig {
                                        operator_bindings: vec![],
                                        name: "juniper-west".into(),
                                        issuer_url: "https://juniper.example.test".into(),
                                        audiences: vec!["juniper-core".into()],
                                        allowed_algorithms: vec!["RS256".into()],
                                        jwks_uri_override: None,
                                        enabled: true,
                                    },
                                ]))
                                .unwrap(),
                            )
                            .await
                            .unwrap();
                        assert_eq!(saved["revision"], 1);
                    }
                    Some(2) => {
                        // Peer B rotates SCIM (rev 4 -> 5), then resolves A's durable primary decision
                        // while disabling SCIM (rev 5 -> 6) and updating OIDC + secret (rev 6 -> 7)
                        // before A performs its post-save runtime read.
                        peer_b
                            .post_ok("/console/api/admin/auth/scim/rotate", &json!({}))
                            .await
                            .unwrap();
                        let disabled = peer_b
                            .put_ok("/console/api/admin/auth/config", &scim_json(5, false))
                            .await
                            .unwrap();
                        let next_rev = disabled["revision"].as_u64().unwrap();
                        peer_b
                            .put_ok(
                                "/console/api/admin/auth/config",
                                &settings_json(
                                    next_rev,
                                    ExternalAuthSection::Oidc(OidcExternalAuthUpsertReq {
                                        enabled: true,
                                        preset: OidcPreset::Okta,
                                        issuer_url: "https://idp-b.example.test".into(),
                                        client_id: "client-b".into(),
                                        client_secret: Some(SecretString::new(
                                            "concurrent-oidc-secret-9999",
                                        )),
                                        admin_claim: "groups".into(),
                                        admin_value: "admins".into(),
                                    }),
                                ),
                            )
                            .await
                            .unwrap();
                    }
                    _ => {}
                }
                resp
            })
        }))?;

    let (admin_a, origin_a) = cluster
        .start_admin("console-conc-a", password, Some(proxy_seed), |cfg| {
            cfg.allow_insecure_loopback = false;
        })
        .await?;
    let auth_a = admin_a.authority().unwrap().clone();
    let sess_a = ConsoleSession::login_local(
        cluster.edge_client.clone(),
        admin_a.http_addr(),
        &origin_a,
        password,
    )
    .await?;

    let initial: ExternalAuthConfig =
        serde_json::from_value(sess_a.get_ok("/console/api/admin/auth/config").await?).unwrap();
    let edit: ExternalAuthConfig = serde_json::from_value(
        sess_a
            .put_ok(
                "/console/api/admin/auth/config",
                &scim_json(initial.revision, true),
            )
            .await?,
    )
    .unwrap();
    assert_eq!(edit.revision, 1);
    assert_eq!(edit.workload_oidc_issuers, initial.workload_oidc_issuers);

    let read_a: ExternalAuthConfig =
        serde_json::from_value(sess_a.get_ok("/console/api/admin/auth/config").await?).unwrap();
    let read_b: ExternalAuthConfig =
        serde_json::from_value(sess_b.get_ok("/console/api/admin/auth/config").await?).unwrap();
    assert!(read_a.scim.enabled);
    assert_eq!(read_a.workload_oidc_issuers[0].name, "juniper-west");

    // Concurrent CAS at same revision: exactly one succeeds (200) and one fails (409 Conflict).
    let left_body = scim_json(read_a.revision, false);
    let right_body = scim_json(read_b.revision, true);
    let (left, right) = tokio::join!(
        sess_a.put("/console/api/admin/auth/config", &left_body),
        sess_b.put("/console/api/admin/auth/config", &right_body),
    );
    let (ls, rs) = (left?.status.as_u16(), right?.status.as_u16());
    assert!(
        matches!((ls, rs), (200, 409) | (409, 200)),
        "expected one 200 and one 409, got ({ls}, {rs})"
    );
    let updated: ExternalAuthConfig =
        serde_json::from_value(sess_b.get_ok("/console/api/admin/auth/config").await?).unwrap();
    assert_eq!(updated.revision, 2);
    let epoch = auth_b.local_revocation_epoch();
    let retried: ExternalAuthConfig = serde_json::from_value(
        sess_b
            .put_ok(
                "/console/api/admin/auth/config",
                &scim_json(updated.revision, true),
            )
            .await?,
    )
    .unwrap();
    assert_eq!(retried.workload_oidc_issuers, read_a.workload_oidc_issuers);
    assert_eq!(retried.revision, 3);
    assert_eq!(auth_b.local_revocation_epoch(), epoch);

    // Phase 2: Post-save concurrent write between A's upsert and A's runtime read applies
    // Controller's authoritative settings and credentials together (never stale idp-a / enabled SCIM).
    *inject_phase.lock() = Some(2);
    let saved_a: ExternalAuthConfig = serde_json::from_value(
        sess_a
            .put_ok(
                "/console/api/admin/auth/config",
                &settings_json(
                    retried.revision,
                    ExternalAuthSection::Oidc(OidcExternalAuthUpsertReq {
                        enabled: true,
                        preset: OidcPreset::Okta,
                        issuer_url: "https://idp-a.example.test".into(),
                        client_id: "client-a".into(),
                        client_secret: Some(SecretString::new("initial-oidc-secret")),
                        admin_claim: "groups".into(),
                        admin_value: "admins".into(),
                    }),
                ),
            )
            .await?,
    )
    .unwrap();

    let concurrent_snapshot = cluster.controller.store().external_auth_runtime_config();
    assert!(!saved_a.scim.enabled);
    assert_eq!(saved_a.oidc.issuer_url, "https://idp-b.example.test");
    assert_eq!(saved_a.oidc.client_id, "client-b");
    assert_eq!(saved_a.revision, concurrent_snapshot.config.revision);
    assert_eq!(
        saved_a.updated_at_ms,
        concurrent_snapshot.config.updated_at_ms
    );
    assert!(auth_a.pending_primary().await?.is_none());

    let rotated = concurrent_snapshot
        .scim_static_bearer_token
        .as_ref()
        .unwrap()
        .expose_secret();
    let active_a = auth_a.active_external_auth();
    assert!(!active_a.scim.enabled);
    assert_eq!(
        active_a
            .scim
            .static_bearer_token
            .as_deref()
            .map(String::as_str),
        Some(rotated)
    );
    let active_oidc = active_a.oidc.as_ref().expect("OIDC active");
    assert_eq!(active_oidc.issuer, "https://idp-b.example.test");
    assert_eq!(active_oidc.client_id, "client-b");
    assert_eq!(
        active_oidc.client_secret.as_deref().map(String::as_str),
        Some("concurrent-oidc-secret-9999")
    );
    admin_a.shutdown().await?;
    admin_b.shutdown().await?;
    proxy_srv.shutdown()?;
    cluster.shutdown().await;
    Ok(())
}
