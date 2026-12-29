//! Real-service Console External Auth E2E suites executing against live `gamja-controller`
//! (Raft), `gamja-agent` (platform tables), and `gamja-console-admin`.

use crate::console_e2e::{ConsoleCluster, ConsoleSession, forward_controller_req};
use contracts::{
    SecretString,
    controller::PeerRole,
    ops::{
        ControllerExternalAuthUpsertReq, ExternalAuthConfig, ExternalAuthSection,
        ExternalAuthUpsertReq, OidcExternalAuthUpsertReq, OidcPreset, SamlExternalAuthUpsertReq,
        ScimExternalAuthUpsertReq, ScimRotateTokenResp, WorkloadOidcIssuerConfig,
        auth::{OperatorBinding, PrimaryDecision},
    },
};
use gamja_console::{AuthSyncGate, AuthSyncWorkerGate, ConsoleAdminNode, ConsoleConfig};
use model::{Error, Result};
use serde_json::{Value, json};
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};
use transport::ControllerHttpResponse as Chr;

const AUTH_CFG: &str = "/console/api/admin/auth/config";
const SCIM_ROTATE: &str = "/console/api/admin/auth/scim/rotate";
const TEST_SAML_CERT_B64: &str = "MIIC5jCCAc6gAwIBAgIUCntG2JQrVu62BmHaufSz13RgYtIwDQYJKoZIhvcNAQELBQAwEzERMA8GA1UEAwwIbW9jay1pZHAwHhcNMjYxMTI3MTcxOTAzWhcNMjcxMTI3MTcxOTAzWjATMREwDwYDVQQDDAhtb2NrLWlkcDCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBANIHwL5pXVLjMrz4GxAz8ty1sstuXF1HQb5Cbm3pCLUA41ztLhIz78ZcsjZhfzWnaawQhTFmKSQYk1ts84F+lc0TRuiXyTSQtr8xpSKlNWFEgrrpQJLu0/S3lxZkbAVUEcJd9PYRNeD83zsGYGw7p9BQ/INFFE0RUFmMYcA+4FZ4jK9LsKUmN17RadSFL1hhK5cH+zII9LMXFmLKLUMVR9OZNwBpCTC3UbK7o7AYz13etU1/Bkl+CGCDqEAPuRtwIsi6OZrCf4gR9amtzLLaVUPTzN/vR39bD9nFzFH+X7A8IrR9kFTJRK/zEDq0S11DFKeefeYFuzKwrBClWB/J1lkCAwEAAaMyMDAwHQYDVR0OBBYEFDEfON5PLk+a9Md8J/Ayey9/lqMSMA8GA1UdEwEB/wQFMAMBAf8wDQYJKoZIhvcNAQELBQADggEBAIF7cc5R+x9kqnH8XrDK9exg7ZVE/MHIHPX/jPJYOQPQipMwC1vHakqk2pjMBTJRwBOt4rpBuSB4vETDjNL1p55HYBXQfCcF88hj+EwfLIn7V6HlB2jBYw3OuxsLfOpKC2oErG4z8YaNp5rbm/+PAfEV/b7HNn+3EFN9SfLDOByqUJ67lHHby6VuLzug7JxIEbzSUloKdOlUvaPTl67KfvycvcdJHKrY25KMfJPIxmWC/PlZUM+wMqQ+uxukrEquNQmfFuQtuvp6TqNWPgbw0qbr8PX3G29w3zCZ6o7WnQ+eQQPCoOeg9P1rJfKn/eylfAJ0kuaMrVeLXLdu1nafS5M=";

fn sample_saml_xml() -> String {
    format!(
        r#"<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://idp.example.test/saml"><IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><KeyDescriptor use="signing"><KeyInfo xmlns="http://www.w3.org/2000/09/xmldsig#"><X509Data><X509Certificate>{TEST_SAML_CERT_B64}</X509Certificate></X509Data></KeyInfo></KeyDescriptor><SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example.test/sso"/></IDPSSODescriptor></EntityDescriptor>"#
    )
}

fn settings_json(expected_revision: u64, change: ExternalAuthSection) -> Value {
    serde_json::to_value(ExternalAuthUpsertReq::Settings {
        expected_revision,
        change,
    })
    .unwrap()
}

fn scim_json(revision: u64, enabled: bool) -> Value {
    settings_json(
        revision,
        ExternalAuthSection::Scim(ScimExternalAuthUpsertReq { enabled }),
    )
}

fn oidc_req(issuer: &str, client_id: &str, secret: Option<&str>) -> OidcExternalAuthUpsertReq {
    OidcExternalAuthUpsertReq {
        enabled: true,
        preset: OidcPreset::Okta,
        issuer_url: issuer.into(),
        client_id: client_id.into(),
        client_secret: secret.map(SecretString::new),
        admin_claim: "groups".into(),
        admin_value: "admins".into(),
    }
}

async fn start_auth_admin(
    cluster: &ConsoleCluster,
    node_id: &str,
    pw: &str,
    seed: Option<String>,
    configure: impl FnOnce(&mut ConsoleConfig),
) -> Result<(ConsoleAdminNode, Arc<auth::Authority>, ConsoleSession)> {
    start_auth_admin_with_gate(cluster, node_id, pw, seed, None, configure).await
}

async fn start_auth_admin_with_gate(
    cluster: &ConsoleCluster,
    node_id: &str,
    pw: &str,
    seed: Option<String>,
    gate: Option<AuthSyncWorkerGate>,
    configure: impl FnOnce(&mut ConsoleConfig),
) -> Result<(ConsoleAdminNode, Arc<auth::Authority>, ConsoleSession)> {
    let (admin, origin) = cluster
        .start_admin_with_auth_sync_gate(node_id, pw, seed, gate, |cfg| {
            cfg.allow_insecure_loopback = false;
            configure(cfg);
        })
        .await?;
    let auth = admin.authority().expect("admin authority").clone();
    let sess =
        ConsoleSession::login_local(cluster.edge_client.clone(), admin.http_addr(), &origin, pw)
            .await?;
    Ok((admin, auth, sess))
}

async fn get_auth(sess: &ConsoleSession) -> Result<ExternalAuthConfig> {
    Ok(serde_json::from_value(sess.get_ok(AUTH_CFG).await?).unwrap())
}

async fn put_auth(sess: &ConsoleSession, body: &Value) -> Result<ExternalAuthConfig> {
    Ok(serde_json::from_value(sess.put_ok(AUTH_CFG, body).await?).unwrap())
}

async fn rotate_scim(sess: &ConsoleSession) -> Result<ScimRotateTokenResp> {
    Ok(serde_json::from_value(sess.post_ok(SCIM_ROTATE, &json!({})).await?).unwrap())
}

fn assert_active_secrets(auth: &auth::Authority, oidc: Option<&str>, scim: Option<&str>) {
    let active = auth.active_external_auth();
    assert_eq!(
        active
            .oidc
            .as_ref()
            .and_then(|o| o.client_secret.as_deref())
            .map(String::as_str),
        oidc
    );
    assert_eq!(
        active
            .scim
            .static_bearer_token
            .as_deref()
            .map(String::as_str),
        scim
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn console_auth_workload_oidc_hot_reload_and_restart_persistence() -> Result<()> {
    let cluster = ConsoleCluster::start("console-auth-restart", 14)?;
    let pw = "Auth-Restart-Pass-1234!";
    let (admin1, auth1, adm1) = start_auth_admin(&cluster, "console-auth-1", pw, None, |cfg| {
        cfg.auth.workload_oidc_issuers = vec![WorkloadOidcIssuerConfig {
            name: "k8s-initial".into(),
            issuer_url: "https://k8s-init.example.test".into(),
            audiences: vec!["gamja-sts".into()],
            enabled: true,
            ..Default::default()
        }];
    })
    .await?;

    // Seeded issuer is live; insecure HTTP replacement fails closed and preserves seeded issuer.
    assert_eq!(
        get_auth(&adm1).await?.workload_oidc_issuers[0].name,
        "k8s-initial"
    );
    assert_eq!(
        adm1.put(
            AUTH_CFG,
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
    let saved = put_auth(
        &adm1,
        &json!({"replace_issuers":[
            {"name":" k8s-prod ","issuer_url":" https://kubernetes.default.svc.cluster.local ","audiences":[" gamja-sts "],"allowed_algorithms":["RS256","ES256"],"jwks_uri_override":" https://10.96.0.1:443/openid/v1/jwks ","enabled":true},
            {"name":"k8s-staging","issuer_url":"https://oidc.eks.us-east-1.amazonaws.com/id/EXAMPLED539D4633E53DE1B716D3041E","audiences":[],"allowed_algorithms":["EdDSA"],"jwks_uri_override":"   ","enabled":false}
        ]}),
    )
    .await?;
    let _rot1 = rotate_scim(&adm1).await?;
    let stored = auth1.list_workload_oidc_issuers().await?;
    assert_eq!(saved.workload_oidc_issuers.len(), 2);
    assert_eq!(saved.workload_oidc_issuers[0].name, "k8s-prod");
    assert_eq!(
        saved.workload_oidc_issuers[0].jwks_uri_override.as_deref(),
        Some("https://10.96.0.1:443/openid/v1/jwks")
    );
    assert!(saved.workload_oidc_issuers[1].jwks_uri_override.is_none());
    assert!(!stored[1].enabled && stored.len() == 2);
    let after_rot = get_auth(&adm1).await?;
    assert_eq!(after_rot.workload_oidc_issuers.len(), 2);

    let cleared = put_auth(&adm1, &json!({"replace_issuers":[]})).await?;
    assert!(
        cleared.workload_oidc_issuers.is_empty()
            && auth1.list_workload_oidc_issuers().await?.is_empty()
    );

    // Persist OIDC (with client_secret), SAML, SCIM, workload issuer, and rotated SCIM token in Raft.
    let mut rev = after_rot.revision;
    let oidc = oidc_req(
        "https://idp.example.test",
        "console-app",
        Some("oidc-boot-secret-7777"),
    );
    for change in [
        ExternalAuthSection::Oidc(oidc.clone()),
        ExternalAuthSection::Saml(SamlExternalAuthUpsertReq {
            enabled: true,
            idp_metadata_url: None,
            idp_metadata_xml: Some(sample_saml_xml()),
            sp_entity_id: Some("urn:gamja:console".into()),
        }),
        ExternalAuthSection::Scim(ScimExternalAuthUpsertReq { enabled: true }),
    ] {
        rev = put_auth(&adm1, &settings_json(rev, change)).await?.revision;
    }
    put_auth(
        &adm1,
        &serde_json::to_value(ExternalAuthUpsertReq::ReplaceIssuers(vec![
            WorkloadOidcIssuerConfig {
                name: "k8s".into(),
                issuer_url: "https://k8s.example.test".into(),
                audiences: vec!["gamja-sts".into()],
                allowed_algorithms: vec!["RS256".into()],
                enabled: true,
                ..Default::default()
            },
        ]))
        .unwrap(),
    )
    .await?;
    let rotated = rotate_scim(&adm1).await?;
    let expected_rev = rev + 1;
    admin1.shutdown().await?;

    // Fresh ConsoleAdminNode #2 restores secrets and issuers on boot and preserves them on blank save.
    let (admin2, auth2, adm2) =
        start_auth_admin(&cluster, "console-auth-2", pw, None, |_| {}).await?;
    let restored = auth2.active_external_auth();
    assert_active_secrets(&auth2, Some("oidc-boot-secret-7777"), Some(&rotated.token));
    assert_eq!(
        restored
            .saml
            .as_ref()
            .and_then(|s| s.core.sp_entity_id.as_deref()),
        Some("urn:gamja:console")
    );
    assert!(restored.scim.enabled);
    assert_eq!(auth2.list_workload_oidc_issuers().await?.len(), 1);
    assert!(
        cluster
            .controller
            .store()
            .external_auth_runtime_config()
            .config
            .workload_oidc_issuers
            .is_empty()
    );

    let mut follow_up = oidc;
    follow_up.client_secret = None;
    let saved_val = adm2
        .put_ok(
            AUTH_CFG,
            &settings_json(expected_rev, ExternalAuthSection::Oidc(follow_up)),
        )
        .await?;
    let saved_json = saved_val.to_string();
    assert_eq!(saved_val["oidc"]["client_secret_masked"], "****7777");
    assert!(!saved_json.contains("oidc-boot-secret-7777") && !saved_json.contains(&rotated.token));
    assert_active_secrets(&auth2, Some("oidc-boot-secret-7777"), Some(&rotated.token));

    admin2.shutdown().await?;
    cluster.shutdown().await;
    Ok(())
}

async fn assert_primary_lost_reply_recovery(
    cluster_id: &str,
    id_byte: u8,
    recovery_first: bool,
) -> Result<()> {
    let cluster = ConsoleCluster::start(cluster_id, id_byte)?;
    let pw = "Auth-Primary-Pass-1234!";
    let drop_flag = Arc::new(AtomicBool::new(true));
    let drop_hook = Arc::clone(&drop_flag);
    let (proxy_srv, proxy_seed) =
        cluster.start_controller_proxy(Arc::new(move |req, http, seed| {
            let drop_hook = Arc::clone(&drop_hook);
            Box::pin(async move {
                let resp = forward_controller_req(&http, &seed, &req).await;
                if drop_hook.swap(false, Ordering::SeqCst) {
                    return Chr::json(
                        502,
                        transport::http_json::encode_status_error_body(502, "lost settings reply"),
                    );
                }
                resp
            })
        }))?;
    // Hold the writer's first periodic sync so it cannot consume the pending decision
    // between the lost reply and shutdown (the exact race observed on base run 84).
    let (_writer_gate, writer_worker_gate) = AuthSyncGate::pair();
    let (writer, writer_auth, writer_sess) = start_auth_admin_with_gate(
        &cluster,
        "console-primary-writer",
        pw,
        Some(proxy_seed),
        Some(writer_worker_gate),
        |_| {},
    )
    .await?;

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
    let replace = |iss: &WorkloadOidcIssuerConfig| {
        serde_json::to_value(ExternalAuthUpsertReq::ReplaceIssuers(vec![iss.clone()])).unwrap()
    };
    assert!(
        writer_sess
            .put(AUTH_CFG, &replace(&issuer))
            .await?
            .status
            .as_u16()
            >= 400
    );

    let oidc_upsert = settings_json(
        0,
        ExternalAuthSection::Oidc(oidc_req(
            "https://primary.example.test",
            "console-app",
            Some("test-secret"),
        )),
    );
    assert!(
        writer_sess
            .put(AUTH_CFG, &oidc_upsert)
            .await?
            .status
            .as_u16()
            >= 500
    );
    let pending = writer_auth
        .pending_primary()
        .await?
        .expect("pending primary");
    let committed = cluster.controller.store().external_auth_runtime_config();
    assert_eq!(
        committed.primary_decision,
        Some(PrimaryDecision::Commit(pending.clone()))
    );
    writer.shutdown().await?;
    proxy_srv.shutdown()?;

    let restart_upserts = Arc::new(AtomicUsize::new(0));
    let restart_upserts_hook = Arc::clone(&restart_upserts);
    let (restart_proxy, restart_seed) =
        cluster.start_controller_proxy(Arc::new(move |req, http, seed| {
            restart_upserts_hook.fetch_add(1, Ordering::SeqCst);
            Box::pin(async move { forward_controller_req(&http, &seed, &req).await })
        }))?;
    let (restart_gate, restart_worker_gate) = AuthSyncGate::pair();
    let (restarted, restarted_auth, restarted_sess) = start_auth_admin_with_gate(
        &cluster,
        "console-primary-restarted",
        pw,
        Some(restart_seed),
        Some(restart_worker_gate),
        |_| {},
    )
    .await?;
    // Pre-recovery persistence and exact decision identity after restart, startup sync, and login.
    assert_eq!(
        restarted_auth.pending_primary().await?,
        Some(pending.clone())
    );
    if recovery_first {
        restart_gate.release_first_tick();
        restart_gate.wait_tick_done(1).await?;
        assert_eq!(restart_upserts.load(Ordering::SeqCst), 0);
        assert!(restarted_auth.pending_primary().await?.is_none());
        assert!(restarted_auth.finish_primary(&committed).await.is_err());
        put_auth(
            &restarted_sess,
            &scim_json(committed.config.revision, false),
        )
        .await?;
        assert_eq!(restart_upserts.load(Ordering::SeqCst), 1);
    } else {
        put_auth(
            &restarted_sess,
            &scim_json(committed.config.revision, false),
        )
        .await?;
        assert_eq!(restart_upserts.load(Ordering::SeqCst), 1);
        assert!(restarted_auth.pending_primary().await?.is_none());
        assert!(restarted_auth.finish_primary(&committed).await.is_err());
        restart_gate.release_first_tick();
        restart_gate.wait_tick_done(1).await?;
        assert_eq!(restart_upserts.load(Ordering::SeqCst), 1);
        assert!(restarted_auth.pending_primary().await?.is_none());
        assert!(restarted_auth.finish_primary(&committed).await.is_err());
    }

    assert!(
        restarted_sess
            .put(AUTH_CFG, &replace(&issuer))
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
    let observed_rev = get_auth(&restarted_sess).await?.revision;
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
    assert!(
        matches!(stale, Err(Error::Conflict(_)))
            && restarted_auth
                .list_workload_oidc_issuers()
                .await?
                .is_empty()
    );

    issuer.issuer_url = "https://second.example.test".into();
    let saved = put_auth(&restarted_sess, &replace(&issuer)).await?;
    assert_eq!(
        saved.workload_oidc_issuers[0].operator_bindings,
        issuer.operator_bindings
    );

    restarted.shutdown().await?;
    restart_proxy.shutdown()?;
    cluster.shutdown().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn console_auth_primary_lost_reply_recovery_and_enrollment_stability() -> Result<()> {
    assert_primary_lost_reply_recovery("console-auth-primary-recovery-first", 16, true).await?;
    assert_primary_lost_reply_recovery("console-auth-primary-request-first", 17, false).await?;
    Ok(())
}
