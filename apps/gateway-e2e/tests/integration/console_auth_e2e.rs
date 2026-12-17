//! Real-service Console External Auth E2E suites executing against live `gamja-controller`
//! (Raft), `gamja-agent` (platform tables), and `gamja-console-admin`.

use crate::console_e2e::{ConsoleCluster, ConsoleSession, forward_controller_req};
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
use gamja_console::{ConsoleAdminNode, ConsoleConfig};
use model::{Error, Result};
use serde_json::{Value, json};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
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
    let (admin, origin) = cluster
        .start_admin(node_id, pw, seed, |cfg| {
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
            .external_auth_config()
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn console_auth_static_secrets_baseline_and_stale_peer_console() -> Result<()> {
    let cluster = ConsoleCluster::start("console-auth-static", 15)?;
    let pw = "Auth-Static-Pass-1234!";
    let static_oidc = "static-oidc-client-secret-4321";
    let static_scim = "scim_static_bearer_token_00001234";
    let cfg_static = |cfg: &mut ConsoleConfig| {
        cfg.auth.oidc = Some(
            serde_json::from_value(
                json!({"issuer":"https://idp.example.test","client_id":"console-static"}),
            )
            .unwrap(),
        );
        cfg.auth.scim = Some(serde_json::from_value(json!({"enabled":true})).unwrap());
    };
    let (admin_a, auth_a, adm_a) =
        start_auth_admin(&cluster, "console-static-a", pw, None, cfg_static).await?;
    let (admin_b, auth_b, adm_b) =
        start_auth_admin(&cluster, "console-static-b", pw, None, cfg_static).await?;

    assert_eq!(adm_a.get(AUTH_CFG).await?.status, 409);
    assert_eq!(adm_a.put(AUTH_CFG, &scim_json(0, false)).await?.status, 409);
    assert_eq!(adm_a.post(SCIM_ROTATE, &json!({})).await?.status, 409);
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

    // Initialize Controller baseline via primary transition protocol (rev 1).
    let baseline = oidc_req("https://idp.example.test", "console-static", None);
    let ctrl_cli = cluster.controller_client(PeerRole::Console, "auth-baseline")?;
    let mut base_upsert = ControllerExternalAuthUpsertReq {
        primary_decision: None,
        expected_revision: 0,
        change: ExternalAuthSection::Oidc(baseline.clone()),
        bootstrap_secrets: Some(ExternalAuthBootstrapSecrets {
            oidc_client_secret: Some(SecretString::new(static_oidc)),
            scim_static_bearer_token: Some(SecretString::new(static_scim)),
        }),
    };
    let current = ctrl_cli.get_external_auth_runtime()?;
    let candidate = base_upsert
        .clone()
        .merge(current.clone(), model::time::now_ms())?;
    let digest = current
        .primary_change(&candidate)?
        .expect("initial primary digest");
    base_upsert.primary_decision = Some(PrimaryDecision::Commit(
        auth_a.begin_primary_transition(0, digest).await?,
    ));
    ctrl_cli.upsert_external_auth(&base_upsert)?;
    auth_a
        .finish_primary(&ctrl_cli.get_external_auth_runtime()?)
        .await?;

    let saved = adm_a.put_ok(AUTH_CFG, &scim_json(1, true)).await?;
    assert_eq!(
        (
            &saved["oidc"]["client_secret_masked"],
            &saved["scim"]["token_masked"]
        ),
        (&json!("****4321"), &json!("****1234"))
    );
    assert!(!saved.to_string().contains(static_oidc) && !saved.to_string().contains(static_scim));

    let replaced = adm_a
        .put_ok(
            AUTH_CFG,
            &settings_json(
                2,
                ExternalAuthSection::Oidc(oidc_req(
                    "https://idp.example.test",
                    "console-static",
                    Some("rotated-oidc-secret-8888"),
                )),
            ),
        )
        .await?;
    assert_eq!(replaced["oidc"]["client_secret_masked"], "****8888");
    let rotated = rotate_scim(&adm_a).await?;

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

    let mut blank_edit = baseline;
    blank_edit.admin_value = "platform-admins".into();
    assert_eq!(
        adm_b
            .put(
                AUTH_CFG,
                &settings_json(3, ExternalAuthSection::Oidc(blank_edit.clone()))
            )
            .await?
            .status,
        409
    );
    let rev = get_auth(&adm_b).await?.revision;
    let saved_b = adm_b
        .put_ok(
            AUTH_CFG,
            &settings_json(rev, ExternalAuthSection::Oidc(blank_edit)),
        )
        .await?;
    assert_eq!(
        (
            &saved_b["oidc"]["client_secret_masked"],
            &saved_b["scim"]["token_masked"]
        ),
        (&json!("****8888"), &json!(rotated.token_masked))
    );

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
    assert_active_secrets(
        &auth_b,
        Some("rotated-oidc-secret-8888"),
        Some(&rotated.token),
    );

    let (admin_c, auth_c, _) =
        start_auth_admin(&cluster, "console-static-c", pw, None, |_| {}).await?;
    assert_active_secrets(
        &auth_c,
        Some("rotated-oidc-secret-8888"),
        Some(&rotated.token),
    );

    admin_c.shutdown().await?;
    admin_b.shutdown().await?;
    admin_a.shutdown().await?;
    cluster.shutdown().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn console_auth_primary_lost_reply_recovery_and_enrollment_stability() -> Result<()> {
    let cluster = ConsoleCluster::start("console-auth-primary", 16)?;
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
    let (writer, writer_auth, writer_sess) = start_auth_admin(
        &cluster,
        "console-primary-writer",
        pw,
        Some(proxy_seed),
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

    let (restarted, restarted_auth, restarted_sess) =
        start_auth_admin(&cluster, "console-primary-restarted", pw, None, |_| {}).await?;
    assert_eq!(restarted_auth.pending_primary().await?, Some(pending));
    put_auth(
        &restarted_sess,
        &scim_json(committed.config.revision, false),
    )
    .await?;
    assert!(restarted_auth.pending_primary().await?.is_none());
    assert!(restarted_auth.finish_primary(&committed).await.is_err());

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
    cluster.shutdown().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn console_auth_concurrent_writes_preserve_authoritative_state_and_issuers() -> Result<()> {
    let cluster = ConsoleCluster::start("console-auth-conc", 17)?;
    let pw = "Auth-Conc-Pass-1234!";
    let (admin_b, auth_b, sess_b) =
        start_auth_admin(&cluster, "console-conc-b", pw, None, |_| {}).await?;
    let sess_b = Arc::new(sess_b);

    let inject_phase = Arc::new(parking_lot::Mutex::new(Some(1u8)));
    let phase_hook = Arc::clone(&inject_phase);
    let peer_b = Arc::clone(&sess_b);
    let (proxy_srv, proxy_seed) =
        cluster.start_controller_proxy(Arc::new(move |req, http, seed| {
            let (phase_hook, peer_b) = (Arc::clone(&phase_hook), Arc::clone(&peer_b));
            Box::pin(async move {
                let resp = forward_controller_req(&http, &seed, &req).await;
                let phase = phase_hook.lock().take();
                match phase {
                    Some(1) => {
                        let saved = peer_b
                            .put_ok(
                                AUTH_CFG,
                                &serde_json::to_value(ExternalAuthUpsertReq::ReplaceIssuers(vec![
                                    WorkloadOidcIssuerConfig {
                                        name: "juniper-west".into(),
                                        issuer_url: "https://juniper.example.test".into(),
                                        audiences: vec!["juniper-core".into()],
                                        allowed_algorithms: vec!["RS256".into()],
                                        enabled: true,
                                        ..Default::default()
                                    },
                                ]))
                                .unwrap(),
                            )
                            .await
                            .unwrap();
                        assert_eq!(saved["revision"], 1);
                    }
                    Some(2) => {
                        peer_b.post_ok(SCIM_ROTATE, &json!({})).await.unwrap();
                        let next_rev = peer_b.put_ok(AUTH_CFG, &scim_json(5, false)).await.unwrap()
                            ["revision"]
                            .as_u64()
                            .unwrap();
                        peer_b
                            .put_ok(
                                AUTH_CFG,
                                &settings_json(
                                    next_rev,
                                    ExternalAuthSection::Oidc(oidc_req(
                                        "https://idp-b.example.test",
                                        "client-b",
                                        Some("concurrent-oidc-secret-9999"),
                                    )),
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

    let (admin_a, auth_a, sess_a) =
        start_auth_admin(&cluster, "console-conc-a", pw, Some(proxy_seed), |_| {}).await?;
    let initial = get_auth(&sess_a).await?;
    let edit = put_auth(&sess_a, &scim_json(initial.revision, true)).await?;
    assert_eq!(
        (edit.revision, &edit.workload_oidc_issuers),
        (1, &initial.workload_oidc_issuers)
    );

    let (read_a, read_b) = (get_auth(&sess_a).await?, get_auth(&sess_b).await?);
    assert!(read_a.scim.enabled && read_a.workload_oidc_issuers[0].name == "juniper-west");

    let (body_a, body_b) = (
        scim_json(read_a.revision, false),
        scim_json(read_b.revision, true),
    );
    let (left, right) = tokio::join!(sess_a.put(AUTH_CFG, &body_a), sess_b.put(AUTH_CFG, &body_b),);
    assert!(matches!(
        (left?.status.as_u16(), right?.status.as_u16()),
        (200, 409) | (409, 200)
    ));
    let updated = get_auth(&sess_b).await?;
    assert_eq!(updated.revision, 2);
    let epoch = auth_b.local_revocation_epoch();
    let retried = put_auth(&sess_b, &scim_json(updated.revision, true)).await?;
    assert_eq!(
        (
            retried.revision,
            &retried.workload_oidc_issuers,
            auth_b.local_revocation_epoch()
        ),
        (3, &read_a.workload_oidc_issuers, epoch)
    );

    *inject_phase.lock() = Some(2);
    let saved_a = put_auth(
        &sess_a,
        &settings_json(
            retried.revision,
            ExternalAuthSection::Oidc(oidc_req(
                "https://idp-a.example.test",
                "client-a",
                Some("initial-oidc-secret"),
            )),
        ),
    )
    .await?;
    let snap = cluster.controller.store().external_auth_runtime_config();
    assert!(
        !saved_a.scim.enabled
            && saved_a.oidc.issuer_url == "https://idp-b.example.test"
            && saved_a.oidc.client_id == "client-b"
    );
    assert_eq!(
        (saved_a.revision, saved_a.updated_at_ms),
        (snap.config.revision, snap.config.updated_at_ms)
    );
    assert!(auth_a.pending_primary().await?.is_none());

    let rotated = snap
        .scim_static_bearer_token
        .as_ref()
        .unwrap()
        .expose_secret();
    let active_a = auth_a.active_external_auth();
    assert!(!active_a.scim.enabled);
    assert_active_secrets(&auth_a, Some("concurrent-oidc-secret-9999"), Some(rotated));
    let active_oidc = active_a.oidc.as_ref().expect("OIDC active");
    assert_eq!(
        (active_oidc.issuer.as_str(), active_oidc.client_id.as_str()),
        ("https://idp-b.example.test", "client-b")
    );

    admin_a.shutdown().await?;
    admin_b.shutdown().await?;
    proxy_srv.shutdown()?;
    cluster.shutdown().await;
    Ok(())
}
