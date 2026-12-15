use super::{
    backend::{AuthConfigBackend, AuthConfigFuture, AuthSecretCache},
    sync::ExternalAuthSync,
    *,
};
use auth::Authority;
use contracts::{
    SecretString,
    ops::{
        ControllerExternalAuthUpsertReq, ExternalAuthConfig, ExternalAuthRuntimeConfig,
        ExternalAuthSection, ExternalAuthUpsertReq, OidcPreset, ScimExternalAuthConfig,
        ScimRotateTokenResp,
    },
};
use model::{Error, Result};
use std::{sync::Arc, time::Duration};
use transport::ControllerClient;
use zeroize::Zeroizing;

fn test_service(
    authority: Arc<auth::Authority>,
    backend: Arc<dyn AuthConfigBackend>,
    public_origin: String,
    allow_insecure_loopback: bool,
) -> ConsoleAuthService {
    let sync = ExternalAuthSync::with_backend(authority, backend, allow_insecure_loopback);
    ConsoleAuthService::new(Arc::new(sync), public_origin)
}

fn test_service_ctrl(
    authority: Arc<auth::Authority>,
    controller: Option<ControllerClient>,
    public_origin: String,
    allow_insecure_loopback: bool,
) -> ConsoleAuthService {
    let sync = ExternalAuthSync::new(authority, controller, allow_insecure_loopback);
    ConsoleAuthService::new(Arc::new(sync), public_origin)
}
use crate::shared::{error_mapper::ConsoleErrorMapper, tests::test_tables};
use contracts::events::mask_secret;
use http::StatusCode;

/// Test-only in-memory External Auth persistence strategy.
pub struct InMemoryAuthConfigBackend {
    state: parking_lot::Mutex<ExternalAuthRuntimeConfig>,
}

impl InMemoryAuthConfigBackend {
    pub fn new(initial: ExternalAuthConfig) -> Self {
        Self::with_runtime(ExternalAuthRuntimeConfig {
            primary_decision: None,
            config: initial,
            oidc_client_secret: None,
            scim_static_bearer_token: None,
        })
    }

    pub fn with_runtime(initial: ExternalAuthRuntimeConfig) -> Self {
        Self {
            state: parking_lot::Mutex::new(initial),
        }
    }

    pub fn set_runtime(&self, next: ExternalAuthRuntimeConfig) {
        *self.state.lock() = next;
    }
}

impl AuthConfigBackend for InMemoryAuthConfigBackend {
    fn get_config(&self) -> AuthConfigFuture<'_, ExternalAuthConfig> {
        let cfg = self.state.lock().masked();
        Box::pin(async move { Ok(cfg) })
    }

    fn get_runtime_config(&self) -> AuthConfigFuture<'_, ExternalAuthRuntimeConfig> {
        let runtime = self.state.lock().clone();
        Box::pin(async move { Ok(runtime) })
    }

    fn upsert_config(
        &self,
        req: ControllerExternalAuthUpsertReq,
    ) -> AuthConfigFuture<'_, ExternalAuthConfig> {
        Box::pin(async move {
            let mut state = self.state.lock();
            *state = req.merge_at_writer(state.clone(), crate::shared::now_ms(), true)?;
            Ok(state.masked())
        })
    }

    fn rotate_scim_token(&self) -> AuthConfigFuture<'_, ScimRotateTokenResp> {
        use std::fmt::Write as _;
        let res = (|| {
            let mut raw = Zeroizing::new([0u8; 32]);
            getrandom::fill(raw.as_mut()).map_err(Error::backend)?;
            let mut tok = Zeroizing::new(String::with_capacity(69));
            tok.push_str("scim_");
            for b in raw.iter() {
                let _ = write!(&mut *tok, "{b:02x}");
            }
            let masked = mask_secret(&tok);
            let mut guard = self.state.lock();
            guard.config.revision = guard.config.next_revision()?;
            guard.config.scim.token_masked = Some(masked.clone());
            guard.scim_static_bearer_token = Some(SecretString::new(tok.as_str()));
            guard.config.updated_at_ms = crate::shared::now_ms();
            Ok(ScimRotateTokenResp {
                token: tok.as_str().to_owned(),
                token_masked: masked,
            })
        })();
        Box::pin(async move { res })
    }
}

fn settings(expected_revision: u64, change: ExternalAuthSection) -> ExternalAuthUpsertReq {
    ExternalAuthUpsertReq::Settings {
        expected_revision,
        change,
    }
}
fn scim(revision: u64, enabled: bool) -> ExternalAuthUpsertReq {
    settings(
        revision,
        ExternalAuthSection::Scim(contracts::ops::ScimExternalAuthUpsertReq { enabled }),
    )
}

#[tokio::test]
async fn workload_oidc_config_seeds_hot_reloads_and_preserves_across_scim_rotate() -> Result<()> {
    let mut cfg = auth::Config::new("https://console.example.test")?;
    cfg.providers.seed_workload_oidc_issuers = vec![contracts::ops::WorkloadOidcIssuerConfig {
        operator_bindings: vec![],
        name: "k8s-initial".into(),
        issuer_url: "https://k8s-init.example.test".into(),
        audiences: vec!["gamja-sts".into()],
        allowed_algorithms: Vec::new(),
        jwks_uri_override: None,
        enabled: true,
    }];
    let auth = Authority::new(test_tables(), cfg).await?;
    let origin = "https://console.example.test".to_owned();
    let initial = ExternalAuthConfig::default();
    let svc = test_service(
        auth.clone(),
        Arc::new(InMemoryAuthConfigBackend::new(initial)),
        origin,
        false,
    );
    let bad: ExternalAuthUpsertReq = serde_json::from_str(r#"{"replace_issuers":[{"name":"bad-http","issuer_url":"http://127.0.0.1:8088","audiences":["gamja-sts"],"allowed_algorithms":[],"enabled":true}]}"#).unwrap();
    assert!(
        svc.get_config().await?.workload_oidc_issuers[0].name == "k8s-initial"
            && svc.upsert_config(bad).await.is_err()
            && auth.list_workload_oidc_issuers().await?[0].name == "k8s-initial"
    );

    let ok_req: ExternalAuthUpsertReq = serde_json::from_str(r#"{"replace_issuers":[{"name":" k8s-prod ","issuer_url":" https://kubernetes.default.svc.cluster.local ","audiences":[" gamja-sts "],"allowed_algorithms":["RS256","ES256"],"jwks_uri_override":" https://10.96.0.1:443/openid/v1/jwks ","enabled":true},{"name":"k8s-staging","issuer_url":"https://oidc.eks.us-east-1.amazonaws.com/id/EXAMPLED539D4633E53DE1B716D3041E","audiences":[],"allowed_algorithms":["EdDSA"],"jwks_uri_override":"   ","enabled":false}]}"#).unwrap();
    let saved = svc.upsert_config(ok_req).await?;
    let _ = svc.rotate_scim_token().await?;
    let stored = auth.list_workload_oidc_issuers().await?;
    assert!(
        saved.workload_oidc_issuers.len() == 2
            && saved.workload_oidc_issuers[0].name == "k8s-prod"
            && saved.workload_oidc_issuers[0].jwks_uri_override.as_deref()
                == Some("https://10.96.0.1:443/openid/v1/jwks")
            && saved.workload_oidc_issuers[1].jwks_uri_override.is_none()
            && !stored[1].enabled
            && stored.len() == 2
            && svc.get_config().await?.workload_oidc_issuers.len() == 2
    );
    let cleared = svc
        .upsert_config(ExternalAuthUpsertReq::ReplaceIssuers(vec![]))
        .await?;
    assert!(
        cleared.workload_oidc_issuers.is_empty()
            && auth.list_workload_oidc_issuers().await?.is_empty()
            && svc.get_config().await?.workload_oidc_issuers.is_empty()
    );
    Ok(())
}

#[tokio::test]
async fn external_auth_without_controller_fails_closed_with_503() -> Result<()> {
    let cfg = auth::Config::new("https://console.example.test")?;
    let auth = Authority::new(test_tables(), cfg).await?;
    let svc = test_service_ctrl(auth, None, "https://console.example.test".into(), false);
    let is_503 =
        |e: Error| ConsoleErrorMapper::to_response(&e).status() == StatusCode::SERVICE_UNAVAILABLE;
    assert!(is_503(svc.get_config().await.unwrap_err()));
    assert!(is_503(svc.upsert_config(scim(0, true)).await.unwrap_err()));
    assert!(is_503(svc.rotate_scim_token().await.unwrap_err()));
    Ok(())
}

#[test]
fn auth_secret_cache_stores_updates_and_clears_both_secrets_independently() {
    let cache = AuthSecretCache::new(
        Some(Zeroizing::new("oidc-1".into())),
        Some(Zeroizing::new("scim-1".into())),
    );
    assert_eq!(
        cache.oidc_secret().as_deref().map(String::as_str),
        Some("oidc-1")
    );
    assert_eq!(
        cache.scim_token().as_deref().map(String::as_str),
        Some("scim-1")
    );

    cache.set_oidc_secret(Some(Zeroizing::new("oidc-2".into())));
    assert_eq!(
        cache.oidc_secret().as_deref().map(String::as_str),
        Some("oidc-2")
    );
    assert_eq!(
        cache.scim_token().as_deref().map(String::as_str),
        Some("scim-1")
    );

    cache.set_oidc_secret(None);
    assert!(cache.oidc_secret().is_none());
    assert_eq!(
        cache.scim_token().as_deref().map(String::as_str),
        Some("scim-1")
    );

    cache.set_scim_token(None);
    assert!(cache.scim_token().is_none());
}

const TEST_SAML_CERT_B64: &str = "MIIC5jCCAc6gAwIBAgIUCntG2JQrVu62BmHaufSz13RgYtIwDQYJKoZIhvcNAQELBQAwEzERMA8GA1UEAwwIbW9jay1pZHAwHhcNMjYxMTI3MTcxOTAzWhcNMjcxMTI3MTcxOTAzWjATMREwDwYDVQQDDAhtb2NrLWlkcDCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBANIHwL5pXVLjMrz4GxAz8ty1sstuXF1HQb5Cbm3pCLUA41ztLhIz78ZcsjZhfzWnaawQhTFmKSQYk1ts84F+lc0TRuiXyTSQtr8xpSKlNWFEgrrpQJLu0/S3lxZkbAVUEcJd9PYRNeD83zsGYGw7p9BQ/INFFE0RUFmMYcA+4FZ4jK9LsKUmN17RadSFL1hhK5cH+zII9LMXFmLKLUMVR9OZNwBpCTC3UbK7o7AYz13etU1/Bkl+CGCDqEAPuRtwIsi6OZrCf4gR9amtzLLaVUPTzN/vR39bD9nFzFH+X7A8IrR9kFTJRK/zEDq0S11DFKeefeYFuzKwrBClWB/J1lkCAwEAAaMyMDAwHQYDVR0OBBYEFDEfON5PLk+a9Md8J/Ayey9/lqMSMA8GA1UdEwEB/wQFMAMBAf8wDQYJKoZIhvcNAQELBQADggEBAIF7cc5R+x9kqnH8XrDK9exg7ZVE/MHIHPX/jPJYOQPQipMwC1vHakqk2pjMBTJRwBOt4rpBuSB4vETDjNL1p55HYBXQfCcF88hj+EwfLIn7V6HlB2jBYw3OuxsLfOpKC2oErG4z8YaNp5rbm/+PAfEV/b7HNn+3EFN9SfLDOByqUJ67lHHby6VuLzug7JxIEbzSUloKdOlUvaPTl67KfvycvcdJHKrY25KMfJPIxmWC/PlZUM+wMqQ+uxukrEquNQmfFuQtuvp6TqNWPgbw0qbr8PX3G29w3zCZ6o7WnQ+eQQPCoOeg9P1rJfKn/eylfAJ0kuaMrVeLXLdu1nafS5M=";

fn sample_saml_xml() -> String {
    format!(
        r#"<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://idp.example.test/saml"><IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><KeyDescriptor use="signing"><KeyInfo xmlns="http://www.w3.org/2000/09/xmldsig#"><X509Data><X509Certificate>{TEST_SAML_CERT_B64}</X509Certificate></X509Data></KeyInfo></KeyDescriptor><SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example.test/sso"/></IDPSSODescriptor></EntityDescriptor>"#
    )
}

#[tokio::test]
async fn boot_sync_restores_oidc_saml_scim_and_secrets_after_console_restart() -> Result<()> {
    let origin = "https://console.example.test".to_owned();
    let tables = test_tables();
    let backend = Arc::new(InMemoryAuthConfigBackend::new(ExternalAuthConfig::default()));

    // Console #1 saves OIDC (with client_secret), SAML, SCIM, Workload OIDC (into _gamja.idp.oidc), and rotates SCIM token.
    let auth1 = Authority::new(tables.clone(), auth::Config::new(&origin)?).await?;
    let svc1 = test_service(auth1, backend.clone(), origin.clone(), false);
    let req = contracts::ops::OidcExternalAuthUpsertReq {
        enabled: true,
        preset: OidcPreset::Okta,
        issuer_url: "https://idp.example.test".into(),
        client_id: "console-app".into(),
        client_secret: Some(SecretString::new("oidc-boot-secret-7777")),
        ..Default::default()
    };
    svc1.upsert_config(settings(0, ExternalAuthSection::Oidc(req.clone())))
        .await?;
    svc1.upsert_config(settings(
        1,
        ExternalAuthSection::Saml(contracts::ops::SamlExternalAuthUpsertReq {
            enabled: true,
            idp_metadata_url: None,
            idp_metadata_xml: Some(sample_saml_xml()),
            sp_entity_id: Some("urn:gamja:console".into()),
        }),
    ))
    .await?;
    svc1.upsert_config(scim(2, true)).await?;
    svc1.upsert_config(ExternalAuthUpsertReq::ReplaceIssuers(vec![
        contracts::ops::WorkloadOidcIssuerConfig {
            operator_bindings: vec![],
            name: "k8s".into(),
            issuer_url: "https://k8s.example.test".into(),
            audiences: vec!["gamja-sts".into()],
            allowed_algorithms: vec!["RS256".into()],
            jwks_uri_override: None,
            enabled: true,
        },
    ]))
    .await?;

    let rotated = svc1.rotate_scim_token().await?;

    // Console #2 boots fresh with empty Authority pointing at the same Controller backend and shared `_gamja.idp.oidc` table.
    let auth2 = Authority::new(tables, auth::Config::new(&origin)?).await?;
    assert!(
        auth2.active_external_auth().oidc.is_none()
            && auth2.active_external_auth().saml.is_none()
            && !auth2.active_external_auth().scim.enabled
    );
    let svc2 = test_service(auth2.clone(), backend.clone(), origin.clone(), false);
    assert!(svc2.sync.sync_from_backend().await?);
    assert!(!svc2.sync.sync_from_backend().await?);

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
    assert_eq!(svc2.get_config().await?.workload_oidc_issuers.len(), 1);
    assert!(backend.get_config().await?.workload_oidc_issuers.is_empty());

    // Follow-up edit on restarted Console with client_secret: None must preserve both secrets.
    let mut follow_up = req;
    follow_up.client_secret = None;
    let saved = svc2
        .upsert_config(settings(4, ExternalAuthSection::Oidc(follow_up)))
        .await?;

    let saved_json = serde_json::to_string(&saved).unwrap();
    assert!(
        saved.oidc.client_secret_masked.as_deref() == Some("****7777")
            && !saved_json.contains("oidc-boot-secret-7777")
            && !saved_json.contains(&rotated.token)
    );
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
    Ok(())
}

struct FlakySyncBackend {
    inner: InMemoryAuthConfigBackend,
    fail_runtime: std::sync::atomic::AtomicBool,
}

impl AuthConfigBackend for FlakySyncBackend {
    fn get_config(&self) -> AuthConfigFuture<'_, ExternalAuthConfig> {
        self.inner.get_config()
    }

    fn get_runtime_config(&self) -> AuthConfigFuture<'_, ExternalAuthRuntimeConfig> {
        if self.fail_runtime.load(std::sync::atomic::Ordering::Acquire) {
            Box::pin(async {
                Err(Error::ResourceExhausted(
                    "transient controller outage".into(),
                ))
            })
        } else {
            self.inner.get_runtime_config()
        }
    }

    fn upsert_config(
        &self,
        req: ControllerExternalAuthUpsertReq,
    ) -> AuthConfigFuture<'_, ExternalAuthConfig> {
        self.inner.upsert_config(req)
    }

    fn rotate_scim_token(&self) -> AuthConfigFuture<'_, ScimRotateTokenResp> {
        self.inner.rotate_scim_token()
    }
}

#[tokio::test]
async fn periodic_sync_loop_tracks_changes_preserves_state_on_outage_and_shuts_down() -> Result<()>
{
    use std::sync::atomic::{AtomicBool, Ordering};

    let origin = "https://console.example.test".to_owned();
    let backend = Arc::new(FlakySyncBackend {
        inner: InMemoryAuthConfigBackend::new(ExternalAuthConfig::default()),
        fail_runtime: AtomicBool::new(false),
    });
    let auth = Authority::new(test_tables(), auth::Config::new(&origin)?).await?;
    let svc = Arc::new(test_service(auth.clone(), backend.clone(), origin, false));
    let sync_handle = svc.sync.spawn_sync_loop(Duration::from_millis(20));

    // Remote replica enables SCIM and rotates token.
    backend.inner.set_runtime(ExternalAuthRuntimeConfig {
        primary_decision: None,
        config: ExternalAuthConfig {
            scim: ScimExternalAuthConfig {
                enabled: true,
                token_masked: Some("****1111".into()),
                scim_endpoint: None,
            },
            updated_at_ms: 100,
            ..Default::default()
        },
        oidc_client_secret: None,
        scim_static_bearer_token: Some(SecretString::new("scim_replica_token_00001111")),
    });

    let mut synced = false;
    for _ in 0..40 {
        if auth
            .active_external_auth()
            .scim
            .static_bearer_token
            .as_deref()
            .map(String::as_str)
            == Some("scim_replica_token_00001111")
        {
            synced = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert!(synced, "periodic sync loop should load initial SCIM token");

    // Simulate transient Controller outage: last-known-good state must remain intact.
    backend.fail_runtime.store(true, Ordering::Release);
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert_eq!(
        auth.active_external_auth()
            .scim
            .static_bearer_token
            .as_deref()
            .map(String::as_str),
        Some("scim_replica_token_00001111")
    );

    // Controller recovers with rotated SCIM token: loop must converge.
    backend.inner.set_runtime(ExternalAuthRuntimeConfig {
        primary_decision: None,
        config: ExternalAuthConfig {
            scim: ScimExternalAuthConfig {
                enabled: true,
                token_masked: Some("****2222".into()),
                scim_endpoint: None,
            },
            updated_at_ms: 200,
            ..Default::default()
        },
        oidc_client_secret: None,
        scim_static_bearer_token: Some(SecretString::new("scim_replica_token_00002222")),
    });
    backend.fail_runtime.store(false, Ordering::Release);

    let mut rotated = false;
    for _ in 0..40 {
        if auth
            .active_external_auth()
            .scim
            .static_bearer_token
            .as_deref()
            .map(String::as_str)
            == Some("scim_replica_token_00002222")
        {
            rotated = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert!(rotated, "periodic sync loop should propagate SCIM rotation");

    sync_handle.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn saml_metadata_url_fetch_fails_closed_without_mutating_state() -> Result<()> {
    // Reserve and immediately release a loopback port so connection fails fast with ECONNREFUSED.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let dead_addr = listener.local_addr()?;
    drop(listener);

    let origin = "http://127.0.0.1:8080".to_owned();
    let mut cfg = auth::Config::new(&origin)?;
    cfg.network.allow_insecure_loopback = true;
    let auth = Authority::new(test_tables(), cfg).await?;
    let backend = Arc::new(InMemoryAuthConfigBackend::new(ExternalAuthConfig::default()));
    let svc = test_service(auth.clone(), backend.clone(), origin, true);

    let req = settings(
        0,
        ExternalAuthSection::Saml(contracts::ops::SamlExternalAuthUpsertReq {
            enabled: true,
            idp_metadata_url: Some(format!("http://{dead_addr}/saml/metadata.xml")),
            idp_metadata_xml: None,
            sp_entity_id: Some("urn:gamja:sp".into()),
        }),
    );

    let err = svc.upsert_config(req).await.unwrap_err();
    assert!(
        !matches!(err, Error::InvalidArgument(_)) || err.to_string().contains("metadata"),
        "unexpected error: {err:?}"
    );
    assert!(auth.active_external_auth().saml.is_none());
    assert!(!backend.get_config().await?.saml.enabled);

    // Also test SSRF/disallowed URL when allow_insecure_loopback is false.
    let strict_origin = "https://console.example.test".to_owned();
    let strict_auth = Authority::new(test_tables(), auth::Config::new(&strict_origin)?).await?;
    let strict_svc = test_service(strict_auth, backend.clone(), strict_origin, false);
    let bad_url_req = settings(
        0,
        ExternalAuthSection::Saml(contracts::ops::SamlExternalAuthUpsertReq {
            enabled: true,
            idp_metadata_url: Some("http://127.0.0.1:9443/metadata.xml".into()),
            idp_metadata_xml: None,
            sp_entity_id: None,
        }),
    );

    assert!(matches!(
        strict_svc.upsert_config(bad_url_req).await,
        Err(Error::InvalidArgument(_))
    ));
    assert!(!backend.get_config().await?.saml.enabled);
    Ok(())
}

fn spawn_auth_controller_server(
    state: Arc<parking_lot::Mutex<ExternalAuthRuntimeConfig>>,
    omit_client_id: bool,
) -> Result<(transport::ServerHandle, ControllerClient)> {
    use pki::{CaAuthority, LeafCertSpec, PeerRole, generate_keypair_and_pop, now_secs};
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use transport::{
        ControllerHandler, ControllerHttpResponse as Chr, MultiplexServices, ServerConfig,
        start_controller_tls,
    };

    let (ca_mat, ca) = CaAuthority::generate("auth-ops-test-ca", now_secs())?;
    let ca_pem = ca_mat.cert_pem.into_bytes();
    let sign = |serial: u64, role: PeerRole, node_id: &str| -> Result<(Vec<u8>, Vec<u8>)> {
        let kp = generate_keypair_and_pop(|_| b"pop".to_vec())?;
        let spec = LeafCertSpec {
            serial,
            role,
            node_id,
            dns_names: &["localhost".into()],
            ip_addrs: &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
            pubkey_sec1: &kp.pubkey_sec1,
            now_unix_secs: now_secs(),
            ttl_secs: 3600,
        };
        Ok((
            ca.sign_leaf(&spec)?.cert_pem.into_bytes(),
            kp.key_pem.as_bytes().to_vec(),
        ))
    };
    let (ctrl_cert, ctrl_key) = sign(101, PeerRole::Controller, "ctrl-auth-test")?;
    let (console_cert, console_key) = sign(102, PeerRole::Console, "console-auth-test")?;

    let handler: Arc<ControllerHandler> = Arc::new(move |req| {
        let state = state.clone();
        Box::pin(async move {
            fn ok<T: serde::Serialize>(v: &T) -> Chr {
                Chr::json(200, serde_json::to_vec(v).unwrap())
            }
            match req.path.as_str() {
                "/v1/ctrl/ops/auth/get" | "/v1/ctrl/ops/auth/runtime" if omit_client_id => {
                    let mut runtime = serde_json::to_value(&*state.lock()).unwrap();
                    runtime["config"]["oidc"]
                        .as_object_mut()
                        .unwrap()
                        .remove("client_id");
                    if req.path.ends_with("/get") {
                        ok(&runtime["config"])
                    } else {
                        ok(&runtime)
                    }
                }
                "/v1/ctrl/ops/auth/get" => ok(&state.lock().masked()),
                "/v1/ctrl/ops/auth/runtime" => ok(&*state.lock()),
                "/v1/ctrl/ops/auth/upsert" => {
                    let up: ControllerExternalAuthUpsertReq =
                        serde_json::from_slice(&req.body).unwrap();
                    if let Err(err) = up.validate() {
                        return Chr::json(
                            400,
                            transport::http_json::encode_status_error_body(400, &err.to_string()),
                        );
                    }
                    let mut g = state.lock();
                    match up.merge(g.clone(), g.config.updated_at_ms + 1) {
                        Ok(next) => {
                            *g = next;
                            ok(&g.masked())
                        }
                        Err(err) => Chr::json(
                            409,
                            transport::http_json::encode_status_error_body(409, &err.to_string()),
                        ),
                    }
                }
                "/v1/ctrl/ops/auth/scim/rotate" => {
                    let tok = "scim_rotated_controller_token_0123456789abcdef0123456789abcdef9876";
                    let masked = mask_secret(tok);
                    let mut g = state.lock();
                    g.config.scim.token_masked = Some(masked.clone());
                    g.config.revision += 1;
                    g.scim_static_bearer_token = Some(SecretString::new(tok));
                    g.config.updated_at_ms = g.config.updated_at_ms.saturating_add(1).max(1);
                    ok(&ScimRotateTokenResp {
                        token: tok.to_owned(),
                        token_masked: masked,
                    })
                }
                _ => Chr::json(
                    404,
                    transport::http_json::encode_status_error_body(404, "not found"),
                ),
            }
        })
    });

    let srv = start_controller_tls(
        ServerConfig::mtls(SocketAddr::from((IpAddr::V4(Ipv4Addr::LOCALHOST), 0))),
        MultiplexServices::default().with_controller_api(handler),
        &ctrl_cert,
        &ctrl_key,
        &ca_pem,
    )?;
    let cli = ControllerClient::connect_mtls(
        vec![format!("https://{}", srv.address())],
        &ca_pem,
        &console_cert,
        &console_key,
    )?;
    Ok((srv, cli))
}

#[tokio::test]
async fn incomplete_controller_provider_blocks_console_load_and_edit() -> Result<()> {
    let origin = "https://console.example.test".to_owned();
    let auth = Authority::new(test_tables(), auth::Config::new(&origin)?).await?;
    let state = Arc::new(parking_lot::Mutex::new(ExternalAuthRuntimeConfig::default()));
    let (_srv, client) = spawn_auth_controller_server(state.clone(), true)?;
    let svc = test_service_ctrl(auth, Some(client), origin, false);
    assert!(svc.get_config().await.is_err());
    assert!(svc.upsert_config(scim(0, true)).await.is_err());
    assert!(state.lock().is_uninitialized());
    Ok(())
}

fn controller_baseline(
    oidc: contracts::ops::OidcExternalAuthUpsertReq,
    secret: &str,
    token: &str,
) -> Result<ExternalAuthRuntimeConfig> {
    let mut runtime = ControllerExternalAuthUpsertReq {
        primary_decision: None,
        expected_revision: 0,
        change: ExternalAuthSection::Oidc(oidc),
        bootstrap_secrets: Some(contracts::ops::ExternalAuthBootstrapSecrets {
            oidc_client_secret: Some(SecretString::new(secret)),
            scim_static_bearer_token: Some(SecretString::new(token)),
        }),
    }
    .merge(ExternalAuthRuntimeConfig::default(), 1)?;
    runtime.config.scim.enabled = true;
    Ok(runtime)
}

fn static_provider_config(
    origin: &str,
    static_oidc_secret: &str,
    static_scim_token: &str,
) -> Result<auth::Config> {
    let mut cfg = auth::Config::new(origin)?;
    let mut oidc = auth::OidcConfig::new("https://idp.example.test", "console-static");
    oidc.client_secret = Some(Zeroizing::new(static_oidc_secret.into()));
    cfg.providers.oidc = Some(oidc);
    cfg.providers.scim.enabled = true;
    cfg.providers.scim.static_bearer_token = Some(Zeroizing::new(static_scim_token.into()));

    Ok(cfg)
}

#[tokio::test]
async fn first_controller_save_preserves_static_oidc_and_scim_secrets_across_sync_and_restart()
-> Result<()> {
    let origin = "https://console.example.test".to_owned();
    let static_oidc_secret = "static-oidc-client-secret-4321";
    let static_scim_token = "scim_static_bearer_token_00001234";

    let tables = test_tables();
    let auth1 = Authority::new(
        tables.clone(),
        static_provider_config(&origin, static_oidc_secret, static_scim_token)?,
    )
    .await?;

    // Controller starts with no persisted external-auth revision.
    let controller_state = Arc::new(parking_lot::Mutex::new(ExternalAuthRuntimeConfig::default()));
    let (_srv, ctrl_client) = spawn_auth_controller_server(controller_state.clone(), false)?;
    let svc1 = test_service_ctrl(
        auth1.clone(),
        Some(ctrl_client.clone()),
        origin.clone(),
        false,
    );

    // Initial startup sync sees uninitialized Controller state and leaves static credentials active.
    assert!(!svc1.sync.sync_from_backend().await?);

    assert!(matches!(svc1.get_config().await, Err(Error::Conflict(_))));
    assert!(matches!(
        svc1.upsert_config(scim(0, false)).await,
        Err(Error::Conflict(_))
    ));
    assert_eq!(
        auth1
            .active_external_auth()
            .oidc
            .as_ref()
            .unwrap()
            .client_id,
        "console-static"
    );
    assert!(auth1.active_external_auth().scim.enabled);
    assert!(matches!(
        svc1.rotate_scim_token().await,
        Err(Error::Conflict(_))
    ));
    assert!(controller_state.lock().is_uninitialized());

    let restarted = Authority::new(
        tables.clone(),
        static_provider_config(&origin, static_oidc_secret, static_scim_token)?,
    )
    .await?;
    let restarted_svc = test_service_ctrl(
        restarted.clone(),
        Some(ctrl_client.clone()),
        origin.clone(),
        false,
    );
    assert!(!restarted_svc.sync.sync_from_backend().await?);
    assert_eq!(
        restarted
            .active_external_auth()
            .oidc
            .as_ref()
            .unwrap()
            .client_id,
        "console-static"
    );
    assert!(restarted.active_external_auth().scim.enabled);

    // Once Controller holds a complete baseline, a single SCIM edit must preserve OIDC.
    let first_req = contracts::ops::OidcExternalAuthUpsertReq {
        enabled: true,
        preset: OidcPreset::Okta,
        issuer_url: "https://idp.example.test".into(),
        client_id: "console-static".into(),
        client_secret: None,
        admin_claim: "groups".into(),
        admin_value: "admins".into(),
    };

    *controller_state.lock() =
        controller_baseline(first_req.clone(), static_oidc_secret, static_scim_token)?;
    let saved = svc1.upsert_config(scim(1, false)).await?;
    assert!(!saved.scim.enabled);
    assert_eq!(
        auth1
            .active_external_auth()
            .oidc
            .as_ref()
            .unwrap()
            .client_id,
        "console-static"
    );
    let saved_json = serde_json::to_string(&saved).unwrap();
    assert_eq!(saved.oidc.client_secret_masked.as_deref(), Some("****4321"));
    assert_eq!(saved.scim.token_masked.as_deref(), Some("****1234"));
    assert!(!saved_json.contains(static_oidc_secret));
    assert!(!saved_json.contains(static_scim_token));

    // Controller runtime snapshot must retain both credentials immediately after the first save.
    {
        let snap = controller_state.lock();
        assert_eq!(
            snap.oidc_client_secret.as_ref().map(|s| s.expose_secret()),
            Some(static_oidc_secret)
        );
        assert_eq!(
            snap.scim_static_bearer_token
                .as_ref()
                .map(|s| s.expose_secret()),
            Some(static_scim_token)
        );
    }

    // Subsequent sync tick (including forced reload with cleared last_synced) must keep both secrets.
    assert!(!svc1.sync.sync_from_backend().await?);
    *svc1.sync.last_synced.lock() = None;
    assert!(svc1.sync.sync_from_backend().await?);
    let after_sync = auth1.active_external_auth();
    assert_eq!(
        after_sync
            .oidc
            .as_ref()
            .and_then(|o| o.client_secret.as_deref())
            .map(String::as_str),
        Some(static_oidc_secret)
    );
    assert_eq!(
        after_sync
            .scim
            .static_bearer_token
            .as_deref()
            .map(String::as_str),
        Some(static_scim_token)
    );

    // Simulated Console restart with NO static secrets reloads both credentials from Controller.
    let auth2 = Authority::new(tables, auth::Config::new(&origin)?).await?;
    assert!(auth2.active_external_auth().oidc.is_none());
    assert!(
        auth2
            .active_external_auth()
            .scim
            .static_bearer_token
            .is_none()
    );
    let svc2 = test_service_ctrl(
        auth2.clone(),
        Some(ctrl_client.clone()),
        origin.clone(),
        false,
    );
    assert!(svc2.sync.sync_from_backend().await?);
    let restored = auth2.active_external_auth();
    assert_eq!(restored.oidc.as_ref().unwrap().client_id, "console-static");
    assert_eq!(
        restored
            .oidc
            .as_ref()
            .and_then(|o| o.client_secret.as_deref())
            .map(String::as_str),
        Some(static_oidc_secret)
    );
    assert_eq!(
        restored
            .scim
            .static_bearer_token
            .as_deref()
            .map(String::as_str),
        Some(static_scim_token)
    );

    // Explicit OIDC replacement and SCIM rotation still update secrets cleanly.
    let mut replace_req = first_req.clone();
    replace_req.client_secret = Some(SecretString::new("rotated-oidc-secret-8888"));
    let replaced = svc2
        .upsert_config(settings(2, ExternalAuthSection::Oidc(replace_req)))
        .await?;
    assert_eq!(
        replaced.oidc.client_secret_masked.as_deref(),
        Some("****8888")
    );
    let rotated = svc2.rotate_scim_token().await?;
    assert_eq!(rotated.token_masked, "****9876");

    // Follow-up blank save preserves rotated secrets, and disabling turns providers off cleanly.
    let mut disable_req = first_req;
    disable_req.enabled = false;
    svc2.upsert_config(settings(4, ExternalAuthSection::Oidc(disable_req)))
        .await?;
    svc2.upsert_config(scim(5, false)).await?;

    assert!(auth2.active_external_auth().oidc.is_none());
    assert!(!auth2.active_external_auth().scim.enabled);
    {
        let snap = controller_state.lock();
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
    }
    Ok(())
}

#[tokio::test]
async fn stale_second_console_blank_save_preserves_controller_rotated_oidc_and_scim_secrets()
-> Result<()> {
    let origin = "https://console.example.test".to_owned();
    let static_oidc_secret = "static-oidc-client-secret-4321";
    let static_scim_token = "scim_static_bearer_token_00001234";

    let controller_state = Arc::new(parking_lot::Mutex::new(ExternalAuthRuntimeConfig::default()));
    let (_srv, ctrl_client) = spawn_auth_controller_server(controller_state.clone(), false)?;

    // Both Console replicas start with the same static OIDC secret and SCIM bearer token.
    let auth_a = Authority::new(
        test_tables(),
        static_provider_config(&origin, static_oidc_secret, static_scim_token)?,
    )
    .await?;
    let auth_b = Authority::new(
        test_tables(),
        static_provider_config(&origin, static_oidc_secret, static_scim_token)?,
    )
    .await?;
    let console_a = test_service_ctrl(
        auth_a.clone(),
        Some(ctrl_client.clone()),
        origin.clone(),
        false,
    );
    let console_b = test_service_ctrl(
        auth_b.clone(),
        Some(ctrl_client.clone()),
        origin.clone(),
        false,
    );

    let blank_req = contracts::ops::OidcExternalAuthUpsertReq {
        enabled: true,
        preset: OidcPreset::Okta,
        issuer_url: "https://idp.example.test".into(),
        client_id: "console-static".into(),
        client_secret: None,
        admin_claim: "groups".into(),
        admin_value: "admins".into(),
    };

    // Console A edits a complete baseline, then replaces OIDC secret and rotates SCIM token.
    *controller_state.lock() =
        controller_baseline(blank_req.clone(), static_oidc_secret, static_scim_token)?;
    console_a.upsert_config(scim(1, true)).await?;
    let mut replace_oidc = blank_req.clone();
    replace_oidc.client_secret = Some(SecretString::new("rotated-oidc-secret-8888"));
    console_a
        .upsert_config(settings(2, ExternalAuthSection::Oidc(replace_oidc)))
        .await?;
    let rotated = console_a.rotate_scim_token().await?;

    // Console B has NOT synced yet and still holds stale static credentials in its local cache.
    assert_eq!(
        console_b
            .sync
            .secrets
            .oidc_secret()
            .as_deref()
            .map(String::as_str),
        Some(static_oidc_secret)
    );
    assert_eq!(
        console_b
            .sync
            .secrets
            .scim_token()
            .as_deref()
            .map(String::as_str),
        Some(static_scim_token)
    );

    // Console B submits a blank save (updating only admin_value). Controller must preserve its
    // rotated OIDC secret & SCIM token, and Console B must immediately converge to them.
    let mut stale_blank_req = blank_req;
    stale_blank_req.admin_value = "platform-admins".into();
    assert!(matches!(
        console_b
            .upsert_config(settings(
                3,
                ExternalAuthSection::Oidc(stale_blank_req.clone())
            ))
            .await,
        Err(Error::Conflict(_))
    ));
    let revision = console_b.get_config().await?.revision;
    let saved = console_b
        .upsert_config(settings(
            revision,
            ExternalAuthSection::Oidc(stale_blank_req),
        ))
        .await?;
    assert_eq!(saved.oidc.client_secret_masked.as_deref(), Some("****8888"));
    assert_eq!(
        saved.scim.token_masked.as_deref(),
        Some(rotated.token_masked.as_str())
    );

    {
        let snap = controller_state.lock();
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
    }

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
    assert_eq!(
        console_b
            .sync
            .secrets
            .oidc_secret()
            .as_deref()
            .map(String::as_str),
        Some("rotated-oidc-secret-8888")
    );
    assert_eq!(
        console_b
            .sync
            .secrets
            .scim_token()
            .as_deref()
            .map(String::as_str),
        Some(rotated.token.as_str())
    );
    Ok(())
}

struct ConcurrentWriteAfterUpsertBackend {
    inner: Arc<InMemoryAuthConfigBackend>,
    inject_after_upsert: parking_lot::Mutex<Option<AuthConfigFuture<'static, ()>>>,
}

impl AuthConfigBackend for ConcurrentWriteAfterUpsertBackend {
    fn get_config(&self) -> AuthConfigFuture<'_, ExternalAuthConfig> {
        self.inner.get_config()
    }

    fn get_runtime_config(&self) -> AuthConfigFuture<'_, ExternalAuthRuntimeConfig> {
        self.inner.get_runtime_config()
    }

    fn upsert_config(
        &self,
        req: ControllerExternalAuthUpsertReq,
    ) -> AuthConfigFuture<'_, ExternalAuthConfig> {
        Box::pin(async move {
            let saved = self.inner.upsert_config(req).await?;
            let write = self.inject_after_upsert.lock().take();
            if let Some(write) = write {
                write.await?;
            }
            Ok(saved)
        })
    }

    fn rotate_scim_token(&self) -> AuthConfigFuture<'_, ScimRotateTokenResp> {
        self.inner.rotate_scim_token()
    }
}

#[tokio::test]
async fn primary_commit_with_lost_reply_recovers_once_on_admin_restart() -> Result<()> {
    use contracts::ops::auth::PrimaryDecision;

    let origin = "https://console.example.test";
    let tables = test_tables();
    let backend = Arc::new(InMemoryAuthConfigBackend::new(ExternalAuthConfig::default()));
    let writer = test_service(
        Authority::new(tables.clone(), auth::Config::new(origin)?).await?,
        Arc::new(ConcurrentWriteAfterUpsertBackend {
            inner: backend.clone(),
            inject_after_upsert: parking_lot::Mutex::new(Some(Box::pin(async {
                Err(Error::OutcomeUnknown("lost settings reply".into()))
            }))),
        }),
        origin.into(),
        false,
    );
    let request = settings(
        0,
        ExternalAuthSection::Oidc(contracts::ops::OidcExternalAuthUpsertReq {
            enabled: true,
            preset: OidcPreset::Okta,
            issuer_url: "https://primary.example.test".into(),
            client_id: "console-app".into(),
            client_secret: Some(SecretString::new("test-secret")),
            ..Default::default()
        }),
    );
    assert!(matches!(
        writer.upsert_config(request).await,
        Err(Error::OutcomeUnknown(_))
    ));
    let pending = writer.sync.authority.pending_primary().await?.unwrap();
    let committed = backend.get_runtime_config().await?;
    assert_eq!(
        committed.primary_decision,
        Some(PrimaryDecision::Commit(pending.clone()))
    );
    drop(writer);

    let authority = Authority::new(tables, auth::Config::new(origin)?).await?;
    assert_eq!(authority.pending_primary().await?, Some(pending));
    let restarted = test_service(authority.clone(), backend.clone(), origin.into(), false);
    assert!(restarted.sync.sync_from_backend().await?);
    assert!(authority.pending_primary().await?.is_none());
    assert!(!restarted.sync.sync_from_backend().await?);
    assert_eq!(backend.get_runtime_config().await?, committed);
    assert!(authority.finish_primary(&committed).await.is_err());
    Ok(())
}

#[tokio::test]
async fn post_save_concurrent_write_applies_authoritative_settings_and_credentials_together()
-> Result<()> {
    let origin = "https://console.example.test".to_owned();
    let mut cfg = auth::Config::new(&origin)?;
    let mut oidc = auth::OidcConfig::new("https://idp-a.example.test", "client-a");
    oidc.client_secret = Some(Zeroizing::new("initial-oidc-secret".into()));
    cfg.providers.oidc = Some(oidc);
    cfg.providers.scim.enabled = true;
    cfg.providers.scim.static_bearer_token = Some(Zeroizing::new("initial-scim-token".into()));
    let tables = test_tables();
    let auth = Authority::new(tables.clone(), cfg).await?;

    let inner = Arc::new(InMemoryAuthConfigBackend::new(ExternalAuthConfig {
        revision: 1,
        scim: ScimExternalAuthConfig {
            enabled: true,
            ..Default::default()
        },
        ..Default::default()
    }));
    let peer = test_service(
        Authority::new(tables, auth::Config::new(&origin)?).await?,
        inner.clone(),
        origin.clone(),
        false,
    );
    let backend = Arc::new(ConcurrentWriteAfterUpsertBackend {
        inner: inner.clone(),
        inject_after_upsert: parking_lot::Mutex::new(Some(Box::pin(async move {
            // A real peer resolves A's durable decision before changing trust.
            peer.rotate_scim_token().await?;
            let disabled = peer.upsert_config(scim(3, false)).await?;
            peer.upsert_config(settings(
                disabled.revision,
                ExternalAuthSection::Oidc(contracts::ops::OidcExternalAuthUpsertReq {
                    enabled: true,
                    preset: OidcPreset::Okta,
                    issuer_url: "https://idp-b.example.test".into(),
                    client_id: "client-b".into(),
                    client_secret: Some(SecretString::new("concurrent-oidc-secret-9999")),
                    admin_claim: "groups".into(),
                    admin_value: "admins".into(),
                }),
            ))
            .await?;
            Ok(())
        }))),
    });
    let svc = test_service(auth.clone(), backend.clone(), origin, false);

    // Console A saves a config that keeps SCIM enabled and uses idp-a/client-a, while
    // another Console commits `concurrent_snapshot` (disabling SCIM and updating OIDC +
    // credentials) between `upsert_config` and the post-save `get_runtime_config` read.
    let saved = svc
        .upsert_config(settings(
            1,
            ExternalAuthSection::Oidc(contracts::ops::OidcExternalAuthUpsertReq {
                enabled: true,
                preset: OidcPreset::Okta,
                issuer_url: "https://idp-a.example.test".into(),
                client_id: "client-a".into(),
                client_secret: None,
                admin_claim: "groups".into(),
                admin_value: "admins".into(),
            }),
        ))
        .await?;

    // Returned config and active Authority state must both come from `concurrent_snapshot`.
    assert!(!saved.scim.enabled);
    assert_eq!(saved.oidc.issuer_url, "https://idp-b.example.test");
    assert_eq!(saved.oidc.client_id, "client-b");
    let concurrent_snapshot = backend.get_runtime_config().await?;
    assert_eq!(saved.revision, 5);
    assert_eq!(
        saved.updated_at_ms,
        concurrent_snapshot.config.updated_at_ms
    );
    let rotated = concurrent_snapshot
        .scim_static_bearer_token
        .as_ref()
        .unwrap()
        .expose_secret();
    assert_ne!(rotated, "initial-scim-token");
    assert!(auth.pending_primary().await?.is_none());

    let active = auth.active_external_auth();
    assert!(
        !active.scim.enabled,
        "Console must not keep serving stale enabled SCIM from the earlier request"
    );
    assert_eq!(
        active
            .scim
            .static_bearer_token
            .as_deref()
            .map(String::as_str),
        Some(rotated)
    );
    let active_oidc = active.oidc.as_ref().expect("OIDC should be active");
    assert_eq!(active_oidc.issuer, "https://idp-b.example.test");
    assert_eq!(active_oidc.client_id, "client-b");
    assert_eq!(
        active_oidc.client_secret.as_deref().map(String::as_str),
        Some("concurrent-oidc-secret-9999")
    );
    assert_eq!(
        svc.sync
            .secrets
            .oidc_secret()
            .as_deref()
            .map(String::as_str),
        Some("concurrent-oidc-secret-9999")
    );
    assert_eq!(
        svc.sync.secrets.scim_token().as_deref().map(String::as_str),
        Some(rotated)
    );

    // `last_synced` matches `concurrent_snapshot`, so a follow-up sync is a clean no-op
    // while Authority is already converged to the disabled-SCIM authoritative snapshot.
    assert!(!svc.sync.sync_from_backend().await?);
    assert!(!auth.active_external_auth().scim.enabled);

    // A subsequent Controller update (re-enabling SCIM) is still picked up on the next sync.
    assert_eq!(backend.get_runtime_config().await?, concurrent_snapshot);
    backend
        .inner
        .upsert_config(ControllerExternalAuthUpsertReq {
            expected_revision: saved.revision,
            change: ExternalAuthSection::Scim(contracts::ops::ScimExternalAuthUpsertReq {
                enabled: true,
            }),
            bootstrap_secrets: None,
            primary_decision: None,
        })
        .await?;
    assert!(svc.sync.sync_from_backend().await?);
    assert!(auth.active_external_auth().scim.enabled);
    Ok(())
}

#[tokio::test]
async fn first_enrollment_requires_a_stable_controller_primary_across_replacement() -> Result<()> {
    let origin = "https://admin.example.test";
    let backend = Arc::new(InMemoryAuthConfigBackend::new(ExternalAuthConfig::default()));
    let tables = test_tables();
    let first = Authority::new(tables.clone(), auth::Config::new(origin)?).await?;
    let admin = test_service(first.clone(), backend.clone(), origin.into(), false);
    let other = test_service(
        Authority::new(tables, auth::Config::new(origin)?).await?,
        backend.clone(),
        origin.into(),
        false,
    );
    let mut issuer = contracts::ops::WorkloadOidcIssuerConfig {
        name: "cluster".into(),
        issuer_url: "https://cluster.example.test".into(),
        audiences: vec!["sts".into()],
        enabled: true,
        operator_bindings: vec![contracts::ops::auth::OperatorBinding {
            cluster_uid: "cluster-1".into(),
            namespace: "shop".into(),
            service_account: "gamja-stack".into(),
            audience: "sts".into(),
            account: "acme".into(),
            role_arn: "arn:gamja:iam::acme:role/Stack".into(),
        }],
        ..Default::default()
    };
    let enroll = |issuer| ExternalAuthUpsertReq::ReplaceIssuers(vec![issuer]);
    assert!(admin.upsert_config(enroll(issuer.clone())).await.is_err());
    other.upsert_config(scim(0, false)).await?;
    let stale = first
        .replace_admin_issuers(vec![issuer.clone()], || async {
            let observed = backend.get_runtime_config().await?;
            other
                .upsert_config(settings(
                    1,
                    ExternalAuthSection::Oidc(contracts::ops::OidcExternalAuthUpsertReq {
                        enabled: true,
                        issuer_url: issuer.issuer_url.clone(),
                        client_id: "admin".into(),
                        client_secret: Some(SecretString::new("test-secret")),
                        ..Default::default()
                    }),
                ))
                .await?;
            Ok(observed)
        })
        .await;
    assert!(matches!(stale, Err(Error::Conflict(_))));
    assert!(first.list_workload_oidc_issuers().await?.is_empty());
    assert!(admin.upsert_config(enroll(issuer.clone())).await.is_err());
    assert!(first.list_workload_oidc_issuers().await?.is_empty());
    issuer.issuer_url = "https://second.example.test".into();
    let saved = admin.upsert_config(enroll(issuer.clone())).await?;
    assert_eq!(
        saved.workload_oidc_issuers[0].operator_bindings,
        issuer.operator_bindings
    );
    assert!(admin.sync.sync_from_backend().await?);
    assert!(!admin.sync.sync_from_backend().await?);
    assert_eq!(backend.get_config().await?.revision, 2);
    Ok(())
}

#[tokio::test]
async fn concurrent_consoles_preserve_issuer_and_reject_stale_settings() -> Result<()> {
    let origin = "https://two.example.test";
    let backend = Arc::new(InMemoryAuthConfigBackend::new(ExternalAuthConfig::default()));
    let tables = test_tables();
    let b = Arc::new(test_service(
        Authority::new(tables.clone(), auth::Config::new(origin)?).await?,
        backend.clone(),
        origin.into(),
        false,
    ));
    let replacement =
        ExternalAuthUpsertReq::ReplaceIssuers(vec![contracts::ops::WorkloadOidcIssuerConfig {
            operator_bindings: vec![],
            name: "juniper-west".into(),
            issuer_url: "https://juniper.example.test".into(),
            audiences: vec!["juniper-core".into()],
            allowed_algorithms: vec!["RS256".into()],
            jwks_uri_override: None,
            enabled: true,
        }]);
    // Commit B's replacement after A's settings CAS but before A builds its response.
    // A must never read a potentially pending registry revision after committing.
    let writer = b.clone();
    let a = test_service(
        Authority::new(tables, auth::Config::new(origin)?).await?,
        Arc::new(ConcurrentWriteAfterUpsertBackend {
            inner: backend,
            inject_after_upsert: parking_lot::Mutex::new(Some(Box::pin(async move {
                let saved = writer.upsert_config(replacement).await?;
                assert_eq!(saved.revision, 1);
                Ok(())
            }))),
        }),
        origin.into(),
        false,
    );
    let initial = a.get_config().await?;
    let edit = a.upsert_config(scim(initial.revision, true)).await?;
    assert_eq!(edit.revision, 1);
    assert_eq!(edit.workload_oidc_issuers, initial.workload_oidc_issuers);
    let read_a = a.get_config().await?;
    let read_b = b.get_config().await?;
    assert!(read_a.scim.enabled);
    assert_eq!(read_a.workload_oidc_issuers[0].name, "juniper-west");
    let (left, right) = tokio::join!(
        a.upsert_config(scim(read_a.revision, false)),
        b.upsert_config(scim(read_b.revision, true))
    );
    assert!(matches!(
        (left, right),
        (Ok(_), Err(Error::Conflict(_))) | (Err(Error::Conflict(_)), Ok(_))
    ));
    let updated = b.get_config().await?;
    assert_eq!(updated.revision, 2);
    let epoch = b.sync.authority.local_revocation_epoch();
    let retried = b.upsert_config(scim(updated.revision, true)).await?;
    assert_eq!(retried.workload_oidc_issuers, read_a.workload_oidc_issuers);
    assert_eq!(retried.revision, 3);
    assert_eq!(b.sync.authority.local_revocation_epoch(), epoch);
    Ok(())
}
