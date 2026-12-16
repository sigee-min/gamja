use super::{backend::AuthSecretCache, sync::ExternalAuthSync, *};
use crate::shared::{error_mapper::ConsoleErrorMapper, tests::test_tables};
use auth::Authority;
use contracts::{
    SecretString,
    ops::{
        ExternalAuthConfig, ExternalAuthRuntimeConfig, ExternalAuthSection, ExternalAuthUpsertReq,
        ScimExternalAuthConfig,
    },
};
use http::StatusCode;
use model::{Error, Result};
use std::{
    net::Ipv4Addr,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::sync::Notify;
use transport::{
    ControllerClient, ControllerHandler, ControllerHttpResponse as Chr, MultiplexServices,
    ServerConfig, ServerHandle, start_controller_tls,
};
use zeroize::Zeroizing;

fn test_service_ctrl(
    authority: Arc<auth::Authority>,
    controller: Option<ControllerClient>,
    public_origin: String,
    allow_insecure_loopback: bool,
) -> ConsoleAuthService {
    let sync = ExternalAuthSync::new(authority, controller, allow_insecure_loopback);
    ConsoleAuthService::new(Arc::new(sync), public_origin)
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

fn serve_controller_handler(
    handler: Arc<ControllerHandler>,
) -> Result<(ServerHandle, ControllerClient)> {
    let mtls = crate::test_mtls::get();
    let srv = start_controller_tls(
        ServerConfig::mtls((Ipv4Addr::LOCALHOST, 0).into()),
        MultiplexServices::default().with_controller_api(handler),
        &mtls.srv_cert,
        &mtls.srv_key,
        &mtls.ca,
    )?;
    let cli = ControllerClient::connect_mtls(
        vec![format!("https://{}", srv.address())],
        &mtls.ca,
        &mtls.cli_cert,
        &mtls.cli_key,
    )?;
    Ok((srv, cli))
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

#[tokio::test]
async fn incomplete_controller_provider_blocks_console_load_and_edit() -> Result<()> {
    let origin = "https://console.example.test".to_owned();
    let auth = Authority::new(test_tables(), auth::Config::new(&origin)?).await?;
    let upserts = Arc::new(AtomicUsize::new(0));
    let upserts_c = Arc::clone(&upserts);
    let (srv, client) = serve_controller_handler(Arc::new(move |req| {
        let upserts = Arc::clone(&upserts_c);
        Box::pin(async move {
            match req.path.as_str() {
                "/v1/ctrl/ops/auth/get" | "/v1/ctrl/ops/auth/runtime" => {
                    let mut runtime =
                        serde_json::to_value(ExternalAuthRuntimeConfig::default()).unwrap();
                    runtime["config"]["oidc"]
                        .as_object_mut()
                        .unwrap()
                        .remove("client_id");
                    let body = if req.path.ends_with("/get") {
                        &runtime["config"]
                    } else {
                        &runtime
                    };
                    Chr::json(200, serde_json::to_vec(body).unwrap())
                }
                "/v1/ctrl/ops/auth/upsert" => {
                    upserts.fetch_add(1, Ordering::SeqCst);
                    Chr::json(
                        500,
                        transport::http_json::encode_status_error_body(500, "unexpected upsert"),
                    )
                }
                _ => Chr::json(
                    404,
                    transport::http_json::encode_status_error_body(404, "not found"),
                ),
            }
        })
    }))?;
    let svc = test_service_ctrl(auth, Some(client), origin, false);
    assert!(svc.get_config().await.is_err());
    assert!(svc.upsert_config(scim(0, true)).await.is_err());
    assert_eq!(upserts.load(Ordering::SeqCst), 0);
    srv.shutdown()
}

#[tokio::test]
async fn saml_metadata_url_fetch_fails_closed_without_mutating_state() -> Result<()> {
    // Reserve and immediately release a loopback port so connection fails fast with ECONNREFUSED.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let dead_addr = listener.local_addr()?;
    drop(listener);

    let upserts = Arc::new(AtomicUsize::new(0));
    let upserts_c = Arc::clone(&upserts);
    let (srv, client) = serve_controller_handler(Arc::new(move |req| {
        let upserts = Arc::clone(&upserts_c);
        Box::pin(async move {
            match req.path.as_str() {
                "/v1/ctrl/ops/auth/runtime" => Chr::json(
                    200,
                    serde_json::to_vec(&ExternalAuthRuntimeConfig::default()).unwrap(),
                ),
                "/v1/ctrl/ops/auth/upsert" => {
                    upserts.fetch_add(1, Ordering::SeqCst);
                    Chr::json(
                        500,
                        transport::http_json::encode_status_error_body(500, "unexpected upsert"),
                    )
                }
                _ => Chr::json(
                    404,
                    transport::http_json::encode_status_error_body(404, "not found"),
                ),
            }
        })
    }))?;

    let origin = "http://127.0.0.1:8080".to_owned();
    let mut cfg = auth::Config::new(&origin)?;
    cfg.network.allow_insecure_loopback = true;
    let auth = Authority::new(test_tables(), cfg).await?;
    let svc = test_service_ctrl(auth.clone(), Some(client.clone()), origin, true);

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
    assert_eq!(upserts.load(Ordering::SeqCst), 0);

    // Also test SSRF/disallowed URL when allow_insecure_loopback is false.
    let strict_origin = "https://console.example.test".to_owned();
    let strict_auth = Authority::new(test_tables(), auth::Config::new(&strict_origin)?).await?;
    let strict_svc = test_service_ctrl(strict_auth, Some(client), strict_origin, false);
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
    assert_eq!(upserts.load(Ordering::SeqCst), 0);
    srv.shutdown()
}

#[tokio::test]
async fn periodic_sync_loop_tracks_changes_preserves_state_on_outage_and_shuts_down() -> Result<()>
{
    let state = Arc::new(parking_lot::Mutex::new(ExternalAuthRuntimeConfig {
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
    }));
    let fail_runtime = Arc::new(AtomicBool::new(false));
    let poll_seen = Arc::new(Notify::new());
    let (state_c, fail_c, notify_c) = (
        Arc::clone(&state),
        Arc::clone(&fail_runtime),
        Arc::clone(&poll_seen),
    );
    let (srv, client) = serve_controller_handler(Arc::new(move |req| {
        let (state, fail, notify) = (
            Arc::clone(&state_c),
            Arc::clone(&fail_c),
            Arc::clone(&notify_c),
        );
        Box::pin(async move {
            if req.path == "/v1/ctrl/ops/auth/runtime" {
                notify.notify_waiters();
                if fail.load(Ordering::Acquire) {
                    return Chr::json(
                        503,
                        transport::http_json::encode_status_error_body(
                            503,
                            "transient controller outage",
                        ),
                    );
                }
                return Chr::json(200, serde_json::to_vec(&*state.lock()).unwrap());
            }
            Chr::json(
                404,
                transport::http_json::encode_status_error_body(404, "not found"),
            )
        })
    }))?;

    let origin = "https://console.example.test".to_owned();
    let auth = Authority::new(test_tables(), auth::Config::new(&origin)?).await?;
    let svc = Arc::new(test_service_ctrl(auth.clone(), Some(client), origin, false));
    let sync_handle = svc.sync.spawn_sync_loop(Duration::from_millis(10));

    let await_token = |expected: &str| {
        let auth = Arc::clone(&auth);
        let poll_seen = Arc::clone(&poll_seen);
        let expected = expected.to_owned();
        async move {
            tokio::time::timeout(Duration::from_secs(5), async {
                loop {
                    let notified = poll_seen.notified();
                    if auth
                        .active_external_auth()
                        .scim
                        .static_bearer_token
                        .as_deref()
                        .map(String::as_str)
                        == Some(expected.as_str())
                    {
                        return;
                    }
                    notified.await;
                }
            })
            .await
            .expect("sync loop converged")
        }
    };

    await_token("scim_replica_token_00001111").await;

    // Simulate transient Controller outage across at least two sync ticks: last-known-good state stays intact.
    fail_runtime.store(true, Ordering::Release);
    tokio::time::timeout(Duration::from_secs(5), async {
        poll_seen.notified().await;
        poll_seen.notified().await;
    })
    .await
    .expect("outage ticks observed");
    assert_eq!(
        auth.active_external_auth()
            .scim
            .static_bearer_token
            .as_deref()
            .map(String::as_str),
        Some("scim_replica_token_00001111")
    );

    // Controller recovers with rotated SCIM token: loop must converge.
    *state.lock() = ExternalAuthRuntimeConfig {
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
    };
    fail_runtime.store(false, Ordering::Release);
    await_token("scim_replica_token_00002222").await;

    sync_handle.shutdown().await;
    srv.shutdown()
}
