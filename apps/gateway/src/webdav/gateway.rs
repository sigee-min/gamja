//! Live stateless `gamja-gw-webdav` runtime: `:8081` WebDAV HTTP + `:9090` probes.
//!
//! `gw-webdav` serves the WebDAV protocol (`/dav` and descendants) only. The auth HTTP front door
//! (login, sessions, `/auth/dav/credentials`, static keys, OIDC/SAML) is owned by `gamja-id`;
//! `gamja-edge` routes those public paths on the WebDAV host to id-vault. The gateway
//! [`auth::Authority`] is opened read-only and is used only for credential verification.

use crate::webdav::{config::WebdavGatewayConfig, role_auth::WebdavRoleGateway};
use auth::user::remote_files::RemoteFilesStorage;
use contracts::files::FilesPort;
use gateway_kit::{
    AsyncGateway, BootstrappedGateway, GatewayConfigSpec, GatewayLifecycle,
    http::{
        ClusterTlsSlot, HttpServerConfig, PeerRole, forwarded::request_edge_transport,
        serve_api_http,
    },
};
use model::{DatasetId, Error, Result};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::{net::TcpListener, sync::watch};

/// Bounded concurrent `:8081` HTTP/2 + HTTP/1.1 mTLS connections.
const MAX_WEBDAV_CONNECTIONS: usize = 32;
/// TLS handshake + request-header read deadline for the `:8081` listener.
const WEBDAV_HEADER_TIMEOUT: Duration = Duration::from_secs(10);

/// Running stateless `gamja-gw-webdav` server handle.
pub struct WebdavGatewayNode {
    webdav_addr: SocketAddr,
    pub(crate) lifecycle: GatewayLifecycle,
}

impl WebdavGatewayNode {
    /// Bootstrap via `GAMJA_CONTROLLER` or `GAMJA_AGENT`, wire `RemoteFilesStorage` (`FilesClient`
    /// and `CatalogClient`), `_gamja.webdav.locks`, a read-only `_gamja.auth.*` verifier
    /// [`auth::Authority`], and start `:8081` WebDAV HTTP + optional `:9090` probes.
    pub async fn start(config: WebdavGatewayConfig) -> Result<Self> {
        config.validate()?;
        let mut dav_slot = None;
        let boot = BootstrappedGateway::start_with(
            config.build_bootstrap_config()?,
            &config.base,
            Arc::new(model::time::SystemClock),
            |pool| {
                let catalog = Arc::new(pool.pooled_catalog());
                let pool_for_files = pool.clone();
                let remote_storage = Arc::new(RemoteFilesStorage::new(
                    catalog,
                    Arc::new(move |dataset: DatasetId| {
                        Arc::new(pool_for_files.pooled_files(Some(dataset))) as Arc<dyn FilesPort>
                    }),
                    config.share_public_host.clone(),
                    config.share_public_port,
                    config.read_only,
                ));
                let dav = Arc::new(webdav::Gateway::new(
                    remote_storage,
                    pool.platform_tables(),
                    webdav::Config {
                        max_file_bytes: config.max_file_bytes,
                        memory_reserve: None,
                    },
                )?);
                let mut auth_cfg = config.build_auth_config()?;
                auth_cfg.ports.webdav =
                    Some(Arc::new(crate::webdav::plane::CredentialDav(dav.clone())));
                config.authz.apply_to_auth_config(&mut auth_cfg);
                dav_slot = Some(dav);
                Ok(auth_cfg)
            },
        )
        .await?;
        let dav_gateway =
            dav_slot.ok_or_else(|| Error::backend_message("webdav gateway not initialized"))?;
        let plane = crate::webdav::plane::isolation(&config)?;
        let role_gateway = Arc::new(WebdavRoleGateway::new(
            Arc::clone(&boot.authority),
            dav_gateway,
            plane.clone(),
            &config,
            Arc::clone(&boot.sync_tracker),
            gateway_kit::http::IdVaultStsClient::new(&config.id_vault_url, boot.tls.clone())?,
        )?);
        config.origin_view().check_edge_origin(
            config.base.bind,
            "nonloopback webdav listener requires an HTTPS public_origin",
        )?;
        let listener = TcpListener::bind(config.base.bind)
            .await
            .map_err(Error::backend)?;
        let webdav_addr = listener.local_addr().map_err(Error::backend)?;
        let drain_timeout = Duration::from_secs(config.base.drain_timeout_seconds);
        let http_authority = Arc::clone(&boot.authority);
        let lifecycle = boot.probes.start(
            (Self::SERVICE_NAME, "WebDAV HTTP listener"),
            drain_timeout,
            boot.bootstrap,
            plane,
            (boot.authority, boot.sync_tracker),
            |stopping| {
                serve_webdav_http(
                    listener,
                    boot.tls,
                    http_authority,
                    role_gateway,
                    drain_timeout,
                    stopping,
                )
            },
        );

        Ok(Self {
            webdav_addr,
            lifecycle,
        })
    }

    pub fn webdav_addr(&self) -> SocketAddr {
        self.webdav_addr
    }

    pub fn plane(&self) -> &Arc<gateway_kit::PlaneIsolation> {
        self.lifecycle.plane()
    }

    pub fn metrics_addr(&self) -> Option<SocketAddr> {
        self.lifecycle.metrics_addr
    }

    pub fn authority(&self) -> Option<&Arc<auth::Authority>> {
        Some(self.lifecycle.authority())
    }

    pub fn sync_quarantine_now(&self) -> Result<()> {
        self.lifecycle.sync_quarantine_now()
    }

    /// Graceful SIGTERM shutdown: fail `/readyz`, drain HTTP listener & `webdav::Gateway` + `Authority`.
    pub async fn shutdown(self) -> Result<()> {
        self.lifecycle.shutdown().await
    }
}

/// Serve `:8081` WebDAV as HTTP/2 (`h2`, [`gateway_kit::http::Http2Tuning::streaming`]) +
/// HTTP/1.1 over hot-reloadable cluster mTLS restricted to `PeerRole::Edge`; HTTP/2
/// `:authority` is normalized into `Host` before `dav-server` `Destination` and origin checks.
/// Only `/dav` paths are served; every other path fails closed in [`route_webdav_request`].
async fn serve_webdav_http(
    listener: TcpListener,
    tls: Option<ClusterTlsSlot>,
    authority: Arc<auth::Authority>,
    role_gateway: Arc<WebdavRoleGateway>,
    drain_timeout: Duration,
    stopping: watch::Receiver<bool>,
) -> Result<()> {
    let server_cfg =
        HttpServerConfig::streaming(MAX_WEBDAV_CONNECTIONS, WEBDAV_HEADER_TIMEOUT, drain_timeout)
            .with_allowed_roles([PeerRole::Edge]);
    serve_api_http(listener, tls, server_cfg, stopping, move |request, peer| {
        let authority = Arc::clone(&authority);
        let role_gateway = Arc::clone(&role_gateway);
        async move {
            let pre = match role_gateway.plane.try_acquire_preauth() {
                Ok(permit) => permit,
                Err(err) => return crate::webdav::plane::throttle(err.retry_after_secs),
            };
            // Forwarded-trust SSOT: `X-Forwarded-*` only from a verified `PeerRole::Edge`.
            let transport = request_edge_transport(&request, peer.map(|p| p.ip()));
            match route_webdav_request(&request) {
                WebdavRoute::RoleFirst => {
                    role_gateway.handle_role_dav(request, transport, pre).await
                }
                WebdavRoute::Credential => {
                    let mut request = request;
                    let admission = match crate::webdav::plane::CredentialAdmission::begin(
                        request.method().as_str(),
                        pre,
                        &authority,
                    )
                    .await
                    {
                        Ok(admission) => admission,
                        Err(_) => {
                            return auth::http::boxed_reply(auth::http::text_plain_response(
                                503,
                                "WebDAV revocation check unavailable",
                            ));
                        }
                    };
                    request.extensions_mut().insert(Arc::new(admission));
                    authority.handle_dav_request(request, transport).await
                }
                WebdavRoute::NotWebdav => not_webdav_reply(),
            }
        }
    })
    .await
}

/// Request classes the `:8081` listener serves; there is no auth front-door class.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WebdavRoute {
    /// `/dav` with a Role-First bearer JWT or Basic WebIdentity token.
    RoleFirst,
    /// `/dav` with a `dav1_` credential, a console-session cookie, or no credential (challenge).
    Credential,
    /// Any non-WebDAV path, including every `/auth/*` front-door path (owned by `gamja-id`).
    NotWebdav,
}

fn route_webdav_request<B>(request: &hyper::Request<B>) -> WebdavRoute {
    if !auth::http::is_dav_path(request.uri().path()) {
        WebdavRoute::NotWebdav
    } else if WebdavRoleGateway::is_role_first_dav_request(request) {
        WebdavRoute::RoleFirst
    } else {
        WebdavRoute::Credential
    }
}

/// Protocol-native fail-closed reply for a non-WebDAV request (`404`, plain text).
fn not_webdav_reply() -> auth::http::HttpReply {
    auth::http::boxed_reply(auth::http::text_plain_response(
        http::StatusCode::NOT_FOUND.as_u16(),
        "not found: gamja-gw-webdav serves only /dav",
    ))
}
