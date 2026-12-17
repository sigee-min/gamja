//! Live stateless `gamja-gw-registry` runtime: `:5000` OCI Distribution + AWS ECR JSON 1.1
//! HTTP + `:9090` probes.

use crate::registry::{config::RegistryGatewayConfig, identity::IdentityAuthorizer};
use contracts::ObjectService;
use gateway_kit::{AsyncGateway, BootstrappedGateway, GatewayLifecycle, remaining_drain};
use model::Result;
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::net::TcpListener;

/// Running stateless `gamja-gw-registry` server handle.
pub struct RegistryGatewayNode {
    registry_addr: SocketAddr,
    gateway: Option<registry::Gateway>,
    pub(crate) lifecycle: GatewayLifecycle,
}

impl RegistryGatewayNode {
    /// Bootstrap via `GAMJA_CONTROLLER` or `GAMJA_AGENT`, wire `ObjectClient(protocol:registry)`,
    /// `_gamja.registry.*` / `_gamja.auth.*` platform tables, and start `:5000` + `:9090`.
    pub async fn start(config: RegistryGatewayConfig) -> Result<Self> {
        Self::start_with_authorizer(config, None).await
    }

    /// Start with an optional custom [`registry::Authorizer`] (useful for integration tests).
    pub async fn start_with_authorizer(
        config: RegistryGatewayConfig,
        custom_authorizer: Option<Arc<dyn registry::Authorizer>>,
    ) -> Result<Self> {
        config.validate()?;

        let mut auth_cfg = config.build_auth_config()?;
        config.authz.apply_to_auth_config(&mut auth_cfg);
        let boot = BootstrappedGateway::start(
            &config.base,
            Self::SERVICE_NAME,
            auth_cfg,
            Arc::new(model::time::SystemClock),
        )
        .await?;

        let objects: Arc<dyn ObjectService> =
            Arc::new(boot.pool.pooled_objects(None, Some("protocol:registry"))?);
        let tables = boot.pool.platform_tables();
        let identity = Arc::new(IdentityAuthorizer::new(
            boot.authority.clone(),
            &config,
            Arc::clone(&boot.sync_tracker),
            gateway_kit::http::IdVaultStsClient::new(&config.id_vault_url, boot.tls.clone())?,
        )?);
        let ecr_hook: Arc<dyn registry::ecr::EcrHook> = identity.ecr_hook();
        let authorizer: Arc<dyn registry::Authorizer> = custom_authorizer.unwrap_or(identity);

        let mut reg_cfg = config.build_registry_config();
        let plane = gateway_kit::PlaneIsolation::new(
            config
                .base
                .effective_plane_isolation(config.stream.max_active_requests),
        )?;
        reg_cfg.plane = Some(Arc::new(gateway_kit::streaming::Adapter(plane.clone())));
        reg_cfg.ecr_hook = Some(ecr_hook);
        let persistent_state = registry::PersistentState::new(objects, tables);
        let gateway =
            registry::Gateway::with_persistent_state(persistent_state, reg_cfg, authorizer)?;

        let listener = TcpListener::bind(config.base.bind).await?;
        let registry_addr = listener.local_addr()?;

        let gw_clone = gateway.clone();
        let lifecycle = boot.probes.start(
            (Self::SERVICE_NAME, "registry listener"),
            Duration::from_secs(config.base.drain_timeout_seconds),
            boot.bootstrap,
            plane,
            (boot.authority, boot.sync_tracker),
            |mut stopping| async move {
                gw_clone
                    .serve(listener, boot.tls, async move {
                        if !*stopping.borrow() {
                            let _ = stopping.changed().await;
                        }
                    })
                    .await
            },
        );

        Ok(Self {
            registry_addr,
            gateway: Some(gateway),
            lifecycle,
        })
    }

    pub fn registry_addr(&self) -> SocketAddr {
        self.registry_addr
    }

    pub fn plane(&self) -> &Arc<gateway_kit::PlaneIsolation> {
        self.lifecycle.plane()
    }

    pub fn metrics_addr(&self) -> Option<SocketAddr> {
        self.lifecycle.metrics_addr
    }

    pub fn gateway(&self) -> Option<&registry::Gateway> {
        self.gateway.as_ref()
    }

    pub fn authority(&self) -> Option<&Arc<auth::Authority>> {
        Some(self.lifecycle.authority())
    }

    pub fn sync_quarantine_now(&self) -> Result<()> {
        self.lifecycle.sync_quarantine_now()
    }

    /// Graceful SIGTERM shutdown: fail `/readyz`, stop listener, quiesce Registry & Authority.
    pub async fn shutdown(mut self) -> Result<()> {
        let gw = self.gateway.take();
        self.lifecycle
            .shutdown_with_quiesce(|deadline| async move {
                if let Some(gw) = gw {
                    let res = gw.quiesce(remaining_drain(deadline)).await;
                    drop(gw);
                    return res;
                }
                Ok(())
            })
            .await
    }
}
