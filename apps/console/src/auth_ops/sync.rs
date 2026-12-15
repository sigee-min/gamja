#![forbid(unsafe_code)]
//! Controller -> `Authority` external-auth (`OIDC / SAML 2.0 / SCIM 2.0`) runtime sync shared by
//! both console binaries: each process reloads its in-process `Authority` from the authoritative
//! Controller snapshot at startup and on a jittered periodic tick.

use super::backend::{
    AuthConfigBackend, AuthSecretCache, ControllerAuthConfigBackend, UnavailableAuthConfigBackend,
};
use auth::{Authority, ExternalAuthState, OidcConfig, ScimConfig, parse_saml_idp_metadata_xml};
use contracts::ops::ExternalAuthRuntimeConfig;
#[cfg(feature = "admin")]
use contracts::ops::{ControllerExternalAuthUpsertReq, ExternalAuthSection, auth::PrimaryDecision};
use model::{Error, Result};
use std::{sync::Arc, time::Duration};
use transport::ControllerClient;
use zeroize::Zeroizing;

/// Default interval between periodic Controller external-auth refresh ticks.
pub const DEFAULT_AUTH_SYNC_INTERVAL: Duration = Duration::from_secs(15);

/// Background handle for the periodic external-auth refresh loop; cleanly cancelled on shutdown.
pub struct ExternalAuthSyncHandle {
    stop_tx: tokio::sync::watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
}

impl ExternalAuthSyncHandle {
    pub async fn shutdown(self) {
        let _ = self.stop_tx.send(true);
        let _ = self.task.await;
    }
}

/// Live external-auth state synchronizer; the Admin Console's `ConsoleAuthService` mutates
/// Controller state through the same gate so sync ticks never interleave with admin writes.
pub struct ExternalAuthSync {
    #[cfg(feature = "admin")]
    pub(super) admin: std::sync::OnceLock<()>,
    pub(super) authority: Arc<Authority>,
    pub(super) backend: Arc<dyn AuthConfigBackend>,
    pub(super) allow_insecure_loopback: bool,
    pub(super) secrets: AuthSecretCache,
    pub(super) sync_gate: tokio::sync::Mutex<()>,
    pub(super) last_synced: parking_lot::Mutex<Option<ExternalAuthRuntimeConfig>>,
}

impl ExternalAuthSync {
    pub fn new(
        authority: Arc<Authority>,
        controller: Option<ControllerClient>,
        allow_insecure_loopback: bool,
    ) -> Self {
        let backend: Arc<dyn AuthConfigBackend> = match controller {
            Some(ctrl) => Arc::new(ControllerAuthConfigBackend::new(ctrl)),
            None => Arc::new(UnavailableAuthConfigBackend),
        };
        Self::with_backend(authority, backend, allow_insecure_loopback)
    }

    pub fn with_backend(
        authority: Arc<Authority>,
        backend: Arc<dyn AuthConfigBackend>,
        allow_insecure_loopback: bool,
    ) -> Self {
        let active = authority.active_external_auth();
        let oidc_secret = active.oidc.as_ref().and_then(|o| o.client_secret.clone());
        let scim_token = active.scim.static_bearer_token.clone();
        Self {
            #[cfg(feature = "admin")]
            admin: Default::default(),
            authority,
            backend,
            allow_insecure_loopback,
            secrets: AuthSecretCache::new(oidc_secret, scim_token),
            sync_gate: tokio::sync::Mutex::new(()),
            last_synced: parking_lot::Mutex::new(None),
        }
    }

    /// Fetch the persisted external-auth snapshot + runtime secrets from Controller
    /// and reload `Authority` whenever the state has changed.
    ///
    /// Returns `Ok(true)` if `Authority` was reloaded, or `Ok(false)` when Controller
    /// has no persisted external-auth config yet or matches the last synced snapshot.
    pub async fn sync_from_backend(&self) -> Result<bool> {
        let _gate = self.sync_gate.lock().await;
        #[cfg(feature = "admin")]
        let runtime = self.recover_primary().await?;
        #[cfg(not(feature = "admin"))]
        let runtime = self.backend.get_runtime_config().await?;
        if runtime.is_uninitialized() {
            return Ok(false);
        }
        if self.last_synced.lock().as_ref() == Some(&runtime) {
            return Ok(false);
        }
        self.apply_runtime_snapshot(runtime).await?;
        Ok(true)
    }

    // The admin service installs the sole recovery writer. User Console
    // replicas only project the Controller's durable runtime.
    #[cfg(feature = "admin")]
    pub(super) async fn recover_primary(&self) -> Result<ExternalAuthRuntimeConfig> {
        if self.admin.get().is_none() {
            return self.backend.get_runtime_config().await;
        }
        let pending = self.authority.pending_primary().await?;
        let mut runtime = self.backend.get_runtime_config().await?;
        if let Some(transition) = pending {
            let matches = |r: &ExternalAuthRuntimeConfig| {
                r.primary_decision.as_ref().map(PrimaryDecision::transition) == Some(&transition)
            };
            if !matches(&runtime) {
                // Reading the old revision does not prove non-commit. Consume it
                // in Raft so that even an in-flight proposal must lose the CAS.
                self.backend
                    .upsert_config(ControllerExternalAuthUpsertReq {
                        expected_revision: runtime.config.revision,
                        change: ExternalAuthSection::Oidc(Default::default()),
                        bootstrap_secrets: None,
                        primary_decision: Some(PrimaryDecision::Abort(transition.clone())),
                    })
                    .await?;
                runtime = self.backend.get_runtime_config().await?;
                if !matches(&runtime) {
                    return Err(Error::Conflict("primary resolution not confirmed".into()));
                }
            }
            self.authority.finish_primary(&runtime).await?;
        }
        Ok(runtime)
    }

    /// Spawn a periodic background refresh loop syncing Controller external-auth state
    /// into `Authority` while preserving last-known-good state on transient outages.
    pub fn spawn_sync_loop(self: &Arc<Self>, interval: Duration) -> ExternalAuthSyncHandle {
        let (stop_tx, mut stop_rx) = tokio::sync::watch::channel(false);
        let svc = Arc::clone(self);
        let mut schedule = model::JitterSchedule::new_default(interval);
        let task = tokio::spawn(async move {
            // Initial startup sync runs synchronously; desynchronize the first periodic
            // refresh with a randomized phase, then keep the `±20%` jittered cadence.
            let mut wait = schedule.initial_phase();
            loop {
                tokio::select! {
                    biased;
                    _ = transport::wait_for_shutdown_signal(&mut stop_rx) => break,
                    () = tokio::time::sleep(wait) => {
                        wait = schedule.next_interval();
                        if let Err(err) = svc.sync_from_backend().await {
                            model::log::warn(
                                "gamja-console",
                                "periodic external auth sync failed; preserving last-known-good state",
                                &[model::log::Field::display("error", &err)],
                            );
                        }
                    }
                }
            }
        });
        ExternalAuthSyncHandle { stop_tx, task }
    }

    /// Build, validate, and apply both settings and credentials from a single authoritative
    /// Controller runtime snapshot, then record that exact snapshot as `last_synced`.
    pub(super) async fn apply_runtime_snapshot(
        &self,
        runtime: ExternalAuthRuntimeConfig,
    ) -> Result<()> {
        let (next_state, oidc_secret, scim_token) = self.state_from_runtime(&runtime).await?;
        self.authority.reload_external_auth(next_state).await?;
        self.secrets.set_oidc_secret(oidc_secret);
        self.secrets.set_scim_token(scim_token);
        *self.last_synced.lock() = Some(runtime);
        Ok(())
    }

    pub(super) async fn state_from_runtime(
        &self,
        runtime: &ExternalAuthRuntimeConfig,
    ) -> Result<(
        ExternalAuthState,
        Option<Zeroizing<String>>,
        Option<Zeroizing<String>>,
    )> {
        let oidc_secret = runtime
            .oidc_client_secret
            .as_ref()
            .filter(|s| !s.expose_secret().is_empty())
            .map(|s| Zeroizing::new(s.expose_secret().to_owned()));
        let scim_token = runtime
            .scim_static_bearer_token
            .as_ref()
            .filter(|s| !s.expose_secret().is_empty())
            .map(|s| Zeroizing::new(s.expose_secret().to_owned()));
        let cfg = &runtime.config;
        let oidc = build_oidc_config(
            cfg.oidc.enabled,
            &cfg.oidc.issuer_url,
            &cfg.oidc.client_id,
            oidc_secret.clone(),
        );
        let saml = self
            .resolve_saml_config(
                cfg.saml.enabled,
                cfg.saml.idp_metadata_xml.as_deref(),
                cfg.saml.idp_metadata_url.as_deref(),
                cfg.saml.sp_entity_id.as_deref(),
            )
            .await?;
        let mut scim = ScimConfig::new();
        scim.enabled = cfg.scim.enabled;
        scim.static_bearer_token = scim_token.clone();
        let state = ExternalAuthState { oidc, saml, scim };
        state.validate(self.allow_insecure_loopback)?;
        Ok((state, oidc_secret, scim_token))
    }

    pub(super) async fn resolve_saml_config(
        &self,
        enabled: bool,
        idp_metadata_xml: Option<&str>,
        idp_metadata_url: Option<&str>,
        sp_entity_id: Option<&str>,
    ) -> Result<Option<auth::SamlConfig>> {
        if !enabled {
            return Ok(None);
        }
        let sp_id = sp_entity_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        if let Some(xml) = idp_metadata_xml.map(str::trim).filter(|s| !s.is_empty()) {
            Ok(Some(parse_saml_idp_metadata_xml(
                xml,
                sp_id,
                self.allow_insecure_loopback,
            )?))
        } else if let Some(url) = idp_metadata_url.map(str::trim).filter(|s| !s.is_empty()) {
            validate_metadata_url(url, self.allow_insecure_loopback)?;
            Ok(Some(self.authority.fetch_saml_metadata(url, sp_id).await?))
        } else {
            Err(Error::InvalidArgument(
                "enabled SAML requires idp_metadata_url or idp_metadata_xml".into(),
            ))
        }
    }
}

pub(super) fn build_oidc_config(
    enabled: bool,
    issuer_url: &str,
    client_id: &str,
    client_secret: Option<Zeroizing<String>>,
) -> Option<OidcConfig> {
    if !enabled {
        return None;
    }
    let mut cfg = OidcConfig::new(issuer_url.trim(), client_id.trim());
    cfg.client_secret = client_secret;
    cfg.scopes = vec!["openid".into(), "profile".into(), "email".into()];
    Some(cfg)
}

fn validate_metadata_url(raw: &str, allow_http: bool) -> Result<()> {
    contracts::ssrf::validate_external_url(raw, allow_http)
        .map_err(|_| Error::InvalidArgument("invalid or disallowed SAML idp_metadata_url".into()))
}
