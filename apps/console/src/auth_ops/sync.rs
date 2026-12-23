#![forbid(unsafe_code)]
//! Controller -> `Authority` external-auth (`OIDC / SAML 2.0 / SCIM 2.0`) runtime sync shared by
//! both console binaries: each process reloads its in-process `Authority` from the authoritative
//! Controller snapshot at startup and on a jittered periodic tick.

use crate::shared::{controller_unavailable, run_blocking};
use auth::{Authority, ExternalAuthState, OidcConfig, ScimConfig, parse_saml_idp_metadata_xml};
use contracts::ops::ExternalAuthRuntimeConfig;
#[cfg(feature = "admin")]
use contracts::ops::{
    ControllerExternalAuthUpsertReq, ExternalAuthConfig, ExternalAuthSection,
    ScimExternalAuthUpsertReq, ScimRotateTokenResp, auth::PrimaryDecision,
};
use model::{Error, Result};
use std::{sync::Arc, time::Duration};
use transport::ControllerClient;
use zeroize::Zeroizing;

/// Default interval between periodic Controller external-auth refresh ticks.
pub const DEFAULT_AUTH_SYNC_INTERVAL: Duration = Duration::from_secs(15);

/// Test-side handle releasing and awaiting the first periodic external-auth sync tick.
#[cfg(feature = "admin")]
#[doc(hidden)]
pub struct AuthSyncGate {
    release_tx: tokio::sync::watch::Sender<bool>,
    done_rx: tokio::sync::watch::Receiver<u64>,
}

/// Worker-side endpoint consumed by `ConsoleAdminNode::start_with_listener_and_auth_sync_gate`.
#[cfg(feature = "admin")]
#[doc(hidden)]
pub struct AuthSyncWorkerGate {
    release_rx: tokio::sync::watch::Receiver<bool>,
    done_tx: tokio::sync::watch::Sender<u64>,
}

#[cfg(feature = "admin")]
impl AuthSyncGate {
    pub fn pair() -> (Self, AuthSyncWorkerGate) {
        let (release_tx, release_rx) = tokio::sync::watch::channel(false);
        let (done_tx, done_rx) = tokio::sync::watch::channel(0);
        (
            Self {
                release_tx,
                done_rx,
            },
            AuthSyncWorkerGate {
                release_rx,
                done_tx,
            },
        )
    }

    pub fn release_first_tick(&self) {
        let _ = self.release_tx.send(true);
    }

    pub async fn wait_tick_done(&self, count: u64) -> Result<()> {
        let mut rx = self.done_rx.clone();
        rx.wait_for(|&v| v >= count).await.map_err(|_| {
            Error::ResourceExhausted("auth sync loop exited before completing expected tick".into())
        })?;
        Ok(())
    }
}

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

#[cfg(feature = "admin")]
#[derive(Clone, Default)]
pub(super) struct CachedAuthSecrets {
    pub(super) oidc: Option<Zeroizing<String>>,
    pub(super) scim: Option<Zeroizing<String>>,
}

/// Live external-auth state synchronizer; the Admin Console's `ConsoleAuthService` mutates
/// Controller state through the same gate so sync ticks never interleave with admin writes.
pub struct ExternalAuthSync {
    #[cfg(feature = "admin")]
    pub(super) admin: std::sync::OnceLock<()>,
    pub(super) authority: Arc<Authority>,
    controller: Option<ControllerClient>,
    pub(super) allow_insecure_loopback: bool,
    #[cfg(feature = "admin")]
    pub(super) secrets: parking_lot::Mutex<CachedAuthSecrets>,
    pub(super) sync_gate: tokio::sync::Mutex<()>,
    pub(super) last_synced: parking_lot::Mutex<Option<ExternalAuthRuntimeConfig>>,
}

impl ExternalAuthSync {
    pub fn new(
        authority: Arc<Authority>,
        controller: Option<ControllerClient>,
        allow_insecure_loopback: bool,
    ) -> Self {
        #[cfg(feature = "admin")]
        let secrets = {
            let active = authority.active_external_auth();
            let oidc = active.oidc.as_ref().and_then(|o| o.client_secret.clone());
            let scim = active.scim.static_bearer_token.clone();
            parking_lot::Mutex::new(CachedAuthSecrets { oidc, scim })
        };
        Self {
            #[cfg(feature = "admin")]
            admin: Default::default(),
            authority,
            controller,
            allow_insecure_loopback,
            #[cfg(feature = "admin")]
            secrets,
            sync_gate: tokio::sync::Mutex::new(()),
            last_synced: parking_lot::Mutex::new(None),
        }
    }

    async fn run_controller<T, F>(&self, label: &'static str, f: F) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce(ControllerClient) -> Result<T> + Send + 'static,
    {
        let ctrl = self.controller.clone().ok_or_else(controller_unavailable)?;
        run_blocking(label, move || f(ctrl)).await
    }

    #[cfg(feature = "admin")]
    pub(super) async fn get_config(&self) -> Result<ExternalAuthConfig> {
        self.run_controller("auth config worker failed", |c| c.get_external_auth())
            .await
    }

    pub(super) async fn get_runtime_config(&self) -> Result<ExternalAuthRuntimeConfig> {
        self.run_controller("auth runtime config worker failed", |c| {
            c.get_external_auth_runtime()
        })
        .await
    }

    #[cfg(feature = "admin")]
    pub(super) async fn upsert_config(
        &self,
        req: ControllerExternalAuthUpsertReq,
    ) -> Result<ExternalAuthConfig> {
        if self.admin.get().is_some() {
            Box::pin(self.withdraw_changed(&req)).await?;
        }
        self.run_controller("auth upsert worker failed", move |c| {
            c.upsert_external_auth(&req)
        })
        .await
    }

    /// Stop accepting what a proposal replaces before the Controller commits it. A proposal that
    /// keeps the registration interrupts nobody.
    #[cfg(feature = "admin")]
    async fn withdraw_changed(&self, req: &ControllerExternalAuthUpsertReq) -> Result<()> {
        let current = self.get_runtime_config().await?;
        let next = req.clone().merge(current.clone(), model::time::now_ms())?;
        if (&next.config.oidc, &next.config.saml) == (&current.config.oidc, &current.config.saml) {
            return Ok(());
        }
        let (state, ..) = self.state_from_runtime(&next).await?;
        self.authority
            .withdraw_changed_registration(current.config.revision, &state)
            .await
    }

    /// Register the static providers of a deployment that runs without a Controller. Until that
    /// succeeds this console offers no external sign-in; everything else goes on.
    #[cfg(feature = "admin")]
    pub(crate) async fn register_static(&self) {
        let active = self.authority.active_external_auth();
        let Err(err) = self.authority.publish_static_registration(&active).await else {
            return;
        };
        model::log::warn(
            "gamja-console",
            "provider registration failed; external sign-in is off until a restart registers",
            &[model::log::Field::display("error", &err)],
        );
        let mut closed = (*active).clone();
        (closed.oidc, closed.saml) = (None, None);
        if let Err(err) = self.authority.reload_external_auth(closed).await {
            model::log::warn(
                "gamja-console",
                "static providers could not be turned off",
                &[model::log::Field::display("error", &err)],
            );
        }
    }

    /// Register the providers of the state applied last, if any.
    async fn publish_synced(&self) -> Result<()> {
        let revision = self.last_synced.lock().as_ref().map(|r| r.config.revision);
        match revision {
            Some(revision) => {
                let active = self.authority.active_external_auth();
                self.publish(revision, &active).await
            }
            None => Ok(()),
        }
    }

    /// Only the admin console registers providers, from a configuration the Controller answered
    /// for; every other process reads.
    async fn publish(&self, revision: u64, state: &ExternalAuthState) -> Result<()> {
        #[cfg(feature = "admin")]
        if self.admin.get().is_some() {
            return self.authority.publish_registration(revision, state).await;
        }
        let _ = (revision, state);
        Ok(())
    }

    #[cfg(feature = "admin")]
    pub(super) async fn rotate_scim_token(&self) -> Result<ScimRotateTokenResp> {
        self.run_controller("scim rotate worker failed", |c| c.rotate_scim_token())
            .await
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
        let runtime = self.get_runtime_config().await?;
        if self.last_synced.lock().as_ref() != Some(&runtime) {
            if !runtime.is_uninitialized() {
                self.apply_runtime_snapshot(runtime).await?;
                return Ok(true);
            }
            // The Controller answered that it has none: the static providers stay.
            *self.last_synced.lock() = Some(runtime);
        }
        self.publish_synced().await?;
        Ok(false)
    }

    // The admin service installs the sole recovery writer. User Console
    // replicas only project the Controller's durable runtime.
    #[cfg(feature = "admin")]
    pub(super) async fn recover_primary(&self) -> Result<ExternalAuthRuntimeConfig> {
        if self.admin.get().is_none() {
            return self.get_runtime_config().await;
        }
        let pending = self.authority.pending_primary().await?;
        let mut runtime = self.get_runtime_config().await?;
        if let Some(transition) = pending {
            let matches = |r: &ExternalAuthRuntimeConfig| {
                r.primary_decision.as_ref().map(PrimaryDecision::transition) == Some(&transition)
            };
            if !matches(&runtime) {
                // Reading the old revision does not prove non-commit. Consume it
                // in Raft so that even an in-flight proposal must lose the CAS.
                self.upsert_config(ControllerExternalAuthUpsertReq {
                    expected_revision: runtime.config.revision,
                    change: ExternalAuthSection::Oidc(Default::default()),
                    bootstrap_secrets: None,
                    primary_decision: Some(PrimaryDecision::Abort(transition.clone())),
                })
                .await?;
                runtime = self.get_runtime_config().await?;
                if !matches(&runtime) {
                    return Err(Error::Conflict("primary resolution not confirmed".into()));
                }
            }
            self.authority.finish_primary(&runtime).await?;
        }
        // A withdrawal at the current revision belongs to a change that may still commit. Consume
        // the revision, as for an open primary transition, so that it cannot.
        let revision = runtime.config.revision;
        if self.authority.registration_change_open(revision)? {
            let enabled = runtime.config.scim.enabled;
            self.upsert_config(ControllerExternalAuthUpsertReq {
                expected_revision: revision,
                change: ExternalAuthSection::Scim(ScimExternalAuthUpsertReq { enabled }),
                bootstrap_secrets: None,
                primary_decision: None,
            })
            .await?;
            runtime = self.get_runtime_config().await?;
        }
        Ok(runtime)
    }

    /// Spawn a periodic background refresh loop syncing Controller external-auth state
    /// into `Authority` while preserving last-known-good state on transient outages.
    pub fn spawn_sync_loop(self: &Arc<Self>, interval: Duration) -> ExternalAuthSyncHandle {
        self.spawn_sync_loop_inner(interval, None)
    }

    #[cfg(feature = "admin")]
    pub(crate) fn spawn_sync_loop_with_gate(
        self: &Arc<Self>,
        interval: Duration,
        gate: AuthSyncWorkerGate,
    ) -> ExternalAuthSyncHandle {
        self.spawn_sync_loop_inner(interval, Some((gate.release_rx, gate.done_tx)))
    }

    fn spawn_sync_loop_inner(
        self: &Arc<Self>,
        interval: Duration,
        mut gate: Option<(
            tokio::sync::watch::Receiver<bool>,
            tokio::sync::watch::Sender<u64>,
        )>,
    ) -> ExternalAuthSyncHandle {
        let (stop_tx, mut stop_rx) = tokio::sync::watch::channel(false);
        let svc = Arc::clone(self);
        let mut schedule = model::JitterSchedule::new_default(interval);
        let task = tokio::spawn(async move {
            // Initial startup sync runs synchronously; desynchronize the first periodic
            // refresh with a randomized phase, then keep the `±20%` jittered cadence.
            let mut wait = schedule.initial_phase();
            let mut first = true;
            // Register before the first wait: external sign-in is refused until then.
            // It registers only; recovery and refresh stay with the ticks below.
            let registered = {
                let _gate = svc.sync_gate.lock().await;
                svc.publish_synced().await
            };
            if let Err(err) = registered {
                model::log::warn(
                    "gamja-console",
                    "provider registration failed; external sign-in waits for the next sync",
                    &[model::log::Field::display("error", &err)],
                );
            }
            loop {
                let wait_tick = async {
                    if first && let Some((release_rx, _)) = &mut gate {
                        let _ = release_rx.wait_for(|&released| released).await;
                    } else {
                        tokio::time::sleep(wait).await;
                    }
                };
                tokio::select! {
                    biased;
                    _ = transport::wait_for_shutdown_signal(&mut stop_rx) => break,
                    () = wait_tick => {
                        first = false;
                        wait = schedule.next_interval();
                        if let Err(err) = svc.sync_from_backend().await {
                            model::log::warn(
                                "gamja-console",
                                "periodic external auth sync failed; preserving last-known-good state",
                                &[model::log::Field::display("error", &err)],
                            );
                        }
                        if let Some((_, done_tx)) = &gate {
                            done_tx.send_modify(|n| *n += 1);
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
        let (next_state, _oidc_secret, _scim_token) = self.state_from_runtime(&runtime).await?;
        // Boxed: it is held across the registration and then moved into the reload.
        let next_state = Box::new(next_state);
        self.publish(runtime.config.revision, &next_state).await?;
        self.authority.reload_external_auth(*next_state).await?;
        #[cfg(feature = "admin")]
        {
            *self.secrets.lock() = CachedAuthSecrets {
                oidc: _oidc_secret,
                scim: _scim_token,
            };
        }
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
