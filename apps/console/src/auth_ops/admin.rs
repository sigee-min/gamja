#![forbid(unsafe_code)]
//! Admin-only live External Auth (`OIDC / SAML 2.0 / SCIM 2.0`) settings service: config
//! read/upsert, OIDC discovery probing, and SCIM token rotation through the shared
//! [`ExternalAuthSync`] gate.

use super::sync::ExternalAuthSync;
use contracts::{
    SecretString,
    ops::{
        ControllerExternalAuthUpsertReq, ExternalAuthBootstrapSecrets, ExternalAuthConfig,
        ExternalAuthUpsertReq, OidcDiscoveryTestReq, OidcDiscoveryTestResp, ScimRotateTokenResp,
    },
};
use model::Result;
use std::sync::Arc;
use zeroize::Zeroizing;

/// Admin-only Console service managing live OIDC / SAML 2.0 / SCIM 2.0 settings.
pub struct ConsoleAuthService {
    pub(super) sync: Arc<ExternalAuthSync>,
    public_origin: String,
}

impl ConsoleAuthService {
    pub fn new(sync: Arc<ExternalAuthSync>, public_origin: String) -> Self {
        sync.admin.get_or_init(|| ());
        Self {
            sync,
            public_origin,
        }
    }

    // Startup leaves static providers live until Controller has a saved revision.
    // A section write or token rotation would otherwise make an empty row authoritative.
    fn require_baseline(&self, cfg: &ExternalAuthConfig) -> Result<()> {
        if cfg.revision == 0 {
            let active = self.sync.authority.active_external_auth();
            if active.oidc.is_some() || active.saml.is_some() || active.scim.enabled {
                return Err(model::Error::Conflict(
                    "Static authentication is active. Initialize Controller with the complete provider settings before editing.".into(),
                ));
            }
        }
        Ok(())
    }

    pub async fn get_config(&self) -> Result<ExternalAuthConfig> {
        let mut cfg = self.sync.backend.get_config().await?;
        self.require_baseline(&cfg)?;
        let issuers = self.sync.authority.list_workload_oidc_issuers().await?;
        cfg.workload_oidc_issuers = issuers;
        self.apply_endpoints(&mut cfg);
        Ok(cfg)
    }

    pub async fn upsert_config(&self, req: ExternalAuthUpsertReq) -> Result<ExternalAuthConfig> {
        let _gate = self.sync.sync_gate.lock().await;
        let (expected_revision, change) = match req {
            ExternalAuthUpsertReq::ReplaceIssuers(issuers) => {
                let mut cfg = self.sync.backend.get_config().await?;
                cfg.workload_oidc_issuers = self
                    .sync
                    .authority
                    .replace_admin_issuers(issuers, || self.sync.backend.get_runtime_config())
                    .await?;
                self.apply_endpoints(&mut cfg);
                return Ok(cfg);
            }
            ExternalAuthUpsertReq::Settings {
                expected_revision,
                change,
            } => (expected_revision, change),
        };
        let mut request = ControllerExternalAuthUpsertReq {
            primary_decision: None,
            expected_revision,
            change,
            bootstrap_secrets: Some(ExternalAuthBootstrapSecrets {
                oidc_client_secret: self
                    .sync
                    .secrets
                    .oidc_secret()
                    .map(|s| SecretString::new(s.as_str())),
                scim_static_bearer_token: self
                    .sync
                    .secrets
                    .scim_token()
                    .map(|s| SecretString::new(s.as_str())),
            }),
        };
        // Validate the candidate before proposing it. Raft compares again at commit.
        let current = self.sync.recover_primary().await?;
        self.require_baseline(&current.config)?;
        let candidate = request
            .clone()
            .merge(current.clone(), model::time::now_ms())?;
        self.sync.state_from_runtime(&candidate).await?;
        // Issuers have their own revision. Read them before the settings CAS so a
        // pending replacement cannot report a conflict after settings have committed.
        let issuers = self.sync.authority.list_workload_oidc_issuers().await?;
        if let Some(intended) = current.primary_change(&candidate)? {
            let proof = self
                .sync
                .authority
                .begin_primary_transition(expected_revision, intended)
                .await?;
            request.primary_decision = Some(contracts::ops::auth::PrimaryDecision::Commit(proof));
        }
        let proposed = request.primary_decision.clone();
        self.sync.backend.upsert_config(request).await?;

        // Re-read Controller's authoritative runtime snapshot and apply BOTH settings and
        // credentials from that single snapshot before marking it `last_synced`. This prevents
        // a concurrent write from another Console between upsert and runtime read from leaving
        // this Console serving stale request settings while skipping subsequent syncs.
        let runtime = self.sync.backend.get_runtime_config().await?;
        if proposed.is_some() && runtime.primary_decision == proposed {
            self.sync.authority.finish_primary(&runtime).await?;
        }
        let mut saved = runtime.masked();
        self.sync.apply_runtime_snapshot(runtime).await?;
        saved.workload_oidc_issuers = issuers;
        self.apply_endpoints(&mut saved);
        Ok(saved)
    }

    pub async fn test_oidc_discovery(
        &self,
        req: OidcDiscoveryTestReq,
    ) -> Result<OidcDiscoveryTestResp> {
        req.validate()?;
        Ok(self
            .sync
            .authority
            .test_oidc_discovery(&req.issuer_url)
            .await)
    }

    pub async fn rotate_scim_token(&self) -> Result<ScimRotateTokenResp> {
        let _gate = self.sync.sync_gate.lock().await;
        self.require_baseline(&self.sync.backend.get_config().await?)?;
        let resp = self.sync.backend.rotate_scim_token().await?;

        let new_token = Zeroizing::new(resp.token.clone());
        let mut next = (*self.sync.authority.active_external_auth()).clone();
        next.scim.static_bearer_token = Some(new_token.clone());
        self.sync.authority.reload_external_auth(next).await?;

        self.sync.secrets.set_scim_token(Some(new_token));
        *self.sync.last_synced.lock() = None;
        Ok(resp)
    }

    fn apply_endpoints(&self, cfg: &mut ExternalAuthConfig) {
        let base = self.public_origin.trim_end_matches('/');
        cfg.saml.acs_url = Some(format!("{base}/auth/saml/acs"));
        cfg.scim.scim_endpoint = Some(format!("{base}/scim/v2"));
    }
}
