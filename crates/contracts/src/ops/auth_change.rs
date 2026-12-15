use super::*;
use crate::secret::mask_secret;

/// The public PUT can target exactly one authority.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum ExternalAuthUpsertReq {
    Settings {
        expected_revision: u64,
        change: ExternalAuthSection,
    },
    ReplaceIssuers(Vec<WorkloadOidcIssuerConfig>),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum ExternalAuthSection {
    Oidc(OidcExternalAuthUpsertReq),
    Saml(SamlExternalAuthUpsertReq),
    Scim(ScimExternalAuthUpsertReq),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControllerExternalAuthUpsertReq {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary_decision: Option<PrimaryDecision>,
    pub expected_revision: u64,
    pub change: ExternalAuthSection,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bootstrap_secrets: Option<ExternalAuthBootstrapSecrets>,
}

/// Internal evidence sent over the Console peer channel only. No provider
/// secret or bearer token is included in the outcome or public configuration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrimaryTransition {
    pub id: String,
    pub expected_revision: u64,
    pub intended: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrimaryDecision {
    Commit(PrimaryTransition),
    Abort(PrimaryTransition),
}

impl PrimaryDecision {
    pub fn transition(&self) -> &PrimaryTransition {
        match self {
            Self::Commit(t) | Self::Abort(t) => t,
        }
    }
}

/// Canonical primary verifier identity. The workload verifier does not
/// authenticate with the interactive client's secret.
pub fn primary_trust(provider: Option<(&str, &str)>) -> model::ChunkId {
    let Some((issuer, client)) = provider else {
        return model::ChunkId::from_bytes(b"disabled");
    };
    model::ChunkId::from_parts([issuer.as_bytes(), b"\0", client.as_bytes()])
}

impl ExternalAuthRuntimeConfig {
    pub fn primary_trust(&self) -> model::ChunkId {
        let o = &self.config.oidc;
        primary_trust(
            o.enabled
                .then_some((o.issuer_url.as_str(), o.client_id.as_str())),
        )
    }

    pub fn primary_change(&self, next: &Self) -> Result<Option<String>> {
        if self.config.oidc == next.config.oidc
            && self.oidc_client_secret == next.oidc_client_secret
        {
            return Ok(None);
        }
        // Bind the normalized effective replacement including secret rotation.
        let secret = next
            .oidc_client_secret
            .as_ref()
            .map(|s| model::ChunkId::from_bytes(s.expose_secret().as_bytes()).0);
        let normalized =
            serde_json::to_vec(&(&next.config.oidc, secret)).map_err(Error::backend)?;
        Ok(Some(model::hex::encode(
            &model::ChunkId::from_bytes(&normalized).0,
        )))
    }
}

impl ExternalAuthConfig {
    pub fn next_revision(&self) -> Result<u64> {
        self.revision
            .checked_add(1)
            .ok_or_else(|| Error::Conflict("external auth revision exhausted".into()))
    }
}

impl ControllerExternalAuthUpsertReq {
    pub fn validate(&self) -> Result<()> {
        match &self.change {
            ExternalAuthSection::Oidc(o) => validate_external_auth_fields(o, &Default::default())?,
            ExternalAuthSection::Saml(s) => validate_external_auth_fields(&Default::default(), s)?,
            ExternalAuthSection::Scim(_) => {}
        }
        if let Some(b) = &self.bootstrap_secrets {
            b.validate()?;
        }
        Ok(())
    }

    /// Re-evaluate against the exact Controller preimage at proposal and apply.
    pub fn merge_at_writer(
        self,
        current: ExternalAuthRuntimeConfig,
        now_ms: u64,
        console: bool,
    ) -> Result<ExternalAuthRuntimeConfig> {
        let decision = self.primary_decision.clone();
        let expected = self.expected_revision;
        let next = self.merge(current.clone(), now_ms)?;
        if let Some(d) = &decision {
            let t = d.transition();
            if !console
                || t.id.len() != 32
                || !t
                    .id
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"-_".contains(&c))
                || t.intended.len() != 64
                || !t.intended.bytes().all(|c| c.is_ascii_hexdigit())
                || current
                    .primary_decision
                    .as_ref()
                    .is_some_and(|old| old.transition().id == t.id)
            {
                return Err(Error::Unauthorized);
            }
        }
        match (decision, current.primary_change(&next)?) {
            (None, None) => {}
            (Some(PrimaryDecision::Commit(t)), Some(digest))
                if t.expected_revision == expected && t.intended == digest => {}
            (Some(PrimaryDecision::Abort(t)), None) if t.expected_revision <= expected => {}
            _ => return Err(Error::Unauthorized),
        }
        Ok(next)
    }

    /// Pure transition. Only the controller may commit the resulting snapshot.
    pub fn merge(
        self,
        mut current: ExternalAuthRuntimeConfig,
        now_ms: u64,
    ) -> Result<ExternalAuthRuntimeConfig> {
        self.validate()?;
        let cfg = &mut current.config;
        if cfg.revision != self.expected_revision {
            return Err(Error::Conflict(
                "external auth settings changed, reload before saving".into(),
            ));
        }
        cfg.revision = cfg.next_revision()?;
        cfg.updated_at_ms = now_ms;
        if let Some(decision) = self.primary_decision {
            let abort = matches!(decision, PrimaryDecision::Abort(_));
            current.primary_decision = Some(decision);
            // Consume a revision even on abort. A delayed commit carrying the
            // original expected revision can never become valid again.
            if abort {
                return Ok(current);
            }
        }
        let bootstrap = self.bootstrap_secrets.unwrap_or_default();
        if current.oidc_client_secret.is_none() {
            current.oidc_client_secret = bootstrap.oidc_client_secret.filter(|s| !s.is_empty());
        }
        if current.scim_static_bearer_token.is_none() && cfg.scim.token_masked.is_none() {
            current.scim_static_bearer_token =
                bootstrap.scim_static_bearer_token.filter(|s| !s.is_empty());
            cfg.scim.token_masked = current
                .scim_static_bearer_token
                .as_ref()
                .map(|s| mask_secret(s.expose_secret()));
        }
        match self.change {
            ExternalAuthSection::Oidc(o) => {
                let (config, secret) = o.into_config_and_secret();
                if let Some(secret) = secret {
                    current.oidc_client_secret = Some(secret);
                }
                cfg.oidc = config;
            }
            ExternalAuthSection::Saml(s) => {
                let trim =
                    |s: Option<String>| s.map(|v| v.trim().to_owned()).filter(|v| !v.is_empty());
                cfg.saml = SamlExternalAuthConfig {
                    enabled: s.enabled,
                    idp_metadata_url: trim(s.idp_metadata_url),
                    idp_metadata_xml: trim(s.idp_metadata_xml),
                    sp_entity_id: trim(s.sp_entity_id),
                    acs_url: None,
                };
            }
            ExternalAuthSection::Scim(s) => cfg.scim.enabled = s.enabled,
        }
        cfg.oidc.client_secret_masked = current
            .oidc_client_secret
            .as_ref()
            .map(|s| mask_secret(s.expose_secret()));
        Ok(current)
    }
}
