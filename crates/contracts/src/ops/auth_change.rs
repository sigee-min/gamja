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
    pub expected_revision: u64,
    pub change: ExternalAuthSection,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bootstrap_secrets: Option<ExternalAuthBootstrapSecrets>,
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
