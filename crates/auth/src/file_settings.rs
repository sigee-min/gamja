//! Shared serializable authentication file-settings schemas and [`Config`] builders.

use crate::{AuthNetworkConfig, AuthSessionLimits, Config, OidcConfig, SamlConfig, SamlCore, oidc};
use contracts::{
    ops::WorkloadOidcIssuerConfig, serde_defaults::default_public_origin,
    validation::reject_trusted_proxies,
};
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::{fs::File, io::Read, net::IpAddr, path::PathBuf, time::Duration};
use zeroize::Zeroizing;

const MAX_SAML_CERT_BYTES: usize = 32 * 1024;
const MAX_BOOTSTRAP_PASSWORD_BYTES: usize = 4096;

/// Minimal OIDC token-verification settings for resource-server gateways (`gw-registry`, `gw-webdav`).
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OidcVerifierSettings {
    pub issuer: String,
    pub client_id: String,
    #[serde(default)]
    pub allowed_algorithms: Vec<String>,
    #[serde(default)]
    pub approved_endpoint_origins: Vec<String>,
}

/// Interactive OIDC client settings (`console` / full [`AuthFileSettings`]).
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OidcFileSettings {
    pub issuer: String,
    pub client_id: String,
    #[serde(default)]
    pub client_secret_env: Option<String>,
    #[serde(default)]
    pub client_secret_post: bool,
    #[serde(default)]
    pub allowed_algorithms: Vec<String>,
    #[serde(default)]
    pub scopes: Vec<String>,
    #[serde(default)]
    pub approved_endpoint_origins: Vec<String>,
}

/// File-based SAML 2.0 Service Provider settings.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(from = "SamlFileSettingsWire")]
pub struct SamlFileSettings {
    #[serde(flatten)]
    pub core: SamlCore,
    #[serde(default)]
    pub idp_certificate_pem: Option<String>,
    #[serde(default)]
    pub idp_certificate_file: Option<PathBuf>,
    #[serde(default)]
    pub clock_skew_seconds: Option<u64>,
}

#[derive(Deserialize)]
struct SamlFileSettingsWire {
    #[serde(flatten)]
    core: SamlCore,
    #[serde(default)]
    idp_certificate_pem: Option<String>,
    #[serde(default)]
    idp_certificate_file: Option<PathBuf>,
    #[serde(default)]
    clock_skew_seconds: Option<u64>,
    #[serde(flatten)]
    _deny_unknown: contracts::validation::RejectUnknownFields,
}

impl From<SamlFileSettingsWire> for SamlFileSettings {
    fn from(w: SamlFileSettingsWire) -> Self {
        Self {
            core: w.core,
            idp_certificate_pem: w.idp_certificate_pem,
            idp_certificate_file: w.idp_certificate_file,
            clock_skew_seconds: w.clock_skew_seconds,
        }
    }
}

/// File-based SCIM 2.0 provisioning settings.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ScimFileSettings {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub bearer_token_env: Option<String>,
}

/// Self-contained `[auth]` settings block carrying origin fields directly inside `[auth]`
/// (`gw-s3`, `gw-table`, `gw-sqs`, `gw-function`, `gw-rdb`). `trusted_proxy_ips` /
/// `trusted_proxy_cidrs` exist only to fail boot closed when set, including at direct
/// config validation: edge-fronted gateways trust forwarded headers only from `PeerRole::Edge`.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OriginAuthFileSettings {
    #[serde(default = "default_public_origin")]
    pub public_origin: String,
    #[serde(default)]
    pub allow_insecure_loopback: bool,
    #[serde(default)]
    pub trusted_proxy_ips: Vec<IpAddr>,
    #[serde(default)]
    pub trusted_proxy_cidrs: Vec<String>,
}

impl Default for OriginAuthFileSettings {
    fn default() -> Self {
        Self {
            public_origin: default_public_origin(),
            allow_insecure_loopback: false,
            trusted_proxy_ips: Vec::new(),
            trusted_proxy_cidrs: Vec::new(),
        }
    }
}

impl OriginAuthFileSettings {
    /// Validate and build a [`Config`] from this self-contained `[auth]` block.
    pub fn to_auth_config(&self) -> Result<Config> {
        reject_trusted_proxies(&self.trusted_proxy_ips, &self.trusted_proxy_cidrs, false)?;
        let network =
            AuthNetworkConfig::from_parts(&self.public_origin, self.allow_insecure_loopback, None)?;
        build_auth_config_inner(network, AuthConfigParts::default())
    }
}

/// `[auth]` settings block for token-verifying gateways and the `id-vault` auth front door
/// (`gw-registry`, `gw-webdav`, `gamja-id`): verifier OIDC only, never bootstrap seeding.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct VerifierAuthFileSettings {
    #[serde(default)]
    pub oidc: Option<OidcVerifierSettings>,
}

impl VerifierAuthFileSettings {
    /// Validate and build a [`Config`] using top-level gateway origin/proxy settings.
    pub fn to_auth_config(&self, network: AuthNetworkConfig) -> Result<Config> {
        build_auth_config_inner(
            network,
            AuthConfigParts {
                oidc: self.oidc.as_ref().map(OidcBuildInput::from_verifier),
                ..Default::default()
            },
        )
    }
}

/// Canonical full `[auth]` file settings (OIDC client, SAML, SCIM, bootstrap admin,
/// and session/credential TTL bounds).
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AuthFileSettings {
    #[serde(default)]
    pub oidc: Option<OidcFileSettings>,
    #[serde(default)]
    pub saml: Option<SamlFileSettings>,
    #[serde(default)]
    pub scim: Option<ScimFileSettings>,
    #[serde(default)]
    pub bootstrap_admin_password_env: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bootstrap_admin_password_file: Option<PathBuf>,
    #[serde(default, skip_serializing)]
    pub bootstrap_admin_password: Option<contracts::SecretString>,
    #[serde(default)]
    pub workload_oidc_issuers: Vec<WorkloadOidcIssuerConfig>,
    #[serde(default = "AuthSessionLimits::default_session_ttl_secs")]
    pub session_ttl_seconds: u64,
    #[serde(default = "AuthSessionLimits::default_credential_max_ttl_secs")]
    pub credential_max_ttl_seconds: u64,
}

impl Default for AuthFileSettings {
    fn default() -> Self {
        Self {
            oidc: None,
            saml: None,
            scim: None,
            bootstrap_admin_password_env: None,
            bootstrap_admin_password_file: None,
            bootstrap_admin_password: None,
            workload_oidc_issuers: Vec::new(),
            session_ttl_seconds: AuthSessionLimits::DEFAULT_SESSION_TTL_SECS,
            credential_max_ttl_seconds: AuthSessionLimits::DEFAULT_CREDENTIAL_MAX_TTL_SECS,
        }
    }
}

impl AuthFileSettings {
    /// Validate and build a [`Config`] using top-level gateway origin/proxy settings.
    pub fn to_auth_config(&self, network: AuthNetworkConfig) -> Result<Config> {
        build_auth_config_inner(
            network,
            AuthConfigParts {
                oidc: self.oidc.as_ref().map(OidcBuildInput::from_client),
                saml: self.saml.as_ref(),
                scim: self.scim.as_ref(),
                bootstrap_admin_password: self
                    .bootstrap_admin_password
                    .as_ref()
                    .map(contracts::SecretString::expose_secret),
                bootstrap_admin_password_file: self.bootstrap_admin_password_file.as_ref(),
                bootstrap_admin_password_env: self.bootstrap_admin_password_env.as_deref(),
                workload_oidc_issuers: &self.workload_oidc_issuers,
                session_ttl_seconds: Some(self.session_ttl_seconds),
                credential_max_ttl_seconds: Some(self.credential_max_ttl_seconds),
            },
        )
    }
}

#[derive(Default)]
struct AuthConfigParts<'a> {
    oidc: Option<OidcBuildInput<'a>>,
    saml: Option<&'a SamlFileSettings>,
    scim: Option<&'a ScimFileSettings>,
    bootstrap_admin_password: Option<&'a str>,
    bootstrap_admin_password_file: Option<&'a PathBuf>,
    bootstrap_admin_password_env: Option<&'a str>,
    workload_oidc_issuers: &'a [WorkloadOidcIssuerConfig],
    session_ttl_seconds: Option<u64>,
    credential_max_ttl_seconds: Option<u64>,
}

struct OidcBuildInput<'a> {
    issuer: &'a str,
    client_id: &'a str,
    client_secret_env: Option<&'a str>,
    client_secret_post: bool,
    allowed_algorithms: &'a [String],
    scopes: &'a [String],
    approved_endpoint_origins: &'a [String],
}

impl<'a> OidcBuildInput<'a> {
    fn from_verifier(v: &'a OidcVerifierSettings) -> Self {
        Self {
            issuer: &v.issuer,
            client_id: &v.client_id,
            client_secret_env: None,
            client_secret_post: false,
            allowed_algorithms: &v.allowed_algorithms,
            scopes: &[],
            approved_endpoint_origins: &v.approved_endpoint_origins,
        }
    }

    fn from_client(c: &'a OidcFileSettings) -> Self {
        Self {
            issuer: &c.issuer,
            client_id: &c.client_id,
            client_secret_env: c.client_secret_env.as_deref(),
            client_secret_post: c.client_secret_post,
            allowed_algorithms: &c.allowed_algorithms,
            scopes: &c.scopes,
            approved_endpoint_origins: &c.approved_endpoint_origins,
        }
    }
}

fn build_auth_config_inner(
    network: AuthNetworkConfig,
    parts: AuthConfigParts<'_>,
) -> Result<Config> {
    let mut cfg = Config::from_network(network);
    if let Some(secs) = parts.session_ttl_seconds {
        cfg.limits.session_ttl = Duration::from_secs(secs);
    }
    if let Some(secs) = parts.credential_max_ttl_seconds {
        cfg.limits.credential_max_ttl = Duration::from_secs(secs);
    }
    if let Some(oidc) = parts.oidc {
        cfg.providers.oidc = Some(build_oidc_config(oidc)?);
    }
    cfg.providers.seed_workload_oidc_issuers = oidc::validate_workload_issuer_list(
        parts.workload_oidc_issuers,
        cfg.network.allow_insecure_loopback,
    )?;
    if let Some(saml) = parts.saml {
        cfg.providers.saml = Some(build_saml_config(saml)?);
    }
    if let Some(scim) = parts.scim {
        cfg.providers.scim.enabled = scim.enabled;
        if let Some(env_name) = &scim.bearer_token_env
            && let Ok(secret) = std::env::var(env_name)
            && !secret.is_empty()
        {
            cfg.providers.scim.static_bearer_token = Some(Zeroizing::new(secret));
        }
    }
    cfg.providers.bootstrap_admin_password = resolve_bootstrap_admin_password(
        parts.bootstrap_admin_password,
        parts.bootstrap_admin_password_file,
        parts.bootstrap_admin_password_env,
    )?;
    cfg.validate()?;
    Ok(cfg)
}

fn build_oidc_config(input: OidcBuildInput<'_>) -> Result<OidcConfig> {
    let mut cfg = OidcConfig::new(input.issuer, input.client_id);
    cfg.client_secret_post = input.client_secret_post;
    cfg.approved_endpoint_origins = input.approved_endpoint_origins.to_vec();
    if !input.scopes.is_empty() {
        cfg.scopes = input.scopes.to_vec();
    }
    if !input.allowed_algorithms.is_empty() {
        cfg.allowed_algorithms = input
            .allowed_algorithms
            .iter()
            .map(|a| oidc::parse_oidc_algorithm(a))
            .collect::<Result<_>>()?;
    }
    if let Some(env_name) = input.client_secret_env
        && let Ok(secret) = std::env::var(env_name)
        && !secret.is_empty()
    {
        cfg.client_secret = Some(Zeroizing::new(secret));
    }
    Ok(cfg)
}

fn build_saml_config(saml: &SamlFileSettings) -> Result<SamlConfig> {
    let pem = if let Some(inline) = &saml.idp_certificate_pem {
        inline.clone()
    } else if let Some(path) = &saml.idp_certificate_file {
        let mut raw = Vec::new();
        File::open(path)?
            .take((MAX_SAML_CERT_BYTES + 1) as u64)
            .read_to_end(&mut raw)?;
        if raw.len() > MAX_SAML_CERT_BYTES {
            return Err(Error::InvalidArgument(
                "SAML certificate exceeds 32 KiB".into(),
            ));
        }
        String::from_utf8(raw)
            .map_err(|e| Error::invalid_input("SAML certificate must be UTF-8", e))?
    } else {
        return Err(Error::InvalidArgument(
            "SAML requires idp_certificate_pem or idp_certificate_file".into(),
        ));
    };
    Ok(SamlConfig {
        core: saml.core.clone(),
        idp_certificate_pem: pem,
        clock_skew_secs: saml.clock_skew_seconds.unwrap_or(60),
    })
}

fn resolve_bootstrap_admin_password(
    inline: Option<&str>,
    file: Option<&PathBuf>,
    env_name: Option<&str>,
) -> Result<Option<Zeroizing<String>>> {
    if let Some(pw) = inline
        && !pw.is_empty()
    {
        return Ok(Some(Zeroizing::new(pw.to_owned())));
    }
    if let Some(path) = file {
        if path.is_file() {
            let mut raw = Zeroizing::new(Vec::new());
            File::open(path)?
                .take((MAX_BOOTSTRAP_PASSWORD_BYTES + 1) as u64)
                .read_to_end(&mut raw)?;
            if raw.len() > MAX_BOOTSTRAP_PASSWORD_BYTES {
                return Err(Error::InvalidArgument(
                    "bootstrap admin password file exceeds 4 KiB".into(),
                ));
            }
            let text = std::str::from_utf8(&raw).map_err(|_| {
                Error::InvalidArgument("bootstrap password file must be UTF-8".into())
            })?;
            let trimmed = text.trim_end_matches(&['\r', '\n'][..]);
            if !trimmed.is_empty() {
                return Ok(Some(Zeroizing::new(trimmed.to_owned())));
            }
        }
        return Ok(None);
    }
    if let Some(env_name) = env_name
        && let Ok(secret) = std::env::var(env_name)
        && !secret.is_empty()
    {
        return Ok(Some(Zeroizing::new(secret)));
    }
    Ok(None)
}

