#![forbid(unsafe_code)]
//! Canonical live External Auth (`OIDC / SAML 2.0 / SCIM 2.0`) configuration DTOs.

use crate::secret::SecretString;
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::{collections::HashSet, fmt};

/// Maximum number of configured Workload OIDC / JWT federated issuers.
pub const MAX_WORKLOAD_OIDC_ISSUERS: usize = 16;

/// Maximum number of configured audiences per Workload OIDC issuer.
pub const MAX_WORKLOAD_OIDC_AUDIENCES: usize = 16;

/// Maximum serialized pinned JWKS document size in bytes (64 KiB, matching `pki::jwks::MAX_JWKS_BYTES`).
pub const MAX_WORKLOAD_OIDC_JWKS_BYTES: usize = 64 * 1024;
pub use super::auth_alg::{MAX_WORKLOAD_OIDC_ALGORITHMS, WorkloadOidcAlgorithm};

/// The issuer is the cluster trust anchor. Kubernetes binds namespace and
/// service account into the subject of a projected service account token.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperatorBinding {
    pub cluster_uid: String,
    pub namespace: String,
    pub service_account: String,
    pub audience: String,
    pub account: String,
    pub role_arn: String,
}
impl OperatorBinding {
    pub fn subject(&self) -> String {
        format!(
            "system:serviceaccount:{}:{}",
            self.namespace, self.service_account
        )
    }
}

/// Federated Workload OIDC / JWT issuer configuration for STS `AssumeRoleWithWebIdentity`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkloadOidcIssuerConfig {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub operator_bindings: Vec<OperatorBinding>,
    pub name: String,
    pub issuer_url: String,
    #[serde(default)]
    pub audiences: Vec<String>,
    #[serde(default)]
    pub allowed_algorithms: Vec<String>,
    #[serde(default)]
    pub jwks_uri_override: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pinned_jwks: Option<String>,
    #[serde(default)]
    pub enabled: bool,
}

impl WorkloadOidcIssuerConfig {
    /// Return a trimmed copy with blank `jwks_uri_override` collapsed to `None`.
    pub fn normalized(&self) -> Self {
        Self {
            operator_bindings: self.operator_bindings.clone(),
            name: self.name.trim().to_owned(),
            issuer_url: self.issuer_url.trim().to_owned(),
            audiences: self.audiences.iter().map(|a| a.trim().to_owned()).collect(),
            allowed_algorithms: self.allowed_algorithms.clone(),
            jwks_uri_override: self
                .jwks_uri_override
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned),
            pinned_jwks: self.pinned_jwks.as_deref().map(|s| s.trim().to_owned()),
            enabled: self.enabled,
        }
    }
}

/// Supported OIDC provider presets for console configuration.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OidcPreset {
    #[default]
    Custom,
    Okta,
    Google,
    Entra,
    Keycloak,
}

impl OidcPreset {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Custom => "custom",
            Self::Okta => "okta",
            Self::Google => "google",
            Self::Entra => "entra",
            Self::Keycloak => "keycloak",
        }
    }
}

impl fmt::Display for OidcPreset {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

// Snapshot keys are mandatory even when nullable. Explicit deserialization
// distinguishes a present null from a missing Option field.
/// Publicly inspectable OIDC configuration (client secret is always masked).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OidcExternalAuthConfig {
    pub enabled: bool,
    pub preset: OidcPreset,
    pub issuer_url: String,
    pub client_id: String,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    pub client_secret_masked: Option<String>,
    pub admin_claim: String,
    pub admin_value: String,
}

/// Publicly inspectable SAML 2.0 SP/IdP configuration.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SamlExternalAuthConfig {
    pub enabled: bool,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    pub idp_metadata_url: Option<String>,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    pub idp_metadata_xml: Option<String>,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    pub sp_entity_id: Option<String>,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    pub acs_url: Option<String>,
}

/// Publicly inspectable SCIM 2.0 provisioning configuration (bearer token always masked).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScimExternalAuthConfig {
    pub enabled: bool,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    pub token_masked: Option<String>,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    pub scim_endpoint: Option<String>,
}

/// Combined live External Auth configuration returned by Controller and Console Admin APIs.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalAuthConfig {
    pub revision: u64,
    pub oidc: OidcExternalAuthConfig,
    pub saml: SamlExternalAuthConfig,
    pub scim: ScimExternalAuthConfig,
    pub workload_oidc_issuers: Vec<WorkloadOidcIssuerConfig>,
    pub updated_at_ms: u64,
}

/// Internal runtime External Auth snapshot returned strictly to `PeerRole::Console`
/// over mTLS (`GET /v1/ctrl/ops/auth/runtime`).
///
/// Carries the full persisted [`ExternalAuthConfig`] alongside unmasked runtime secrets
/// (`oidc_client_secret`, `scim_static_bearer_token`) redacted in `Debug` and zeroized on `Drop`.
/// Browser-facing Console APIs MUST NEVER expose this type; always use [`ExternalAuthConfig`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalAuthRuntimeConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary_decision: Option<PrimaryDecision>,
    pub config: ExternalAuthConfig,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "crate::secret::serialize_option_exposed"
    )]
    pub oidc_client_secret: Option<SecretString>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "crate::secret::serialize_option_exposed"
    )]
    pub scim_static_bearer_token: Option<SecretString>,
}

impl ExternalAuthRuntimeConfig {
    /// Return the strictly masked browser-safe [`ExternalAuthConfig`] view.
    pub fn masked(&self) -> ExternalAuthConfig {
        self.config.clone()
    }

    /// Return `true` when Controller has never persisted an external-auth revision
    /// and carries no enabled providers or runtime secrets.
    pub fn is_uninitialized(&self) -> bool {
        self.config.revision == 0
            && self.config.updated_at_ms == 0
            && !self.config.oidc.enabled
            && !self.config.saml.enabled
            && !self.config.scim.enabled
            && self.config.workload_oidc_issuers.is_empty()
            && self.oidc_client_secret.is_none()
            && self.scim_static_bearer_token.is_none()
    }
}

/// Upsert payload for OIDC; `client_secret` is zeroized on drop and left untouched when `None`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OidcExternalAuthUpsertReq {
    pub enabled: bool,
    #[serde(default)]
    pub preset: OidcPreset,
    #[serde(default)]
    pub issuer_url: String,
    #[serde(default)]
    pub client_id: String,
    #[serde(default, serialize_with = "crate::secret::serialize_option_exposed")]
    pub client_secret: Option<SecretString>,
    #[serde(default)]
    pub admin_claim: String,
    #[serde(default)]
    pub admin_value: String,
}

impl OidcExternalAuthUpsertReq {
    fn into_config_and_secret(self) -> (OidcExternalAuthConfig, Option<SecretString>) {
        let config = OidcExternalAuthConfig {
            enabled: self.enabled,
            preset: self.preset,
            issuer_url: self.issuer_url.trim().into(),
            client_id: self.client_id.trim().into(),
            admin_claim: self.admin_claim.trim().into(),
            admin_value: self.admin_value.trim().into(),
            client_secret_masked: None,
        };
        (config, self.client_secret.filter(|s| !s.is_empty()))
    }
}

/// Upsert payload for SAML 2.0 configuration.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SamlExternalAuthUpsertReq {
    pub enabled: bool,
    #[serde(default)]
    pub idp_metadata_url: Option<String>,
    #[serde(default)]
    pub idp_metadata_xml: Option<String>,
    #[serde(default)]
    pub sp_entity_id: Option<String>,
}

/// Upsert payload for SCIM 2.0 configuration on the public Console admin PUT boundary.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScimExternalAuthUpsertReq {
    pub enabled: bool,
}

/// Optional active static credentials supplied internally by Console on Controller upsert so the
/// authoritative Controller state machine can seed them ONLY when no value is currently stored.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalAuthBootstrapSecrets {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "crate::secret::serialize_option_exposed"
    )]
    pub oidc_client_secret: Option<SecretString>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "crate::secret::serialize_option_exposed"
    )]
    pub scim_static_bearer_token: Option<SecretString>,
}

impl ExternalAuthBootstrapSecrets {
    pub fn is_empty(&self) -> bool {
        self.oidc_client_secret
            .as_ref()
            .is_none_or(|s| s.expose_secret().is_empty())
            && self
                .scim_static_bearer_token
                .as_ref()
                .is_none_or(|s| s.expose_secret().is_empty())
    }

    pub fn validate(&self) -> Result<()> {
        if let Some(secret) = &self.oidc_client_secret
            && (secret.len() > 1024 || secret.expose_secret().trim().starts_with("****"))
        {
            return Err(Error::InvalidArgument(
                "bootstrap invalid or masked OIDC client_secret".into(),
            ));
        }
        if let Some(tok) = &self.scim_static_bearer_token {
            let raw = tok.expose_secret();
            if !raw.is_empty()
                && (raw.len() < 16 || raw.len() > 256 || raw.chars().any(char::is_control))
            {
                return Err(Error::InvalidArgument(
                    "bootstrap SCIM static_bearer_token must be 16..=256 non-control bytes".into(),
                ));
            }
        }
        Ok(())
    }
}

#[path = "auth_change.rs"]
mod change;
pub use change::{
    ControllerExternalAuthUpsertReq, ExternalAuthSection, ExternalAuthUpsertReq, PrimaryDecision,
    PrimaryTransition, primary_trust,
};

fn validate_external_auth_fields(
    oidc: &OidcExternalAuthUpsertReq,
    saml: &SamlExternalAuthUpsertReq,
) -> Result<()> {
    validate_http_url_opt(&oidc.issuer_url, oidc.enabled, "OIDC issuer_url")?;
    if oidc.client_id.len() > 256 || (oidc.enabled && oidc.client_id.trim().is_empty()) {
        return Err(Error::InvalidArgument("invalid OIDC client_id".into()));
    }
    if let Some(secret) = &oidc.client_secret
        && (secret.len() > 1024 || secret.expose_secret().trim().starts_with("****"))
    {
        return Err(Error::InvalidArgument(
            "invalid or masked OIDC client_secret".into(),
        ));
    }
    if oidc.admin_claim.len() > 128
        || oidc.admin_claim.chars().any(char::is_control)
        || oidc.admin_value.len() > 256
        || oidc.admin_value.chars().any(char::is_control)
    {
        return Err(Error::InvalidArgument(
            "invalid OIDC admin claim mapping".into(),
        ));
    }
    if let Some(url) = &saml.idp_metadata_url {
        validate_http_url_opt(url, false, "SAML idp_metadata_url")?;
    }
    if let Some(xml) = &saml.idp_metadata_xml
        && xml.len() > 64 * 1024
    {
        return Err(Error::InvalidArgument(
            "SAML idp_metadata_xml exceeds 64 KiB".into(),
        ));
    }
    if let Some(sp) = &saml.sp_entity_id
        && (sp.len() > 2048 || sp.chars().any(char::is_control))
    {
        return Err(Error::InvalidArgument("invalid SAML sp_entity_id".into()));
    }
    if saml.enabled {
        let has_url = saml
            .idp_metadata_url
            .as_deref()
            .is_some_and(|u| !u.trim().is_empty());
        let has_xml = saml
            .idp_metadata_xml
            .as_deref()
            .is_some_and(|x| !x.trim().is_empty());
        if !has_url && !has_xml {
            return Err(Error::InvalidArgument(
                "enabled SAML requires idp_metadata_url or idp_metadata_xml".into(),
            ));
        }
    }
    Ok(())
}

/// Validate and normalize a list of [`WorkloadOidcIssuerConfig`] entries.
///
/// This is the single source of truth for Workload OIDC issuer normalization,
/// field bounds, duplicate detection, algorithm allowlist enforcement, and
/// syntactic HTTP(S) URL checks.
pub fn validate_workload_oidc_issuers(
    issuers: &[WorkloadOidcIssuerConfig],
) -> Result<Vec<WorkloadOidcIssuerConfig>> {
    if issuers.len() > MAX_WORKLOAD_OIDC_ISSUERS {
        return Err(Error::InvalidArgument(
            "workload_oidc_issuers exceeds maximum count".into(),
        ));
    }
    let mut seen_names = HashSet::with_capacity(issuers.len());
    let mut seen_urls = HashSet::with_capacity(issuers.len());
    let mut normalized = Vec::with_capacity(issuers.len());
    for raw in issuers {
        if raw.name.len() > 128 || raw.name.chars().any(char::is_control) {
            return Err(Error::InvalidArgument(
                "invalid workload OIDC issuer name".into(),
            ));
        }
        if raw.issuer_url.chars().any(char::is_control) {
            return Err(Error::InvalidArgument(
                "invalid workload OIDC issuer_url".into(),
            ));
        }
        if raw
            .audiences
            .iter()
            .any(|aud| aud.len() > 512 || aud.chars().any(char::is_control))
        {
            return Err(Error::InvalidArgument(
                "invalid workload OIDC audience".into(),
            ));
        }
        if raw
            .jwks_uri_override
            .as_deref()
            .is_some_and(|uri| uri.chars().any(char::is_control))
        {
            return Err(Error::InvalidArgument(
                "invalid workload OIDC jwks_uri_override".into(),
            ));
        }
        if raw
            .pinned_jwks
            .as_deref()
            .is_some_and(|jwks| jwks.len() > MAX_WORKLOAD_OIDC_JWKS_BYTES)
        {
            return Err(Error::InvalidArgument(
                "invalid workload OIDC pinned_jwks".into(),
            ));
        }

        let norm = raw.normalized();
        if norm.name.is_empty() || norm.name.len() > 64 {
            return Err(Error::InvalidArgument(
                "invalid workload OIDC issuer name".into(),
            ));
        }
        if !seen_names.insert(norm.name.to_lowercase()) {
            return Err(Error::InvalidArgument(
                "duplicate workload OIDC issuer name".into(),
            ));
        }

        validate_workload_http_url(&norm.issuer_url, true, "invalid workload OIDC issuer_url")?;
        if !seen_urls.insert(norm.issuer_url.clone()) {
            return Err(Error::InvalidArgument(
                "duplicate workload OIDC issuer_url".into(),
            ));
        }

        if norm.audiences.len() > MAX_WORKLOAD_OIDC_AUDIENCES
            || (norm.enabled && norm.audiences.is_empty())
        {
            return Err(Error::InvalidArgument(
                "invalid workload OIDC issuer audiences".into(),
            ));
        }
        for aud in &norm.audiences {
            if aud.is_empty() || aud.len() > 256 {
                return Err(Error::InvalidArgument(
                    "invalid workload OIDC audience".into(),
                ));
            }
        }

        if norm.allowed_algorithms.len() > MAX_WORKLOAD_OIDC_ALGORITHMS {
            return Err(Error::InvalidArgument(
                "workload OIDC allowed_algorithms exceeds maximum count".into(),
            ));
        }
        for alg in &norm.allowed_algorithms {
            WorkloadOidcAlgorithm::parse(alg)?;
        }

        if let Some(jwks) = &norm.jwks_uri_override {
            validate_workload_http_url(jwks, false, "invalid workload OIDC jwks_uri_override")?;
        }
        if let Some(pinned) = &norm.pinned_jwks {
            if pinned.is_empty() || pinned.len() > MAX_WORKLOAD_OIDC_JWKS_BYTES {
                return Err(Error::InvalidArgument(
                    "invalid workload OIDC pinned_jwks".into(),
                ));
            }
            if norm.jwks_uri_override.is_some() {
                return Err(Error::InvalidArgument(
                    "workload OIDC jwks_uri_override and pinned_jwks are mutually exclusive".into(),
                ));
            }
        }
        let mut enrolled = HashSet::new();
        if norm.operator_bindings.len() > 64 {
            return Err(Error::InvalidArgument("too many operator bindings".into()));
        }
        for binding in &norm.operator_bindings {
            let role_prefix = format!("arn:gamja:iam::{}:role/", binding.account);
            if !norm.enabled
                || binding.cluster_uid != norm.operator_bindings[0].cluster_uid
                || binding.service_account != "gamja-stack"
                || !norm.audiences.contains(&binding.audience)
                || binding.audience.trim() != binding.audience
                || !enrolled.insert((
                    &binding.namespace,
                    &binding.service_account,
                    &binding.audience,
                ))
                || [&binding.namespace, &binding.cluster_uid, &binding.account]
                    .into_iter()
                    .any(|s| {
                        s.is_empty()
                            || s.len() > 128
                            || !s
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
                    })
                || !binding
                    .role_arn
                    .strip_prefix(&role_prefix)
                    .is_some_and(|role| {
                        !role.is_empty()
                            && role.len() <= 128
                            && role
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b"+=,.@_-".contains(&b))
                    })
            {
                return Err(Error::InvalidArgument(
                    "invalid or ambiguous operator binding".into(),
                ));
            }
        }
        normalized.push(norm);
    }
    Ok(normalized)
}

fn validate_workload_http_url(raw: &str, required: bool, label: &'static str) -> Result<()> {
    if raw.chars().any(char::is_control) {
        return Err(Error::InvalidArgument(label.into()));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return if required {
            Err(Error::InvalidArgument(label.into()))
        } else {
            Ok(())
        };
    }
    if trimmed.len() > 2048 || trimmed.chars().any(char::is_whitespace) {
        return Err(Error::InvalidArgument(label.into()));
    }
    let rest = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .ok_or(Error::InvalidArgument(label.into()))?;
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty() || authority.starts_with(':') || authority.ends_with('@') {
        return Err(Error::InvalidArgument(label.into()));
    }
    Ok(())
}

fn validate_http_url_opt(raw: &str, required: bool, label: &'static str) -> Result<()> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return if required {
            Err(Error::InvalidArgument(label.into()))
        } else {
            Ok(())
        };
    }
    if trimmed.len() > 2048
        || trimmed.chars().any(char::is_control)
        || (!trimmed.starts_with("https://") && !trimmed.starts_with("http://"))
    {
        return Err(Error::InvalidArgument(label.into()));
    }
    Ok(())
}

/// Request payload for `POST /console/api/admin/auth/oidc/test`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OidcDiscoveryTestReq {
    pub issuer_url: String,
}

impl OidcDiscoveryTestReq {
    pub fn validate(&self) -> Result<()> {
        validate_http_url_opt(&self.issuer_url, true, "OIDC issuer_url")
    }
}

/// Response payload for `POST /console/api/admin/auth/oidc/test`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OidcDiscoveryTestResp {
    pub ok: bool,
    #[serde(default)]
    pub issuer: Option<String>,
    #[serde(default)]
    pub authorization_endpoint: Option<String>,
    #[serde(default)]
    pub token_endpoint: Option<String>,
    #[serde(default)]
    pub jwks_uri: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
}

/// Response payload for `POST /console/api/admin/auth/scim/rotate` and `/v1/ctrl/ops/auth/scim/rotate`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScimRotateTokenResp {
    pub token: String,
    pub token_masked: String,
}

impl fmt::Debug for ScimRotateTokenResp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScimRotateTokenResp")
            .field("token", &"[REDACTED]")
            .field("token_masked", &self.token_masked)
            .finish()
    }
}
