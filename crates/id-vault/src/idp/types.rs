//! Directory, OIDC 1.0 / OAuth 2.1, JIT group, PrincipalTag, and EmailDomainPolicy DTOs.

use crate::idp::domain::canonicalize_domain_pattern;
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Validate an AWS/Gamja PrincipalTag key (`^[a-z0-9][a-z0-9_-]{0,62}$`).
pub fn validate_principal_tag_key(key: &str) -> Result<()> {
    let bytes = key.as_bytes();
    if bytes.is_empty()
        || bytes.len() > 63
        || !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        || !bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'))
    {
        return Err(Error::InvalidArgument(
            "principal tag key must match ^[a-z0-9][a-z0-9_-]{0,62}$".into(),
        ));
    }
    Ok(())
}

pub fn validate_principal_tags(tags: &BTreeMap<String, String>) -> Result<()> {
    if tags.len() > contracts::authz::MAX_PRINCIPAL_TAGS {
        return Err(Error::InvalidArgument("principal tags exceed limit".into()));
    }
    for (k, v) in tags {
        validate_principal_tag_key(k)?;
        if v.len() > 256 || v.chars().any(char::is_control) {
            return Err(Error::InvalidArgument("invalid principal tag value".into()));
        }
    }
    Ok(())
}

/// Email domain allowlist policy; empty `allowed_email_domains` allows all valid domains (`*`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmailDomainPolicy {
    pub allowed_email_domains: Vec<String>,
}

impl EmailDomainPolicy {
    pub fn canonicalize_and_validate(&mut self) -> Result<()> {
        // Keep first-seen order while bounding membership checks to O(log n).
        let mut seen = BTreeSet::new();
        let mut out = Vec::new();
        for pat in &self.allowed_email_domains {
            let canon = canonicalize_domain_pattern(pat)?;
            if seen.insert(canon.clone()) {
                out.push(canon);
            }
        }
        self.allowed_email_domains = out;
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TenantRecord {
    pub tenant: String,
    #[serde(deserialize_with = "Option::deserialize")]
    pub display_name: Option<String>,
    pub email_policy: EmailDomainPolicy,
    pub created_at_ms: u64,
}

pub use contracts::directory::{
    GroupRow as GroupRecord, PasskeyCredential, UserRow as UserRecord, UserStatus,
};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupMembership {
    pub tenant: String,
    pub user_id: String,
    pub group_name: String,
    /// Optional UNIX seconds expiry for time-bound JIT group memberships (reaped via `TtlSpec`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_sec: Option<u64>,
    pub granted_at_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OAuthClientRecord {
    pub tenant: String,
    pub client_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_secret_hash: Option<String>,
    pub confidential: bool,
    pub redirect_uris: Vec<String>,
    pub allowed_scopes: Vec<String>,
    pub principal_tags: BTreeMap<String, String>,
    pub transitive_tag_keys: Vec<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub revocation_webhook_url: Option<String>,
    pub enabled: bool,
    pub created_at_ms: u64,
}

impl OAuthClientRecord {
    pub(super) const INTERACTIVE_DEFAULT: &str = "openid profile email";

    pub(super) fn interactive_scope(&self, requested: Option<&str>) -> Result<String> {
        self.granted_scope(requested, Self::INTERACTIVE_DEFAULT, None, None)
    }

    /// Explicit requests are all-or-nothing. Only omitted defaults can be
    /// trimmed to the current registration and the subject's delegation.
    pub(super) fn granted_scope(
        &self,
        requested: Option<&str>,
        default: &str,
        delegation: Option<&str>,
        source: Option<&Self>,
    ) -> Result<String> {
        let mut allowed: BTreeSet<_> = self.allowed_scopes.iter().map(String::as_str).collect();
        if let Some(granted) = delegation {
            let granted: BTreeSet<_> = granted.split_ascii_whitespace().collect();
            allowed.retain(|token| granted.contains(token));
        }
        if let Some(source) = source {
            let source: BTreeSet<_> = source.allowed_scopes.iter().map(String::as_str).collect();
            allowed.retain(|token| source.contains(token));
        }
        let mut seen = BTreeSet::new();
        let mut scopes = Vec::new();
        for token in requested.unwrap_or(default).split_ascii_whitespace() {
            if !allowed.contains(token)
                || !token
                    .bytes()
                    .all(|b| matches!(b, 0x21 | 0x23..=0x5b | 0x5d..=0x7e))
            {
                if requested.is_some() {
                    return Err(Error::InvalidArgument("invalid_scope".into()));
                }
            } else if seen.insert(token) {
                scopes.push(token);
            }
        }
        Ok(scopes.join(" "))
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TokenResponse {
    pub access_token: String,
    pub token_type: String,
    pub expires_in: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issued_token_type: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DeviceAuthReply {
    pub device_code: String,
    pub user_code: String,
    pub verification_uri: String,
    pub verification_uri_complete: String,
    pub expires_in: u64,
    pub interval: u64,
}

#[derive(Clone, Debug, Deserialize)]
pub struct SimulateTokenReq {
    pub tenant: String,
    pub user_id: String,
    #[serde(default)]
    pub client_id: Option<String>,
    #[serde(default)]
    pub scopes: Vec<String>,
    #[serde(default)]
    pub session_tags: BTreeMap<String, String>,
    #[serde(default)]
    pub role_arn: Option<String>,
    #[serde(default)]
    pub action: Option<String>,
    #[serde(default)]
    pub resource: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct SimulateTokenResp {
    pub claims: serde_json::Value,
    pub groups: Vec<String>,
    pub email_allowed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub role_trust_allowed: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action_allowed: Option<bool>,
}

