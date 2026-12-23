use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use contracts::authz::{MAX_CLAIM_VALUES_PER_KEY, MAX_PRINCIPAL_CLAIMS, MAX_PRINCIPAL_TAGS};
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// Canonical SPIFFE subject prefix for local `id-vault` OAuth 2.1 `client_credentials` M2M clients.
pub const LOCAL_IDP_CLIENT_SUBJECT_PREFIX: &str = "spiffe://gamja.local/client/";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdentityProvider {
    #[default]
    Oidc,
    Saml,
    Scim,
    Local,
}

impl IdentityProvider {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Oidc => "oidc",
            Self::Saml => "saml",
            Self::Scim => "scim",
            Self::Local => "local",
        }
    }
}

/// Identity kind set only from verified local IdP token purpose, never from a subject prefix.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LocalIdpIdentityKind {
    User,
    Client,
}

/// What the server's directory resolver found when a credential was made. Only the resolver sets
/// it, for a fresh sign-in, and derived credentials keep it or its absence; it is not a claim, so no
/// policy, trust condition or explain output reads it. Without a mark the identity is a sign-in
/// being verified, or a row written before marks existed or derived from one, which is not the same
/// as independent.
#[derive(Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum DirectoryMark {
    /// Owned by exactly this directory id, bound at this revocation generation. A removal of the
    /// id at a higher generation refuses the credential.
    Managed { id: String, generation: u64 },
    /// Resolved against directory and history, and found in neither.
    Independent,
}

impl std::fmt::Debug for DirectoryMark {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Managed { .. } => "Managed(..)",
            Self::Independent => "Independent",
        })
    }
}

/// The kind of registration under which an external identity was verified.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RegistrationDomain {
    Interactive,
    Workload,
}

/// Set only by the server, where the identity was verified, and kept by derived credentials; it is
/// not a claim. The generation is stored and not compared yet.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Registration {
    pub domain: RegistrationDomain,
    pub generation: u64,
}

impl Registration {
    pub(crate) fn new(domain: RegistrationDomain) -> Self {
        Self {
            domain,
            generation: 0,
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Identity {
    pub provider: IdentityProvider,
    pub issuer: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
    pub subject: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_idp_kind: Option<LocalIdpIdentityKind>,
    /// Absent or a mark: any other stored value, `null` included, does not decode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "present")]
    pub directory: Option<DirectoryMark>,
    /// Absent or a mark, like `directory`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "present")]
    pub registration: Option<Registration>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub email: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub display_name: Option<String>,
    pub groups: Vec<String>,
    pub roles: Vec<String>,
    pub claims: BTreeMap<String, Vec<String>>,
    pub aud: Vec<String>,
    pub tags: BTreeMap<String, String>,
    pub transitive_tag_keys: Vec<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub source_identity: Option<String>,
}

fn present<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    value: D,
) -> std::result::Result<Option<T>, D::Error> {
    T::deserialize(value).map(Some)
}

impl Identity {
    pub fn is_local_idp_client(&self) -> bool {
        self.local_idp_kind == Some(LocalIdpIdentityKind::Client)
    }

    /// Historical local IdP identities with no verified user scope or a colliding
    /// client namespace cannot be distinguished safely from M2M identities.
    pub(crate) fn is_ambiguous_local_idp_identity(&self) -> bool {
        self.provider == IdentityProvider::Oidc
            && !self.is_local_idp_client()
            && (self.tenant.is_none() || self.subject.starts_with(LOCAL_IDP_CLIENT_SUBJECT_PREFIX))
    }

    pub fn validate(&self) -> Result<()> {
        let reserved_subject = self.subject.starts_with(LOCAL_IDP_CLIENT_SUBJECT_PREFIX);
        if self.local_idp_kind.is_some_and(|kind| {
            self.provider != IdentityProvider::Oidc
                || match kind {
                    LocalIdpIdentityKind::User => self.tenant.is_none() || reserved_subject,
                    LocalIdpIdentityKind::Client => self.tenant.is_some() || !reserved_subject,
                }
        }) || self.issuer.is_empty()
            || self.issuer.len() > 2048
            || self
                .tenant
                .as_ref()
                .is_some_and(|v| v.is_empty() || v.len() > 128 || v.chars().any(char::is_control))
            || self.subject.is_empty()
            || self.subject.len() > 256
            || self
                .email
                .as_ref()
                .is_some_and(|v| v.is_empty() || v.len() > 256 || v.chars().any(char::is_control))
            || self
                .display_name
                .as_ref()
                .is_some_and(|v| v.is_empty() || v.len() > 256 || v.chars().any(char::is_control))
            || !valid_claims(&self.groups)
            || !valid_claims(&self.roles)
            || self.claims.len() > MAX_PRINCIPAL_CLAIMS
            || self.claims.iter().any(|(name, values)| {
                name.is_empty()
                    || name.len() > 128
                    || name.chars().any(char::is_control)
                    || values.len() > MAX_CLAIM_VALUES_PER_KEY
                    || values
                        .iter()
                        .any(|s| s.is_empty() || s.len() > 1024 || s.chars().any(char::is_control))
            })
            || self.aud.len() > 16
            || self
                .aud
                .iter()
                .any(|a| a.is_empty() || a.len() > 256 || a.chars().any(char::is_control))
            || self.tags.len() > MAX_PRINCIPAL_TAGS
            || self.tags.iter().any(|(k, v)| {
                k.is_empty()
                    || k.len() > 128
                    || k.chars().any(char::is_control)
                    || v.len() > 256
                    || v.chars().any(char::is_control)
            })
            || self.transitive_tag_keys.len() > MAX_PRINCIPAL_TAGS
            || self
                .transitive_tag_keys
                .iter()
                .any(|k| k.is_empty() || k.len() > 128 || k.chars().any(char::is_control))
            || self
                .source_identity
                .as_ref()
                .is_some_and(|s| s.is_empty() || s.len() > 128 || s.chars().any(char::is_control))
        {
            return Err(Error::Unauthorized);
        }
        Ok(())
    }
    pub fn principal(&self, role: &str) -> String {
        let mut hash = Sha256::new();
        for part in [
            self.issuer.as_bytes(),
            self.subject.as_bytes(),
            role.as_bytes(),
        ] {
            hash.update((part.len() as u64).to_be_bytes());
            hash.update(part);
        }
        format!("oidc:{}", URL_SAFE_NO_PAD.encode(hash.finalize()))
    }
}
pub(crate) fn valid_claims(claims: &[String]) -> bool {
    claims.len() <= 64
        && claims
            .iter()
            .all(|value| !value.is_empty() && value.len() <= 128)
}
