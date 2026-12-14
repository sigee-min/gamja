//! Unforgeable role-centric [`Principal`] carrying NO `Deserialize` and NO `groups` field.

use super::{arn::parse_arn, quota::validate_namespace};
use model::{Error, Result};
use serde::Serialize;
use std::collections::BTreeMap;

/// Maximum number of tag entries on a principal.
pub const MAX_PRINCIPAL_TAGS: usize = 64;
/// Maximum number of claim keys on a principal.
pub const MAX_PRINCIPAL_CLAIMS: usize = 64;
/// Maximum number of values per claim key on a principal.
pub const MAX_CLAIM_VALUES_PER_KEY: usize = 256;

/// AWS service principal that execution roles trust for `gw-function` sessions.
pub const LAMBDA_SERVICE_PRINCIPAL: &str = "lambda.amazonaws.com";
/// AWS service principal trusted by Auto-RAG execution roles.
pub const BEDROCK_SERVICE_PRINCIPAL: &str = "bedrock.amazonaws.com";

/// Category of authenticated or anonymous caller identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PrincipalKind {
    RoleSession,
    StaticKey,
    Peer,
    Service,
    Anonymous,
}

/// Authentication mechanism used to establish a [`Principal`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthMethod {
    SigV4,
    OidcBearer,
    OidcCookie,
    SamlCookie,
    StaticKey,
    PeerMtls,
    Service,
    Anonymous,
}

impl AuthMethod {
    /// Canonical string representation used in `gamja:AuthMethod` condition matching.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SigV4 => "sigv4",
            Self::OidcBearer => "oidc_bearer",
            Self::OidcCookie => "oidc_cookie",
            Self::SamlCookie => "saml_cookie",
            Self::StaticKey => "static_key",
            Self::PeerMtls => "peer_mtls",
            Self::Service => "service",
            Self::Anonymous => "anonymous",
        }
    }
}

/// Validated input specification for [`Principal::authenticated`].
#[derive(Clone, Debug)]
pub struct AuthenticatedPrincipalSpec {
    pub kind: PrincipalKind,
    pub arn: String,
    pub namespace: String,
    pub userid: String,
    pub role_name: Option<String>,
    pub role_session_name: Option<String>,
    pub source_identity: Option<String>,
    pub issuer: Option<String>,
    pub sub: Option<String>,
    pub aud: Vec<String>,
    pub tags: BTreeMap<String, String>,
    pub transitive_tag_keys: Vec<String>,
    pub claims: BTreeMap<String, Vec<String>>,
    pub auth_method: AuthMethod,
    pub expires_at: Option<u64>,
    pub revocation_epoch: Option<u64>,
    pub scim_active: bool,
    pub access_key_id: Option<String>,
    pub service_account_id: Option<String>,
    pub peer_node_id: Option<String>,
}

/// Unforgeable role-centric caller identity evaluated by `contracts::authz`.
///
/// Intentionally implements `Serialize` ONLY (never `Deserialize`) and keeps all fields
/// private so authenticated principals can only be minted via [`Principal::authenticated`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Principal {
    kind: PrincipalKind,
    arn: String,
    namespace: String,
    userid: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    role_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    role_session_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    source_identity: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    issuer: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sub: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    aud: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    tags: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    transitive_tag_keys: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    claims: BTreeMap<String, Vec<String>>,
    auth_method: AuthMethod,
    #[serde(skip_serializing_if = "Option::is_none")]
    expires_at: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    revocation_epoch: Option<u64>,
    scim_active: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    access_key_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    service_account_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    peer_node_id: Option<String>,
}

impl Principal {
    /// Construct an unauthenticated anonymous principal.
    pub fn anonymous() -> Self {
        Self {
            kind: PrincipalKind::Anonymous,
            arn: "anonymous".to_owned(),
            namespace: "root".to_owned(),
            userid: "anonymous".to_owned(),
            role_name: None,
            role_session_name: None,
            source_identity: None,
            issuer: None,
            sub: None,
            aud: Vec::new(),
            tags: BTreeMap::new(),
            transitive_tag_keys: Vec::new(),
            claims: BTreeMap::new(),
            auth_method: AuthMethod::Anonymous,
            expires_at: None,
            revocation_epoch: None,
            scim_active: false,
            access_key_id: None,
            service_account_id: None,
            peer_node_id: None,
        }
    }

    /// Construct a validated authenticated principal.
    ///
    /// Authentication and transport adapters must verify the caller before construction.
    pub fn authenticated(spec: AuthenticatedPrincipalSpec) -> Result<Self> {
        if spec.kind == PrincipalKind::Anonymous || spec.auth_method == AuthMethod::Anonymous {
            return Err(Error::InvalidArgument(
                "authenticated principal cannot use Anonymous kind or method".into(),
            ));
        }
        validate_namespace(&spec.namespace)?;
        parse_arn(&spec.arn)?;
        if spec.userid.is_empty()
            || spec.userid.len() > 512
            || spec.userid.chars().any(char::is_control)
        {
            return Err(Error::InvalidArgument("invalid principal userid".into()));
        }
        if spec.tags.len() > MAX_PRINCIPAL_TAGS {
            return Err(Error::InvalidArgument(
                "principal tags exceed maximum count".into(),
            ));
        }
        for (k, v) in &spec.tags {
            if k.is_empty()
                || k.len() > 128
                || v.len() > 256
                || k.chars().any(char::is_control)
                || v.chars().any(char::is_control)
            {
                return Err(Error::InvalidArgument("invalid principal tag entry".into()));
            }
        }
        if spec.claims.len() > MAX_PRINCIPAL_CLAIMS {
            return Err(Error::InvalidArgument(
                "principal claims exceed maximum count".into(),
            ));
        }
        for (k, vals) in &spec.claims {
            if k.is_empty()
                || k.len() > 128
                || k.chars().any(char::is_control)
                || vals.len() > MAX_CLAIM_VALUES_PER_KEY
                || vals
                    .iter()
                    .any(|v| v.len() > 1024 || v.chars().any(char::is_control))
            {
                return Err(Error::InvalidArgument(
                    "invalid principal claim entry".into(),
                ));
            }
        }

        Ok(Self {
            kind: spec.kind,
            arn: spec.arn,
            namespace: spec.namespace,
            userid: spec.userid,
            role_name: spec.role_name,
            role_session_name: spec.role_session_name,
            source_identity: spec.source_identity,
            issuer: spec.issuer,
            sub: spec.sub,
            aud: spec.aud,
            tags: spec.tags,
            transitive_tag_keys: spec.transitive_tag_keys,
            claims: spec.claims,
            auth_method: spec.auth_method,
            expires_at: spec.expires_at,
            revocation_epoch: spec.revocation_epoch,
            scim_active: spec.scim_active,
            access_key_id: spec.access_key_id,
            service_account_id: spec.service_account_id,
            peer_node_id: spec.peer_node_id,
        })
    }

    pub fn kind(&self) -> PrincipalKind {
        self.kind
    }

    pub fn is_authenticated(&self) -> bool {
        self.kind != PrincipalKind::Anonymous
    }

    pub fn arn(&self) -> &str {
        &self.arn
    }

    pub fn namespace(&self) -> &str {
        &self.namespace
    }

    pub fn userid(&self) -> &str {
        &self.userid
    }

    pub fn role_name(&self) -> Option<&str> {
        self.role_name.as_deref()
    }

    pub fn role_session_name(&self) -> Option<&str> {
        self.role_session_name.as_deref()
    }

    pub fn source_identity(&self) -> Option<&str> {
        self.source_identity.as_deref()
    }

    pub fn issuer(&self) -> Option<&str> {
        self.issuer.as_deref()
    }

    pub fn sub(&self) -> Option<&str> {
        self.sub.as_deref()
    }

    pub fn aud(&self) -> &[String] {
        &self.aud
    }

    pub fn tags(&self) -> &BTreeMap<String, String> {
        &self.tags
    }

    pub fn transitive_tag_keys(&self) -> &[String] {
        &self.transitive_tag_keys
    }

    pub fn claims(&self) -> &BTreeMap<String, Vec<String>> {
        &self.claims
    }

    pub fn auth_method(&self) -> AuthMethod {
        self.auth_method
    }

    pub fn expires_at(&self) -> Option<u64> {
        self.expires_at
    }

    pub fn revocation_epoch(&self) -> Option<u64> {
        self.revocation_epoch
    }

    pub fn scim_active(&self) -> bool {
        self.scim_active
    }

    pub fn access_key_id(&self) -> Option<&str> {
        self.access_key_id.as_deref()
    }

    pub fn service_account_id(&self) -> Option<&str> {
        self.service_account_id.as_deref()
    }

    pub fn peer_node_id(&self) -> Option<&str> {
        self.peer_node_id.as_deref()
    }

    /// Return all unique quarantine lookup identifiers for this principal in deterministic order.
    pub fn quarantine_keys(&self) -> Vec<String> {
        if self.kind == PrincipalKind::Anonymous {
            return Vec::new();
        }
        let mut keys = Vec::with_capacity(6);
        model::text::push_unique(&mut keys, &self.arn);
        if let Some(sub) = &self.sub {
            model::text::push_unique(&mut keys, sub);
        }
        if let Some(key_id) = &self.access_key_id {
            model::text::push_unique(&mut keys, key_id);
        }
        if let Some(sa_id) = &self.service_account_id {
            model::text::push_unique(&mut keys, sa_id);
        }
        if let Some(src_id) = &self.source_identity {
            model::text::push_unique(&mut keys, src_id);
        }
        if let Some(node_id) = &self.peer_node_id {
            model::text::push_unique(&mut keys, node_id);
        }
        keys
    }
}
