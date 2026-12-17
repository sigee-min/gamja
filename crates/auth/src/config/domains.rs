//! Cohesive domain sub-configurations and validation helpers for [`super::Config`].

use crate::{ExternalAuthState, OidcConfig, SamlConfig, ScimConfig, authz, oidc, webdav};
use contracts::ops::WorkloadOidcIssuerConfig;
use model::{Error, Result};
use std::{collections::BTreeMap, net::IpAddr, sync::Arc, time::Duration};
use zeroize::Zeroizing;

pub type MemoryReserve = dyn Fn(usize) -> Result<Box<dyn Send>> + Send + Sync;

/// Network origin and loopback override configuration for [`super::Config`]. Forwarded headers
/// are trusted only from verified `PeerRole::Edge` mTLS peers (`gateway_kit::http::forwarded`),
/// never by proxy IP/CIDR.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthNetworkConfig {
    pub public_origin: url::Url,
    pub s3_endpoint: Option<String>,
    pub allow_insecure_loopback: bool,
    /// When `true`, browser `Accept: text/html` OIDC/SAML callbacks redirect to `/console/`.
    pub console_redirect_enabled: bool,
}

impl AuthNetworkConfig {
    pub fn new(public_origin: &str) -> Result<Self> {
        let origin = url::Url::parse(public_origin)
            .map_err(|_| Error::InvalidArgument("invalid public origin".into()))?;
        Ok(Self {
            public_origin: origin,
            s3_endpoint: None,
            allow_insecure_loopback: false,
            console_redirect_enabled: false,
        })
    }

    /// Construct from an unparsed gateway origin URL and loopback override.
    pub fn from_parts(
        public_origin: &str,
        allow_insecure_loopback: bool,
        s3_endpoint: Option<&str>,
    ) -> Result<Self> {
        let mut net = Self::new(public_origin)?;
        net.allow_insecure_loopback = allow_insecure_loopback;
        net.s3_endpoint = s3_endpoint.map(str::to_owned);
        Ok(net)
    }

    pub fn validate(&self) -> Result<()> {
        validate_auth_network(&self.public_origin, self.allow_insecure_loopback)
    }
}

/// Session, temporary credential, login flow, and static access key capacity and TTL bounds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuthSessionLimits {
    pub session_ttl: Duration,
    pub credential_max_ttl: Duration,
    pub max_sessions: u64,
    pub max_credentials: u64,
    pub max_flows: u64,
    pub max_static_keys: u64,
    /// Monotonic authoritative quota-policy epoch (`>= 1`).
    ///
    /// All counted auth families (`Session`, `Credential`, `DavCredential`, `Flow`, `StaticKey`)
    /// transition atomically as one cluster-wide policy generation equal to `policy_epoch`. Changing quota
    /// limits on an existing cluster requires advancing `policy_epoch` strictly above the durable
    /// generation; boots with an obsolete epoch or conflicting limits at the current epoch fail
    /// closed.
    pub policy_epoch: u64,
}

impl Default for AuthSessionLimits {
    fn default() -> Self {
        Self {
            session_ttl: Duration::from_secs(Self::DEFAULT_SESSION_TTL_SECS),
            credential_max_ttl: Duration::from_secs(Self::DEFAULT_CREDENTIAL_MAX_TTL_SECS),
            max_sessions: 4096,
            max_credentials: 4096,
            max_flows: 1024,
            max_static_keys: 2048,
            policy_epoch: Self::DEFAULT_POLICY_EPOCH,
        }
    }
}

impl AuthSessionLimits {
    pub const DEFAULT_SESSION_TTL_SECS: u64 = 3600;
    pub const DEFAULT_CREDENTIAL_MAX_TTL_SECS: u64 = 3600;
    pub const DEFAULT_POLICY_EPOCH: u64 = crate::table_store::INITIAL_POLICY_GENERATION;

    pub const fn default_session_ttl_secs() -> u64 {
        Self::DEFAULT_SESSION_TTL_SECS
    }

    pub const fn default_credential_max_ttl_secs() -> u64 {
        Self::DEFAULT_CREDENTIAL_MAX_TTL_SECS
    }

    pub fn validate(&self) -> Result<()> {
        if self.session_ttl < Duration::from_secs(1)
            || self.session_ttl > Duration::from_secs(86400)
            || self.credential_max_ttl < Duration::from_secs(authz::MIN_SESSION_SECS)
            || self.credential_max_ttl > Duration::from_secs(authz::MAX_SESSION_SECS)
            || self.max_sessions == 0
            || self.max_sessions > 65536
            || self.max_credentials == 0
            || self.max_credentials > 65536
            || self.max_flows == 0
            || self.max_flows > 8192
            || self.max_static_keys == 0
            || self.max_static_keys > 65536
            || self.policy_epoch < crate::table_store::INITIAL_POLICY_GENERATION
        {
            return Err(Error::InvalidArgument(
                "invalid authority configuration or TLS origin".into(),
            ));
        }
        Ok(())
    }
}

/// External identity providers (OIDC, SAML, SCIM), startup `_gamja.idp.oidc` seed issuers,
/// and bootstrap admin settings.
#[derive(Default)]
pub struct AuthIdentityProviders {
    pub oidc: Option<OidcConfig>,
    /// Optional startup seed persisted into `_gamja.idp.oidc` when the table is initially empty.
    pub seed_workload_oidc_issuers: Vec<WorkloadOidcIssuerConfig>,
    pub saml: Option<SamlConfig>,
    pub scim: ScimConfig,
    pub bootstrap_admin_password: Option<Zeroizing<String>>,
    pub claim_to_tag: BTreeMap<String, String>,
    pub claim_capture: Vec<String>,
}

impl AuthIdentityProviders {
    pub fn validate(&self, allow_insecure_loopback: bool) -> Result<()> {
        ExternalAuthState::validate_providers(
            self.oidc.as_ref(),
            self.saml.as_ref(),
            &self.scim,
            allow_insecure_loopback,
        )?;
        let _ = oidc::validate_workload_issuer_list(
            &self.seed_workload_oidc_issuers,
            allow_insecure_loopback,
        )?;
        ExternalAuthState::validate_claim_mappings(&self.claim_to_tag, &self.claim_capture)
    }

    pub fn to_external_auth_state(&self) -> ExternalAuthState {
        ExternalAuthState {
            oidc: self.oidc.clone(),
            saml: self.saml.clone(),
            scim: self.scim.clone(),
        }
    }
}

/// Optional WebDAV, memory-reservation, and denial-telemetry ports wired into [`crate::Authority`].
#[derive(Default)]
pub struct AuthBackendPorts {
    pub webdav: Option<Arc<dyn webdav::Service>>,
    pub memory_reserve: Option<Arc<MemoryReserve>>,
    pub authz_denial_sink: Option<authz::DenialEventSink>,
    pub authz_denial_record_sink: Option<Arc<dyn authz::DenialRecordSink>>,
}

pub(super) fn validate_auth_network(url: &url::Url, allow_insecure_loopback: bool) -> Result<()> {
    if url.username() != ""
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || url.path() != "/"
        || !secure_url(url, allow_insecure_loopback)
    {
        return Err(Error::InvalidArgument(
            "invalid authority configuration or TLS origin".into(),
        ));
    }
    Ok(())
}

pub(crate) fn secure_url(url: &url::Url, allow_loopback: bool) -> bool {
    if !url.username().is_empty() || url.password().is_some() {
        return false;
    }
    let Some(raw_host) = url.host_str() else {
        return false;
    };
    let host = raw_host
        .trim_matches(|c| c == '[' || c == ']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if host.is_empty() || contracts::ssrf::is_obfuscated_numeric_host(&host) {
        return false;
    }
    let is_https = url.scheme() == "https";
    let is_http = url.scheme() == "http";
    if !is_https && !is_http {
        return false;
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        if contracts::ssrf::is_loopback_ip(ip) {
            return is_https || allow_loopback;
        }
        if !is_https {
            return false;
        }
        // Reject link-local/IMDS, unspecified, multicast, broadcast, CGNAT, and mapped loopback;
        // RFC1918 private IPs remain configurable only for explicit in-cluster K8s workload overrides
        // (outbound HTTP fetches still enforce `SsrfSafeResolver` + `validate_external_url`).
        return match ip {
            IpAddr::V4(v4) => v4.is_private() || !contracts::ssrf::is_forbidden_ipv4(v4),
            IpAddr::V6(v6) => !contracts::ssrf::is_forbidden_ipv6(v6),
        };
    }
    if host == "localhost" {
        return is_https || allow_loopback;
    }
    is_https
}

