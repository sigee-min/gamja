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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::AuthFileSettings;

    #[test]
    fn file_settings_ttl_defaults_match_session_limits_and_preserve_overrides() -> Result<()> {
        let limits = AuthSessionLimits::default();
        assert_eq!(
            limits.session_ttl,
            Duration::from_secs(AuthSessionLimits::DEFAULT_SESSION_TTL_SECS)
        );
        assert_eq!(
            limits.credential_max_ttl,
            Duration::from_secs(AuthSessionLimits::DEFAULT_CREDENTIAL_MAX_TTL_SECS)
        );

        let net = AuthNetworkConfig::new("https://console.gamja.local")?;
        for settings in [
            serde_json::from_str::<AuthFileSettings>("{}").unwrap(),
            AuthFileSettings::default(),
        ] {
            assert_eq!(settings.session_ttl_seconds, limits.session_ttl.as_secs());
            assert_eq!(
                settings.credential_max_ttl_seconds,
                limits.credential_max_ttl.as_secs()
            );
            assert_eq!(settings.to_auth_config(net.clone())?.limits, limits);
        }

        let only_session: AuthFileSettings =
            serde_json::from_str(r#"{"session_ttl_seconds":1800}"#).unwrap();
        let cfg = only_session.to_auth_config(net.clone())?;
        assert_eq!(
            (cfg.limits.session_ttl, cfg.limits.credential_max_ttl),
            (Duration::from_secs(1800), limits.credential_max_ttl)
        );

        let only_cred: AuthFileSettings =
            serde_json::from_str(r#"{"credential_max_ttl_seconds":900}"#).unwrap();
        let cfg = only_cred.to_auth_config(net.clone())?;
        assert_eq!(
            (cfg.limits.session_ttl, cfg.limits.credential_max_ttl),
            (limits.session_ttl, Duration::from_secs(900))
        );

        for invalid_json in [
            r#"{"session_ttl_seconds":0}"#,
            r#"{"session_ttl_seconds":86401}"#,
            r#"{"credential_max_ttl_seconds":0}"#,
            r#"{"credential_max_ttl_seconds":86401}"#,
        ] {
            let parsed: AuthFileSettings = serde_json::from_str(invalid_json).unwrap();
            assert!(
                parsed.to_auth_config(net.clone()).is_err(),
                "{invalid_json}"
            );
        }
        Ok(())
    }

    const TEST_SAML_CERT_PEM: &str = concat!(
        "-----BEGIN CERTIFICATE-----\n",
        "MIIBdTCCARqgAwIBAgIUXf7Z2krn0CeKKVnPq28gfuAqlfEwCgYIKoZIzj0EAwIw\n",
        "IDEeMBwGA1UEAwwVZ2FtamEtZGVyLWxlbmd0aC10ZXN0MB4XDTI2MTIxMDEwMTkw\n",
        "OFoXDTI3MTIxMDEwMTkwOFowIDEeMBwGA1UEAwwVZ2FtamEtZGVyLWxlbmd0aC10\n",
        "ZXN0MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEFR4/nfk+dBzp1b4i/4tAky5g\n",
        "2BNj2Fr5kB3RmCmSqZZL9uuAuzSIE8xiDT44yHUhL9UFplFNw1e8MJXowEyqXKMy\n",
        "MDAwHQYDVR0OBBYEFNkPe038RvltFLrG7s7z1Fb7O8mmMA8GA1UdEwEB/wQFMAMB\n",
        "Af8wCgYIKoZIzj0EAwIDSQAwRgIhAOEPg2xmU+mln0e5rmf6Uah9fEYxuoKmiKGE\n",
        "KgkMUQ3KAiEAzfdA9CUHJG20bKavQJlg9w90W6SKS64MXg9Y/6g4C4w=\n",
        "-----END CERTIFICATE-----\n",
    );

    fn valid_saml(sso_url: &str) -> SamlConfig {
        SamlConfig {
            core: crate::SamlCore::new("https://idp.example.test/saml", sso_url),
            idp_certificate_pem: TEST_SAML_CERT_PEM.to_owned(),
            clock_skew_secs: 60,
        }
    }

    #[tokio::test]
    async fn startup_and_reload_provider_validation_parity() -> Result<()> {
        let strict_authority = crate::Authority::new(
            crate::test_support::mem_tables(),
            crate::Config::new("https://console.gamja.local")?,
        )
        .await?;
        let loopback_authority = crate::Authority::new(
            crate::test_support::mem_tables(),
            crate::test_support::loopback_cfg(),
        )
        .await?;

        let valid_scim = ScimConfig {
            enabled: true,
            static_bearer_token: Some(Zeroizing::new("scim-token-1234567890abcd".to_owned())),
            ..ScimConfig::default()
        };
        let invalid_scim_token = ScimConfig {
            enabled: true,
            static_bearer_token: Some(Zeroizing::new("too-short".to_owned())),
            ..ScimConfig::default()
        };
        let invalid_scim_bounds = ScimConfig {
            max_users: 0,
            ..ScimConfig::default()
        };
        let mut invalid_saml_cert = valid_saml("https://idp.example.test/sso");
        invalid_saml_cert.idp_certificate_pem =
            "-----BEGIN CERTIFICATE-----\nNOT_DER\n-----END CERTIFICATE-----\n".to_owned();

        let cases = [
            (
                "default-strict",
                false,
                None,
                None,
                ScimConfig::default(),
                true,
            ),
            (
                "default-loopback",
                true,
                None,
                None,
                ScimConfig::default(),
                true,
            ),
            (
                "all-valid-https",
                false,
                Some(OidcConfig::new("https://idp.example.test", "console")),
                Some(valid_saml("https://idp.example.test/sso")),
                valid_scim,
                true,
            ),
            (
                "oidc-loopback-disallowed",
                false,
                Some(OidcConfig::new("http://127.0.0.1:8080", "console")),
                None,
                ScimConfig::default(),
                false,
            ),
            (
                "oidc-loopback-allowed",
                true,
                Some(OidcConfig::new("http://127.0.0.1:8080", "console")),
                None,
                ScimConfig::default(),
                true,
            ),
            (
                "oidc-empty-client-id",
                false,
                Some(OidcConfig::new("https://idp.example.test", "")),
                None,
                ScimConfig::default(),
                false,
            ),
            (
                "saml-http-disallowed",
                false,
                None,
                Some(valid_saml("http://127.0.0.1:8080/sso")),
                ScimConfig::default(),
                false,
            ),
            (
                "saml-http-loopback-allowed",
                true,
                None,
                Some(valid_saml("http://127.0.0.1:8080/sso")),
                ScimConfig::default(),
                true,
            ),
            (
                "saml-invalid-cert",
                false,
                None,
                Some(invalid_saml_cert),
                ScimConfig::default(),
                false,
            ),
            (
                "scim-short-token",
                false,
                None,
                None,
                invalid_scim_token,
                false,
            ),
            (
                "scim-zero-max-users",
                false,
                None,
                None,
                invalid_scim_bounds,
                false,
            ),
        ];

        for (name, allow_loopback, oidc, saml, scim, expect_ok) in cases {
            let providers = AuthIdentityProviders {
                oidc,
                saml,
                scim,
                ..AuthIdentityProviders::default()
            };
            let startup_res = providers.validate(allow_loopback);
            let reload_state = providers.to_external_auth_state();
            let state_res = reload_state.validate(allow_loopback);
            let authority = if allow_loopback {
                &loopback_authority
            } else {
                &strict_authority
            };
            let reload_res = authority.reload_external_auth(reload_state).await;

            assert_eq!(startup_res.is_ok(), expect_ok, "startup case {name}");
            assert_eq!(state_res.is_ok(), expect_ok, "state case {name}");
            assert_eq!(reload_res.is_ok(), expect_ok, "reload case {name}");
            if let (Err(s_err), Err(r_err)) = (&startup_res, &reload_res) {
                assert_eq!(
                    s_err.to_string(),
                    r_err.to_string(),
                    "error parity for case {name}"
                );
            }
        }
        Ok(())
    }

    #[test]
    fn startup_validation_enforces_workload_seed_and_claim_map_boundaries() {
        let valid_seed = WorkloadOidcIssuerConfig {
            operator_bindings: vec![],
            name: "github-actions".to_owned(),
            issuer_url: "https://token.actions.githubusercontent.com".to_owned(),
            audiences: vec!["gamja".to_owned()],
            enabled: true,
            ..WorkloadOidcIssuerConfig::default()
        };
        let providers = AuthIdentityProviders {
            seed_workload_oidc_issuers: vec![valid_seed.clone()],
            claim_to_tag: BTreeMap::from([("sub".to_owned(), "subject".to_owned())]),
            claim_capture: vec!["email".to_owned()],
            ..AuthIdentityProviders::default()
        };
        assert!(providers.validate(false).is_ok());

        let invalid_seed = AuthIdentityProviders {
            seed_workload_oidc_issuers: vec![WorkloadOidcIssuerConfig {
                operator_bindings: vec![],
                issuer_url: "http://127.0.0.1:9000".to_owned(),
                ..valid_seed
            }],
            ..AuthIdentityProviders::default()
        };
        assert!(invalid_seed.validate(false).is_err());
        assert!(invalid_seed.validate(true).is_ok());

        let too_many_captures = AuthIdentityProviders {
            claim_capture: (0..=crate::external::MAX_CLAIM_CAPTURE)
                .map(|i| format!("claim_{i}"))
                .collect(),
            ..AuthIdentityProviders::default()
        };
        assert!(too_many_captures.validate(false).is_err());

        let invalid_claim_tag = AuthIdentityProviders {
            claim_to_tag: BTreeMap::from([("bad\nkey".to_owned(), "tag".to_owned())]),
            ..AuthIdentityProviders::default()
        };
        assert!(invalid_claim_tag.validate(false).is_err());
    }
}
