use crate::{EnvReader, default_public_origin, default_security_max_staleness_secs};
use contracts::validation::reject_trusted_proxies;
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::{
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
};

fn default_role_claim() -> String {
    "role".to_owned()
}

/// Shared declarative authz bootstrap and security staleness settings (`[authz]` TOML /
/// `GAMJA_AUTHZ_BOOTSTRAP_FILE` + `GAMJA_SECURITY_MAX_STALENESS_SECS`).
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AuthzSettings {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bootstrap_file: Option<PathBuf>,
    #[serde(default = "default_security_max_staleness_secs")]
    pub security_max_staleness_secs: u64,
}

impl Default for AuthzSettings {
    fn default() -> Self {
        Self {
            bootstrap_file: None,
            security_max_staleness_secs: default_security_max_staleness_secs(),
        }
    }
}

impl AuthzSettings {
    /// Resolve a relative `bootstrap_file` path against the parent directory of the config file.
    pub fn resolve_paths(&mut self, base_dir: &Path) {
        if let Some(ref mut bootstrap) = self.bootstrap_file {
            crate::resolve_relative_path(base_dir, bootstrap);
        }
    }

    /// Apply `GAMJA_AUTHZ_BOOTSTRAP_FILE` and `GAMJA_SECURITY_MAX_STALENESS_SECS` env overrides.
    pub fn apply_env<F: Fn(&str) -> Option<String>>(&mut self, env: &EnvReader<F>) -> Result<()> {
        env.apply_authz_env(
            &mut self.bootstrap_file,
            &mut self.security_max_staleness_secs,
        )
    }

    /// Validate that `security_max_staleness_secs` is positive.
    pub fn validate(&self) -> Result<()> {
        if self.security_max_staleness_secs == 0 {
            return Err(Error::InvalidArgument(
                "authz.security_max_staleness_secs must be positive".into(),
            ));
        }
        Ok(())
    }

    /// Copy bootstrap file and staleness settings into `auth::Config`.
    #[cfg(feature = "authority")]
    pub fn apply_to_auth_config(&self, cfg: &mut auth::Config) {
        cfg.authz.bootstrap_file = self.bootstrap_file.clone();
        cfg.authz.security_max_staleness_secs = self.security_max_staleness_secs;
    }
}

/// Shared declarative authz bootstrap, security staleness, and Role-First JWT claim settings
/// for JWT-authenticated gateways (`gamja-gw-registry`, `gamja-gw-webdav`).
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RoleClaimAuthzSettings {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bootstrap_file: Option<PathBuf>,
    #[serde(default = "default_security_max_staleness_secs")]
    pub security_max_staleness_secs: u64,
    #[serde(default = "default_role_claim")]
    pub role_claim: String,
}

impl Default for RoleClaimAuthzSettings {
    fn default() -> Self {
        Self {
            bootstrap_file: None,
            security_max_staleness_secs: default_security_max_staleness_secs(),
            role_claim: default_role_claim(),
        }
    }
}

impl RoleClaimAuthzSettings {
    /// Resolve a relative `bootstrap_file` path against the parent directory of the config file.
    pub fn resolve_paths(&mut self, base_dir: &Path) {
        if let Some(ref mut bootstrap) = self.bootstrap_file {
            crate::resolve_relative_path(base_dir, bootstrap);
        }
    }

    /// Apply `GAMJA_AUTHZ_BOOTSTRAP_FILE`, `GAMJA_SECURITY_MAX_STALENESS_SECS`, and `role_claim_env`.
    pub fn apply_env<F: Fn(&str) -> Option<String>>(
        &mut self,
        env: &EnvReader<F>,
        role_claim_env: &str,
    ) -> Result<()> {
        env.apply_authz_env(
            &mut self.bootstrap_file,
            &mut self.security_max_staleness_secs,
        )?;
        if let Some(claim) = env.get(role_claim_env) {
            self.role_claim = claim;
        }
        Ok(())
    }

    /// Validate that `security_max_staleness_secs` is positive and `role_claim` is non-empty.
    pub fn validate(&self, err_msg: &'static str) -> Result<()> {
        if self.security_max_staleness_secs == 0 || self.role_claim.trim().is_empty() {
            return Err(Error::InvalidArgument(err_msg.into()));
        }
        Ok(())
    }

    /// Copy bootstrap file and staleness settings into `auth::Config`.
    #[cfg(feature = "authority")]
    pub fn apply_to_auth_config(&self, cfg: &mut auth::Config) {
        cfg.authz.bootstrap_file = self.bootstrap_file.clone();
        cfg.authz.security_max_staleness_secs = self.security_max_staleness_secs;
    }
}

/// Apply `GAMJA_PUBLIC_ORIGIN` and `GAMJA_ALLOW_INSECURE_LOOPBACK` overrides to `auth`
/// (configured proxy IPs/CIDRs fail closed).
#[cfg(feature = "authority")]
pub fn apply_origin_auth_env<F: Fn(&str) -> Option<String>>(
    env: &EnvReader<F>,
    auth: &mut auth::OriginAuthFileSettings,
) -> Result<()> {
    env.apply_edge_origin_env(
        &[model::env::PUBLIC_ORIGIN],
        &mut auth.public_origin,
        &mut auth.allow_insecure_loopback,
        &auth.trusted_proxy_ips,
        &auth.trusted_proxy_cidrs,
    )
}

/// Shared public-origin and loopback-override settings composed by the edge-fronted streaming
/// gateways (`gw-registry`, `gw-webdav`) and the management console. `trusted_proxy_ips` /
/// `trusted_proxy_cidrs` exist only to fail boot closed when set: forwarded headers are trusted
/// only from verified `PeerRole::Edge` mTLS peers (`crate::http::forwarded`).
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OriginSecurity {
    #[serde(default = "default_public_origin")]
    pub public_origin: String,
    #[serde(default)]
    pub allow_insecure_loopback: bool,
    #[serde(default)]
    pub trusted_proxy_ips: Vec<IpAddr>,
    #[serde(default)]
    pub trusted_proxy_cidrs: Vec<String>,
}

impl Default for OriginSecurity {
    fn default() -> Self {
        Self {
            public_origin: default_public_origin(),
            allow_insecure_loopback: false,
            trusted_proxy_ips: Vec::new(),
            trusted_proxy_cidrs: Vec::new(),
        }
    }
}

impl OriginSecurity {
    /// Borrow these origin/proxy fields as a read-only [`OriginSecurityView`].
    pub fn as_view(&self) -> OriginSecurityView<'_> {
        OriginSecurityView {
            public_origin: &self.public_origin,
            allow_insecure_loopback: self.allow_insecure_loopback,
            trusted_proxy_ips: &self.trusted_proxy_ips,
            trusted_proxy_cidrs: &self.trusted_proxy_cidrs,
        }
    }

    /// Borrow these origin/proxy fields mutably as an [`OriginSecurityViewMut`].
    pub fn as_view_mut(&mut self) -> OriginSecurityViewMut<'_> {
        OriginSecurityViewMut {
            public_origin: &mut self.public_origin,
            allow_insecure_loopback: &mut self.allow_insecure_loopback,
            trusted_proxy_ips: &mut self.trusted_proxy_ips,
            trusted_proxy_cidrs: &mut self.trusted_proxy_cidrs,
        }
    }

    /// Apply `origin_keys` and `GAMJA_ALLOW_INSECURE_LOOPBACK` through
    /// [`EnvReader::apply_edge_origin_env`] (configured proxy IPs/CIDRs fail closed).
    pub fn apply_env<F>(&mut self, env: &EnvReader<F>, origin_keys: &[&str]) -> Result<()>
    where
        F: Fn(&str) -> Option<String>,
    {
        self.as_view_mut().apply_env(env, origin_keys)
    }

    /// Parse and validate `public_origin`, restricting HTTP to explicit loopback fixtures.
    pub fn parse_origin(&self, bind: SocketAddr) -> Result<url::Url> {
        self.as_view().parse_origin(bind)
    }

    /// See [`OriginSecurityView::check_edge_origin`].
    pub fn check_edge_origin(&self, bind: SocketAddr, err_msg: &'static str) -> Result<()> {
        self.as_view().check_edge_origin(bind, err_msg)
    }
}

/// Zero-copy borrowed view of [`OriginSecurity`] fields.
#[derive(Clone, Copy, Debug)]
pub struct OriginSecurityView<'a> {
    pub public_origin: &'a str,
    pub allow_insecure_loopback: bool,
    pub trusted_proxy_ips: &'a [IpAddr],
    pub trusted_proxy_cidrs: &'a [String],
}

impl OriginSecurityView<'_> {
    /// Materialize an owned [`OriginSecurity`] snapshot.
    pub fn to_owned_config(&self) -> OriginSecurity {
        OriginSecurity {
            public_origin: self.public_origin.to_owned(),
            allow_insecure_loopback: self.allow_insecure_loopback,
            trusted_proxy_ips: self.trusted_proxy_ips.to_vec(),
            trusted_proxy_cidrs: self.trusted_proxy_cidrs.to_vec(),
        }
    }

    /// Parse and validate `public_origin`, restricting HTTP to explicit loopback fixtures.
    pub fn parse_origin(&self, bind: SocketAddr) -> Result<url::Url> {
        let origin = url::Url::parse(self.public_origin)
            .map_err(|_| Error::InvalidArgument("invalid public_origin URL".into()))?;
        if origin.host_str().is_none()
            || !origin.username().is_empty()
            || origin.password().is_some()
            || origin.query().is_some()
            || origin.fragment().is_some()
            || origin.path() != "/"
            || !matches!(origin.scheme(), "https" | "http")
        {
            return Err(Error::InvalidArgument(
                "public_origin must be an HTTP(S) origin without path or credentials".into(),
            ));
        }
        let insecure = self.allow_insecure_loopback
            && bind.ip().is_loopback()
            && origin.host_str().is_some_and(|host| {
                host == "localhost" || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
            });
        if origin.scheme() != "https" && !insecure {
            return Err(Error::InvalidArgument(
                "public_origin requires HTTPS; HTTP is restricted to explicit loopback fixtures"
                    .into(),
            ));
        }
        Ok(origin)
    }

    /// Edge-fronted listener check: any configured proxy IP/CIDR fails closed
    /// ([`reject_trusted_proxies`]) and non-loopback binds require an HTTPS `public_origin`.
    pub fn check_edge_origin(&self, bind: SocketAddr, err_msg: &'static str) -> Result<()> {
        reject_trusted_proxies(self.trusted_proxy_ips, self.trusted_proxy_cidrs, false)?;
        if !bind.ip().is_loopback() {
            let origin = url::Url::parse(self.public_origin)
                .map_err(|_| Error::InvalidArgument("invalid public_origin URL".into()))?;
            if origin.scheme() != "https" {
                return Err(Error::InvalidArgument(err_msg.into()));
            }
        }
        Ok(())
    }
}

/// Mutable borrowed view of [`OriginSecurity`] fields for env overrides.
pub struct OriginSecurityViewMut<'a> {
    pub public_origin: &'a mut String,
    pub allow_insecure_loopback: &'a mut bool,
    pub trusted_proxy_ips: &'a mut Vec<IpAddr>,
    pub trusted_proxy_cidrs: &'a mut Vec<String>,
}

impl OriginSecurityViewMut<'_> {
    /// Apply `origin_keys` and `GAMJA_ALLOW_INSECURE_LOOPBACK` through
    /// [`EnvReader::apply_edge_origin_env`] (configured proxy IPs/CIDRs fail closed).
    pub fn apply_env<F>(&mut self, env: &EnvReader<F>, origin_keys: &[&str]) -> Result<()>
    where
        F: Fn(&str) -> Option<String>,
    {
        env.apply_edge_origin_env(
            origin_keys,
            self.public_origin,
            self.allow_insecure_loopback,
            self.trusted_proxy_ips,
            self.trusted_proxy_cidrs,
        )
    }
}
