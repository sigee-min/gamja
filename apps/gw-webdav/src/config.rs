//! Configuration for stateless `gamja-gw-webdav` (TOML + environment overrides).

use gateway_kit::{
    BaseConfig, BaseConfigWire, BaseSpec, EnvReader, GatewayConfigSpec, OriginSecurity,
    OriginSecurityView, OriginSecurityViewMut, RuntimeLimits, default_nfs_host, default_nfs_port,
    loopback_addr,
};
use model::{Error, Result, env as gamja_env};
use serde::{Deserialize, Serialize};
use std::{net::IpAddr, path::Path};

const DEFAULT_PORT: u16 = 8081;

/// Declarative authz bootstrap, staleness, and Role-First JWT claim settings for `gamja-gw-webdav`.
pub type AuthzSettings = gateway_kit::RoleClaimAuthzSettings;

pub type BootstrapSettings = transport::BootstrapSettings;

pub type OidcSettings = auth::OidcVerifierSettings;

/// Verifier-only `[auth]` block: gw-webdav never seeds auth state (no bootstrap admin).
pub type AuthSettings = auth::VerifierAuthFileSettings;

/// Top-level configuration for `gamja-gw-webdav`.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default)]
pub struct WebdavGatewayConfig {
    pub public_origin: String,
    pub allow_insecure_loopback: bool,
    pub trusted_proxy_ips: Vec<IpAddr>,
    pub trusted_proxy_cidrs: Vec<String>,
    pub share_public_host: String,
    pub share_public_port: u16,
    pub read_only: bool,
    pub max_file_bytes: u64,
    pub max_blocking_workers: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub io_worker_threads: Option<usize>,
    pub auth: AuthSettings,
    pub id_vault_url: String,
    pub authz: AuthzSettings,
    #[serde(
        flatten,
        deserialize_with = "BaseConfigWire::deserialize_strict::<DEFAULT_PORT, _>"
    )]
    pub base: BaseConfig,
}

impl Default for WebdavGatewayConfig {
    fn default() -> Self {
        let runtime = RuntimeLimits::default();
        let origin = OriginSecurity::default();
        Self {
            base: BaseConfig::with_bind(loopback_addr(DEFAULT_PORT)),
            public_origin: origin.public_origin,
            allow_insecure_loopback: origin.allow_insecure_loopback,
            trusted_proxy_ips: origin.trusted_proxy_ips,
            trusted_proxy_cidrs: origin.trusted_proxy_cidrs,
            share_public_host: default_nfs_host(),
            share_public_port: default_nfs_port(),
            read_only: false,
            max_file_bytes: 1 << 40,
            max_blocking_workers: runtime.max_blocking_workers,
            io_worker_threads: runtime.io_worker_threads,
            auth: AuthSettings::default(),
            id_vault_url: "https://gamja-id:8084".to_owned(),
            authz: AuthzSettings::default(),
        }
    }
}

impl WebdavGatewayConfig {
    /// Return the shared async runtime worker limits.
    pub const fn runtime_limits(&self) -> RuntimeLimits {
        RuntimeLimits::new(self.max_blocking_workers, self.io_worker_threads)
    }

    /// Borrow the shared origin/TLS fields (proxy IPs/CIDRs are reject-only).
    pub fn origin_view(&self) -> OriginSecurityView<'_> {
        OriginSecurityView {
            public_origin: &self.public_origin,
            allow_insecure_loopback: self.allow_insecure_loopback,
            trusted_proxy_ips: &self.trusted_proxy_ips,
            trusted_proxy_cidrs: &self.trusted_proxy_cidrs,
        }
    }

    fn origin_view_mut(&mut self) -> OriginSecurityViewMut<'_> {
        OriginSecurityViewMut {
            public_origin: &mut self.public_origin,
            allow_insecure_loopback: &mut self.allow_insecure_loopback,
            trusted_proxy_ips: &mut self.trusted_proxy_ips,
            trusted_proxy_cidrs: &mut self.trusted_proxy_cidrs,
        }
    }

    pub fn build_auth_config(&self) -> Result<auth::Config> {
        let network = auth::AuthNetworkConfig::from_parts(
            &self.public_origin,
            self.allow_insecure_loopback,
            None,
        )?;
        self.auth.to_auth_config(network)
    }

    pub fn validate(&self) -> Result<()> {
        gateway_kit::http::IdVaultStsClient::validate_endpoint(&self.id_vault_url)?;
        self.authz
            .validate("invalid gamja-gw-webdav authz configuration")?;
        self.build_auth_config()?;
        self.origin_view().check_edge_origin(
            self.base.bind,
            "non-loopback gamja-gw-webdav requires an HTTPS public_origin",
        )?;
        if self.max_file_bytes == 0 || self.max_file_bytes > i64::MAX as u64 {
            return Err(Error::InvalidArgument(
                BaseSpec::WEBDAV.invalid_limits_err.into(),
            ));
        }
        self.runtime_limits()
            .validate(64, BaseSpec::WEBDAV.invalid_limits_err)?;
        self.base.validate(&BaseSpec::WEBDAV)
    }
}

impl GatewayConfigSpec for WebdavGatewayConfig {
    const SPEC: BaseSpec = BaseSpec::WEBDAV;

    fn base(&self) -> &BaseConfig {
        &self.base
    }

    fn base_mut(&mut self) -> &mut BaseConfig {
        &mut self.base
    }

    fn resolve_paths(&mut self, base_dir: &Path) {
        self.authz.resolve_paths(base_dir);
    }

    fn apply_service_env<F: Fn(&str) -> Option<String>>(
        &mut self,
        env: &EnvReader<F>,
    ) -> Result<()> {
        self.origin_view_mut()
            .apply_env(env, &[gamja_env::PUBLIC_ORIGIN])?;
        env.set_bool("GAMJA_WEBDAV_READ_ONLY", &mut self.read_only)?;
        env.set_str(gamja_env::ID_VAULT_URL, &mut self.id_vault_url);
        self.authz.apply_env(env, "GAMJA_WEBDAV_ROLE_CLAIM")?;
        env.set_parsed(
            "GAMJA_WEBDAV_MAX_FILE_BYTES",
            &mut self.max_file_bytes,
            "invalid GAMJA_WEBDAV_MAX_FILE_BYTES",
        )
    }

    fn validate_config(&self) -> Result<()> {
        self.validate()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use gateway_kit::GatewayConfig;

    #[test]
    fn flat_base_config_contract() -> std::result::Result<(), Box<dyn std::error::Error>> {
        gateway_kit::config::test_support::assert_base_config::<WebdavGatewayConfig>(
            &BaseSpec::WEBDAV,
            "127.0.0.1:8081",
            30,
            |s| Ok(toml::from_str(s)?),
            |cfg, get| cfg.apply_env_with(get),
        )
    }

    #[test]
    fn verifier_config_rejects_bootstrap_admin_with_field_diagnostic() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gw-webdav.toml");
        model::fs::atomic_write(
            &path,
            b"[auth]\nbootstrap_admin_password_env = \"REJECTED_VALUE\"\n",
            None,
        )
        .unwrap();
        let err = WebdavGatewayConfig::read(&path).expect_err("verifier-only config");
        assert!(matches!(err, Error::InvalidArgument(_)));
        let message = err.to_string();
        assert!(
            message.contains("bootstrap_admin_password_env"),
            "{message}"
        );
        assert!(!message.contains("REJECTED_VALUE"), "{message}");
    }
}
