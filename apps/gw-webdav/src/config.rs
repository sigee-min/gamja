//! Configuration for stateless `gamja-gw-webdav` (TOML + environment overrides).

use gateway_kit::{
    BaseConfig, BaseSpec, BaseView, BaseViewMut, EnvReader, OriginSecurity, OriginSecurityView,
    OriginSecurityViewMut, RuntimeLimits, default_agent_wait_secs, default_drain_secs,
    default_metrics_bind, default_nfs_host, default_nfs_port, default_public_origin,
    default_workers, load_env, loopback_addr, read_config,
};
use model::{Error, Result, env as gamja_env};
use serde::{Deserialize, Serialize};
use std::{
    net::{IpAddr, SocketAddr},
    path::Path,
};
use transport::BootstrapConfig;

const fn default_bind() -> SocketAddr {
    loopback_addr(8081)
}
const fn default_max_file_bytes() -> u64 {
    1 << 40
}
/// Declarative authz bootstrap, staleness, and Role-First JWT claim settings for `gamja-gw-webdav`.
pub type AuthzSettings = gateway_kit::RoleClaimAuthzSettings;

pub type BootstrapSettings = transport::BootstrapSettings;

pub type OidcSettings = auth::OidcVerifierSettings;

/// Verifier-only `[auth]` block: gw-webdav never seeds auth state (no bootstrap admin).
pub type AuthSettings = auth::VerifierAuthFileSettings;

fn default_vault_origin() -> String {
    "https://gamja-id:8084".to_owned()
}

/// Top-level configuration for `gamja-gw-webdav`.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WebdavGatewayConfig {
    #[serde(default = "default_bind")]
    pub bind: SocketAddr,
    #[serde(default = "default_metrics_bind")]
    pub metrics_bind: Option<SocketAddr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plane_isolation: Option<gateway_kit::PlaneIsolationLimitsWire>,
    #[serde(default = "default_public_origin")]
    pub public_origin: String,
    #[serde(default)]
    pub allow_insecure_loopback: bool,
    #[serde(default)]
    pub trusted_proxy_ips: Vec<IpAddr>,
    #[serde(default)]
    pub trusted_proxy_cidrs: Vec<String>,
    #[serde(default = "default_nfs_host")]
    pub share_public_host: String,
    #[serde(default = "default_nfs_port")]
    pub share_public_port: u16,
    #[serde(default)]
    pub read_only: bool,
    #[serde(default = "default_max_file_bytes")]
    pub max_file_bytes: u64,
    #[serde(default = "default_workers")]
    pub max_blocking_workers: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub io_worker_threads: Option<usize>,
    #[serde(default = "default_drain_secs")]
    pub drain_timeout_seconds: u64,
    #[serde(default = "default_agent_wait_secs")]
    pub agent_wait_seconds: u64,
    #[serde(default)]
    pub auth: AuthSettings,
    #[serde(default = "default_vault_origin")]
    pub id_vault_url: String,
    #[serde(default)]
    pub authz: AuthzSettings,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bootstrap: Option<BootstrapSettings>,
}

impl Default for WebdavGatewayConfig {
    fn default() -> Self {
        let base = BaseConfig::with_bind(default_bind());
        let runtime = RuntimeLimits::default();
        let origin = OriginSecurity::default();
        Self {
            bind: base.bind,
            plane_isolation: base.plane_isolation,
            metrics_bind: base.metrics_bind,
            public_origin: origin.public_origin,
            allow_insecure_loopback: origin.allow_insecure_loopback,
            trusted_proxy_ips: origin.trusted_proxy_ips,
            trusted_proxy_cidrs: origin.trusted_proxy_cidrs,
            share_public_host: default_nfs_host(),
            share_public_port: default_nfs_port(),
            read_only: false,
            max_file_bytes: default_max_file_bytes(),
            max_blocking_workers: runtime.max_blocking_workers,
            io_worker_threads: runtime.io_worker_threads,
            drain_timeout_seconds: base.drain_timeout_seconds,
            agent_wait_seconds: base.agent_wait_seconds,
            auth: AuthSettings::default(),
            id_vault_url: default_vault_origin(),
            authz: AuthzSettings::default(),
            bootstrap: base.bootstrap,
        }
    }
}

impl WebdavGatewayConfig {
    /// Borrow the shared base gateway settings (`bind`, metrics, drain, agent wait, bootstrap).
    pub fn base(&self) -> BaseView<'_> {
        BaseView {
            bind: self.bind,
            metrics_bind: self.metrics_bind,
            drain_timeout_seconds: self.drain_timeout_seconds,
            agent_wait_seconds: self.agent_wait_seconds,
            bootstrap: self.bootstrap.as_ref(),
            plane_isolation: self.plane_isolation,
        }
    }

    /// Materialize an owned [`BaseConfig`] snapshot of the shared base fields.
    pub fn to_base_config(&self) -> BaseConfig {
        self.base().to_owned_config()
    }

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

    fn base_mut(&mut self) -> BaseViewMut<'_> {
        BaseViewMut {
            bind: &mut self.bind,
            metrics_bind: &mut self.metrics_bind,
            drain_timeout_seconds: &mut self.drain_timeout_seconds,
            agent_wait_seconds: &mut self.agent_wait_seconds,
            bootstrap: &mut self.bootstrap,
            plane_isolation: Some(&mut self.plane_isolation),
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

    pub fn read(path: &Path) -> Result<Self> {
        read_config(
            path,
            &BaseSpec::WEBDAV,
            |text| {
                toml::from_str(text).map_err(|err| {
                    // Unknown-field diagnostics identify the rejected key without printing its
                    // value. Other TOML errors can include sensitive config values.
                    if err.message().starts_with("unknown field ") {
                        Error::invalid_input(BaseSpec::WEBDAV.invalid_toml_err, err.message())
                    } else {
                        Error::InvalidArgument(BaseSpec::WEBDAV.invalid_toml_err.into())
                    }
                })
            },
            |base, cfg| {
                cfg.authz.resolve_paths(base);
            },
            |cfg| cfg.apply_env_with(|k| std::env::var(k).ok()),
            Self::validate,
        )
    }

    pub fn from_env() -> Result<Self> {
        Self::from_env_with(|k| std::env::var(k).ok())
    }

    pub fn from_env_with(get: impl Fn(&str) -> Option<String>) -> Result<Self> {
        load_env(get, Self::apply_env_with, Self::validate)
    }

    fn apply_env_with(&mut self, get: impl Fn(&str) -> Option<String>) -> Result<()> {
        let env = EnvReader::new(get);
        self.base_mut().apply_env(&env, &BaseSpec::WEBDAV)?;
        self.origin_view_mut()
            .apply_env(&env, &[gamja_env::PUBLIC_ORIGIN])?;
        env.set_bool("GAMJA_WEBDAV_READ_ONLY", &mut self.read_only)?;
        env.set_str(gamja_env::ID_VAULT_URL, &mut self.id_vault_url);
        self.authz.apply_env(&env, "GAMJA_WEBDAV_ROLE_CLAIM")?;
        env.set_parsed(
            "GAMJA_WEBDAV_MAX_FILE_BYTES",
            &mut self.max_file_bytes,
            "invalid GAMJA_WEBDAV_MAX_FILE_BYTES",
        )
    }

    pub fn build_auth_config(&self) -> Result<auth::Config> {
        let network = auth::AuthNetworkConfig::from_parts(
            &self.public_origin,
            self.allow_insecure_loopback,
            None,
        )?;
        self.auth.to_auth_config(network)
    }

    pub fn build_bootstrap_config(&self) -> Result<BootstrapConfig> {
        self.base()
            .build_bootstrap_config(BaseSpec::WEBDAV.service_name)
    }

    pub fn validate(&self) -> Result<()> {
        gateway_kit::http::IdVaultStsClient::validate_endpoint(&self.id_vault_url)?;
        self.authz
            .validate("invalid gamja-gw-webdav authz configuration")?;
        self.build_auth_config()?;
        self.origin_view().check_edge_origin(
            self.bind,
            "non-loopback gamja-gw-webdav requires an HTTPS public_origin",
        )?;
        if self.max_file_bytes == 0 || self.max_file_bytes > i64::MAX as u64 {
            return Err(Error::InvalidArgument(
                BaseSpec::WEBDAV.invalid_limits_err.into(),
            ));
        }
        self.runtime_limits()
            .validate(64, BaseSpec::WEBDAV.invalid_limits_err)?;
        self.base().validate(&BaseSpec::WEBDAV)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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

    #[test]
    fn io_worker_threads_is_backward_compatible_and_validated() {
        let legacy: WebdavGatewayConfig = toml::from_str("").expect("empty legacy TOML");
        assert!(legacy.io_worker_threads.is_none());
        legacy.validate().expect("default webdav config validates");

        let from_json: WebdavGatewayConfig = serde_json::from_str("{}").expect("empty JSON");
        assert!(from_json.io_worker_threads.is_none());

        let with_override: WebdavGatewayConfig =
            toml::from_str("io_worker_threads = 6\n").expect("TOML with io_worker_threads");
        assert_eq!(with_override.io_worker_threads, Some(6));
        with_override.validate().expect("override validates");

        let json_override: WebdavGatewayConfig =
            serde_json::from_str(r#"{"io_worker_threads": 4}"#).expect("JSON with override");
        assert_eq!(json_override.io_worker_threads, Some(4));

        for invalid in [0, 65] {
            let bad = WebdavGatewayConfig {
                io_worker_threads: Some(invalid),
                ..WebdavGatewayConfig::default()
            };
            assert!(bad.validate().is_err());
        }
    }

    #[test]
    fn trusted_proxy_ips_or_cidrs_fail_boot_from_env_or_file() {
        for key in ["GAMJA_TRUSTED_PROXY_IPS", "GAMJA_TRUSTED_PROXY_CIDRS"] {
            let err = WebdavGatewayConfig::from_env_with(|k| (k == key).then(|| "10.0.0.0".into()))
                .expect_err("edge-fronted gw-webdav must reject GAMJA_TRUSTED_PROXY_*");
            assert!(err.to_string().contains("PeerRole::Edge"), "{key}: {err}");
        }
        for file in [
            "trusted_proxy_ips = [\"10.0.0.1\"]\n",
            "trusted_proxy_cidrs = [\"10.0.0.0/8\"]\n",
        ] {
            let mut cfg: WebdavGatewayConfig = toml::from_str(file).expect("legacy keys parse");
            assert!(cfg.validate().is_err(), "{file}");
            let err = cfg
                .apply_env_with(|_| None)
                .expect_err("edge-fronted gw-webdav must reject file trusted proxies");
            assert!(err.to_string().contains("PeerRole::Edge"), "{file}: {err}");
        }
    }
}
