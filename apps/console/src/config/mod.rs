//! Configuration for stateless `gamja-console` (`:8080` HTTP + `:9090` probes/metrics).

pub(crate) mod autopilot_target;
mod builders;
mod env;
mod types;

pub use types::{AuthSettings, BootstrapSettings};

use gateway_kit::{
    BaseConfig, BaseConfigWire, BaseSpec, OriginSecurity, OriginSecurityView,
    OriginSecurityViewMut, load_env, read_config,
};
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::{net::IpAddr, path::Path};
use types::{
    default_history_samples, default_interval_secs, default_max_pending_upload_bytes,
    default_max_upload_bytes, default_max_upload_sessions, default_nfs_host, default_nfs_port,
    default_upload_ttl_secs,
};

const DEFAULT_PORT: u16 = 8080;

/// Top-level configuration for stateless `gamja-console`.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default)]
pub struct ConsoleConfig {
    pub public_origin: String,
    pub allow_insecure_loopback: bool,
    pub trusted_proxy_ips: Vec<IpAddr>,
    pub trusted_proxy_cidrs: Vec<String>,
    pub s3_endpoint: Option<String>,
    pub function_region: String,
    /// Set GAMJA_ID_VAULT_REGION identically on Console and Id Vault. A
    /// single-region stack client also needs its target services in this region.
    pub id_vault_region: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub table_endpoint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub webdav_endpoint: Option<String>,
    pub nfs_public_host: String,
    pub nfs_public_port: u16,
    pub registry_endpoint: Option<String>,
    pub registry_region: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rdb_endpoint: Option<String>,
    /// One TLS gateway and the named clusters to probe with the caller's Connect.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kvstore: Option<KvConfig>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub function_endpoint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rdb_region: Option<String>,
    pub max_upload_bytes: u64,
    pub max_pending_upload_bytes: u64,
    pub max_upload_sessions: usize,
    pub upload_ttl_seconds: u64,
    pub interval_seconds: u64,
    pub history_samples: usize,
    /// Optional base URL of standalone `gamja-autopilot` (`https://gamja-autopilot:8082`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub autopilot_url: Option<String>,
    pub auth: AuthSettings,
    #[serde(
        flatten,
        deserialize_with = "BaseConfigWire::deserialize_without_planes::<DEFAULT_PORT, _>"
    )]
    pub base: BaseConfig,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct KvConfig {
    pub host: String,
    pub port: u16,
    pub region: String,
    pub clusters: Vec<String>,
    pub ca_file: Option<std::path::PathBuf>,
}

impl Default for ConsoleConfig {
    fn default() -> Self {
        let origin = OriginSecurity::default();
        Self {
            base: BaseConfig::with_bind(gateway_kit::loopback_addr(DEFAULT_PORT)),
            public_origin: origin.public_origin,
            allow_insecure_loopback: origin.allow_insecure_loopback,
            trusted_proxy_ips: origin.trusted_proxy_ips,
            trusted_proxy_cidrs: origin.trusted_proxy_cidrs,
            s3_endpoint: None,
            function_region: default_region(),
            id_vault_region: default_region(),
            table_endpoint: None,
            webdav_endpoint: None,
            nfs_public_host: default_nfs_host(),
            nfs_public_port: default_nfs_port(),
            registry_endpoint: None,
            registry_region: default_region(),
            rdb_endpoint: None,
            kvstore: None,
            function_endpoint: None,
            rdb_region: None,
            max_upload_bytes: default_max_upload_bytes(),
            max_pending_upload_bytes: default_max_pending_upload_bytes(),
            max_upload_sessions: default_max_upload_sessions(),
            upload_ttl_seconds: default_upload_ttl_secs(),
            interval_seconds: default_interval_secs(),
            history_samples: default_history_samples(),
            autopilot_url: None,
            auth: AuthSettings::default(),
        }
    }
}

impl ConsoleConfig {
    /// Borrow the shared origin/TLS fields (proxy IPs/CIDRs are reject-only).
    pub fn origin_view(&self) -> OriginSecurityView<'_> {
        OriginSecurityView {
            public_origin: &self.public_origin,
            allow_insecure_loopback: self.allow_insecure_loopback,
            trusted_proxy_ips: &self.trusted_proxy_ips,
            trusted_proxy_cidrs: &self.trusted_proxy_cidrs,
        }
    }

    pub(super) fn origin_view_mut(&mut self) -> OriginSecurityViewMut<'_> {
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
            &BaseSpec::CONSOLE,
            |text| {
                toml::from_str(text)
                    .map_err(|e| Error::invalid_input(BaseSpec::CONSOLE.invalid_toml_err, e))
            },
            |_base, _cfg| {},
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

    pub fn validate(&self) -> Result<()> {
        if self.id_vault_region.len() > 64
            || self.id_vault_region.split('-').any(|s| {
                s.is_empty()
                    || !s
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
            })
        {
            return Err(Error::InvalidArgument("invalid Id Vault region".into()));
        }
        if self.function_region.is_empty() || self.function_region.len() > 64 {
            return Err(Error::InvalidArgument("invalid Lambda region".into()));
        }
        if self.registry_region.is_empty()
            || self.registry_region.len() > 64
            || !self
                .registry_region
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(Error::InvalidArgument("invalid Registry region".into()));
        }
        if let Some(endpoint) = self
            .function_endpoint
            .as_deref()
            .filter(|s| !s.trim().is_empty())
        {
            let invalid =
                || Error::InvalidArgument("Function endpoint must be an HTTPS origin".into());
            let parsed = transport::http_client::parse_http_url(endpoint).map_err(|_| invalid())?;
            if !parsed.is_https || parsed.path_and_query != "/" {
                return Err(invalid());
            }
        }
        let _ = self.build_auth_config()?;
        self.origin_view().check_edge_origin(
            self.base.bind,
            "non-loopback gamja-console requires an HTTPS public_origin",
        )?;
        if !(1..=60).contains(&self.interval_seconds)
            || !(1..=120).contains(&self.history_samples)
            || self.max_upload_bytes == 0
            || self.max_pending_upload_bytes < self.max_upload_bytes
            || !(1..=8192).contains(&self.max_upload_sessions)
            || !(60..=30 * 86_400).contains(&self.upload_ttl_seconds)
        {
            return Err(Error::InvalidArgument(
                "invalid gamja-console resource or sampling bounds".into(),
            ));
        }
        self.base.validate(&BaseSpec::CONSOLE)?;
        if let Some(url) = self.autopilot_url.as_deref() {
            autopilot_target::parse_autopilot_url(url)?;
        }
        Ok(())
    }
}

pub(crate) fn default_region() -> String {
    "us-east-1".to_owned()
}
