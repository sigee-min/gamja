//! Configuration for stateless `gamja-console` (`:8080` HTTP + `:9090` probes/metrics).

pub(crate) mod autopilot_target;
mod builders;
mod domains;
mod env;
#[cfg(test)]
mod tests;
mod types;

pub use domains::{ConsoleEndpointsConfig, ConsoleTelemetryConfig, ConsoleUploadLimits};
pub use types::{AuthSettings, BootstrapSettings};

use domains::{validate_autopilot_settings, validate_upload_limits};
use gateway_kit::{
    BaseConfig, BaseSpec, BaseView, BaseViewMut, OriginSecurity, OriginSecurityView,
    OriginSecurityViewMut, load_env, read_config,
};
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::{
    net::{IpAddr, SocketAddr},
    path::Path,
};
use types::{
    default_agent_wait_secs, default_bind, default_drain_secs, default_history_samples,
    default_interval_secs, default_max_pending_upload_bytes, default_max_upload_bytes,
    default_max_upload_sessions, default_metrics_bind, default_nfs_host, default_nfs_port,
    default_public_origin, default_upload_ttl_secs,
};

/// Top-level configuration for stateless `gamja-console`.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ConsoleConfig {
    #[serde(default = "default_bind")]
    pub bind: SocketAddr,
    #[serde(default = "default_metrics_bind")]
    pub metrics_bind: Option<SocketAddr>,
    #[serde(default = "default_public_origin")]
    pub public_origin: String,
    #[serde(default)]
    pub allow_insecure_loopback: bool,
    #[serde(default)]
    pub trusted_proxy_ips: Vec<IpAddr>,
    #[serde(default)]
    pub trusted_proxy_cidrs: Vec<String>,
    #[serde(default)]
    pub s3_endpoint: Option<String>,
    #[serde(default = "default_function_region")]
    pub function_region: String,
    /// Set GAMJA_ID_VAULT_REGION identically on Console and Id Vault. A
    /// single-region stack client also needs its target services in this region.
    #[serde(default = "default_id_vault_region")]
    pub id_vault_region: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub table_endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub webdav_endpoint: Option<String>,
    #[serde(default = "default_nfs_host")]
    pub nfs_public_host: String,
    #[serde(default = "default_nfs_port")]
    pub nfs_public_port: u16,
    #[serde(default)]
    pub registry_endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rdb_endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub function_endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rdb_region: Option<String>,
    #[serde(default = "default_max_upload_bytes")]
    pub max_upload_bytes: u64,
    #[serde(default = "default_max_pending_upload_bytes")]
    pub max_pending_upload_bytes: u64,
    #[serde(default = "default_max_upload_sessions")]
    pub max_upload_sessions: usize,
    #[serde(default = "default_upload_ttl_secs")]
    pub upload_ttl_seconds: u64,
    #[serde(default = "default_interval_secs")]
    pub interval_seconds: u64,
    #[serde(default = "default_history_samples")]
    pub history_samples: usize,
    #[serde(default = "default_drain_secs")]
    pub drain_timeout_seconds: u64,
    #[serde(default = "default_agent_wait_secs")]
    pub agent_wait_seconds: u64,
    /// Optional base URL of standalone `gamja-autopilot` (`https://gamja-autopilot:8082`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub autopilot_url: Option<String>,
    #[serde(default)]
    pub auth: AuthSettings,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bootstrap: Option<BootstrapSettings>,
}

impl Default for ConsoleConfig {
    fn default() -> Self {
        let base = BaseConfig::with_bind(default_bind());
        let origin = OriginSecurity::default();
        let endpoints = ConsoleEndpointsConfig::default();
        let uploads = ConsoleUploadLimits::default();
        let telemetry = ConsoleTelemetryConfig::default();
        Self {
            bind: base.bind,
            metrics_bind: base.metrics_bind,
            public_origin: origin.public_origin,
            allow_insecure_loopback: origin.allow_insecure_loopback,
            trusted_proxy_ips: origin.trusted_proxy_ips,
            trusted_proxy_cidrs: origin.trusted_proxy_cidrs,
            s3_endpoint: endpoints.s3_endpoint,
            function_region: default_function_region(),
            id_vault_region: default_id_vault_region(),
            table_endpoint: endpoints.table_endpoint,
            webdav_endpoint: endpoints.webdav_endpoint,
            nfs_public_host: endpoints.nfs_public_host,
            nfs_public_port: endpoints.nfs_public_port,
            registry_endpoint: endpoints.registry_endpoint,
            rdb_endpoint: endpoints.rdb_endpoint,
            function_endpoint: endpoints.function_endpoint,
            rdb_region: endpoints.rdb_region,
            max_upload_bytes: uploads.max_upload_bytes,
            max_pending_upload_bytes: uploads.max_pending_upload_bytes,
            max_upload_sessions: uploads.max_upload_sessions,
            upload_ttl_seconds: uploads.upload_ttl_seconds,
            interval_seconds: telemetry.interval_seconds,
            history_samples: telemetry.history_samples,
            drain_timeout_seconds: base.drain_timeout_seconds,
            agent_wait_seconds: base.agent_wait_seconds,
            autopilot_url: endpoints.autopilot_url,
            auth: AuthSettings::default(),
            bootstrap: base.bootstrap,
        }
    }
}

impl ConsoleConfig {
    /// Borrow the shared base gateway settings (`bind`, metrics, drain, agent wait, bootstrap).
    pub fn base(&self) -> BaseView<'_> {
        BaseView {
            bind: self.bind,
            metrics_bind: self.metrics_bind,
            drain_timeout_seconds: self.drain_timeout_seconds,
            agent_wait_seconds: self.agent_wait_seconds,
            bootstrap: self.bootstrap.as_ref(),
            plane_isolation: None,
        }
    }

    /// Materialize an owned [`BaseConfig`] snapshot of the shared base fields.
    pub fn to_base_config(&self) -> BaseConfig {
        self.base().to_owned_config()
    }

    pub(super) fn base_mut(&mut self) -> BaseViewMut<'_> {
        BaseViewMut {
            bind: &mut self.bind,
            metrics_bind: &mut self.metrics_bind,
            drain_timeout_seconds: &mut self.drain_timeout_seconds,
            agent_wait_seconds: &mut self.agent_wait_seconds,
            bootstrap: &mut self.bootstrap,
            plane_isolation: None,
        }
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

    pub(super) fn origin_view_mut(&mut self) -> OriginSecurityViewMut<'_> {
        OriginSecurityViewMut {
            public_origin: &mut self.public_origin,
            allow_insecure_loopback: &mut self.allow_insecure_loopback,
            trusted_proxy_ips: &mut self.trusted_proxy_ips,
            trusted_proxy_cidrs: &mut self.trusted_proxy_cidrs,
        }
    }

    /// Snapshot the origin/TLS security domain settings.
    pub fn origin_security(&self) -> OriginSecurity {
        self.origin_view().to_owned_config()
    }

    /// Apply a cohesive [`OriginSecurity`] block.
    pub fn with_origin_security(mut self, origin: OriginSecurity) -> Self {
        self.public_origin = origin.public_origin;
        self.allow_insecure_loopback = origin.allow_insecure_loopback;
        self.trusted_proxy_ips = origin.trusted_proxy_ips;
        self.trusted_proxy_cidrs = origin.trusted_proxy_cidrs;
        self
    }

    /// Snapshot the advertised protocol gateway and Autopilot endpoints.
    pub fn endpoints(&self) -> ConsoleEndpointsConfig {
        ConsoleEndpointsConfig {
            s3_endpoint: self.s3_endpoint.clone(),
            table_endpoint: self.table_endpoint.clone(),
            webdav_endpoint: self.webdav_endpoint.clone(),
            nfs_public_host: self.nfs_public_host.clone(),
            nfs_public_port: self.nfs_public_port,
            registry_endpoint: self.registry_endpoint.clone(),
            rdb_endpoint: self.rdb_endpoint.clone(),
            function_endpoint: self.function_endpoint.clone(),
            rdb_region: self.rdb_region.clone(),
            autopilot_url: self.autopilot_url.clone(),
        }
    }

    /// Apply a cohesive [`ConsoleEndpointsConfig`] block.
    pub fn with_endpoints(mut self, endpoints: ConsoleEndpointsConfig) -> Self {
        self.s3_endpoint = endpoints.s3_endpoint;
        self.table_endpoint = endpoints.table_endpoint;
        self.webdav_endpoint = endpoints.webdav_endpoint;
        self.nfs_public_host = endpoints.nfs_public_host;
        self.nfs_public_port = endpoints.nfs_public_port;
        self.registry_endpoint = endpoints.registry_endpoint;
        self.rdb_endpoint = endpoints.rdb_endpoint;
        self.function_endpoint = endpoints.function_endpoint;
        self.rdb_region = endpoints.rdb_region;
        self.autopilot_url = endpoints.autopilot_url;
        self
    }

    /// Snapshot the resumable upload size/concurrency/TTL limits.
    pub const fn upload_limits(&self) -> ConsoleUploadLimits {
        ConsoleUploadLimits {
            max_upload_bytes: self.max_upload_bytes,
            max_pending_upload_bytes: self.max_pending_upload_bytes,
            max_upload_sessions: self.max_upload_sessions,
            upload_ttl_seconds: self.upload_ttl_seconds,
        }
    }

    /// Apply a cohesive [`ConsoleUploadLimits`] block.
    pub const fn with_upload_limits(mut self, limits: ConsoleUploadLimits) -> Self {
        self.max_upload_bytes = limits.max_upload_bytes;
        self.max_pending_upload_bytes = limits.max_pending_upload_bytes;
        self.max_upload_sessions = limits.max_upload_sessions;
        self.upload_ttl_seconds = limits.upload_ttl_seconds;
        self
    }

    /// Snapshot the telemetry sampling settings.
    pub const fn telemetry(&self) -> ConsoleTelemetryConfig {
        ConsoleTelemetryConfig {
            interval_seconds: self.interval_seconds,
            history_samples: self.history_samples,
        }
    }

    /// Apply a cohesive [`ConsoleTelemetryConfig`] block.
    pub const fn with_telemetry(mut self, telemetry: ConsoleTelemetryConfig) -> Self {
        self.interval_seconds = telemetry.interval_seconds;
        self.history_samples = telemetry.history_samples;
        self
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
            self.bind,
            "non-loopback gamja-console requires an HTTPS public_origin",
        )?;
        self.telemetry().validate()?;
        validate_upload_limits(
            self.max_upload_bytes,
            self.max_pending_upload_bytes,
            self.max_upload_sessions,
            self.upload_ttl_seconds,
        )?;
        self.base().validate(&BaseSpec::CONSOLE)?;
        validate_autopilot_settings(self.autopilot_url.as_deref())
    }
}

fn default_id_vault_region() -> String {
    "us-east-1".to_owned()
}

pub(crate) fn default_function_region() -> String {
    "us-east-1".to_owned()
}
