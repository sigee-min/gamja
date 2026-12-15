//! Configuration for stateless `gamja-gw-rdb` (`:5432` PostgreSQL v3 + `:8086` RDS Data API + `:9090` probes).

use gateway_kit::{
    BaseConfig, BaseConfigWire, BaseSpec, EnvReader, RuntimeLimits, check_distinct_port,
    default_connections, default_timeout_secs, load_env, loopback_addr, read_config,
};
use model::{Error, Result, env as gamja_env};
use serde::{Deserialize, Serialize};
use std::{net::SocketAddr, path::Path};
use transport::BootstrapConfig;

/// Optional TOML bootstrap block (`GAMJA_CONTROLLER` / `GAMJA_AGENT` overrides).
pub type BootstrapSettings = transport::BootstrapSettings;
/// Minimal identity authority settings for SigV4/STS/IAM verification.
pub type AuthSettings = auth::OriginAuthFileSettings;

const DEFAULT_PORT: u16 = 5432;
const fn default_data_api_bind() -> SocketAddr {
    loopback_addr(8086)
}
fn default_region() -> String {
    "us-east-1".to_owned()
}
fn default_cluster() -> String {
    "default".to_owned()
}
const fn default_active_requests() -> usize {
    64
}
const fn default_blocking_workers() -> usize {
    32
}
const fn default_max_body_bytes() -> usize {
    20 * 1024 * 1024
}
const DEFAULT_MAX_INFLIGHT_BODY_BYTES: usize = 64 * 1024 * 1024;
const MAX_INFLIGHT_BODY_BYTES_CEILING: usize = 256 * 1024 * 1024;
const DEFAULT_BODY_READ_TIMEOUT_SECS: u64 = 10;
const fn default_clock_skew_secs() -> u64 {
    300
}

/// Optional declarative authz bootstrap & staleness settings for `gamja-gw-rdb`.
pub type AuthzSettings = gateway_kit::AuthzSettings;

/// Client authentication mode for `:5432` PostgreSQL TLS upgrades.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PgTlsMode {
    /// Explicit loopback-only plaintext for in-process/local tests; never a TLS fallback.
    Direct,
    /// Cluster mTLS behind gamja-edge, using the enrolled, rotating gateway identity.
    #[default]
    EdgeMtls,
}

impl std::str::FromStr for PgTlsMode {
    type Err = &'static str;

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        match s {
            "direct" => Ok(Self::Direct),
            "edge_mtls" => Ok(Self::EdgeMtls),
            _ => Err("expected \"direct\" or \"edge_mtls\""),
        }
    }
}

/// pgwire security policy; the cluster bootstrap owns all TLS material.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PgTlsSettings {
    #[serde(default)]
    pub mode: PgTlsMode,
}

/// Top-level configuration for `gamja-gw-rdb`.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct RdbGatewayConfig {
    /// Shared base configuration (`bind` is the `:5432` PostgreSQL v3 `pgwire` TCP listener).
    #[serde(
        flatten,
        deserialize_with = "BaseConfigWire::deserialize_strict::<DEFAULT_PORT, _>"
    )]
    pub base: BaseConfig,
    /// `:8086` AWS RDS Data API (`RDSDataService`) HTTP/1.1 listener address.
    #[serde(default = "default_data_api_bind")]
    pub data_api_bind: SocketAddr,
    #[serde(default = "default_region")]
    pub region: String,
    #[serde(default = "default_cluster")]
    pub cluster: String,
    /// Optional `gamja-id` Secrets Manager endpoint URL for resolving RDS Data API `secretArn`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id_vault_url: Option<String>,
    #[serde(default)]
    pub pg_tls: PgTlsSettings,
    #[serde(default)]
    pub auth: AuthSettings,
    #[serde(default)]
    pub authz: AuthzSettings,
    #[serde(default = "default_connections")]
    pub max_connections: usize,
    #[serde(default = "default_active_requests")]
    pub max_active_requests: usize,
    #[serde(default = "default_blocking_workers")]
    pub max_blocking_workers: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub io_worker_threads: Option<usize>,
    #[serde(default = "default_max_body_bytes")]
    pub max_body_bytes: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_inflight_body_bytes: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_read_timeout_seconds: Option<u64>,
    #[serde(default = "default_timeout_secs")]
    pub request_timeout_seconds: u64,
    #[serde(default = "default_clock_skew_secs")]
    pub max_clock_skew_seconds: u64,
}

impl Default for RdbGatewayConfig {
    fn default() -> Self {
        let runtime = RuntimeLimits::with_blocking_workers(default_blocking_workers());
        Self {
            base: BaseConfig::with_bind(loopback_addr(DEFAULT_PORT)),
            data_api_bind: default_data_api_bind(),
            region: default_region(),
            cluster: default_cluster(),
            id_vault_url: None,
            pg_tls: PgTlsSettings::default(),
            auth: AuthSettings::default(),
            authz: AuthzSettings::default(),
            max_connections: default_connections(),
            max_active_requests: default_active_requests(),
            max_blocking_workers: runtime.max_blocking_workers,
            io_worker_threads: runtime.io_worker_threads,
            max_body_bytes: default_max_body_bytes(),
            max_inflight_body_bytes: None,
            body_read_timeout_seconds: None,
            request_timeout_seconds: default_timeout_secs(),
            max_clock_skew_seconds: default_clock_skew_secs(),
        }
    }
}

impl RdbGatewayConfig {
    pub const fn runtime_limits(&self) -> RuntimeLimits {
        RuntimeLimits::new(self.max_blocking_workers, self.io_worker_threads)
    }

    pub const fn effective_max_inflight_body_bytes(&self) -> usize {
        match self.max_inflight_body_bytes {
            Some(v) => v,
            None => {
                if self.max_body_bytes > DEFAULT_MAX_INFLIGHT_BODY_BYTES {
                    self.max_body_bytes
                } else {
                    DEFAULT_MAX_INFLIGHT_BODY_BYTES
                }
            }
        }
    }

    pub const fn effective_body_read_timeout_seconds(&self) -> u64 {
        match self.body_read_timeout_seconds {
            Some(v) => v,
            None => {
                if self.request_timeout_seconds < DEFAULT_BODY_READ_TIMEOUT_SECS {
                    self.request_timeout_seconds
                } else {
                    DEFAULT_BODY_READ_TIMEOUT_SECS
                }
            }
        }
    }

    pub fn read(path: &Path) -> Result<Self> {
        read_config(
            path,
            &BaseSpec::RDB,
            |text| {
                toml::from_str(text)
                    .map_err(|_| Error::InvalidArgument(BaseSpec::RDB.invalid_toml_err.into()))
            },
            |base, cfg| cfg.authz.resolve_paths(base),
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
        self.base.apply_env(&env, &BaseSpec::RDB)?;
        env.set_parsed(
            gamja_env::RDB_ADDR,
            &mut self.base.bind,
            "invalid GAMJA_RDB_ADDR",
        )?;
        env.set_parsed(
            gamja_env::RDB_DATA_API_BIND,
            &mut self.data_api_bind,
            "invalid GAMJA_RDB_DATA_API_BIND",
        )?;
        env.set_parsed(
            gamja_env::RDB_DATA_API_ADDR,
            &mut self.data_api_bind,
            "invalid GAMJA_RDB_DATA_API_ADDR",
        )?;
        env.set_str(gamja_env::RDB_REGION, &mut self.region);
        env.set_str(gamja_env::RDB_CLUSTER, &mut self.cluster);
        env.set_opt_str(gamja_env::ID_VAULT_URL, &mut self.id_vault_url);
        env.set_parsed(
            gamja_env::RDB_TLS_MODE,
            &mut self.pg_tls.mode,
            "invalid GAMJA_RDB_TLS_MODE (expected \"direct\" or \"edge_mtls\")",
        )?;
        self.authz.apply_env(&env)?;
        env.apply_edge_origin_env(
            &[gamja_env::PUBLIC_ORIGIN],
            &mut self.auth.public_origin,
            &mut self.auth.allow_insecure_loopback,
            &self.auth.trusted_proxy_ips,
            &self.auth.trusted_proxy_cidrs,
        )?;
        env.set_parsed(
            "GAMJA_RDB_MAX_CONNECTIONS",
            &mut self.max_connections,
            "invalid GAMJA_RDB_MAX_CONNECTIONS",
        )?;
        env.set_parsed(
            "GAMJA_RDB_MAX_BLOCKING_WORKERS",
            &mut self.max_blocking_workers,
            "invalid GAMJA_RDB_MAX_BLOCKING_WORKERS",
        )?;
        Ok(())
    }

    pub fn build_bootstrap_config(&self) -> Result<BootstrapConfig> {
        self.base.build_bootstrap_config(BaseSpec::RDB.service_name)
    }

    pub fn validate(&self) -> Result<()> {
        if self.region.is_empty() || self.region.len() > 64 {
            return Err(Error::InvalidArgument("invalid AWS region".into()));
        }
        if self.cluster.is_empty()
            || self.cluster.len() > 128
            || self.cluster.contains('/')
            || self.cluster.contains(':')
        {
            return Err(Error::InvalidArgument("invalid RDB cluster name".into()));
        }
        if let Some(ref url) = self.id_vault_url {
            transport::http_client::parse_http_url(url)?;
        }
        if self.pg_tls.mode == PgTlsMode::Direct && !self.base.bind.ip().is_loopback() {
            return Err(Error::InvalidArgument(
                "direct pgwire mode is restricted to loopback; use edge_mtls".into(),
            ));
        }
        self.authz.validate()?;
        self.auth.to_auth_config()?;
        if self.max_connections == 0
            || self.max_connections > 512
            || self.max_active_requests == 0
            || self.max_active_requests > 512
            || !(4096..=64 * 1024 * 1024).contains(&self.max_body_bytes)
            || self.request_timeout_seconds == 0
            || self.effective_max_inflight_body_bytes() < self.max_body_bytes
            || self.effective_max_inflight_body_bytes() > MAX_INFLIGHT_BODY_BYTES_CEILING
            || self.effective_body_read_timeout_seconds() == 0
            || self.effective_body_read_timeout_seconds() > self.request_timeout_seconds
        {
            return Err(Error::InvalidArgument(
                BaseSpec::RDB.invalid_limits_err.into(),
            ));
        }
        check_distinct_port(
            self.base.bind,
            Some(self.data_api_bind),
            "RDB pgwire bind and data_api_bind cannot share a port",
        )?;
        check_distinct_port(
            self.data_api_bind,
            self.base.metrics_bind,
            "RDB data_api_bind and metrics_bind cannot share a port",
        )?;
        self.runtime_limits()
            .validate(128, BaseSpec::RDB.invalid_limits_err)?;
        self.base
            .validate_with_max_active(&BaseSpec::RDB, self.max_active_requests)
    }
}
