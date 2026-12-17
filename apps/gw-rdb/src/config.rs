//! Configuration for stateless `gamja-gw-rdb` (`:5432` PostgreSQL v3 + `:8086` RDS Data API + `:9090` probes).

use gateway_kit::{
    BaseConfig, BaseConfigWire, BaseSpec, EnvReader, GatewayConfigSpec, RuntimeLimits,
    apply_origin_auth_env, check_distinct_port, default_connections, default_timeout_secs,
    loopback_addr,
};
use model::{Error, Result, env as gamja_env};
use serde::{Deserialize, Serialize};
use std::{net::SocketAddr, path::Path};

/// Optional TOML bootstrap block (`GAMJA_CONTROLLER` / `GAMJA_AGENT` overrides).
pub type BootstrapSettings = transport::BootstrapSettings;
/// Minimal identity authority settings for SigV4/STS/IAM verification.
pub type AuthSettings = auth::OriginAuthFileSettings;

const DEFAULT_PORT: u16 = 5432;
const DEFAULT_DATA_API_PORT: u16 = 8086;
const DEFAULT_MAX_INFLIGHT_BODY_BYTES: usize = 64 * 1024 * 1024;
const MAX_INFLIGHT_BODY_BYTES_CEILING: usize = 256 * 1024 * 1024;
const DEFAULT_BODY_READ_TIMEOUT_SECS: u64 = 10;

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
#[serde(default)]
pub struct RdbGatewayConfig {
    /// Shared base configuration (`bind` is the `:5432` PostgreSQL v3 `pgwire` TCP listener).
    #[serde(
        flatten,
        deserialize_with = "BaseConfigWire::deserialize_strict::<DEFAULT_PORT, _>"
    )]
    pub base: BaseConfig,
    /// `:8086` AWS RDS Data API (`RDSDataService`) HTTP/1.1 listener address.
    pub data_api_bind: SocketAddr,
    pub region: String,
    pub cluster: String,
    /// Optional `gamja-id` Secrets Manager endpoint URL for resolving RDS Data API `secretArn`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id_vault_url: Option<String>,
    pub pg_tls: PgTlsSettings,
    pub auth: AuthSettings,
    pub authz: AuthzSettings,
    pub max_connections: usize,
    pub max_active_requests: usize,
    pub max_blocking_workers: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub io_worker_threads: Option<usize>,
    pub max_body_bytes: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_inflight_body_bytes: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub body_read_timeout_seconds: Option<u64>,
    pub request_timeout_seconds: u64,
    pub max_clock_skew_seconds: u64,
}

impl Default for RdbGatewayConfig {
    fn default() -> Self {
        Self {
            base: BaseConfig::with_bind(loopback_addr(DEFAULT_PORT)),
            data_api_bind: loopback_addr(DEFAULT_DATA_API_PORT),
            region: "us-east-1".to_owned(),
            cluster: "default".to_owned(),
            id_vault_url: None,
            pg_tls: PgTlsSettings::default(),
            auth: AuthSettings::default(),
            authz: AuthzSettings::default(),
            max_connections: default_connections(),
            max_active_requests: 64,
            max_blocking_workers: 32,
            io_worker_threads: None,
            max_body_bytes: 20 * 1024 * 1024,
            max_inflight_body_bytes: None,
            body_read_timeout_seconds: None,
            request_timeout_seconds: default_timeout_secs(),
            max_clock_skew_seconds: 300,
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

impl GatewayConfigSpec for RdbGatewayConfig {
    const SPEC: BaseSpec = BaseSpec::RDB;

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
        self.authz.apply_env(env)?;
        apply_origin_auth_env(env, &mut self.auth)?;
        env.set_parsed(
            "GAMJA_RDB_MAX_CONNECTIONS",
            &mut self.max_connections,
            "invalid GAMJA_RDB_MAX_CONNECTIONS",
        )?;
        env.set_parsed(
            "GAMJA_RDB_MAX_BLOCKING_WORKERS",
            &mut self.max_blocking_workers,
            "invalid GAMJA_RDB_MAX_BLOCKING_WORKERS",
        )
    }

    fn validate_config(&self) -> Result<()> {
        self.validate()
    }
}
