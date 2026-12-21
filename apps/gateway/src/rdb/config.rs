//! Configuration for stateless `gamja-gw-rdb` (`:5432` PostgreSQL v3 + `:8086` RDS Data API + `:9090` probes).

use gateway_kit::{
    BaseConfig, BaseConfigWire, BaseSpec, RuntimeLimits, check_distinct_port,
    config::{
        DEFAULT_CLOCK_SKEW_SECS, DEFAULT_CLUSTER, DEFAULT_MAX_BLOCKING_WORKERS_CAP,
        DEFAULT_MAX_CONNECTIONS_CAP, DEFAULT_REGION, effective_body_read_timeout,
        effective_inflight_body_bytes, validate_body_limits, validate_cluster_name,
        validate_conn_active, validate_region,
    },
    default_connections, default_timeout_secs, loopback_addr,
};
use model::{Error, Result, env as gamja_env};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;

/// Optional TOML bootstrap block (`GAMJA_CONTROLLER` / `GAMJA_AGENT` overrides).
pub type BootstrapSettings = transport::BootstrapSettings;
/// Minimal identity authority settings for SigV4/STS/IAM verification.
pub type AuthSettings = auth::OriginAuthFileSettings;

const DEFAULT_PORT: u16 = 5432;
const DEFAULT_DATA_API_PORT: u16 = 8086;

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
            region: DEFAULT_REGION.to_owned(),
            cluster: DEFAULT_CLUSTER.to_owned(),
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
            max_clock_skew_seconds: DEFAULT_CLOCK_SKEW_SECS,
        }
    }
}

impl RdbGatewayConfig {
    pub const fn effective_max_inflight_body_bytes(&self) -> usize {
        effective_inflight_body_bytes(self.max_inflight_body_bytes, self.max_body_bytes)
    }

    pub const fn effective_body_read_timeout_seconds(&self) -> u64 {
        effective_body_read_timeout(self.body_read_timeout_seconds, self.request_timeout_seconds)
    }

    pub fn validate(&self) -> Result<()> {
        validate_region(&self.region)?;
        validate_cluster_name(&self.cluster, "invalid RDB cluster name")?;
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
        let err = BaseSpec::RDB.invalid_limits_err;
        validate_conn_active(
            self.max_connections,
            self.max_active_requests,
            DEFAULT_MAX_CONNECTIONS_CAP,
            err,
        )?;
        validate_body_limits(
            self.max_body_bytes,
            self.effective_max_inflight_body_bytes(),
            self.effective_body_read_timeout_seconds(),
            self.request_timeout_seconds,
            err,
        )?;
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
        RuntimeLimits::new(self.max_blocking_workers, self.io_worker_threads)
            .validate(DEFAULT_MAX_BLOCKING_WORKERS_CAP, err)?;
        self.base
            .validate_with_max_active(&BaseSpec::RDB, self.max_active_requests)
    }
}

gateway_kit::impl_gateway_config_spec!(
    RdbGatewayConfig,
    BaseSpec::RDB,
    env: [
        parse gamja_env::RDB_ADDR => base.bind,
        parse gamja_env::RDB_DATA_API_BIND => data_api_bind,
        parse gamja_env::RDB_DATA_API_ADDR => data_api_bind,
        str gamja_env::RDB_REGION => region,
        str gamja_env::RDB_CLUSTER => cluster,
        opt_str gamja_env::ID_VAULT_URL => id_vault_url,
        parse gamja_env::RDB_TLS_MODE => pg_tls.mode: "invalid GAMJA_RDB_TLS_MODE (expected \"direct\" or \"edge_mtls\")",
        authz,
        origin_auth,
        pool "GAMJA_RDB",
    ],
);
