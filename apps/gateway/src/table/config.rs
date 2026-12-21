//! Configuration for stateless `gamja-gw-table` (TOML + environment overrides).

use gateway_kit::{
    BaseConfig, BaseConfigWire, BaseSpec, RuntimeLimits,
    config::{
        DEFAULT_CLOCK_SKEW_SECS, DEFAULT_MAX_BLOCKING_WORKERS_CAP, DEFAULT_MAX_INFLIGHT_BODY_BYTES,
        DEFAULT_REGION, effective_body_read_timeout, validate_body_limits, validate_conn_active,
        validate_region,
    },
    default_connections, default_timeout_secs, loopback_addr,
};
use model::{Error, Result};
use serde::{Deserialize, Serialize};

const DEFAULT_PORT: u16 = 8000;
const DEFAULT_MAX_BODY_BYTES: usize = 16 * 1024 * 1024;

/// Top-level configuration for `gamja-gw-table`.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default)]
pub struct TableGatewayConfig {
    #[serde(
        flatten,
        deserialize_with = "BaseConfigWire::deserialize_strict::<DEFAULT_PORT, _>"
    )]
    pub base: BaseConfig,
    pub region: String,
    pub auth: auth::OriginAuthFileSettings,
    pub authz: gateway_kit::AuthzSettings,
    pub max_connections: usize,
    pub max_active_requests: usize,
    pub max_blocking_workers: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub io_worker_threads: Option<usize>,
    pub max_body_bytes: usize,
    pub max_inflight_body_bytes: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub body_read_timeout_seconds: Option<u64>,
    pub request_timeout_seconds: u64,
    pub max_clock_skew_seconds: u64,
    pub default_rcu: u64,
    pub default_wcu: u64,
    pub burst_seconds: u64,
    pub directory_cache_capacity: usize,
}

impl Default for TableGatewayConfig {
    fn default() -> Self {
        Self {
            base: BaseConfig::with_bind(loopback_addr(DEFAULT_PORT)),
            region: DEFAULT_REGION.to_owned(),
            auth: Default::default(),
            authz: Default::default(),
            max_connections: default_connections(),
            max_active_requests: 32,
            max_blocking_workers: 16,
            io_worker_threads: None,
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            max_inflight_body_bytes: DEFAULT_MAX_INFLIGHT_BODY_BYTES,
            body_read_timeout_seconds: None,
            request_timeout_seconds: default_timeout_secs(),
            max_clock_skew_seconds: DEFAULT_CLOCK_SKEW_SECS,
            default_rcu: 0,
            default_wcu: 0,
            burst_seconds: 5,
            directory_cache_capacity: crate::table::gateway::gateway_backend::DEFAULT_LRU_CAP,
        }
    }
}

impl TableGatewayConfig {
    /// Resolve the effective request body read deadline in seconds.
    pub const fn effective_body_read_timeout_seconds(&self) -> u64 {
        effective_body_read_timeout(self.body_read_timeout_seconds, self.request_timeout_seconds)
    }

    pub fn validate(&self) -> Result<()> {
        self.authz.validate()?;
        validate_region(&self.region)?;
        self.auth.to_auth_config()?;
        let err = BaseSpec::TABLE.invalid_limits_err;
        validate_conn_active(self.max_connections, self.max_active_requests, 256, err)?;
        validate_body_limits(
            self.max_body_bytes,
            self.max_inflight_body_bytes,
            self.effective_body_read_timeout_seconds(),
            self.request_timeout_seconds,
            err,
        )?;
        if !(1..=300).contains(&self.burst_seconds)
            || !(1..=1_048_576).contains(&self.directory_cache_capacity)
        {
            return Err(Error::InvalidArgument(err.into()));
        }
        RuntimeLimits::new(self.max_blocking_workers, self.io_worker_threads)
            .validate(DEFAULT_MAX_BLOCKING_WORKERS_CAP, err)?;
        self.base
            .validate_with_max_active(&BaseSpec::TABLE, self.max_active_requests)
    }
}

gateway_kit::impl_gateway_config_spec!(
    TableGatewayConfig,
    BaseSpec::TABLE,
    env: [
        str "GAMJA_TABLE_REGION" => region,
        authz,
        origin_auth,
        pool "GAMJA_TABLE",
        body_limits "GAMJA_TABLE",
        opt_parse "GAMJA_TABLE_BODY_READ_TIMEOUT_SECONDS" => body_read_timeout_seconds,
        parse "GAMJA_TABLE_LRU_CAP" => directory_cache_capacity,
    ],
);
