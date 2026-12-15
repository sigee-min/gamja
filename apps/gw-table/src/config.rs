//! Configuration for stateless `gamja-gw-table` (TOML + environment overrides).

use gateway_kit::{
    BaseConfig, BaseConfigWire, BaseSpec, EnvReader, RuntimeLimits, default_connections,
    default_timeout_secs, load_env, loopback_addr, read_config,
};
use model::{Error, Result, env as gamja_env};
use serde::{Deserialize, Serialize};
use std::path::Path;
use transport::BootstrapConfig;

const DEFAULT_PORT: u16 = 8000;
fn default_region() -> String {
    "us-east-1".to_owned()
}
const fn default_active_requests() -> usize {
    32
}
const fn default_blocking_workers() -> usize {
    16
}
/// Minimum allowed per-request body size limit (4 KiB).
pub const MIN_BODY_BYTES: usize = 4096;
/// Hard ceiling for a single request body size limit (64 MiB).
pub const MAX_BODY_BYTES_CEILING: usize = 64 * 1024 * 1024;
/// Default process-wide aggregate buffered request body ceiling (64 MiB).
pub const DEFAULT_MAX_INFLIGHT_BODY_BYTES: usize = 64 * 1024 * 1024;
/// Hard ceiling for process-wide aggregate buffered request body memory (256 MiB).
pub const MAX_INFLIGHT_BODY_BYTES_CEILING: usize = 256 * 1024 * 1024;
/// Default request body read deadline in seconds.
pub const DEFAULT_BODY_READ_TIMEOUT_SECS: u64 = 10;

const fn default_max_body_bytes() -> usize {
    16 * 1024 * 1024
}
const fn default_max_inflight_body_bytes() -> usize {
    DEFAULT_MAX_INFLIGHT_BODY_BYTES
}
const fn default_body_read_timeout_secs() -> u64 {
    DEFAULT_BODY_READ_TIMEOUT_SECS
}
const fn default_clock_skew_secs() -> u64 {
    300
}
const fn default_burst_secs() -> u64 {
    5
}
const fn default_directory_cache_capacity() -> usize {
    crate::gateway::gateway_backend::DEFAULT_LRU_CAP
}

/// Optional declarative authz bootstrap & staleness settings for `gamja-gw-table`.
pub type AuthzSettings = gateway_kit::AuthzSettings;

/// Minimal authority settings so `gamja-gw-table` can verify STS/OIDC/local-admin credentials.
pub type AuthSettings = auth::OriginAuthFileSettings;

/// Region, SigV4, and identity-authority domain settings for `gamja-gw-table`.
#[derive(Clone, Debug)]
pub struct TableAuthConfig {
    pub region: String,
    pub auth: AuthSettings,
    pub max_clock_skew_seconds: u64,
}

impl Default for TableAuthConfig {
    fn default() -> Self {
        Self {
            region: default_region(),
            auth: AuthSettings::default(),
            max_clock_skew_seconds: default_clock_skew_secs(),
        }
    }
}

#[cfg(test)]
impl TableAuthConfig {
    pub fn validate(&self) -> Result<()> {
        validate_table_auth(&self.region, &self.auth)
    }
}

/// Connection, admission, body-size, RCU/WCU, burst, and directory-cache limits for `gamja-gw-table`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TableThroughputLimits {
    pub max_connections: usize,
    pub max_active_requests: usize,
    pub max_body_bytes: usize,
    pub max_inflight_body_bytes: usize,
    pub body_read_timeout_seconds: u64,
    pub request_timeout_seconds: u64,
    pub default_rcu: u64,
    pub default_wcu: u64,
    pub burst_seconds: u64,
    pub directory_cache_capacity: usize,
}

impl Default for TableThroughputLimits {
    fn default() -> Self {
        Self {
            max_connections: default_connections(),
            max_active_requests: default_active_requests(),
            max_body_bytes: default_max_body_bytes(),
            max_inflight_body_bytes: default_max_inflight_body_bytes(),
            body_read_timeout_seconds: default_body_read_timeout_secs(),
            request_timeout_seconds: default_timeout_secs(),
            default_rcu: 0,
            default_wcu: 0,
            burst_seconds: default_burst_secs(),
            directory_cache_capacity: default_directory_cache_capacity(),
        }
    }
}

impl TableThroughputLimits {
    pub fn validate(&self, err_msg: &'static str) -> Result<()> {
        if self.max_connections == 0
            || self.max_connections > 512
            || self.max_active_requests == 0
            || self.max_active_requests > 256
            || !(MIN_BODY_BYTES..=MAX_BODY_BYTES_CEILING).contains(&self.max_body_bytes)
            || self.max_inflight_body_bytes < self.max_body_bytes
            || self.max_inflight_body_bytes > MAX_INFLIGHT_BODY_BYTES_CEILING
            || self.request_timeout_seconds == 0
            || self.body_read_timeout_seconds == 0
            || self.body_read_timeout_seconds > self.request_timeout_seconds
            || self.burst_seconds == 0
            || self.burst_seconds > 300
            || self.directory_cache_capacity == 0
            || self.directory_cache_capacity > 1_048_576
        {
            return Err(Error::InvalidArgument(err_msg.into()));
        }
        Ok(())
    }
}

fn validate_table_auth(region: &str, auth: &AuthSettings) -> Result<()> {
    if region.is_empty() || region.len() > 64 {
        return Err(Error::InvalidArgument("invalid AWS region".into()));
    }
    auth.to_auth_config()?;
    Ok(())
}

/// Top-level configuration for `gamja-gw-table`.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct TableGatewayConfig {
    #[serde(
        flatten,
        deserialize_with = "BaseConfigWire::deserialize_strict::<DEFAULT_PORT, _>"
    )]
    pub base: BaseConfig,
    #[serde(default = "default_region")]
    pub region: String,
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
    #[serde(default = "default_max_inflight_body_bytes")]
    pub max_inflight_body_bytes: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_read_timeout_seconds: Option<u64>,
    #[serde(default = "default_timeout_secs")]
    pub request_timeout_seconds: u64,
    #[serde(default = "default_clock_skew_secs")]
    pub max_clock_skew_seconds: u64,
    #[serde(default)]
    pub default_rcu: u64,
    #[serde(default)]
    pub default_wcu: u64,
    #[serde(default = "default_burst_secs")]
    pub burst_seconds: u64,
    #[serde(default = "default_directory_cache_capacity")]
    pub directory_cache_capacity: usize,
}

impl Default for TableGatewayConfig {
    fn default() -> Self {
        let runtime = RuntimeLimits::with_blocking_workers(default_blocking_workers());
        let auth_cfg = TableAuthConfig::default();
        let throughput = TableThroughputLimits::default();
        Self {
            base: BaseConfig::with_bind(loopback_addr(DEFAULT_PORT)),
            region: auth_cfg.region,
            auth: auth_cfg.auth,
            authz: AuthzSettings::default(),
            max_connections: throughput.max_connections,
            max_active_requests: throughput.max_active_requests,
            max_blocking_workers: runtime.max_blocking_workers,
            io_worker_threads: runtime.io_worker_threads,
            max_body_bytes: throughput.max_body_bytes,
            max_inflight_body_bytes: throughput.max_inflight_body_bytes,
            body_read_timeout_seconds: None,
            request_timeout_seconds: throughput.request_timeout_seconds,
            max_clock_skew_seconds: auth_cfg.max_clock_skew_seconds,
            default_rcu: throughput.default_rcu,
            default_wcu: throughput.default_wcu,
            burst_seconds: throughput.burst_seconds,
            directory_cache_capacity: throughput.directory_cache_capacity,
        }
    }
}

impl TableGatewayConfig {
    /// Return the shared async runtime worker limits.
    pub const fn runtime_limits(&self) -> RuntimeLimits {
        RuntimeLimits::new(self.max_blocking_workers, self.io_worker_threads)
    }

    /// Resolve the effective request body read deadline in seconds.
    ///
    /// When `body_read_timeout_seconds` is omitted, derives
    /// `min(DEFAULT_BODY_READ_TIMEOUT_SECS, request_timeout_seconds)` so legacy
    /// configs with a short `request_timeout_seconds` remain valid.
    pub const fn effective_body_read_timeout_seconds(&self) -> u64 {
        match self.body_read_timeout_seconds {
            Some(secs) => secs,
            None if self.request_timeout_seconds < DEFAULT_BODY_READ_TIMEOUT_SECS => {
                self.request_timeout_seconds
            }
            None => DEFAULT_BODY_READ_TIMEOUT_SECS,
        }
    }

    /// Snapshot the connection, body-size, RCU/WCU, burst, and cache-capacity limits.
    pub const fn throughput_limits(&self) -> TableThroughputLimits {
        TableThroughputLimits {
            max_connections: self.max_connections,
            max_active_requests: self.max_active_requests,
            max_body_bytes: self.max_body_bytes,
            max_inflight_body_bytes: self.max_inflight_body_bytes,
            body_read_timeout_seconds: self.effective_body_read_timeout_seconds(),
            request_timeout_seconds: self.request_timeout_seconds,
            default_rcu: self.default_rcu,
            default_wcu: self.default_wcu,
            burst_seconds: self.burst_seconds,
            directory_cache_capacity: self.directory_cache_capacity,
        }
    }

    pub fn read(path: &Path) -> Result<Self> {
        read_config(
            path,
            &BaseSpec::TABLE,
            |text| {
                toml::from_str(text)
                    .map_err(|_| Error::InvalidArgument(BaseSpec::TABLE.invalid_toml_err.into()))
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
        self.base.apply_env(&env, &BaseSpec::TABLE)?;
        env.set_str("GAMJA_TABLE_REGION", &mut self.region);
        self.authz.apply_env(&env)?;
        env.apply_edge_origin_env(
            &[gamja_env::PUBLIC_ORIGIN],
            &mut self.auth.public_origin,
            &mut self.auth.allow_insecure_loopback,
            &self.auth.trusted_proxy_ips,
            &self.auth.trusted_proxy_cidrs,
        )?;
        env.set_parsed(
            "GAMJA_TABLE_MAX_CONNECTIONS",
            &mut self.max_connections,
            "invalid GAMJA_TABLE_MAX_CONNECTIONS",
        )?;
        env.set_parsed(
            "GAMJA_TABLE_MAX_BLOCKING_WORKERS",
            &mut self.max_blocking_workers,
            "invalid GAMJA_TABLE_MAX_BLOCKING_WORKERS",
        )?;
        env.set_parsed(
            "GAMJA_TABLE_MAX_BODY_BYTES",
            &mut self.max_body_bytes,
            "invalid GAMJA_TABLE_MAX_BODY_BYTES",
        )?;
        env.set_parsed(
            "GAMJA_TABLE_MAX_INFLIGHT_BODY_BYTES",
            &mut self.max_inflight_body_bytes,
            "invalid GAMJA_TABLE_MAX_INFLIGHT_BODY_BYTES",
        )?;
        env.set_opt_parsed(
            "GAMJA_TABLE_BODY_READ_TIMEOUT_SECONDS",
            &mut self.body_read_timeout_seconds,
            "invalid GAMJA_TABLE_BODY_READ_TIMEOUT_SECONDS",
        )?;
        env.set_parsed(
            "GAMJA_TABLE_LRU_CAP",
            &mut self.directory_cache_capacity,
            "invalid GAMJA_TABLE_LRU_CAP",
        )?;
        Ok(())
    }

    pub fn build_bootstrap_config(&self) -> Result<BootstrapConfig> {
        self.base
            .build_bootstrap_config(BaseSpec::TABLE.service_name)
    }

    pub fn validate(&self) -> Result<()> {
        self.authz.validate()?;
        validate_table_auth(&self.region, &self.auth)?;
        self.throughput_limits()
            .validate(BaseSpec::TABLE.invalid_limits_err)?;
        self.runtime_limits()
            .validate(128, BaseSpec::TABLE.invalid_limits_err)?;
        self.base
            .validate_with_max_active(&BaseSpec::TABLE, self.max_active_requests)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn io_worker_threads_is_backward_compatible_and_validated() {
        let legacy: TableGatewayConfig = toml::from_str("").expect("empty legacy TOML");
        assert!(legacy.io_worker_threads.is_none());
        legacy.validate().expect("default table config validates");

        let from_json: TableGatewayConfig = serde_json::from_str("{}").expect("empty JSON");
        assert!(from_json.io_worker_threads.is_none());

        let with_override: TableGatewayConfig =
            toml::from_str("io_worker_threads = 6\n").expect("TOML with io_worker_threads");
        assert_eq!(with_override.io_worker_threads, Some(6));
        with_override.validate().expect("override validates");

        let json_override: TableGatewayConfig =
            serde_json::from_str(r#"{"io_worker_threads": 4}"#).expect("JSON with override");
        assert_eq!(json_override.io_worker_threads, Some(4));

        for invalid in [0, 65] {
            let bad = TableGatewayConfig {
                io_worker_threads: Some(invalid),
                ..TableGatewayConfig::default()
            };
            assert!(bad.validate().is_err());
        }
    }

    #[test]
    fn table_domain_sub_configs_validate_and_round_trip() {
        let mut limits = TableThroughputLimits::default();
        limits.validate("bad").unwrap();
        limits.burst_seconds = 0;
        assert!(limits.validate("bad").is_err());

        let custom = TableThroughputLimits {
            max_connections: 64,
            default_rcu: 100,
            default_wcu: 50,
            ..TableThroughputLimits::default()
        };
        let cfg = TableGatewayConfig {
            max_connections: custom.max_connections,
            default_rcu: custom.default_rcu,
            default_wcu: custom.default_wcu,
            ..TableGatewayConfig::default()
        };
        assert_eq!(cfg.throughput_limits(), custom);
        cfg.validate().unwrap();

        let bad_auth = TableAuthConfig {
            region: String::new(),
            ..TableAuthConfig::default()
        };
        assert!(bad_auth.validate().is_err());

        let mut too_small_budget = TableThroughputLimits::default();
        too_small_budget.max_inflight_body_bytes = too_small_budget.max_body_bytes - 1;
        assert!(too_small_budget.validate("bad").is_err());

        let too_large_budget = TableThroughputLimits {
            max_inflight_body_bytes: MAX_INFLIGHT_BODY_BYTES_CEILING + 1,
            ..TableThroughputLimits::default()
        };
        assert!(too_large_budget.validate("bad").is_err());

        let mut bad_body_timeout = TableThroughputLimits::default();
        bad_body_timeout.body_read_timeout_seconds = bad_body_timeout.request_timeout_seconds + 1;
        assert!(bad_body_timeout.validate("bad").is_err());
    }

    #[test]
    fn body_read_timeout_derives_from_short_request_timeout_and_rejects_invalid_overrides() {
        let legacy_short: TableGatewayConfig =
            toml::from_str("request_timeout_seconds = 5\n").expect("legacy short-timeout TOML");
        assert_eq!(legacy_short.body_read_timeout_seconds, None);
        assert_eq!(legacy_short.effective_body_read_timeout_seconds(), 5);
        assert_eq!(
            legacy_short.throughput_limits().body_read_timeout_seconds,
            5
        );
        legacy_short
            .validate()
            .expect("legacy config with short request_timeout_seconds validates");

        let legacy_default: TableGatewayConfig = toml::from_str("").expect("empty legacy TOML");
        assert_eq!(legacy_default.body_read_timeout_seconds, None);
        assert_eq!(
            legacy_default.effective_body_read_timeout_seconds(),
            DEFAULT_BODY_READ_TIMEOUT_SECS
        );
        legacy_default.validate().expect("default config validates");

        let legacy_zero_request: TableGatewayConfig =
            toml::from_str("request_timeout_seconds = 0\n").expect("zero request_timeout TOML");
        assert!(legacy_zero_request.validate().is_err());

        let valid_override: TableGatewayConfig =
            toml::from_str("request_timeout_seconds = 5\nbody_read_timeout_seconds = 3\n")
                .expect("valid explicit body_read_timeout TOML");
        assert_eq!(valid_override.body_read_timeout_seconds, Some(3));
        assert_eq!(valid_override.effective_body_read_timeout_seconds(), 3);
        valid_override
            .validate()
            .expect("explicit override within request_timeout_seconds validates");

        let too_long_override: TableGatewayConfig =
            toml::from_str("request_timeout_seconds = 5\nbody_read_timeout_seconds = 10\n")
                .expect("explicitly invalid body_read_timeout TOML");
        assert_eq!(too_long_override.body_read_timeout_seconds, Some(10));
        assert!(too_long_override.validate().is_err());

        let zero_override: TableGatewayConfig =
            toml::from_str("request_timeout_seconds = 5\nbody_read_timeout_seconds = 0\n")
                .expect("zero body_read_timeout TOML");
        assert_eq!(zero_override.body_read_timeout_seconds, Some(0));
        assert!(zero_override.validate().is_err());

        let mut env_exceeds = legacy_short.clone();
        env_exceeds
            .apply_env_with(|k| {
                (k == "GAMJA_TABLE_BODY_READ_TIMEOUT_SECONDS").then(|| "6".to_owned())
            })
            .expect("valid integer env parses");
        assert_eq!(env_exceeds.body_read_timeout_seconds, Some(6));
        assert!(env_exceeds.validate().is_err());

        let env_valid = TableGatewayConfig::from_env_with(|k| {
            (k == "GAMJA_TABLE_BODY_READ_TIMEOUT_SECONDS").then(|| "4".to_owned())
        })
        .expect("valid env override passes validation");
        assert_eq!(env_valid.body_read_timeout_seconds, Some(4));
        assert_eq!(env_valid.effective_body_read_timeout_seconds(), 4);

        let env_zero = TableGatewayConfig::from_env_with(|k| {
            (k == "GAMJA_TABLE_BODY_READ_TIMEOUT_SECONDS").then(|| "0".to_owned())
        });
        assert!(env_zero.is_err());
    }
}
