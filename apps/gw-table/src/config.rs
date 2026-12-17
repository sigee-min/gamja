//! Configuration for stateless `gamja-gw-table` (TOML + environment overrides).

use gateway_kit::{
    BaseConfig, BaseConfigWire, BaseSpec, EnvReader, GatewayConfigSpec, RuntimeLimits,
    apply_origin_auth_env, default_connections, default_timeout_secs, loopback_addr,
};
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::path::Path;

const DEFAULT_PORT: u16 = 8000;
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
const DEFAULT_MAX_BODY_BYTES: usize = 16 * 1024 * 1024;

/// Optional declarative authz bootstrap & staleness settings for `gamja-gw-table`.
pub type AuthzSettings = gateway_kit::AuthzSettings;

/// Minimal authority settings so `gamja-gw-table` can verify STS/OIDC/local-admin credentials.
pub type AuthSettings = auth::OriginAuthFileSettings;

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
    pub auth: AuthSettings,
    pub authz: AuthzSettings,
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
            region: "us-east-1".to_owned(),
            auth: AuthSettings::default(),
            authz: AuthzSettings::default(),
            max_connections: default_connections(),
            max_active_requests: 32,
            max_blocking_workers: 16,
            io_worker_threads: None,
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            max_inflight_body_bytes: DEFAULT_MAX_INFLIGHT_BODY_BYTES,
            body_read_timeout_seconds: None,
            request_timeout_seconds: default_timeout_secs(),
            max_clock_skew_seconds: 300,
            default_rcu: 0,
            default_wcu: 0,
            burst_seconds: 5,
            directory_cache_capacity: crate::gateway::gateway_backend::DEFAULT_LRU_CAP,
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

    pub fn validate(&self) -> Result<()> {
        self.authz.validate()?;
        if self.region.is_empty() || self.region.len() > 64 {
            return Err(Error::InvalidArgument("invalid AWS region".into()));
        }
        self.auth.to_auth_config()?;
        let body_read_timeout = self.effective_body_read_timeout_seconds();
        if self.max_connections == 0
            || self.max_connections > 512
            || self.max_active_requests == 0
            || self.max_active_requests > 256
            || !(MIN_BODY_BYTES..=MAX_BODY_BYTES_CEILING).contains(&self.max_body_bytes)
            || self.max_inflight_body_bytes < self.max_body_bytes
            || self.max_inflight_body_bytes > MAX_INFLIGHT_BODY_BYTES_CEILING
            || self.request_timeout_seconds == 0
            || body_read_timeout == 0
            || body_read_timeout > self.request_timeout_seconds
            || self.burst_seconds == 0
            || self.burst_seconds > 300
            || self.directory_cache_capacity == 0
            || self.directory_cache_capacity > 1_048_576
        {
            return Err(Error::InvalidArgument(
                BaseSpec::TABLE.invalid_limits_err.into(),
            ));
        }
        self.runtime_limits()
            .validate(128, BaseSpec::TABLE.invalid_limits_err)?;
        self.base
            .validate_with_max_active(&BaseSpec::TABLE, self.max_active_requests)
    }
}

impl GatewayConfigSpec for TableGatewayConfig {
    const SPEC: BaseSpec = BaseSpec::TABLE;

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
        env.set_str("GAMJA_TABLE_REGION", &mut self.region);
        self.authz.apply_env(env)?;
        apply_origin_auth_env(env, &mut self.auth)?;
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
        )
    }

    fn validate_config(&self) -> Result<()> {
        self.validate()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_limits_and_body_read_timeout_validation() {
        let legacy_short: TableGatewayConfig =
            toml::from_str("request_timeout_seconds = 5\n").expect("legacy short-timeout TOML");
        assert_eq!(legacy_short.body_read_timeout_seconds, None);
        assert_eq!(legacy_short.effective_body_read_timeout_seconds(), 5);
        legacy_short.validate().unwrap();

        let env_valid = TableGatewayConfig::from_env_with(|k| {
            (k == "GAMJA_TABLE_BODY_READ_TIMEOUT_SECONDS").then(|| "4".to_owned())
        })
        .unwrap();
        assert_eq!(env_valid.effective_body_read_timeout_seconds(), 4);

        let mut env_exceeds = legacy_short.clone();
        env_exceeds
            .apply_env_with(|k| {
                (k == "GAMJA_TABLE_BODY_READ_TIMEOUT_SECONDS").then(|| "6".to_owned())
            })
            .unwrap();
        assert!(env_exceeds.validate().is_err());

        for bad in [
            TableGatewayConfig {
                region: String::new(),
                ..Default::default()
            },
            TableGatewayConfig {
                burst_seconds: 0,
                ..Default::default()
            },
            TableGatewayConfig {
                max_inflight_body_bytes: DEFAULT_MAX_BODY_BYTES - 1,
                ..Default::default()
            },
            TableGatewayConfig {
                max_inflight_body_bytes: MAX_INFLIGHT_BODY_BYTES_CEILING + 1,
                ..Default::default()
            },
            TableGatewayConfig {
                request_timeout_seconds: 0,
                ..Default::default()
            },
            TableGatewayConfig {
                request_timeout_seconds: 5,
                body_read_timeout_seconds: Some(0),
                ..Default::default()
            },
            TableGatewayConfig {
                request_timeout_seconds: 5,
                body_read_timeout_seconds: Some(10),
                ..Default::default()
            },
        ] {
            assert!(bad.validate().is_err());
        }
    }
}
