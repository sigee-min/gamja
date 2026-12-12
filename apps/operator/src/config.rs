//! TOML configuration for `gamja-operator` (`/etc/gamja/operator.toml`).

use contracts::validation::MAX_CONFIG_BYTES;
use gateway_kit::GatewayConfig;
use model::{Error, Result, fs::read_text};
use serde::Deserialize;
use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    time::Duration,
};
use transport::public_client::endpoint_origin;

pub const DEFAULT_CONFIG_PATH: &str = "/etc/gamja/operator.toml";
pub const DEFAULT_BIND: &str = "127.0.0.1:8080";
pub const DEFAULT_REGION: &str = "us-east-1";
pub const DEFAULT_STS_AUDIENCE: &str = "gamja-sts";
pub const DEFAULT_RESYNC_INTERVAL_S: u64 = 300;
pub const DEFAULT_MAX_CONCURRENT_RECONCILES: usize = 8;
pub const DEFAULT_LEASE_NAME: &str = "gamja-operator-leader";
pub const DEFAULT_LEASE_DURATION_S: u64 = 15;
pub const DEFAULT_RENEW_PERIOD_S: u64 = 5;

const MIN_RESYNC_INTERVAL_S: u64 = 10;
const MAX_CONCURRENT_RECONCILES_LIMIT: usize = 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OperatorConfig {
    pub gamja_endpoint: String,
    pub region: String,
    pub sts_audience: String,
    pub resync_interval_s: u64,
    pub max_concurrent_reconciles: usize,
    pub bind: SocketAddr,
    pub probe_tls_dir: Option<PathBuf>,
    pub lease_name: String,
    pub lease_namespace: String,
    pub holder_identity: String,
    pub lease_duration_s: u64,
    pub renew_period_s: u64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct OperatorConfigWire {
    gamja_endpoint: String,
    #[serde(default = "default_region")]
    region: String,
    #[serde(default = "default_sts_audience")]
    sts_audience: String,
    #[serde(default = "default_resync_interval_s")]
    resync_interval_s: u64,
    #[serde(default = "default_max_concurrent_reconciles")]
    max_concurrent_reconciles: usize,
    #[serde(default = "default_bind")]
    bind: String,
    probe_tls_dir: Option<PathBuf>,
    #[serde(default = "default_lease_name")]
    lease_name: String,
    #[serde(default)]
    lease_namespace: Option<String>,
    #[serde(default)]
    holder_identity: Option<String>,
    #[serde(default = "default_lease_duration_s")]
    lease_duration_s: u64,
    #[serde(default = "default_renew_period_s")]
    renew_period_s: u64,
}

fn default_region() -> String {
    DEFAULT_REGION.to_owned()
}

fn default_sts_audience() -> String {
    DEFAULT_STS_AUDIENCE.to_owned()
}

const fn default_resync_interval_s() -> u64 {
    DEFAULT_RESYNC_INTERVAL_S
}

const fn default_max_concurrent_reconciles() -> usize {
    DEFAULT_MAX_CONCURRENT_RECONCILES
}

fn default_bind() -> String {
    DEFAULT_BIND.to_owned()
}

fn default_lease_name() -> String {
    DEFAULT_LEASE_NAME.to_owned()
}

const fn default_lease_duration_s() -> u64 {
    DEFAULT_LEASE_DURATION_S
}

const fn default_renew_period_s() -> u64 {
    DEFAULT_RENEW_PERIOD_S
}

impl OperatorConfig {
    /// Parse and validate an `operator.toml` document.
    pub fn from_toml_str(raw: &str) -> Result<Self> {
        let wire: OperatorConfigWire = toml::from_str(raw).map_err(|err| {
            Error::InvalidArgument(format!("invalid operator.toml: {err}").into())
        })?;
        let bind: SocketAddr = wire.bind.parse().map_err(|err| {
            Error::InvalidArgument(format!("invalid bind address {:?}: {err}", wire.bind).into())
        })?;
        let lease_namespace = wire
            .lease_namespace
            .filter(|v| !v.trim().is_empty())
            .or_else(|| env_non_empty("POD_NAMESPACE"))
            .or_else(|| env_non_empty("GAMJA_OPERATOR_NAMESPACE"))
            .unwrap_or_else(|| "default".to_owned());
        let holder_identity = wire
            .holder_identity
            .filter(|v| !v.trim().is_empty())
            .or_else(|| env_non_empty("POD_NAME"))
            .or_else(|| env_non_empty("HOSTNAME"))
            .unwrap_or_else(|| format!("gamja-operator-{}", std::process::id()));

        let cfg = Self {
            gamja_endpoint: wire.gamja_endpoint.trim().to_owned(),
            region: wire.region.trim().to_owned(),
            sts_audience: wire.sts_audience.trim().to_owned(),
            resync_interval_s: wire.resync_interval_s,
            max_concurrent_reconciles: wire.max_concurrent_reconciles,
            bind,
            probe_tls_dir: wire.probe_tls_dir,
            lease_name: wire.lease_name.trim().to_owned(),
            lease_namespace,
            holder_identity,
            lease_duration_s: wire.lease_duration_s,
            renew_period_s: wire.renew_period_s,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<()> {
        endpoint_origin(&self.gamja_endpoint)
            .map_err(|err| Error::InvalidArgument(format!("gamja_endpoint: {err}").into()))?;
        if !self.bind.ip().is_loopback() && self.probe_tls_dir.is_none() {
            return Err(Error::InvalidArgument(
                "non-loopback probes require probe_tls_dir".into(),
            ));
        }
        if self.region.is_empty() {
            return Err(Error::InvalidArgument("region must not be empty".into()));
        }
        if self.sts_audience.is_empty() {
            return Err(Error::InvalidArgument(
                "sts_audience must not be empty".into(),
            ));
        }
        if self.resync_interval_s < MIN_RESYNC_INTERVAL_S {
            return Err(Error::InvalidArgument(
                format!("resync_interval_s must be >= {MIN_RESYNC_INTERVAL_S}").into(),
            ));
        }
        if self.max_concurrent_reconciles == 0
            || self.max_concurrent_reconciles > MAX_CONCURRENT_RECONCILES_LIMIT
        {
            return Err(Error::InvalidArgument(
                format!(
                    "max_concurrent_reconciles must be in 1..={MAX_CONCURRENT_RECONCILES_LIMIT}"
                )
                .into(),
            ));
        }
        if self.lease_name.is_empty() {
            return Err(Error::InvalidArgument(
                "lease_name must not be empty".into(),
            ));
        }
        if self.lease_duration_s == 0 || self.renew_period_s == 0 {
            return Err(Error::InvalidArgument(
                "lease_duration_s and renew_period_s must be positive".into(),
            ));
        }
        if self.renew_period_s >= self.lease_duration_s {
            return Err(Error::InvalidArgument(
                "renew_period_s must be strictly less than lease_duration_s".into(),
            ));
        }
        Ok(())
    }

    /// Compute the resync interval with deterministic ±10% jitter for a given seed.
    pub fn jittered_resync_interval(&self, seed: u64) -> Duration {
        let base_ms = self.resync_interval_s.saturating_mul(1000);
        let spread_ms = base_ms / 10;
        if spread_ms == 0 {
            return Duration::from_millis(base_ms);
        }
        // Map seed uniformly into [base_ms - spread_ms, base_ms + spread_ms].
        let span = spread_ms.saturating_mul(2).saturating_add(1);
        let offset = seed % span;
        let jittered = base_ms.saturating_sub(spread_ms).saturating_add(offset);
        Duration::from_millis(jittered)
    }
}

impl GatewayConfig for OperatorConfig {
    fn read(path: &Path) -> Result<Self> {
        let raw = read_text(path, MAX_CONFIG_BYTES)?;
        Self::from_toml_str(&raw)
    }

    fn from_env() -> Result<Self> {
        let path = env_non_empty("GAMJA_OPERATOR_CONFIG")
            .unwrap_or_else(|| DEFAULT_CONFIG_PATH.to_owned());
        Self::read(Path::new(&path))
    }

    fn validate(&self) -> Result<()> {
        OperatorConfig::validate(self)
    }
}

fn env_non_empty(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
}
