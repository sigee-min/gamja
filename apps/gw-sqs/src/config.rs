//! Configuration for stateless `gamja-gw-sqs` (TOML + environment overrides).

use crate::error::SqsWireFormat;
use contracts::sqs::{MAX_SQS_DECODED_BYTES, MAX_SQS_WIRE_FRAME_BYTES};
use gateway_kit::{
    BaseConfig, BaseConfigWire, BaseSpec, EnvReader, RuntimeLimits, default_connections,
    default_timeout_secs, load_env, loopback_addr, read_config,
};
use model::{Error, Result, env as gamja_env};
use serde::{Deserialize, Serialize};
use std::path::Path;
use transport::BootstrapConfig;

/// Minimal identity authority settings for SigV4/STS verification.
pub type AuthSettings = auth::OriginAuthFileSettings;

const DEFAULT_PORT: u16 = 8085;
fn default_region() -> String {
    "us-east-1".to_owned()
}
const fn default_active_requests() -> usize {
    64
}
const fn default_blocking_workers() -> usize {
    32
}
/// Minimum allowed per-request body size limit (4 KiB).
pub const MIN_BODY_BYTES: usize = 4096;
/// Hard ceiling for a single request body size limit (64 MiB).
pub const MAX_BODY_BYTES_CEILING: usize = 64 * 1024 * 1024;
/// Default process-wide aggregate buffered request body ceiling (64 MiB).
pub const DEFAULT_MAX_INFLIGHT_BODY_BYTES: usize = 64 * 1024 * 1024;
/// Hard ceiling for process-wide aggregate buffered request body memory (256 MiB).
pub const MAX_INFLIGHT_BODY_BYTES_CEILING: usize = 256 * 1024 * 1024;
/// Bounded raw RPC receive buffer (`2 * 24 MiB`: frame + copy/stream headroom).
const RAW_RPC_BUFFER_BYTES: usize = 2 * MAX_SQS_WIRE_FRAME_BYTES;
/// Bounded `serde_json` string-unescape scratch capacity for one 24 MiB frame.
const JSON_SCRATCH_BYTES: usize = 2 * MAX_SQS_WIRE_FRAME_BYTES;
/// Peak RPC read + decode memory: raw buffer + JSON scratch + decoded representation cap.
pub(crate) const RECEIVE_RPC_BYTES: usize =
    RAW_RPC_BUFFER_BYTES + JSON_SCRATCH_BYTES + MAX_SQS_DECODED_BYTES;
/// Worst-case JSON HTTP encoding size for a 24 MiB `GJSQ01` frame.
const MAX_ENCODED_JSON_RESPONSE_BYTES: usize = 2 * MAX_SQS_WIRE_FRAME_BYTES;
/// Worst-case Query XML HTTP encoding size for a 24 MiB `GJSQ01` frame (6x entity / `<Attribute>` expansion).
const MAX_ENCODED_XML_RESPONSE_BYTES: usize = 9 * MAX_SQS_WIRE_FRAME_BYTES;
/// Upfront admission budget for JSON ReceiveMessage (covers both RPC and encode phases).
pub(crate) const RECEIVE_JSON_ADMISSION_BYTES: usize =
    if RECEIVE_RPC_BYTES >= MAX_SQS_DECODED_BYTES + MAX_ENCODED_JSON_RESPONSE_BYTES {
        RECEIVE_RPC_BYTES
    } else {
        MAX_SQS_DECODED_BYTES + MAX_ENCODED_JSON_RESPONSE_BYTES
    };
/// Upfront admission budget for Query XML ReceiveMessage (covers both RPC and encode phases).
pub(crate) const RECEIVE_XML_ADMISSION_BYTES: usize =
    if RECEIVE_RPC_BYTES >= MAX_SQS_DECODED_BYTES + MAX_ENCODED_XML_RESPONSE_BYTES {
        RECEIVE_RPC_BYTES
    } else {
        MAX_SQS_DECODED_BYTES + MAX_ENCODED_XML_RESPONSE_BYTES
    };
pub(crate) const MIN_INFLIGHT_RESPONSE_BYTES: usize = RECEIVE_XML_ADMISSION_BYTES;
pub(crate) const MAX_INFLIGHT_RESPONSE_BYTES_CEILING: usize = 2 * 1024 * 1024 * 1024;

/// Upfront admission bytes reserved before executing a `ReceiveMessage` RPC for `fmt`.
///
/// Covers both peak RPC decode memory and peak HTTP response encoding memory so admission
/// rejects before `receive_count` is committed and encoding never fails under contention.
pub(crate) const fn receive_admission_bytes(fmt: SqsWireFormat) -> usize {
    match fmt {
        SqsWireFormat::Json10 => RECEIVE_JSON_ADMISSION_BYTES,
        SqsWireFormat::QueryXml => RECEIVE_XML_ADMISSION_BYTES,
    }
}
/// Default pre-auth request body read deadline in seconds.
pub const DEFAULT_BODY_READ_TIMEOUT_SECS: u64 = 10;

const fn default_max_body_bytes() -> usize {
    20 * 1024 * 1024
}
const fn default_max_inflight_body_bytes() -> usize {
    DEFAULT_MAX_INFLIGHT_BODY_BYTES
}
pub(crate) const fn default_max_inflight_response_bytes() -> usize {
    // Leave room to encode an XML reply with heavy escaping while its RPC data is charged.
    320 * 1024 * 1024
}
const fn default_body_read_timeout_secs() -> u64 {
    DEFAULT_BODY_READ_TIMEOUT_SECS
}
const fn default_clock_skew_secs() -> u64 {
    300
}

/// Optional declarative authz bootstrap & staleness settings for `gamja-gw-sqs`.
pub type AuthzSettings = gateway_kit::AuthzSettings;

/// Top-level configuration for `gamja-gw-sqs`.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct SqsGatewayConfig {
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
    /// Process-wide budget for ReceiveMessage RPC and encoded HTTP response buffers.
    #[serde(default = "default_max_inflight_response_bytes")]
    pub max_inflight_response_bytes: usize,
    #[serde(default = "default_body_read_timeout_secs")]
    pub body_read_timeout_seconds: u64,
    #[serde(default = "default_timeout_secs")]
    pub request_timeout_seconds: u64,
    #[serde(default = "default_clock_skew_secs")]
    pub max_clock_skew_seconds: u64,
}

impl Default for SqsGatewayConfig {
    fn default() -> Self {
        let runtime = RuntimeLimits::with_blocking_workers(default_blocking_workers());
        Self {
            base: BaseConfig::with_bind(loopback_addr(DEFAULT_PORT)),
            region: default_region(),
            auth: AuthSettings::default(),
            authz: AuthzSettings::default(),
            max_connections: default_connections(),
            max_active_requests: default_active_requests(),
            max_blocking_workers: runtime.max_blocking_workers,
            io_worker_threads: runtime.io_worker_threads,
            max_body_bytes: default_max_body_bytes(),
            max_inflight_body_bytes: default_max_inflight_body_bytes(),
            max_inflight_response_bytes: default_max_inflight_response_bytes(),
            body_read_timeout_seconds: default_body_read_timeout_secs(),
            request_timeout_seconds: default_timeout_secs(),
            max_clock_skew_seconds: default_clock_skew_secs(),
        }
    }
}

impl SqsGatewayConfig {
    pub const fn runtime_limits(&self) -> RuntimeLimits {
        RuntimeLimits::new(self.max_blocking_workers, self.io_worker_threads)
    }

    pub fn read(path: &Path) -> Result<Self> {
        read_config(
            path,
            &BaseSpec::SQS,
            |text| {
                toml::from_str(text)
                    .map_err(|_| Error::InvalidArgument(BaseSpec::SQS.invalid_toml_err.into()))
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
        self.base.apply_env(&env, &BaseSpec::SQS)?;
        env.set_str(gamja_env::SQS_REGION, &mut self.region);
        self.authz.apply_env(&env)?;
        env.apply_edge_origin_env(
            &[gamja_env::PUBLIC_ORIGIN],
            &mut self.auth.public_origin,
            &mut self.auth.allow_insecure_loopback,
            &self.auth.trusted_proxy_ips,
            &self.auth.trusted_proxy_cidrs,
        )?;
        env.set_parsed(
            "GAMJA_SQS_MAX_CONNECTIONS",
            &mut self.max_connections,
            "invalid GAMJA_SQS_MAX_CONNECTIONS",
        )?;
        env.set_parsed(
            "GAMJA_SQS_MAX_BLOCKING_WORKERS",
            &mut self.max_blocking_workers,
            "invalid GAMJA_SQS_MAX_BLOCKING_WORKERS",
        )?;
        env.set_parsed(
            "GAMJA_SQS_MAX_BODY_BYTES",
            &mut self.max_body_bytes,
            "invalid GAMJA_SQS_MAX_BODY_BYTES",
        )?;
        env.set_parsed(
            "GAMJA_SQS_MAX_INFLIGHT_BODY_BYTES",
            &mut self.max_inflight_body_bytes,
            "invalid GAMJA_SQS_MAX_INFLIGHT_BODY_BYTES",
        )?;
        env.set_parsed(
            gamja_env::SQS_MAX_INFLIGHT_RESPONSE_BYTES,
            &mut self.max_inflight_response_bytes,
            "invalid GAMJA_SQS_MAX_INFLIGHT_RESPONSE_BYTES",
        )?;
        env.set_parsed(
            "GAMJA_SQS_BODY_READ_TIMEOUT_SECONDS",
            &mut self.body_read_timeout_seconds,
            "invalid GAMJA_SQS_BODY_READ_TIMEOUT_SECONDS",
        )?;
        Ok(())
    }

    pub fn build_bootstrap_config(&self) -> Result<BootstrapConfig> {
        self.base.build_bootstrap_config(BaseSpec::SQS.service_name)
    }

    pub fn validate(&self) -> Result<()> {
        if self.region.is_empty() || self.region.len() > 64 {
            return Err(Error::InvalidArgument("invalid AWS region".into()));
        }
        self.authz.validate()?;
        self.auth.to_auth_config()?;
        if self.max_connections == 0
            || self.max_connections > 512
            || self.max_active_requests == 0
            || self.max_active_requests > 512
            || !(MIN_BODY_BYTES..=MAX_BODY_BYTES_CEILING).contains(&self.max_body_bytes)
            || self.max_inflight_body_bytes < self.max_body_bytes
            || self.max_inflight_body_bytes > MAX_INFLIGHT_BODY_BYTES_CEILING
            || !(MIN_INFLIGHT_RESPONSE_BYTES..=MAX_INFLIGHT_RESPONSE_BYTES_CEILING)
                .contains(&self.max_inflight_response_bytes)
            || self.request_timeout_seconds == 0
            || self.body_read_timeout_seconds == 0
            || self.body_read_timeout_seconds > self.request_timeout_seconds
        {
            return Err(Error::InvalidArgument(
                BaseSpec::SQS.invalid_limits_err.into(),
            ));
        }
        self.runtime_limits()
            .validate(128, BaseSpec::SQS.invalid_limits_err)?;
        self.base
            .validate_with_max_active(&BaseSpec::SQS, self.max_active_requests)
    }
}
