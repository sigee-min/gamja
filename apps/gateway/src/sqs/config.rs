//! Configuration for stateless `gamja-gw-sqs` (TOML + environment overrides).

use crate::sqs::error::SqsWireFormat;
use contracts::sqs::{MAX_SQS_DECODED_BYTES, MAX_SQS_WIRE_FRAME_BYTES};
use gateway_kit::{
    BaseConfig, BaseConfigWire, BaseSpec, RuntimeLimits,
    config::{
        DEFAULT_BODY_READ_TIMEOUT_SECS, DEFAULT_CLOCK_SKEW_SECS, DEFAULT_MAX_BLOCKING_WORKERS_CAP,
        DEFAULT_MAX_CONNECTIONS_CAP, DEFAULT_MAX_INFLIGHT_BODY_BYTES, DEFAULT_REGION,
        validate_body_limits, validate_conn_active, validate_region,
    },
    default_connections, default_timeout_secs, loopback_addr,
};
use model::{Error, Result, env as gamja_env};
use serde::{Deserialize, Serialize};

const DEFAULT_PORT: u16 = 8085;
/// Peak RPC read + decode memory: raw buffer + JSON scratch + decoded representation cap.
const RECEIVE_RPC_BYTES: usize = 4 * MAX_SQS_WIRE_FRAME_BYTES + MAX_SQS_DECODED_BYTES;
/// Worst-case Query XML HTTP encoding size (6x entity / `<Attribute>` expansion).
const MAX_ENCODED_XML_RESPONSE_BYTES: usize = 9 * MAX_SQS_WIRE_FRAME_BYTES;
const RECEIVE_XML_ADMISSION_BYTES: usize = MAX_SQS_DECODED_BYTES + MAX_ENCODED_XML_RESPONSE_BYTES;
const MAX_INFLIGHT_RESPONSE_BYTES_CEILING: usize = 2 * 1024 * 1024 * 1024;
const DEFAULT_MAX_INFLIGHT_RESPONSE_BYTES: usize = 320 * 1024 * 1024;

/// Upfront admission bytes reserved before executing a `ReceiveMessage` RPC for `fmt`.
///
/// Covers both peak RPC decode memory and peak HTTP response encoding memory so admission
/// rejects before `receive_count` is committed and encoding never fails under contention.
pub(crate) const fn receive_admission_bytes(fmt: SqsWireFormat) -> usize {
    match fmt {
        SqsWireFormat::Json10 => RECEIVE_RPC_BYTES,
        SqsWireFormat::QueryXml => RECEIVE_XML_ADMISSION_BYTES,
    }
}

/// Top-level configuration for `gamja-gw-sqs`.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default)]
pub struct SqsGatewayConfig {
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
    /// Process-wide budget for ReceiveMessage RPC and encoded HTTP response buffers.
    pub max_inflight_response_bytes: usize,
    pub body_read_timeout_seconds: u64,
    pub request_timeout_seconds: u64,
    pub max_clock_skew_seconds: u64,
}

impl Default for SqsGatewayConfig {
    fn default() -> Self {
        Self {
            base: BaseConfig::with_bind(loopback_addr(DEFAULT_PORT)),
            region: DEFAULT_REGION.to_owned(),
            auth: Default::default(),
            authz: Default::default(),
            max_connections: default_connections(),
            max_active_requests: 64,
            max_blocking_workers: 32,
            io_worker_threads: None,
            max_body_bytes: 20 * 1024 * 1024,
            max_inflight_body_bytes: DEFAULT_MAX_INFLIGHT_BODY_BYTES,
            max_inflight_response_bytes: DEFAULT_MAX_INFLIGHT_RESPONSE_BYTES,
            body_read_timeout_seconds: DEFAULT_BODY_READ_TIMEOUT_SECS,
            request_timeout_seconds: default_timeout_secs(),
            max_clock_skew_seconds: DEFAULT_CLOCK_SKEW_SECS,
        }
    }
}

impl SqsGatewayConfig {
    pub fn validate(&self) -> Result<()> {
        validate_region(&self.region)?;
        self.authz.validate()?;
        self.auth.to_auth_config()?;
        let err = BaseSpec::SQS.invalid_limits_err;
        validate_conn_active(
            self.max_connections,
            self.max_active_requests,
            DEFAULT_MAX_CONNECTIONS_CAP,
            err,
        )?;
        validate_body_limits(
            self.max_body_bytes,
            self.max_inflight_body_bytes,
            self.body_read_timeout_seconds,
            self.request_timeout_seconds,
            err,
        )?;
        if !(RECEIVE_XML_ADMISSION_BYTES..=MAX_INFLIGHT_RESPONSE_BYTES_CEILING)
            .contains(&self.max_inflight_response_bytes)
        {
            return Err(Error::InvalidArgument(err.into()));
        }
        RuntimeLimits::new(self.max_blocking_workers, self.io_worker_threads)
            .validate(DEFAULT_MAX_BLOCKING_WORKERS_CAP, err)?;
        self.base
            .validate_with_max_active(&BaseSpec::SQS, self.max_active_requests)
    }
}

gateway_kit::impl_gateway_config_spec!(
    SqsGatewayConfig,
    BaseSpec::SQS,
    env: [
        str gamja_env::SQS_REGION => region,
        authz,
        origin_auth,
        pool "GAMJA_SQS",
        body_limits "GAMJA_SQS",
        parse gamja_env::SQS_MAX_INFLIGHT_RESPONSE_BYTES => max_inflight_response_bytes,
        parse "GAMJA_SQS_BODY_READ_TIMEOUT_SECONDS" => body_read_timeout_seconds,
    ],
);
