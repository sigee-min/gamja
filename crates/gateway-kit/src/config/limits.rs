use crate::{
    default_connections, default_spool_bytes, default_stream_bytes, default_stream_count,
    default_timeout_secs, default_workers, runtime::GatewayRuntime,
};
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::borrow::Cow;

pub const DEFAULT_REGION: &str = "us-east-1";
pub const DEFAULT_CLUSTER: &str = "default";
pub const DEFAULT_CLOCK_SKEW_SECS: u64 = 300;
pub const MIN_BODY_BYTES: usize = 4096;
pub const MAX_BODY_BYTES_CEILING: usize = 64 * 1024 * 1024;
pub const DEFAULT_MAX_INFLIGHT_BODY_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_INFLIGHT_BODY_BYTES_CEILING: usize = 256 * 1024 * 1024;
pub const DEFAULT_BODY_READ_TIMEOUT_SECS: u64 = 10;
pub const DEFAULT_MAX_CONNECTIONS_CAP: usize = 512;
pub const DEFAULT_MAX_BLOCKING_WORKERS_CAP: usize = 128;
/// Maximum explicit Tokio I/O worker threads allowed by gateway configuration.
pub const MAX_IO_WORKER_THREADS: usize = 64;
/// Minimum streaming body chunk buffer size in bytes (`4 KiB`).
pub const MIN_STREAM_BUFFER_BYTES: usize = 4096;
/// Maximum streaming body chunk buffer size in bytes (`256 KiB`).
pub const MAX_STREAM_BUFFER_BYTES: usize = 256 * 1024;
/// Minimum streaming body buffer count (`1`).
pub const MIN_STREAM_BUFFER_COUNT: usize = 1;
/// Maximum streaming body buffer count (`8`).
pub const MAX_STREAM_BUFFER_COUNT: usize = 8;

const fn invalid_arg(err_msg: &'static str) -> Error {
    Error::InvalidArgument(Cow::Borrowed(err_msg))
}

/// Validate a non-empty bounded AWS region string (`1..=64` bytes).
pub const fn validate_region(region: &str) -> Result<()> {
    if region.is_empty() || region.len() > 64 {
        return Err(invalid_arg("invalid AWS region"));
    }
    Ok(())
}

/// Validate a non-empty bounded cluster name (`1..=128` bytes, no `/` or `:`).
pub fn validate_cluster_name(cluster: &str, err_msg: &'static str) -> Result<()> {
    if cluster.is_empty() || cluster.len() > 128 || cluster.contains('/') || cluster.contains(':') {
        return Err(invalid_arg(err_msg));
    }
    Ok(())
}

/// Validate `max_connections` in `1..=512` and `max_active_requests` in `1..=active_cap`.
pub const fn validate_conn_active(
    conn: usize,
    active: usize,
    active_cap: usize,
    err: &'static str,
) -> Result<()> {
    if conn == 0 || conn > DEFAULT_MAX_CONNECTIONS_CAP || active == 0 || active > active_cap {
        return Err(invalid_arg(err));
    }
    Ok(())
}

/// Resolve aggregate buffered body ceiling, preserving explicit values (including `0`).
pub const fn effective_inflight_body_bytes(
    override_bytes: Option<usize>,
    max_body: usize,
) -> usize {
    match override_bytes {
        Some(v) => v,
        None if max_body > DEFAULT_MAX_INFLIGHT_BODY_BYTES => max_body,
        None => DEFAULT_MAX_INFLIGHT_BODY_BYTES,
    }
}

/// Resolve request body read deadline, preserving explicit values (including `0`).
pub const fn effective_body_read_timeout(override_secs: Option<u64>, req_timeout: u64) -> u64 {
    match override_secs {
        Some(v) => v,
        None if req_timeout < DEFAULT_BODY_READ_TIMEOUT_SECS => req_timeout,
        None => DEFAULT_BODY_READ_TIMEOUT_SECS,
    }
}

/// Validate shared HTTP body admission bounds and derived timeout/in-flight ceilings.
pub const fn validate_body_limits(
    max_body: usize,
    inflight: usize,
    body_timeout: u64,
    req_timeout: u64,
    err: &'static str,
) -> Result<()> {
    if max_body < MIN_BODY_BYTES
        || max_body > MAX_BODY_BYTES_CEILING
        || inflight < max_body
        || inflight > MAX_INFLIGHT_BODY_BYTES_CEILING
        || req_timeout == 0
        || body_timeout == 0
        || body_timeout > req_timeout
    {
        return Err(invalid_arg(err));
    }
    Ok(())
}

/// Shared async runtime concurrency limits (`max_blocking_workers` and optional `io_worker_threads`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeLimits {
    #[serde(default = "default_workers")]
    pub max_blocking_workers: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub io_worker_threads: Option<usize>,
}

impl Default for RuntimeLimits {
    fn default() -> Self {
        Self::with_blocking_workers(default_workers())
    }
}

impl RuntimeLimits {
    /// Construct runtime limits with an explicit blocking-worker default and auto I/O workers.
    pub const fn with_blocking_workers(max_blocking_workers: usize) -> Self {
        Self {
            max_blocking_workers,
            io_worker_threads: None,
        }
    }

    /// Construct runtime limits from explicit blocking-worker and optional I/O worker counts.
    pub const fn new(max_blocking_workers: usize, io_worker_threads: Option<usize>) -> Self {
        Self {
            max_blocking_workers,
            io_worker_threads,
        }
    }

    /// Validate `max_blocking_workers` in `1..=max_blocking_upper` and `io_worker_threads` in `1..=64`.
    pub const fn validate(&self, max_blocking_upper: usize, err_msg: &'static str) -> Result<()> {
        if self.max_blocking_workers == 0 || self.max_blocking_workers > max_blocking_upper {
            return Err(invalid_arg(err_msg));
        }
        if let Some(workers) = self.io_worker_threads
            && (workers == 0 || workers > MAX_IO_WORKER_THREADS)
        {
            return Err(invalid_arg(err_msg));
        }
        Ok(())
    }

    /// Build a multi-thread [`GatewayRuntime`] matching these limits.
    pub fn into_runtime(self) -> GatewayRuntime {
        GatewayRuntime::from_io_limits(self.io_worker_threads, self.max_blocking_workers)
    }
}

/// Inclusive validation bounds for [`TransferLimits::validate`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TransferBounds {
    pub max_connections: usize,
    pub max_active_requests: usize,
    pub max_storage_workers: usize,
    pub min_stream_buffer_bytes: usize,
    pub max_stream_buffer_bytes: usize,
    pub min_stream_buffer_count: usize,
    pub max_stream_buffer_count: usize,
    pub max_request_timeout_seconds: u64,
    pub min_spool_bytes: u64,
    pub max_spool_bytes: u64,
}

impl TransferBounds {
    /// Construct bounds using the workspace-standard streaming buffer ranges (`4 KiB..=256 KiB`, `1..=8`).
    pub const fn standard(
        max_connections: usize,
        max_active_requests: usize,
        max_storage_workers: usize,
        max_request_timeout_seconds: u64,
        min_spool_bytes: u64,
        max_spool_bytes: u64,
    ) -> Self {
        Self {
            max_connections,
            max_active_requests,
            max_storage_workers,
            min_stream_buffer_bytes: MIN_STREAM_BUFFER_BYTES,
            max_stream_buffer_bytes: MAX_STREAM_BUFFER_BYTES,
            min_stream_buffer_count: MIN_STREAM_BUFFER_COUNT,
            max_stream_buffer_count: MAX_STREAM_BUFFER_COUNT,
            max_request_timeout_seconds,
            min_spool_bytes,
            max_spool_bytes,
        }
    }
}

/// Shared connection, request-concurrency, worker, streaming-buffer, timeout, and spool limits.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default = "Default::default", deny_unknown_fields)]
pub struct TransferLimits<const ACTIVE: usize = 8, const TIMEOUT: u64 = { default_timeout_secs() }>
{
    pub max_connections: usize,
    pub max_active_requests: usize,
    pub storage_workers: usize,
    pub stream_buffer_bytes: usize,
    pub stream_buffer_count: usize,
    pub request_timeout_seconds: u64,
    pub max_spool_bytes: u64,
}

impl<const ACTIVE: usize, const TIMEOUT: u64> Default for TransferLimits<ACTIVE, TIMEOUT> {
    fn default() -> Self {
        Self {
            max_connections: default_connections(),
            max_active_requests: ACTIVE,
            storage_workers: default_workers(),
            stream_buffer_bytes: default_stream_bytes(),
            stream_buffer_count: default_stream_count(),
            request_timeout_seconds: TIMEOUT,
            max_spool_bytes: default_spool_bytes(),
        }
    }
}

impl<const ACTIVE: usize, const TIMEOUT: u64> TransferLimits<ACTIVE, TIMEOUT> {
    /// Validate all streaming connection, concurrency, buffer, timeout, and spool bounds.
    pub fn validate(&self, bounds: &TransferBounds, err_msg: &'static str) -> Result<()> {
        if !(1..=bounds.max_connections).contains(&self.max_connections)
            || !(1..=bounds.max_active_requests).contains(&self.max_active_requests)
            || !(1..=bounds.max_storage_workers).contains(&self.storage_workers)
            || !(bounds.min_stream_buffer_bytes..=bounds.max_stream_buffer_bytes)
                .contains(&self.stream_buffer_bytes)
            || !(bounds.min_stream_buffer_count..=bounds.max_stream_buffer_count)
                .contains(&self.stream_buffer_count)
            || !(1..=bounds.max_request_timeout_seconds).contains(&self.request_timeout_seconds)
            || !(bounds.min_spool_bytes..=bounds.max_spool_bytes).contains(&self.max_spool_bytes)
        {
            return Err(Error::InvalidArgument(std::borrow::Cow::Borrowed(err_msg)));
        }
        Ok(())
    }
}

/// Maximum concurrent requests permitted in the pre-auth admission gate.
pub const MAX_PREAUTH_CONCURRENT: usize = 4_096;
/// Maximum concurrent requests permitted in the control plane.
pub const MAX_CONTROL_PLANE_CONCURRENT: usize = 4_096;
/// Maximum concurrent requests permitted in the data plane.
pub const MAX_DATA_PLANE_CONCURRENT: usize = 16_384;
/// Upper bound on per-plane token-bucket refill rate (requests per second).
pub const MAX_PLANE_RATE_LIMIT_RPS: u64 = 1_000_000;
/// Upper bound on per-plane token-bucket burst size.
pub const MAX_PLANE_BURST: u64 = 1_000_000;
/// Minimum `Retry-After` seconds reported on concurrency exhaustion.
pub const MIN_PLANE_CONCURRENCY_RETRY_AFTER_SECS: u64 = 1;
/// Maximum `Retry-After` seconds reported on concurrency exhaustion.
pub const MAX_PLANE_CONCURRENCY_RETRY_AFTER_SECS: u64 = 60;
/// Default `Retry-After` seconds reported on concurrency exhaustion.
pub const DEFAULT_PLANE_CONCURRENCY_RETRY_AFTER_SECS: u64 = 1;

const fn default_plane_concurrency_retry_after_secs() -> u64 {
    DEFAULT_PLANE_CONCURRENCY_RETRY_AFTER_SECS
}

/// Bounded concurrency and token-bucket budget for a single gateway isolation plane.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PlaneBudgetLimits {
    pub max_concurrent: usize,
    #[serde(default)]
    pub rate_limit_rps: u64,
    #[serde(default)]
    pub burst: u64,
}

impl PlaneBudgetLimits {
    const fn unbounded(max_concurrent: usize) -> Self {
        Self {
            max_concurrent,
            rate_limit_rps: 0,
            burst: 0,
        }
    }

    /// Fail-closed validation of concurrency and rate-limit bounds for a single plane.
    pub fn validate(&self, max_concurrent_cap: usize, err_msg: &'static str) -> Result<()> {
        let rate_invalid = self.rate_limit_rps > MAX_PLANE_RATE_LIMIT_RPS
            || self.burst > MAX_PLANE_BURST
            || (self.rate_limit_rps > 0 && self.burst == 0);
        if !(1..=max_concurrent_cap).contains(&self.max_concurrent) || rate_invalid {
            return Err(Error::InvalidArgument(Cow::Borrowed(err_msg)));
        }
        Ok(())
    }
}

/// Partial wire-config override for a single [`PlaneBudgetLimits`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PlaneBudgetLimitsWire {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_concurrent: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate_limit_rps: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub burst: Option<u64>,
}

impl PlaneBudgetLimitsWire {
    /// Materialize [`PlaneBudgetLimits`] using `defaults` for omitted fields.
    #[must_use]
    pub const fn into_budget(self, defaults: PlaneBudgetLimits) -> PlaneBudgetLimits {
        PlaneBudgetLimits {
            max_concurrent: match self.max_concurrent {
                Some(v) => v,
                None => defaults.max_concurrent,
            },
            rate_limit_rps: match self.rate_limit_rps {
                Some(v) => v,
                None => defaults.rate_limit_rps,
            },
            burst: match self.burst {
                Some(v) => v,
                None => defaults.burst,
            },
        }
    }
}

/// Wire-config helper for partial TOML/JSON overrides of [`PlaneIsolationLimits`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PlaneIsolationLimitsWire {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preauth: Option<PlaneBudgetLimitsWire>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub control: Option<PlaneBudgetLimitsWire>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<PlaneBudgetLimitsWire>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub concurrency_retry_after_secs: Option<u64>,
}

impl PlaneIsolationLimitsWire {
    /// Materialize [`PlaneIsolationLimits`] relative to a gateway's `max_active_requests`.
    #[must_use]
    pub fn into_limits(self, max_active_requests: usize) -> PlaneIsolationLimits {
        let defaults = PlaneIsolationLimits::default_for_max_active(max_active_requests);
        PlaneIsolationLimits {
            preauth: self
                .preauth
                .map_or(defaults.preauth, |w| w.into_budget(defaults.preauth)),
            control: self
                .control
                .map_or(defaults.control, |w| w.into_budget(defaults.control)),
            data: self
                .data
                .map_or(defaults.data, |w| w.into_budget(defaults.data)),
            concurrency_retry_after_secs: self
                .concurrency_retry_after_secs
                .unwrap_or(defaults.concurrency_retry_after_secs),
        }
    }
}

/// Bounded two-phase Pre-Auth, Control-Plane, and Data-Plane isolation configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PlaneIsolationLimits {
    pub preauth: PlaneBudgetLimits,
    pub control: PlaneBudgetLimits,
    pub data: PlaneBudgetLimits,
    #[serde(default = "default_plane_concurrency_retry_after_secs")]
    pub concurrency_retry_after_secs: u64,
}

impl PlaneIsolationLimits {
    /// Derive well-proportioned production defaults from a gateway's `max_active_requests`.
    #[must_use]
    pub fn default_for_max_active(max_active_requests: usize) -> Self {
        let base = max_active_requests.max(1);
        let preauth_conc = (base / 4)
            .max(base.min(16))
            .clamp(1, MAX_PREAUTH_CONCURRENT);
        let control_conc = (base / 4)
            .max(base.min(8))
            .clamp(1, MAX_CONTROL_PLANE_CONCURRENT);
        let data_conc = base.clamp(1, MAX_DATA_PLANE_CONCURRENT);
        Self {
            preauth: PlaneBudgetLimits::unbounded(preauth_conc),
            control: PlaneBudgetLimits::unbounded(control_conc),
            data: PlaneBudgetLimits::unbounded(data_conc),
            concurrency_retry_after_secs: DEFAULT_PLANE_CONCURRENCY_RETRY_AFTER_SECS,
        }
    }

    /// Validate all plane budgets and retry-after bounds fail-closed.
    pub fn validate(&self, err_msg: &'static str) -> Result<()> {
        self.preauth.validate(MAX_PREAUTH_CONCURRENT, err_msg)?;
        self.control
            .validate(MAX_CONTROL_PLANE_CONCURRENT, err_msg)?;
        self.data.validate(MAX_DATA_PLANE_CONCURRENT, err_msg)?;
        if !(MIN_PLANE_CONCURRENCY_RETRY_AFTER_SECS..=MAX_PLANE_CONCURRENCY_RETRY_AFTER_SECS)
            .contains(&self.concurrency_retry_after_secs)
        {
            return Err(Error::InvalidArgument(std::borrow::Cow::Borrowed(err_msg)));
        }
        Ok(())
    }
}

impl Default for PlaneIsolationLimits {
    fn default() -> Self {
        Self::default_for_max_active(8)
    }
}
