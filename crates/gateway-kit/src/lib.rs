#![forbid(unsafe_code)]
//! Shared MSA stateless gateway and daemon execution harness: configuration contracts,
//! declarative env defaults, CLI dispatch, Tokio runtime & signal handling,
//! bootstrap/metrics lifecycle helpers, and cooperative OS-thread worker supervision.

pub mod cli;
pub mod config;
pub mod defaults;
#[cfg(feature = "http-server")]
pub mod http;
pub mod lifecycle;
pub mod plane;
pub mod preauth;
pub mod runtime;
pub mod security;
#[cfg(feature = "sigv4")]
pub mod sigv4;
pub mod streaming;
pub mod supervisor;

use model::{Error, Result};
use std::sync::Arc;

/// Bind the canonical request ID while evaluating a synchronous worker closure. The log
/// owner restores the previous thread-local span on return or unwind.
pub fn with_blocking_request_id<R>(id: Option<contracts::RequestId>, run: impl FnOnce() -> R) -> R {
    match id {
        Some(id) => model::log::with_request_id(&id.to_string(), run),
        None => run(),
    }
}

/// Shared bounded memory charge callback returning an RAII lease released on drop (`#274`).
pub type MemoryReserve = dyn Fn(usize) -> Result<Box<dyn Send>> + Send + Sync;

/// Construct a lock-free atomic CAS memory reservation limiter capped at `limit_bytes` (`#274`).
pub fn bounded_memory_reserve(limit_bytes: usize) -> Arc<MemoryReserve> {
    let budget = Arc::new(PreAuthMemoryBudget::new(limit_bytes));
    Arc::new(move |bytes: usize| {
        let lease = budget.try_reserve(bytes).ok_or_else(|| {
            Error::ResourceExhausted("gateway staging memory reserve exhausted".into())
        })?;
        Ok(Box::new(lease) as Box<dyn Send>)
    })
}

pub use cli::{CliSpec, run_cli, run_daemon};
#[cfg(feature = "authority")]
pub use config::apply_origin_auth_env;
pub use config::{
    AuthzSettings, BaseConfig, BaseConfigWire, BaseSpec, EnvLookup, GatewayConfig,
    GatewayConfigSpec, MAX_IO_WORKER_THREADS, OriginSecurity, OriginSecurityView,
    OriginSecurityViewMut, PlaneBudgetLimits, PlaneBudgetLimitsWire, PlaneIsolationLimits,
    PlaneIsolationLimitsWire, RoleClaimAuthzSettings, RuntimeLimits, TransferBounds,
    TransferLimits, load_env, parse_toml_config, read_config,
};
pub use defaults::{
    DEFAULT_METRICS_PORT, DEFAULT_SECURITY_MAX_STALENESS_SECS, EnvReader, check_distinct_port,
    default_connections, default_drain_secs, default_metrics_bind, default_nfs_host,
    default_nfs_port, default_public_origin, default_timeout_secs, default_true, default_workers,
    loopback_addr, parse_bool_env, resolve_relative_path, split_csv_entries,
};
pub(crate) use defaults::{
    default_agent_wait_secs, default_security_max_staleness_secs, default_spool_bytes,
    default_stream_bytes, default_stream_count,
};
#[cfg(feature = "http-server")]
pub use http::{request_id, with_request_id_span};
#[cfg(all(feature = "authority", feature = "http-mtls"))]
pub use lifecycle::BootstrappedGateway;
pub use lifecycle::{
    ExtraMetricsProvider, GatewayDrainSpec, bootstrap_gateway_sync, capture_error,
    drain_async_gateway, remaining_drain, shutdown_all, shutdown_runtime_async,
    start_gateway_metrics,
};
#[cfg(feature = "authority")]
pub use lifecycle::{GatewayLifecycle, GatewayProbes, LifecycleOptions, QuarantineApplier};
pub use plane::{
    AdmissionPlane, PlaneClass, PlaneCounterSnapshot, PlaneIsolation, PlaneMetricsSnapshot,
    PlanePermit, PlaneRejection, PreAuthPermit, RejectionReason,
};
pub use preauth::{PreAuthLease, PreAuthMemoryBudget};
pub use runtime::{
    AsyncGateway, GatewayRuntime, SyncGateway, listener_exit_future, run_async_gateway,
    serve_async_gateway, serve_sync_gateway, spawn_periodic_blocking_task, wait_shutdown_signal,
};
#[cfg(feature = "sigv4")]
pub use security::FrontDoorTransport;
#[cfg(feature = "authority")]
pub use security::open_readonly_gateway_authority;
pub use security::{
    DEFAULT_SECURITY_SYNC_INTERVAL, MAX_QUARANTINE_BYTES, MAX_QUARANTINE_RECORDS,
    MAX_QUARANTINE_SCAN_PAGES, MAX_QUARANTINE_SCANNED_ROWS, QuarantineSyncBudget,
    SecuritySyncStatus, SecuritySyncTracker, open_gateway_authority, sync_security_state,
    sync_security_state_tracked,
};
pub use supervisor::{
    BackgroundWorker, ShutdownSignal, SupervisedWorker, TaskSupervisor, WaitOutcome,
};
