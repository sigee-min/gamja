//! Shared HTTP error mapping, proxy transport, response/pagination builders,
//! and auth gates for `gamja-console`.

pub(crate) mod auth_gate;
pub(crate) mod error_mapper;
pub(crate) mod hooks_client;
pub(crate) mod http;
#[cfg(feature = "user")]
pub(crate) mod owner_state;
pub(crate) mod resource_catalogs;

pub(crate) use model::time::{now_ms, now_secs};
use model::{Error, Result};

/// Fail-closed error returned by console control-plane backends when no durable
/// controller or state store is configured; maps to HTTP `503 Service Unavailable`.
pub(crate) fn controller_unavailable() -> Error {
    Error::backend_message("controller required for cluster control-plane operations")
}

/// Shared blocking-pool worker helper for `gamja-console`.
pub(crate) async fn run_blocking<T, F>(label: &'static str, f: F) -> Result<T>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T> + Send + 'static,
{
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|_| Error::ResourceExhausted(label.into()))?
}
