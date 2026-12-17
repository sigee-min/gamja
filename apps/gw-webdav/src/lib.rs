#![forbid(unsafe_code)]
//! Stateless `gamja-gw-webdav` WebDAV HTTP gateway (`:8081` HTTP + `:9090` probes/metrics).
//!
//! Connects remotely to `gamja-agent:7000` via `transport::bootstrap` (`GAMJA_CONTROLLER`+
//! `GAMJA_JOIN_TOKEN` or direct `GAMJA_AGENT`), implementing `auth::user::storage::Storage` over
//! `FilesClient` + `CatalogClient` alongside `_gamja.webdav.locks` and `_gamja.auth.*`
//! platform tables, with ZERO `pool`/`volume`/`kv`/`filesystem`/`s3`/`nfs`/`registry`/`dashboard` deps.

pub mod config;
mod gateway;
mod plane;
mod role_auth;
mod storage;

pub use config::WebdavGatewayConfig;
pub use gateway::WebdavGatewayNode;
pub use storage::RemoteFilesStorage;

use gateway_kit::GatewayRuntime;

gateway_kit::gateway_entrypoint!(
    WebdavGatewayConfig,
    WebdavGatewayNode,
    "webdav",
    webdav_addr,
    |config| GatewayRuntime::from_io_limits(config.io_worker_threads, config.max_blocking_workers),
);
