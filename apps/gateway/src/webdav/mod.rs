//! Stateless WebDAV HTTP gateway (`:8081` HTTP + `:9090` probes/metrics).

pub mod config;
mod gateway;
mod plane;
mod role_auth;
mod storage;

pub use config::WebdavGatewayConfig;
pub use gateway::WebdavGatewayNode;
pub use storage::RemoteFilesStorage;

use gateway_kit::GatewayRuntime;

crate::impl_async_gateway!(
    WebdavGatewayNode,
    WebdavGatewayConfig,
    "gamja-gw-webdav",
    "webdav",
    webdav_addr,
    |config| GatewayRuntime::from_io_limits(config.io_worker_threads, config.max_blocking_workers),
);
