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

use gateway_kit::{AsyncGateway, CliSpec, GatewayConfig, GatewayRuntime};
use model::Result;
use std::{ffi::OsString, net::SocketAddr, path::Path};

impl GatewayConfig for WebdavGatewayConfig {
    fn read(path: &Path) -> Result<Self> {
        Self::read(path)
    }

    fn from_env() -> Result<Self> {
        Self::from_env()
    }

    fn validate(&self) -> Result<()> {
        self.validate()
    }
}

const CLI_SPEC: CliSpec = CliSpec::new(
    "gamja-gw-webdav",
    "usage: gamja-gw-webdav <serve [config.toml] | check-config [config.toml] | probe <url>>",
)
.with_subcommand_usages(
    "usage: gamja-gw-webdav serve [config.toml]",
    "usage: gamja-gw-webdav check-config [config.toml]",
    "usage: gamja-gw-webdav probe <http://127.0.0.1:9090/readyz|livez>",
);

/// Execute the `gamja-gw-webdav` CLI (`serve [config.toml]` | `check-config [config.toml]` | `probe <url>`).
pub fn run(args: &[OsString]) -> Result<()> {
    gateway_kit::run_cli(
        &CLI_SPEC,
        args,
        gateway_kit::serve_async_gateway::<WebdavGatewayNode>,
    )
}

impl AsyncGateway for WebdavGatewayNode {
    type Config = WebdavGatewayConfig;
    const SERVICE_NAME: &'static str = "gamja-gw-webdav";
    const ENDPOINT_LABEL: &'static str = "webdav";

    fn runtime(config: &WebdavGatewayConfig) -> GatewayRuntime {
        GatewayRuntime::from_io_limits(config.io_worker_threads, config.max_blocking_workers)
    }

    fn start(
        config: WebdavGatewayConfig,
    ) -> impl std::future::Future<Output = Result<Self>> + Send {
        Self::start(config)
    }

    fn endpoint_addr(&self) -> SocketAddr {
        self.webdav_addr()
    }

    fn metrics_addr(&self) -> Option<SocketAddr> {
        self.metrics_addr()
    }

    fn shutdown(self) -> impl std::future::Future<Output = Result<()>> + Send {
        self.shutdown()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runtime_for_config_selects_multithread() {
        let mut cfg = WebdavGatewayConfig::default();
        assert!(matches!(
            WebdavGatewayNode::runtime(&cfg),
            GatewayRuntime::MultiThread {
                worker_threads,
                max_blocking_workers: Some(_),
                ..
            } if worker_threads >= 1
        ));

        cfg.io_worker_threads = Some(5);
        assert!(matches!(
            WebdavGatewayNode::runtime(&cfg),
            GatewayRuntime::MultiThread {
                worker_threads: 5,
                max_blocking_workers: Some(_),
                ..
            }
        ));
    }
}
