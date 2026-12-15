#![forbid(unsafe_code)]
//! Stateful-lease `gamja-gw-nfs` NFSv4.0 gateway (`:2049` TCP + `:9090` probes/metrics).
//!
//! Connects remotely to `gamja-agent:7000` via `transport::bootstrap` (`GAMJA_CONTROLLER`+
//! `GAMJA_JOIN_TOKEN` or direct `GAMJA_AGENT`), routing exports through `nfs::remote::RemoteExports`
//! over `FilesClient` + `CatalogClient` + `_gamja.nfs.leases`, with explicit CIDR
//! `allowed_peers` enforcement and ZERO `pool`/`volume`/`kv`/`filesystem`/`s3`/`auth` deps.

pub mod config;
mod gateway;
mod projection;
mod quarantine;

pub use config::NfsGatewayConfig;
pub use gateway::NfsGatewayNode;
pub use projection::ProjectionMountContext;
pub use quarantine::{DEFAULT_NFS_PRINCIPAL, ROOT_NFS_PRINCIPAL};

use gateway_kit::SyncGateway;
use model::Result;
use std::net::SocketAddr;

gateway_kit::gateway_entrypoint!(sync NfsGatewayConfig, NfsGatewayNode);

impl SyncGateway for NfsGatewayNode {
    type Config = NfsGatewayConfig;
    const SERVICE_NAME: &'static str = "gamja-gw-nfs";
    const ENDPOINT_LABEL: &'static str = "nfs";

    fn start(config: NfsGatewayConfig) -> Result<Self> {
        Self::start(config, None)
    }

    fn endpoint_addr(&self) -> SocketAddr {
        self.nfs_addr()
    }

    fn metrics_addr(&self) -> Option<SocketAddr> {
        self.metrics_addr()
    }

    fn shutdown(self) -> Result<()> {
        self.shutdown()
    }
}
