//! Stateful-lease NFSv4.0 gateway (`:2049` TCP + `:9090` probes/metrics).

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
