//! Stateless AWS Lambda REST-JSON gateway (`:8087` HTTP + `:9090` probes).

mod auth_sigv4;
mod config;
pub mod gateway;
mod s3_code;

pub use config::FunctionGatewayConfig;
pub use gateway::FunctionGatewayNode;

use gateway_kit::GatewayRuntime;

crate::impl_async_gateway!(
    FunctionGatewayNode,
    FunctionGatewayConfig,
    "gamja-gw-function",
    "http",
    http_addr,
    |config| GatewayRuntime::from_io_limits(None, config.max_blocking_workers),
    |node| node
        .lifecycle
        .exit_future("Function HTTP listener stopped unexpectedly"),
);
