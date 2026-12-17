//! Stateless AWS Lambda REST-JSON gateway.
#![forbid(unsafe_code)]

mod auth_sigv4;
mod config;
pub mod gateway;
mod s3_code;

pub use config::FunctionGatewayConfig;
use gateway::FunctionGatewayNode;

use gateway_kit::GatewayRuntime;

gateway_kit::gateway_entrypoint!(
    FunctionGatewayConfig,
    FunctionGatewayNode,
    "http",
    http_addr,
    |config| GatewayRuntime::from_io_limits(None, config.max_blocking_workers),
    |node| {
        node.lifecycle
            .exit_future("Function HTTP listener stopped unexpectedly")
    },
);

#[cfg(test)]
mod readiness_tests;
