//! Stateless dual AWS SQS (`awsJson1_0` + `2012-11-05` Query XML) HTTP gateway (`:8085` + `:9090`).

pub mod auth_sigv4;
mod config;
mod error;
pub mod gateway;
mod wire_json;
mod wire_xml;

pub use config::SqsGatewayConfig;
pub use gateway::SqsGatewayNode;

use gateway_kit::GatewayRuntime;

crate::impl_async_gateway!(
    SqsGatewayNode,
    SqsGatewayConfig,
    "gamja-gw-sqs",
    "http",
    http_addr,
    |config| GatewayRuntime::from_io_limits(config.io_worker_threads, config.max_blocking_workers),
    |node| node
        .lifecycle
        .exit_future("SQS HTTP listener stopped unexpectedly"),
);
