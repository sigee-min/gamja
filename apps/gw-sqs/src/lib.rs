//! Stateless `gamja-gw-sqs` dual AWS SQS (`awsJson1_0` + `2012-11-05` Query XML) HTTP gateway
//! (`:8085` + `:9090`).
#![forbid(unsafe_code)]

pub mod auth_sigv4;
mod config;
mod error;
pub mod gateway;
mod wire_json;
mod wire_xml;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_cluster;
#[cfg(test)]
mod tests_namespace_authz;
#[cfg(test)]
mod tests_plane_isolation;
#[cfg(test)]
mod tests_receive_budget;

pub use config::SqsGatewayConfig;
pub use gateway::SqsGatewayNode;

use gateway_kit::GatewayRuntime;

gateway_kit::gateway_entrypoint!(
    SqsGatewayConfig,
    SqsGatewayNode,
    "http",
    http_addr,
    |config| GatewayRuntime::from_io_limits(config.io_worker_threads, config.max_blocking_workers),
    |node| node
        .lifecycle
        .exit_future("SQS HTTP listener stopped unexpectedly"),
);

#[cfg(test)]
mod readiness_tests;
