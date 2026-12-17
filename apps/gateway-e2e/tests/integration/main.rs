#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used)]
mod autopilot_outbox;
mod branch_authz;
mod cold_boot_blackout;
#[path = "../common/mod.rs"]
mod common;
mod console_auth_e2e;
mod console_e2e;
mod console_stateful;
mod data_gateways;
mod enrolled;
mod native;
mod platform_table_ids;
mod portal;
mod postgres;
mod resp;
mod signed_outbox;
mod sqs_gateway;

pub(crate) use common::{cluster, stack_support};
