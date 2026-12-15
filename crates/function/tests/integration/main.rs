mod aws_contract;
mod esm_hardening;
mod esm_integration;
#[forbid(unsafe_code)]
#[allow(clippy::unwrap_used)]
#[path = "../support/esm_tables.rs"]
mod esm_tables;
mod sqs_dlq;
mod store_integration;
