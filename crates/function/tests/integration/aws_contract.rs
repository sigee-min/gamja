//! AWS Lambda interface contract: routing, IAM classification, REST-JSON round trips, optimistic
//! concurrency, and bundle ownership, against in-memory ports.
#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

#[path = "aws_contract/aliases_tags.rs"]
mod aliases_tags;
#[path = "aws_contract/classify.rs"]
mod classify;
#[path = "aws_contract/concurrency.rs"]
mod concurrency;
#[path = "aws_contract/esm.rs"]
mod esm;
#[path = "aws_contract/event_invoke_config.rs"]
mod event_invoke_config;
#[path = "aws_contract/functions.rs"]
mod functions;
#[path = "aws_contract/invoke.rs"]
mod invoke;
#[path = "aws_contract/policy.rs"]
mod policy;
#[path = "aws_contract/s3_code.rs"]
mod s3_code;
#[path = "aws_contract/support.rs"]
mod support;
