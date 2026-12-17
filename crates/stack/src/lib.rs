#![forbid(unsafe_code)]
//! Declarative stack specification and idempotent reconcile engine.

mod branch_policy;
mod canonical;
pub mod deploy;
pub mod engine;
pub mod lower;
pub mod outputs;
pub mod package;
pub mod publication;
pub mod registry;
pub mod spec;
pub mod target;
mod walk;

#[cfg(feature = "test-support")]
pub mod test_support;
