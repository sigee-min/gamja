#![forbid(unsafe_code)]
//! Declarative stack specification and idempotent reconcile engine.

mod canonical;
pub mod engine;
pub mod lower;
pub mod package;
pub mod publication;
pub mod registry;
pub mod spec;
mod walk;
