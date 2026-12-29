//! Embedded DynamoDB-compatible distributed Table + Vector storage engine.
//!
//! Built atop `volume::Store` COW B+Trees and `crates/vector` SPFresh online LIRE posting lists.

#![forbid(unsafe_code)]

pub mod auto_rag;
pub mod engine;
pub(crate) mod expr;
pub mod keys;
pub mod workers;
