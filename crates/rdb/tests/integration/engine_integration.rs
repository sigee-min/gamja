//! End-to-end `crates/rdb` distributed MVCC SQL engine integration test suite.
//!
//! Organized into acyclic physical domain modules that depend only on `crate::support`.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod constraints;
mod ddl;
mod query_and_agg;
mod tx_and_recovery;
mod vector_plans;
