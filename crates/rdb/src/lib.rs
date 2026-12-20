//! `gamja-rdb` Distributed MVCC SQL Engine (sibling to `crates/table` over storage core).
//!
//! Zero external SQL parser crates, zero `serde_json`, zero `transport` dependencies:
//! - `_gamja.rdb.*` catalog over `PlatformTableClient` with schema-epoch caching
//! - Compact schema-positional `GJRDT1` binary tuples with `>= 4 KiB` `SlabFabric` TOAST
//! - Interactive multi-statement SI/SSI MVCC with `SAVEPOINT`, `FOR UPDATE`/`FOR SHARE`,
//!   and transactional `aws_sqs` outbox delivery
//! - Native `pgvector` (`vector(D)`, `<->`/`<=>`/`<#>`, `USING hnsw|spfresh`) over `crates/vector`
//! - Zero-copy `0ms` COW SQL branching (`CREATE DATABASE ... TEMPLATE ...`) & `AS OF SYSTEM TIME`
#![forbid(unsafe_code)]

pub mod catalog;
pub mod exec;
pub mod expr;
pub mod maintenance;
pub mod mvcc;
pub mod sql;
pub mod storage;
pub mod vector_idx;

pub use catalog::{RdbCatalog, RoleMeta, TableMeta};
pub use exec::{RdbConfig, RdbEngine};
pub use storage::{
    RdbExtentRootVisitor, RdbStoreRouter, SingleStoreRouter, shard_key_for_database,
    visit_rdb_snapshot_extents,
};
