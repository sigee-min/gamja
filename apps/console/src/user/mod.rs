//! Tenant-scoped User Space operations for `gamja-console`.

mod autorag;
pub(crate) mod branch_migration;
mod branches;
pub(crate) mod kv;
mod projections;
pub(crate) mod rdb;
#[cfg(test)]
mod rdb_tests;
mod stack_branches;
pub(crate) mod storage_ops;
