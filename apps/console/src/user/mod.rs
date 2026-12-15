//! Tenant-scoped User Space operations for `gamja-console`.

mod autorag;
mod branch_selector;
pub(crate) mod browser;
pub(crate) mod kv;
mod projections;
pub(crate) mod rdb;
#[cfg(test)]
mod rdb_tests;
mod stack_branches;
pub(crate) mod storage_ops;
pub(crate) mod table_browser;
