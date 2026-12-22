//! Shared Console UI boundary port (`ConsoleAsset`, `ConsoleUi`) owned by `contracts`
//! so `crates/dashboard` and `apps/console` stay decoupled from `crates/auth`.

use model::{Error, Result};
use std::{future::Future, pin::Pin, time::Duration};

/// Static embedded asset served by the operations console, in two representations.
/// Each strong entity tag belongs to the bytes of its own representation.
pub struct ConsoleAsset {
    pub content_type: &'static str,
    pub bytes: &'static [u8],
    pub etag: &'static str,
    pub gzip: &'static [u8],
    pub gzip_etag: &'static str,
}

/// Operations-console UI and telemetry backend port implemented by `crates/dashboard`
/// and composed by `apps/console`.
pub trait ConsoleUi: Send + Sync {
    fn preview_placement(
        &self,
        _bytes: Vec<u8>,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>>> + Send + '_>> {
        Box::pin(async { Err(Error::NotFound) })
    }
    fn command(
        &self,
        _bytes: Vec<u8>,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>>> + Send + '_>> {
        Box::pin(async { Err(Error::NotFound) })
    }
    /// Public static assets only; never place live or secret data in an asset.
    fn asset(&self, path: &str) -> Option<ConsoleAsset>;
    /// Called only after the console router has authenticated a console administrator.
    fn snapshot(&self) -> Pin<Box<dyn Future<Output = Result<Vec<u8>>> + Send + '_>>;
    /// Optional cluster-wide observability snapshot (`GET /console/api/cluster/snapshot`).
    fn cluster_snapshot(&self) -> Pin<Box<dyn Future<Output = Result<Vec<u8>>> + Send + '_>> {
        Box::pin(async { Err(Error::NotFound) })
    }
    /// Optional paginated immutable audit log (`GET /console/api/admin/audit`).
    fn audit_log(
        &self,
        _after_seq: u64,
        _limit: usize,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>>> + Send + '_>> {
        Box::pin(async { Err(Error::NotFound) })
    }
    /// Optional 2-step confirmation preview (`POST /console/api/admin/ops/preview`).
    fn preview_admin_op(
        &self,
        _actor: String,
        _session_id: String,
        _bytes: Vec<u8>,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>>> + Send + '_>> {
        Box::pin(async { Err(Error::NotFound) })
    }
    /// Optional 2-step guarded & audited admin execution (`POST /console/api/admin/ops`).
    fn execute_admin_op(
        &self,
        _actor: String,
        _session_id: String,
        _bytes: Vec<u8>,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>>> + Send + '_>> {
        Box::pin(async { Err(Error::NotFound) })
    }
    /// Wait for actual background work before shutdown releases resources.
    fn quiesce(&self, _timeout: Duration) -> Pin<Box<dyn Future<Output = Result<()>> + Send + '_>> {
        Box::pin(async { Ok(()) })
    }
}
