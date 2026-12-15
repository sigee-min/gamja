//! Read-only object bucket and key listing port for authenticated console user browsing.

use model::Result;
use serde::Serialize;

#[derive(Debug, Serialize)]
pub struct Entry {
    pub key: String,
    pub size: u64,
    pub modified_unix_seconds: Option<u64>,
    pub version: Option<String>,
    pub content_hash: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct Page {
    pub objects: Vec<Entry>,
    pub next_cursor: Option<String>,
}

/// Read-only object bucket and key listing port for authenticated user browsing.
///
/// Adapters expose bucket names and cursor-paginated object [`Page`] results without
/// inspecting identity claims or making authorization decisions, which remain in the
/// console authorization layer.
pub trait Catalog: Send + Sync {
    /// HEAD and a bounded prefix from the same object version.
    #[cfg(feature = "user")]
    fn preview(&self, _: &str, _: &str) -> Result<(Entry, Vec<u8>)> {
        Err(model::Error::NotFound)
    }

    fn buckets(&self) -> Vec<String>;
    /// Ordered UTF-8 keys (max 4 KiB), strictly after the exclusive key cursor.
    fn list(&self, bucket: &str, prefix: &str, after: Option<&str>, limit: usize) -> Result<Page>;
}
