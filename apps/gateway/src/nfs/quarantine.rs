#![forbid(unsafe_code)]
//! Thin Decorator enforcing [`QuarantineSet`] containment around [`FilesPort`] exports
//! (standard NFSv4 shares, root exports, and `/proj/<id>` projections).

use contracts::{
    QuarantineSet,
    files::{FilesError, FilesResult},
};
use gateway_kit::security::SecuritySyncTracker;
use model::DatasetId;
use std::sync::Arc;
/// Default gateway-wide NFS principal checked against [`QuarantineSet`] on standard shares.
pub const DEFAULT_NFS_PRINCIPAL: &str = "nfs:default";

/// Root-export NFS principal checked against [`QuarantineSet`] when `root_dataset` is configured.
pub const ROOT_NFS_PRINCIPAL: &str = "nfs:root";

/// Build the deduplicated candidate principal list enforced on a regular NFSv4 share or root export.
pub(crate) fn share_principals(
    gateway_principal: Option<&str>,
    projection_principal: Option<&str>,
    dataset: DatasetId,
    share_name: Option<&str>,
    is_root: bool,
) -> Vec<String> {
    let mut out = Vec::with_capacity(6);
    model::text::push_unique_trimmed(&mut out, DEFAULT_NFS_PRINCIPAL);
    model::text::push_unique_trimmed(&mut out, &format!("nfs:dataset:{}", dataset.0));
    if is_root {
        model::text::push_unique_trimmed(&mut out, ROOT_NFS_PRINCIPAL);
    }
    if let Some(name) = share_name {
        model::text::push_unique_trimmed(&mut out, &format!("nfs:share:{name}"));
    }
    if let Some(p) = gateway_principal {
        model::text::push_unique_trimmed(&mut out, p);
    }
    if let Some(p) = projection_principal {
        model::text::push_unique_trimmed(&mut out, p);
    }
    out
}

/// Decorator wrapping any [`FilesPort`] with wait-free [`QuarantineSet`] write/read containment
/// checks returning [`FilesError::Permission`] (`NFS4ERR_PERM`) for quarantined principals.
pub(crate) struct QuarantineFilesDecorator<F> {
    inner: F,
    principals: Vec<String>,
    quarantine: Arc<QuarantineSet>,
    sync_tracker: Arc<SecuritySyncTracker>,
}

impl<F> QuarantineFilesDecorator<F> {
    pub(crate) fn new(
        inner: F,
        principal: String,
        quarantine: Arc<QuarantineSet>,
        sync_tracker: Arc<SecuritySyncTracker>,
    ) -> Self {
        Self::for_principals(inner, vec![principal], quarantine, sync_tracker)
    }

    pub(crate) fn for_principals(
        inner: F,
        principals: Vec<String>,
        quarantine: Arc<QuarantineSet>,
        sync_tracker: Arc<SecuritySyncTracker>,
    ) -> Self {
        let mut deduped = Vec::with_capacity(principals.len());
        for p in principals {
            model::text::push_unique_trimmed(&mut deduped, &p);
        }
        Self {
            inner,
            principals: deduped,
            quarantine,
            sync_tracker,
        }
    }

    fn ensure_not_quarantined(&self, is_write: bool) -> FilesResult<()> {
        if self.sync_tracker.is_stale_configured(model::time::now_ms()) {
            return Err(FilesError::Permission);
        }
        if (is_write || self.quarantine.block_reads())
            && self
                .principals
                .iter()
                .any(|p| self.quarantine.is_quarantined(p))
        {
            return Err(FilesError::Permission);
        }
        Ok(())
    }
}

contracts::forward_files! {
    QuarantineFilesDecorator<F>, self => &self.inner;
    guard {
        [export_info, close] => {}
        [getattr, lookup, parent, readdir, readdir_plus, readdir_names, readlink,
         open, read, read_version, read_stream, properties_get, metadata_for_version,
         tree_epoch] => { self.ensure_not_quarantined(false)?; }
        [create, remove, remove_checked, rename, rename_checked, setattr, link,
         commit, write, write_checked, replace_file, properties_patch, tree_edit]
            => { self.ensure_not_quarantined(true)?; }
    }

    fn write_group(&self, ops: &[WriteOp]) -> std::result::Result<Vec<usize>, WriteGroupError> {
        if ops.is_empty() {
            return Ok(Vec::new());
        }
        self.ensure_not_quarantined(true)?;
        self.inner.write_group(ops)
    }

    fn write_group_slices(
        &self,
        ops: &[WriteSlice<'_>],
    ) -> std::result::Result<Vec<usize>, WriteGroupError> {
        if ops.is_empty() {
            return Ok(Vec::new());
        }
        self.ensure_not_quarantined(true)?;
        self.inner.write_group_slices(ops)
    }
}
