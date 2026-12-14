#![forbid(unsafe_code)]
//! Thin Decorator enforcing [`QuarantineSet`] containment around [`FilesPort`] exports
//! (standard NFSv4 shares, root exports, and `/proj/<id>` projections).

use contracts::{
    QuarantineSet,
    files::{
        FilesError, FilesHandlePort, FilesNamespaceReadPort, FilesNamespaceWritePort,
        FilesPropertyPort, FilesReadIoPort, FilesResult, FilesTreePort, FilesWriteIoPort,
        WriteGroupError, WriteOp, WriteSlice,
    },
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

impl<F: FilesNamespaceReadPort> FilesNamespaceReadPort for QuarantineFilesDecorator<F> {
    contracts::delegate_files_namespace_read_port!(self => self.inner; export_info);
    contracts::delegate_files_namespace_read_port!(
        self => guard self.ensure_not_quarantined(false) => self.inner;
        getattr, lookup, parent, readdir, readdir_plus, readdir_names, readlink
    );
}

impl<F: FilesNamespaceWritePort> FilesNamespaceWritePort for QuarantineFilesDecorator<F> {
    contracts::delegate_files_namespace_write_port!(
        self => guard self.ensure_not_quarantined(true) => self.inner;
        all
    );
}

impl<F: FilesHandlePort> FilesHandlePort for QuarantineFilesDecorator<F> {
    contracts::delegate_files_handle_port!(self => self.inner; close);
    contracts::delegate_files_handle_port!(
        self => guard self.ensure_not_quarantined(false) => self.inner;
        open
    );
}

impl<F: FilesReadIoPort> FilesReadIoPort for QuarantineFilesDecorator<F> {
    contracts::delegate_files_read_io_port!(
        self => guard self.ensure_not_quarantined(false) => self.inner;
        all
    );
}

impl<F: FilesWriteIoPort> FilesWriteIoPort for QuarantineFilesDecorator<F> {
    contracts::delegate_files_write_io_port!(
        self => guard self.ensure_not_quarantined(true) => self.inner;
        commit, write, write_checked, replace_file
    );
    fn write_group(&self, ops: &[WriteOp]) -> std::result::Result<Vec<usize>, WriteGroupError> {
        if ops.is_empty() {
            return Ok(Vec::new());
        }
        self.ensure_not_quarantined(true)
            .map_err(|error| WriteGroupError::Failed { error })?;
        self.inner.write_group(ops)
    }

    fn write_group_slices(
        &self,
        ops: &[WriteSlice<'_>],
    ) -> std::result::Result<Vec<usize>, WriteGroupError> {
        if ops.is_empty() {
            return Ok(Vec::new());
        }
        self.ensure_not_quarantined(true)
            .map_err(|error| WriteGroupError::Failed { error })?;
        self.inner.write_group_slices(ops)
    }
}

impl<F: FilesPropertyPort> FilesPropertyPort for QuarantineFilesDecorator<F> {
    contracts::delegate_files_property_port!(
        self => guard self.ensure_not_quarantined(false) => self.inner;
        properties_get, metadata_for_version
    );
    contracts::delegate_files_property_port!(
        self => guard self.ensure_not_quarantined(true) => self.inner;
        properties_patch
    );
}

impl<F: FilesTreePort> FilesTreePort for QuarantineFilesDecorator<F> {
    contracts::delegate_files_tree_port!(
        self => guard self.ensure_not_quarantined(false) => self.inner;
        tree_epoch
    );
    contracts::delegate_files_tree_port!(
        self => guard self.ensure_not_quarantined(true) => self.inner;
        tree_edit
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::projection::state::tests::StubProjectionPort;
    use contracts::{
        security_shield::{QuarantineTarget, QuarantinedPrincipal},
        unified_view::{ProjectedFilesAdapter, ProjectionId},
    };

    fn quarantine_record(principal: &str) -> QuarantinedPrincipal {
        QuarantinedPrincipal {
            target: QuarantineTarget {
                principal_id: principal.into(),
                reason: "ransomware".into(),
                worm_lock_id: None,
            },
            incident_id: "inc-1".into(),
            quarantined_at_ms: 1,
            quarantined_by: "engine".into(),
        }
    }

    #[test]
    fn quarantine_decorator_blocks_writes_and_optional_reads() {
        let adapter = ProjectedFilesAdapter::new(
            Arc::new(StubProjectionPort::with_doc("mallory")),
            ProjectionId::parse("cow").unwrap(),
            "mallory",
            vec![],
        )
        .with_cursor_paging(true);
        let q = Arc::new(QuarantineSet::new());
        let tracker = Arc::new(SecuritySyncTracker::default());
        let d = QuarantineFilesDecorator::new(adapter, "mallory".into(), q.clone(), tracker);

        assert_eq!(d.write(2, 0, b"ok").unwrap(), 2);
        assert_eq!(d.readdir(1, 0, 8).unwrap().entries.len(), 1);
        let page = d.readdir_names(1, None, 8).unwrap();
        assert_eq!(page.directory, d.getattr(1).unwrap());
        assert_eq!(page.entries[0].attrs, Some(d.getattr(2).unwrap()));

        q.quarantine(quarantine_record("mallory")).unwrap();
        assert_eq!(d.write(2, 0, b"nope"), Err(FilesError::Permission));
        assert_eq!(d.write_group_slices(&[]), Ok(vec![]));
        assert_eq!(
            d.write_group_slices(&[WriteSlice {
                inode: 2,
                offset: 0,
                data: b"nope",
                precondition: None
            }]),
            Err(WriteGroupError::Failed {
                error: FilesError::Permission
            })
        );
        assert!(matches!(
            d.write_group(&[WriteOp {
                inode: 2,
                offset: 0,
                data: b"nope".to_vec(),
                precondition: None
            }]),
            Err(WriteGroupError::Failed {
                error: FilesError::Permission
            })
        ));
        assert!(d.getattr(2).is_ok());

        q.set_block_reads(true);
        assert_eq!(d.getattr(2), Err(FilesError::Permission));
        assert_eq!(d.readdir(1, 0, 8), Err(FilesError::Permission));
        assert_eq!(d.readdir_plus(1, 0, 8), Err(FilesError::Permission));
        assert_eq!(d.readdir_names(1, None, 8), Err(FilesError::Permission));

        q.unquarantine("mallory");
        assert_eq!(d.write(2, 0, b"ok").unwrap(), 2);
        assert!(d.getattr(2).is_ok());
    }

    #[test]
    fn multi_principal_decorator_blocks_any_matching_share_principal() {
        let adapter = ProjectedFilesAdapter::new(
            Arc::new(StubProjectionPort::with_doc("alice")),
            ProjectionId::parse("cow").unwrap(),
            "alice",
            vec![],
        )
        .with_cursor_paging(true);
        let q = Arc::new(QuarantineSet::new());
        let principals = share_principals(
            Some("user:ops"),
            Some("alice"),
            DatasetId(20),
            Some("finance"),
            true,
        );
        let tracker = Arc::new(SecuritySyncTracker::default());
        let d = QuarantineFilesDecorator::for_principals(adapter, principals, q.clone(), tracker);

        assert_eq!(d.write(2, 0, b"ok").unwrap(), 2);
        for candidate in [
            DEFAULT_NFS_PRINCIPAL,
            ROOT_NFS_PRINCIPAL,
            "nfs:dataset:20",
            "nfs:share:finance",
            "user:ops",
            "alice",
        ] {
            q.quarantine(quarantine_record(candidate)).unwrap();
            assert_eq!(d.write(2, 0, b"nope"), Err(FilesError::Permission));
            q.unquarantine(candidate);
            assert_eq!(d.write(2, 0, b"ok").unwrap(), 2);
        }
    }

    #[test]
    fn unsynced_tracker_fails_closed_for_reads_and_writes_until_first_sync() {
        let adapter = ProjectedFilesAdapter::new(
            Arc::new(StubProjectionPort::with_doc("alice")),
            ProjectionId::parse("cow").unwrap(),
            "alice",
            vec![],
        )
        .with_cursor_paging(true);
        let q = Arc::new(QuarantineSet::new());
        let tracker = Arc::new(SecuritySyncTracker::unsynced(120_000));
        let d = QuarantineFilesDecorator::new(adapter, "alice".into(), q.clone(), tracker.clone());

        // Never-synced tracker must deny both reads and writes even when QuarantineSet is empty.
        assert!(!tracker.has_synced());
        assert_eq!(d.write(2, 0, b"blocked"), Err(FilesError::Permission));
        assert!(matches!(
            d.write_group(&[WriteOp {
                inode: 2,
                offset: 0,
                data: b"blocked".to_vec(),
                precondition: None,
            }]),
            Err(WriteGroupError::Failed {
                error: FilesError::Permission
            })
        ));
        let mut buf = [0u8; 8];
        assert_eq!(d.read(2, 0, &mut buf), Err(FilesError::Permission));
        assert_eq!(d.getattr(2), Err(FilesError::Permission));
        assert_eq!(d.readdir(1, 0, 8), Err(FilesError::Permission));
        assert_eq!(d.readdir_plus(1, 0, 8), Err(FilesError::Permission));

        // Once the first sync succeeds, reads and writes open up and quarantine enforcement applies.
        tracker.record_success(model::time::now_ms());
        assert!(tracker.has_synced());
        assert_eq!(d.write(2, 0, b"ok").unwrap(), 2);
        assert!(d.getattr(2).is_ok());
        assert_eq!(d.readdir(1, 0, 8).unwrap().entries.len(), 1);

        q.quarantine(quarantine_record("alice")).unwrap();
        assert_eq!(d.write(2, 0, b"blocked"), Err(FilesError::Permission));
        q.unquarantine("alice");
        assert_eq!(d.write(2, 0, b"ok").unwrap(), 2);
    }
}
