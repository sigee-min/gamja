#![forbid(unsafe_code)]
//! `contracts::files::FilesPort` adapter over `contracts::unified_view::ProjectionPort`.
//!
//! Exposes mounted zero-copy S3/OCI projections as a standard POSIX [`FilesPort`](crate::files::FilesPort)
//! scoped to a caller `(principal, roles)` identity, streaming byte ranges directly without
//! full-object buffering, rejecting mutations on `ReadOnly` mounts, isolating
//! `CowBranchOverlay` mutations to the branch overlay, and paging directories with a bounded
//! `ShardedCache` cursor cache.

mod dir;
mod ext_ports;
mod helpers;
mod io_port;
mod meta_port;

use crate::{
    files::{EntryCondition, FilesError, FilesResult},
    unified_view::{ProjectedInode, ProjectionActor, ProjectionId, ProjectionPort, ProjectionRef},
};
use dir::MAX_COOKIE_CACHE_ENTRIES;
use helpers::{derive_export_id, to_file_attributes};
use model::cache::ShardedCache;
use std::sync::Arc;

pub(super) const STREAM_CHUNK_BYTES: usize = 64 * 1024;

/// Synchronous [`FilesPort`](crate::files::FilesPort) bridge over an [`Arc<dyn ProjectionPort>`] and caller RBAC context.
#[derive(Clone)]
pub struct ProjectedFilesAdapter {
    port: Arc<dyn ProjectionPort>,
    projection_id: ProjectionId,
    principal: String,
    roles: Vec<String>,
    export_id: [u8; 16],
    dataset: u64,
    cursor_cache: Arc<ShardedCache<(u64, u64), String>>,
}

impl ProjectedFilesAdapter {
    /// Construct a [`FilesPort`](crate::files::FilesPort) view of `projection_id` scoped to `(principal, roles)`.
    pub fn new(
        port: Arc<dyn ProjectionPort>,
        projection_id: ProjectionId,
        principal: impl Into<String>,
        roles: Vec<String>,
    ) -> Self {
        let export_id = derive_export_id(&projection_id);
        let dataset = u64::from_le_bytes([
            export_id[0],
            export_id[1],
            export_id[2],
            export_id[3],
            export_id[4],
            export_id[5],
            export_id[6],
            export_id[7],
        ]);
        Self {
            port,
            projection_id,
            principal: principal.into(),
            roles,
            export_id,
            dataset,
            cursor_cache: Arc::new(ShardedCache::new(MAX_COOKIE_CACHE_ENTRIES)),
        }
    }

    pub(super) fn actor(&self) -> ProjectionActor<'_> {
        ProjectionActor::new(&self.principal, &self.roles)
    }

    pub(super) fn ensure_writable(&self) -> FilesResult<ProjectionRef> {
        let record = self
            .port
            .get_projection(&self.projection_id)
            .map_err(FilesError::from)?;
        record
            .rbac
            .authorize(&self.principal, &self.roles, true)
            .map_err(FilesError::from)?;
        if record.mode.is_read_only() {
            return Err(FilesError::ReadOnly);
        }
        Ok(record)
    }

    pub(super) fn lookup_inode(&self, directory: u64, name: &str) -> FilesResult<ProjectedInode> {
        self.port
            .lookup(
                &self.projection_id,
                directory,
                name,
                &self.principal,
                &self.roles,
            )
            .map_err(FilesError::from)
    }

    pub(super) fn verify_entry_condition(
        &self,
        directory: u64,
        name: &str,
        condition: EntryCondition,
    ) -> FilesResult<()> {
        match condition {
            EntryCondition::Any => Ok(()),
            EntryCondition::Missing => match self.lookup_inode(directory, name) {
                Ok(_) => Err(FilesError::Exists),
                Err(FilesError::NotFound) => Ok(()),
                Err(err) => Err(err),
            },
            EntryCondition::Version {
                inode,
                generation,
                change,
            } => {
                let found = self.lookup_inode(directory, name)?;
                let attrs = to_file_attributes(&found);
                if attrs.inode != inode || attrs.generation != generation || attrs.change != change
                {
                    return Err(FilesError::Conflict {
                        message: "projected entry version changed".into(),
                    });
                }
                Ok(())
            }
        }
    }
}
