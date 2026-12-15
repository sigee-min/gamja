//! `ProjectionStore` state, read/list lookups, and `ProjectionPort` adapter methods.

use super::{
    super::{keys, overlay, read},
    sync::catalog_lock,
};
use crate::blob::NativeBlob;
use contracts::{
    BlobPort, OperationAllocator,
    branch::BranchFrameFormatSource,
    files::FilesError,
    frames::FrameSink,
    storage::{KvDurabilityPort, NoopKvDurabilityPort},
    unified_view::{
        CreateProjectionReq, DeleteProjectionReq, ProjectedDirPage, ProjectedInode,
        ProjectedInodeKind, ProjectionActor, ProjectionId, ProjectionPort, ProjectionRef,
    },
};
use model::{Error, Result, time::now_ms};
use parking_lot::RwLockReadGuard;
use std::{io::Write, sync::Arc};
use volume::Store;

/// Like projection receipt retirement intents, a present empty value is a durable intent.
/// Here it means deletion in progress, not a mounted record.
/// Keep its key unchanged so existing routing and replication recognize the owning shard.
pub(super) const DELETING_VALUE: &[u8] = &[];

/// Durable evidence that a deletion reclaimed every inode row. It stays under the same key
/// (and therefore keeps the owning shard discoverable by `List`) until the routed owner has
/// released the route pin, then is removed by [`ProjectionStore::release_reclaimed_projection`].
/// Once confirmed empty (zero inode rows), router backfill skips it so expansion or startup
/// never resurrects a released pin or consumes route capacity; if a create stages inode rows
/// over the marker, backfill continues to pin the shard. A sealed projection record is never
/// one byte long, so neither marker can collide with a mounted value.
pub(super) const RECLAIMED_VALUE: &[u8] = &[0];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum CatalogState {
    Mounted,
    Deleting,
    Reclaimed,
}

impl CatalogState {
    fn from_value(value: &[u8]) -> Self {
        match value {
            DELETING_VALUE => Self::Deleting,
            RECLAIMED_VALUE => Self::Reclaimed,
            _ => Self::Mounted,
        }
    }

    fn decode_mounted(value: &[u8]) -> Result<Option<keys::ProjectionCatalogRecord>> {
        match Self::from_value(value) {
            Self::Mounted => keys::decode_catalog_record(value).map(Some),
            Self::Deleting | Self::Reclaimed => Ok(None),
        }
    }
}

/// Returns whether a `\x82proj/<id>` catalog entry is a confirmed completed deletion:
/// a reclaimed marker with zero remaining `\x82proj_inode/<id>\0` rows.
///
/// Single authority shared by [`ProjectionStore::is_deletion_reclaimed`] and MicroStore
/// route backfill: mounted records, deleting intents, and reclaimed markers with staged
/// inode rows all require routing, while confirmed empty reclaimed markers do not.
pub(crate) fn is_confirmed_reclaimed_entry(
    snap: &volume::Snapshot,
    id_bytes: &[u8],
    value: &[u8],
) -> Result<bool> {
    if CatalogState::from_value(value) != CatalogState::Reclaimed {
        return Ok(false);
    }
    let prefix = keys::proj_inode_prefix_bytes(id_bytes);
    let page = snap.scan_prefix(&prefix, None, 1)?;
    Ok(!page.entries.iter().any(|(key, _)| key.starts_with(&prefix)))
}

/// Embedded cross-protocol zero-copy unified view catalog and POSIX/range engine.
#[derive(Clone)]
pub struct ProjectionStore {
    pub(super) store: Arc<Store>,
    pub(super) blob: Arc<dyn BlobPort + Send + Sync>,
    pub(super) allocator: Arc<dyn OperationAllocator + Send + Sync>,
    pub(super) durability: Arc<dyn KvDurabilityPort>,
    pub(super) clock_ms: Arc<dyn Fn() -> u64 + Send + Sync>,
    pub(super) frame_format: BranchFrameFormatSource,
}

impl ProjectionStore {
    /// Open a projection store backed by `volume::Store` and [`NativeBlob`].
    pub fn new(
        store: Arc<Store>,
        blob: Arc<NativeBlob>,
        frame_format: BranchFrameFormatSource,
    ) -> Self {
        let allocator: Arc<dyn OperationAllocator + Send + Sync> =
            Arc::clone(&blob) as Arc<dyn OperationAllocator + Send + Sync>;
        let blob_port: Arc<dyn BlobPort + Send + Sync> = blob;
        Self {
            store,
            blob: blob_port,
            allocator,
            durability: Arc::new(NoopKvDurabilityPort),
            clock_ms: Arc::new(now_ms),
            frame_format,
        }
    }

    /// Construct with an explicit [`BlobPort`] and [`OperationAllocator`] (useful for testing/spies).
    pub fn with_blob_port(
        store: Arc<Store>,
        blob: Arc<dyn BlobPort + Send + Sync>,
        allocator: Arc<dyn OperationAllocator + Send + Sync>,
        frame_format: BranchFrameFormatSource,
    ) -> Self {
        Self {
            store,
            blob,
            allocator,
            durability: Arc::new(NoopKvDurabilityPort),
            clock_ms: Arc::new(now_ms),
            frame_format,
        }
    }

    /// Attach a shard-scoped [`KvDurabilityPort`] for Tier-1 fencing and replication.
    pub fn with_durability(mut self, durability: Arc<dyn KvDurabilityPort>) -> Self {
        self.durability = durability;
        self
    }

    /// Attach a deterministic millisecond clock (useful for tests).
    pub fn with_clock(mut self, clock_ms: Arc<dyn Fn() -> u64 + Send + Sync>) -> Self {
        self.clock_ms = clock_ms;
        self
    }

    /// Borrow the underlying `volume::Store`.
    pub fn store(&self) -> &Arc<Store> {
        &self.store
    }

    pub(super) fn now_ms(&self) -> u64 {
        (self.clock_ms)()
    }

    pub(super) fn now_secs(&self) -> u64 {
        self.now_ms() / 1000
    }

    pub(super) fn catalog_state(
        &self,
        projection_id: &ProjectionId,
    ) -> Result<Option<CatalogState>> {
        self.store
            .snapshot()?
            .get_with(&keys::proj_meta_key(projection_id), |raw| {
                Ok(CatalogState::from_value(raw))
            })
    }

    /// Returns whether any durable catalog row (mounted, deleting, or reclaimed) exists.
    pub fn has_catalog_entry(&self, projection_id: &ProjectionId) -> Result<bool> {
        Ok(self.catalog_state(projection_id)?.is_some())
    }

    /// Returns whether `projection_id` holds a confirmed completed deletion: a reclaimed
    /// catalog marker with zero inode rows. Catalog absence alone never qualifies, and an
    /// unpublished (possibly indeterminate) create staged over the marker keeps it unconfirmed,
    /// so its route must keep targeting this shard until a same-id retry reconciles it.
    pub fn is_deletion_reclaimed(&self, projection_id: &ProjectionId) -> Result<bool> {
        let snap = self.store.snapshot()?;
        snap.get_with(&keys::proj_meta_key(projection_id), |raw| {
            is_confirmed_reclaimed_entry(&snap, projection_id.as_bytes(), raw)
        })
        .map(|opt| opt.unwrap_or(false))
    }

    /// Fetch projection metadata by [`ProjectionId`].
    pub fn projection_stamp(
        &self,
        id: &ProjectionId,
    ) -> Result<Option<contracts::table::decision::ProjectionClaim>> {
        keys::claim(&self.store.snapshot()?, id)
    }

    pub fn get_projection(&self, projection_id: &ProjectionId) -> Result<ProjectionRef> {
        self.read_projection(projection_id)
            .map(|(_, mounted, _)| mounted.record)
    }

    /// Pin the mounted lifetime and one consistent `volume::Snapshot` for the complete
    /// inode/overlay read. A local reader that started before deletion finishes before the
    /// deleting marker can commit; on a readable follower, sharing the admitted snapshot
    /// keeps catalog admission and inode traversal atomic across replicated apply.
    pub(in crate::projection) fn read_projection(
        &self,
        projection_id: &ProjectionId,
    ) -> Result<(
        RwLockReadGuard<'static, ()>,
        keys::ProjectionCatalogRecord,
        volume::Snapshot,
    )> {
        let lock = catalog_lock(projection_id);
        let guard = match lock.try_read() {
            Some(guard) => guard,
            None => {
                // Avoid waiting on a writer if the projection is already hidden (or is
                // still unpublished). If mounted, re-read under the acquired guard.
                match self.catalog_state(projection_id)? {
                    Some(CatalogState::Mounted) => lock.read(),
                    Some(CatalogState::Deleting) => {
                        self.try_resume_deletion(projection_id);
                        return Err(Error::NotFound);
                    }
                    Some(CatalogState::Reclaimed) | None => return Err(Error::NotFound),
                }
            }
        };
        let snapshot = self.store.snapshot()?;
        let entry = snapshot.get_with(&keys::proj_meta_key(projection_id), |raw| {
            Ok((
                CatalogState::from_value(raw),
                CatalogState::decode_mounted(raw)?,
            ))
        })?;
        let record = match entry {
            Some((_, Some(record))) => record,
            Some((CatalogState::Deleting, None)) => {
                drop(snapshot);
                drop(guard);
                self.try_resume_deletion(projection_id);
                return Err(Error::NotFound);
            }
            Some((_, None)) | None => return Err(Error::NotFound),
        };
        keys::check_mount(&snapshot, &record.record)?;
        // The first access after reopen resumes any interrupted index retirement using
        // the configured durability port. Read-only/fenced handles remain readable.
        overlay::resume_receipt_retirements(
            overlay::OverlayStoreContext {
                store: &self.store,
                durability: &self.durability,
                frame_format: &self.frame_format,
            },
            &record,
        );
        Ok((guard, record, snapshot))
    }

    /// List mounted projections ordered by `projection_id`, omitting deletion intents.
    pub fn list_projections(&self) -> Result<Vec<ProjectionRef>> {
        self.list_projections_with_reclaimed()
            .map(|(mounted, _)| mounted)
    }

    /// List mounted projections plus every `projection_id` on this store whose deletion is
    /// durably reclaimed (including deletions this scan just finished), so routed callers can
    /// reconcile route pins from durable evidence that survives reopen and failed retries.
    pub fn list_projections_with_reclaimed(
        &self,
    ) -> Result<(Vec<ProjectionRef>, Vec<ProjectionId>)> {
        let mut out = Vec::new();
        let mut pending = Vec::new();
        let mut reclaimed = Vec::new();
        {
            let snap = self.store.snapshot()?;
            crate::scan_prefix_paged(&snap, keys::PROJ_PREFIX).visit(|key, val| {
                let hidden = match CatalogState::from_value(val) {
                    CatalogState::Mounted => {
                        out.push(keys::decode_catalog_record(val)?.record);
                        return Ok(());
                    }
                    CatalogState::Deleting => &mut pending,
                    CatalogState::Reclaimed => &mut reclaimed,
                };
                let id = key
                    .strip_prefix(keys::PROJ_PREFIX)
                    .and_then(|suffix| std::str::from_utf8(suffix).ok())
                    .and_then(|id| ProjectionId::parse(id).ok())
                    .ok_or_else(|| Error::Corruption("invalid hidden projection key".into()))?;
                hidden.push(id);
                Ok(())
            })?;
        }
        for id in pending {
            if self.try_resume_deletion(&id) {
                reclaimed.push(id);
            }
        }
        Ok((out, reclaimed))
    }

    /// Stream `[offset .. offset + length)` of a projected file into a zero-copy [`FrameSink`].
    pub fn read_range_frames(
        &self,
        projection_id: &ProjectionId,
        inode: u64,
        offset: u64,
        length: u64,
        actor: ProjectionActor<'_>,
        sink: &mut dyn FrameSink,
    ) -> Result<u64> {
        let (_catalog_guard, mounted, snapshot) = self.read_projection(projection_id)?;
        mounted
            .record
            .rbac
            .authorize(actor.principal, actor.roles, false)?;
        let node = overlay::load_inode(snapshot, &mounted, inode)?;
        if node.kind != ProjectedInodeKind::File {
            return Err(FilesError::IsDirectory.into());
        }
        read::read_spans_frames(
            self.blob.as_ref(),
            &node.spans,
            node.size_bytes,
            offset,
            length,
            sink,
        )
    }
}

impl ProjectionPort for ProjectionStore {
    fn create_projection(&self, req: &CreateProjectionReq) -> Result<ProjectionRef> {
        Self::create_projection(self, req)
    }

    fn get_projection(&self, projection_id: &ProjectionId) -> Result<ProjectionRef> {
        Self::get_projection(self, projection_id)
    }

    fn list_projections(&self) -> Result<Vec<ProjectionRef>> {
        Self::list_projections(self)
    }

    fn delete_projection(&self, req: &DeleteProjectionReq) -> Result<()> {
        Self::delete_projection(self, req)
    }

    fn getattr(
        &self,
        projection_id: &ProjectionId,
        inode: u64,
        principal: &str,
        roles: &[String],
    ) -> Result<ProjectedInode> {
        let (_catalog_guard, mounted, snapshot) = self.read_projection(projection_id)?;
        mounted.record.rbac.authorize(principal, roles, false)?;
        overlay::load_inode(snapshot, &mounted, inode)
    }

    fn lookup(
        &self,
        projection_id: &ProjectionId,
        parent_inode: u64,
        name: &str,
        principal: &str,
        roles: &[String],
    ) -> Result<ProjectedInode> {
        let (_catalog_guard, mounted, snapshot) = self.read_projection(projection_id)?;
        mounted.record.rbac.authorize(principal, roles, false)?;
        overlay::lookup_child(snapshot, &mounted, parent_inode, name)
    }

    fn readdir(
        &self,
        projection_id: &ProjectionId,
        dir_inode: u64,
        principal: &str,
        roles: &[String],
    ) -> Result<Vec<ProjectedInode>> {
        let (_catalog_guard, mounted, snapshot) = self.read_projection(projection_id)?;
        mounted.record.rbac.authorize(principal, roles, false)?;
        overlay::list_dir(snapshot, &mounted, dir_inode)
    }

    fn readdir_page(
        &self,
        projection_id: &ProjectionId,
        dir_inode: u64,
        after: Option<&str>,
        limit: usize,
        principal: &str,
        roles: &[String],
    ) -> Result<ProjectedDirPage> {
        let (_catalog_guard, mounted, snapshot) = self.read_projection(projection_id)?;
        mounted.record.rbac.authorize(principal, roles, false)?;
        overlay::list_dir_page(snapshot, &mounted, dir_inode, after, limit)
    }

    fn read_range(
        &self,
        projection_id: &ProjectionId,
        inode: u64,
        offset: u64,
        length: u64,
        actor: ProjectionActor<'_>,
        output: &mut dyn Write,
    ) -> Result<u64> {
        let (_catalog_guard, mounted, snapshot) = self.read_projection(projection_id)?;
        mounted
            .record
            .rbac
            .authorize(actor.principal, actor.roles, false)?;
        let node = overlay::load_inode(snapshot, &mounted, inode)?;
        if node.kind != ProjectedInodeKind::File {
            return Err(FilesError::IsDirectory.into());
        }
        read::read_spans_range(
            self.blob.as_ref(),
            &node.spans,
            node.size_bytes,
            offset,
            length,
            output,
        )
    }

    fn write_overlay(
        &self,
        projection_id: &ProjectionId,
        inode: u64,
        offset: u64,
        data: &[u8],
        actor: ProjectionActor<'_>,
    ) -> Result<u64> {
        let (_catalog_guard, mounted, snapshot) = self.read_projection(projection_id)?;
        drop(snapshot);
        mounted
            .record
            .rbac
            .authorize(actor.principal, actor.roles, true)?;
        overlay::write_file_overlay(
            overlay::OverlayWriteContext {
                store: &self.store,
                durability: &self.durability,
                blob: self.blob.as_ref(),
                allocator: self.allocator.as_ref(),
                frame_format: &self.frame_format,
            },
            &mounted,
            inode,
            offset,
            data,
            self.now_secs(),
        )
    }

    fn create_overlay_file(
        &self,
        projection_id: &ProjectionId,
        parent_inode: u64,
        name: &str,
        mode: u32,
        principal: &str,
        roles: &[String],
    ) -> Result<ProjectedInode> {
        let (_catalog_guard, mounted, snapshot) = self.read_projection(projection_id)?;
        drop(snapshot);
        mounted.record.rbac.authorize(principal, roles, true)?;
        overlay::create_entry_overlay(
            overlay::OverlayStoreContext {
                store: &self.store,
                durability: &self.durability,
                frame_format: &self.frame_format,
            },
            &mounted,
            parent_inode,
            name,
            ProjectedInodeKind::File,
            mode,
            self.now_secs(),
        )
    }

    fn mkdir_overlay(
        &self,
        projection_id: &ProjectionId,
        parent_inode: u64,
        name: &str,
        mode: u32,
        principal: &str,
        roles: &[String],
    ) -> Result<ProjectedInode> {
        let (_catalog_guard, mounted, snapshot) = self.read_projection(projection_id)?;
        drop(snapshot);
        mounted.record.rbac.authorize(principal, roles, true)?;
        overlay::create_entry_overlay(
            overlay::OverlayStoreContext {
                store: &self.store,
                durability: &self.durability,
                frame_format: &self.frame_format,
            },
            &mounted,
            parent_inode,
            name,
            ProjectedInodeKind::Directory,
            mode,
            self.now_secs(),
        )
    }

    fn unlink_overlay(
        &self,
        projection_id: &ProjectionId,
        parent_inode: u64,
        name: &str,
        principal: &str,
        roles: &[String],
    ) -> Result<()> {
        let (_catalog_guard, mounted, snapshot) = self.read_projection(projection_id)?;
        drop(snapshot);
        mounted.record.rbac.authorize(principal, roles, true)?;
        overlay::unlink_entry_overlay(
            overlay::OverlayStoreContext {
                store: &self.store,
                durability: &self.durability,
                frame_format: &self.frame_format,
            },
            &mounted,
            parent_inode,
            name,
        )
    }

    fn rename_overlay(
        &self,
        projection_id: &ProjectionId,
        source_parent_inode: u64,
        source_name: &str,
        target_parent_inode: u64,
        target_name: &str,
        actor: ProjectionActor<'_>,
    ) -> Result<()> {
        let (_catalog_guard, mounted, snapshot) = self.read_projection(projection_id)?;
        drop(snapshot);
        mounted
            .record
            .rbac
            .authorize(actor.principal, actor.roles, true)?;
        overlay::rename_entry_overlay(
            overlay::OverlayStoreContext {
                store: &self.store,
                durability: &self.durability,
                frame_format: &self.frame_format,
            },
            &mounted,
            overlay::OverlayRename {
                src_parent: source_parent_inode,
                src_name: source_name,
                dst_parent: target_parent_inode,
                dst_name: target_name,
            },
            self.now_secs(),
        )
    }
}
