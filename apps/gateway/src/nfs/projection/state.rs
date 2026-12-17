//! Projection mount RBAC context and wait-free `ArcSwap`-backed shard/export slot table.

use super::{PROJ_FIRST_SHARD, PROJ_MAX_SHARD};
use crate::nfs::quarantine::QuarantineFilesDecorator;
use arc_swap::ArcSwap;
use contracts::files::ROOT_INODE;
use contracts::{
    QuarantineSet,
    files::FilesPort,
    routing::ShardId,
    unified_view::{ProjectionId, ProjectionPort, files_adapter::ProjectedFilesAdapter},
};
use gateway_kit::security::SecuritySyncTracker;
use nfs::{
    FileSystem,
    remote::RemoteExport,
    wire::{ACCESS, NOENT, NfsError, PERM, RESOURCE, Result as NfsResult, STALE},
};
use parking_lot::Mutex;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

const PROJ_SHARD_SPAN: u32 = PROJ_MAX_SHARD - PROJ_FIRST_SHARD + 1;

fn deterministic_base_shard(id: &ProjectionId) -> u32 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"gamja/nfs/projection-shard/v1\0");
    hasher.update(id.as_str().as_bytes());
    let digest = hasher.finalize();
    let bytes = digest.as_bytes();
    let raw = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    PROJ_FIRST_SHARD + (raw % PROJ_SHARD_SPAN)
}

fn allocate_deterministic_shard(
    by_shard: &BTreeMap<ShardId, (ProjectionId, Arc<RemoteExport>)>,
    id: &ProjectionId,
) -> NfsResult<ShardId> {
    let base_offset = deterministic_base_shard(id) - PROJ_FIRST_SHARD;
    for probe in 0..PROJ_SHARD_SPAN {
        let candidate = ShardId(PROJ_FIRST_SHARD + ((base_offset + probe) % PROJ_SHARD_SPAN));
        match by_shard.get(&candidate) {
            None => return Ok(candidate),
            Some((owner, _)) if owner == id => return Ok(candidate),
            Some(_) => {}
        }
    }
    Err(NfsError(RESOURCE))
}

/// RBAC context and [`ProjectionPort`] backing `/proj/<id>` exports in `gamja-gw-nfs`.
#[derive(Clone)]
pub struct ProjectionMountContext {
    pub port: Arc<dyn ProjectionPort>,
    pub principal: String,
    pub roles: Vec<String>,
    pub per_projection_principals: BTreeMap<ProjectionId, (String, Vec<String>)>,
}

impl ProjectionMountContext {
    pub fn new(
        port: Arc<dyn ProjectionPort>,
        principal: impl Into<String>,
        roles: Vec<String>,
    ) -> Self {
        Self {
            port,
            principal: principal.into(),
            roles,
            per_projection_principals: BTreeMap::new(),
        }
    }

    fn identity_for(&self, id: &ProjectionId) -> (&str, &[String]) {
        match self.per_projection_principals.get(id) {
            Some((principal, roles)) => (principal.as_str(), roles.as_slice()),
            None => (self.principal.as_str(), self.roles.as_slice()),
        }
    }
}

#[derive(Clone)]
struct SlotTable {
    by_id: BTreeMap<ProjectionId, (ShardId, Arc<RemoteExport>)>,
    by_shard: BTreeMap<ShardId, (ProjectionId, Arc<RemoteExport>)>,
}

pub(super) struct ProjectionExportsState {
    ctx: ProjectionMountContext,
    slots: ArcSwap<SlotTable>,
    mount_lock: Mutex<()>,
    pub(super) read_only: bool,
    quarantine: Arc<QuarantineSet>,
    sync_tracker: Arc<SecuritySyncTracker>,
}

impl ProjectionExportsState {
    pub(super) fn new(
        ctx: ProjectionMountContext,
        read_only: bool,
        quarantine: Arc<QuarantineSet>,
        sync_tracker: Arc<SecuritySyncTracker>,
    ) -> Self {
        Self {
            ctx,
            slots: ArcSwap::from_pointee(SlotTable {
                by_id: BTreeMap::new(),
                by_shard: BTreeMap::new(),
            }),
            mount_lock: Mutex::new(()),
            read_only,
            quarantine,
            sync_tracker,
        }
    }

    fn sync_known_projections(&self) -> NfsResult<Vec<ProjectionId>> {
        let _mount = self.mount_lock.lock();
        let mut projections = self.ctx.port.list_projections().map_err(NfsError::from)?;
        projections.sort_unstable_by(|a, b| a.projection_id.as_str().cmp(b.projection_id.as_str()));
        projections.dedup_by(|a, b| a.projection_id == b.projection_id);
        let ids: Vec<ProjectionId> = projections.into_iter().map(|p| p.projection_id).collect();
        let live: BTreeSet<&ProjectionId> = ids.iter().collect();

        let current = self.slots.load();
        let has_deleted = current.by_id.keys().any(|id| !live.contains(id));
        let has_added = ids.iter().any(|id| !current.by_id.contains_key(id));
        if !has_deleted && !has_added {
            return Ok(ids);
        }

        let mut built = Vec::new();
        for id in &ids {
            if !current.by_id.contains_key(id) {
                built.push((id.clone(), self.build_export(id)?));
            }
        }

        let mut next = (**current).clone();
        if has_deleted {
            next.by_id.retain(|id, _| live.contains(id));
            next.by_shard.retain(|_, (id, _)| live.contains(id));
        }
        for (id, export) in built {
            if next.by_id.contains_key(&id) {
                continue;
            }
            let shard = allocate_deterministic_shard(&next.by_shard, &id)?;
            next.by_id.insert(id.clone(), (shard, Arc::clone(&export)));
            next.by_shard.insert(shard, (id, export));
        }
        self.slots.store(Arc::new(next));
        Ok(ids)
    }

    pub(super) fn export_for_id(
        &self,
        id: &ProjectionId,
    ) -> NfsResult<(ShardId, Arc<RemoteExport>)> {
        if let Some((shard, export)) = self.slots.load().by_id.get(id) {
            return Ok((*shard, Arc::clone(export)));
        }
        let _ = self.sync_known_projections()?;
        if let Some((shard, export)) = self.slots.load().by_id.get(id) {
            return Ok((*shard, Arc::clone(export)));
        }
        let _mount = self.mount_lock.lock();
        let current = self.slots.load();
        if let Some((shard, existing)) = current.by_id.get(id) {
            return Ok((*shard, Arc::clone(existing)));
        }
        // Validate authoritative existence before allocating or publishing a slot.
        let _ = self.ctx.port.get_projection(id).map_err(NfsError::from)?;
        let export = self.build_export(id)?;
        let mut next = (**current).clone();
        let shard = allocate_deterministic_shard(&next.by_shard, id)?;
        next.by_id.insert(id.clone(), (shard, Arc::clone(&export)));
        next.by_shard
            .insert(shard, (id.clone(), Arc::clone(&export)));
        self.slots.store(Arc::new(next));
        Ok((shard, export))
    }

    pub(super) fn evict_if_missing(&self, id: &ProjectionId) -> NfsResult<bool> {
        let _mount = self.mount_lock.lock();
        match self.ctx.port.get_projection(id) {
            Ok(_) => Ok(false),
            Err(model::Error::NotFound) => {
                let current = self.slots.load();
                if let Some((shard, _)) = current.by_id.get(id) {
                    let mut next = (**current).clone();
                    next.by_id.remove(id);
                    next.by_shard.remove(shard);
                    self.slots.store(Arc::new(next));
                }
                Ok(true)
            }
            Err(err) => Err(NfsError::from(err)),
        }
    }

    pub(super) fn classify_missing_handle_error(&self, shard: ShardId) -> NfsError {
        let Some((id, _)) = self.slots.load().by_shard.get(&shard).cloned() else {
            return NfsError(STALE);
        };
        match self.evict_if_missing(&id) {
            Ok(true) => NfsError(STALE),
            Ok(false) => NfsError(NOENT),
            Err(err) => err,
        }
    }

    fn build_export(&self, id: &ProjectionId) -> NfsResult<Arc<RemoteExport>> {
        let (principal, roles) = self.ctx.identity_for(id);
        let adapter = ProjectedFilesAdapter::new(
            Arc::clone(&self.ctx.port),
            id.clone(),
            principal.to_owned(),
            roles.to_vec(),
        )
        .with_cursor_paging(true);
        let port = Arc::new(QuarantineFilesDecorator::new(
            adapter,
            principal.to_owned(),
            Arc::clone(&self.quarantine),
            Arc::clone(&self.sync_tracker),
        )) as Arc<dyn FilesPort>;
        Ok(Arc::new(RemoteExport::new(port)?))
    }

    pub(super) fn export_for_shard(&self, shard: ShardId) -> NfsResult<Arc<RemoteExport>> {
        if let Some((_, export)) = self.slots.load().by_shard.get(&shard) {
            return Ok(Arc::clone(export));
        }
        let _ = self.sync_known_projections()?;
        self.slots
            .load()
            .by_shard
            .get(&shard)
            .map(|(_, export)| Arc::clone(export))
            .ok_or(NfsError(STALE))
    }

    pub(super) fn list_accessible(
        &self,
    ) -> NfsResult<Vec<(ProjectionId, ShardId, Arc<RemoteExport>)>> {
        let ids = self.sync_known_projections()?;
        let table = self.slots.load();
        let mut out = Vec::new();
        for id in ids {
            let (shard, export) = match table.by_id.get(&id) {
                Some((shard, export)) => (*shard, Arc::clone(export)),
                None => match self.export_for_id(&id) {
                    Ok(pair) => pair,
                    Err(NfsError(NOENT)) => continue,
                    Err(err) => return Err(err),
                },
            };
            match export.getattr(ROOT_INODE) {
                Ok(_) => out.push((id, shard, export)),
                Err(NfsError(ACCESS)) | Err(NfsError(PERM)) => {}
                Err(NfsError(NOENT)) => {
                    let _ = self.evict_if_missing(&id)?;
                }
                Err(err) => return Err(err),
            }
        }
        out.sort_unstable_by_key(|(_, shard, _)| shard.0);
        Ok(out)
    }
}
