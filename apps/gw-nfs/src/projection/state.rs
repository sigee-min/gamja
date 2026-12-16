//! Projection mount RBAC context and wait-free `ArcSwap`-backed shard/export slot table.

use super::{PROJ_FIRST_SHARD, PROJ_MAX_SHARD};
use crate::quarantine::QuarantineFilesDecorator;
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

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use contracts::test_support::MemProjection;
    use std::sync::Barrier;

    #[test]
    fn concurrent_slot_lookups_and_cold_mount_assign_single_shard() {
        let port = Arc::new(MemProjection::new());
        let id = port.seed_cow("dataset-a", "alice", None).unwrap();
        let cold = port.seed_cow("dataset-cold", "alice", None).unwrap();
        let state = ProjectionExportsState::new(
            ProjectionMountContext::new(port, "alice", vec![]),
            false,
            Arc::new(QuarantineSet::default()),
            Arc::new(SecuritySyncTracker::default()),
        );
        let (shard, _) = state.export_for_id(&id).unwrap();
        let _held = state.slots.load();
        let b1 = Barrier::new(8);
        std::thread::scope(|s| {
            for _ in 0..8 {
                s.spawn(|| {
                    b1.wait();
                    for _ in 0..64 {
                        assert_eq!(state.export_for_shard(shard).unwrap().root(), ROOT_INODE);
                        assert_eq!(state.export_for_id(&id).unwrap().0, shard);
                    }
                });
            }
        });
        assert!(shard.0 >= PROJ_FIRST_SHARD && shard.0 <= PROJ_MAX_SHARD);
        let unused_shard = ShardId(if shard.0 == PROJ_MAX_SHARD {
            PROJ_FIRST_SHARD
        } else {
            PROJ_MAX_SHARD
        });
        assert!(matches!(
            state.export_for_shard(unused_shard),
            Err(NfsError(STALE))
        ));

        let b2 = Barrier::new(8);
        let shards: Vec<_> = std::thread::scope(|s| {
            let hs: Vec<_> = (0..8)
                .map(|_| {
                    s.spawn(|| {
                        b2.wait();
                        state.export_for_id(&cold).unwrap().0
                    })
                })
                .collect();
            hs.into_iter().map(|h| h.join().unwrap()).collect()
        });
        let expected_cold = ShardId(deterministic_base_shard(&cold));
        assert!(shards.iter().all(|&x| x == expected_cold));
        assert_ne!(shard, expected_cold);
        assert_eq!(state.slots.load().by_id.len(), 2);
    }

    #[test]
    fn projection_shard_ids_survive_restarts_replicas_and_collisions() {
        let seeded = |order: [&str; 3]| {
            let port = Arc::new(MemProjection::new());
            for name in order {
                port.seed_cow(name, "alice", Some(b"hello")).unwrap();
            }
            port
        };
        let id_a = ProjectionId::parse("alpha-proj").unwrap();
        let id_b = ProjectionId::parse("beta-proj").unwrap();
        let id_c = ProjectionId::parse("gamma-proj").unwrap();

        let replica_a = ProjectionExportsState::new(
            ProjectionMountContext::new(
                seeded(["gamma-proj", "alpha-proj", "beta-proj"]),
                "alice",
                vec![],
            ),
            false,
            Arc::new(QuarantineSet::default()),
            Arc::new(SecuritySyncTracker::default()),
        );
        let shard_c1 = replica_a.export_for_id(&id_c).unwrap().0;
        let shard_a1 = replica_a.export_for_id(&id_a).unwrap().0;
        let shard_b1 = replica_a.export_for_id(&id_b).unwrap().0;

        let replica_b = ProjectionExportsState::new(
            ProjectionMountContext::new(
                seeded(["alpha-proj", "beta-proj", "gamma-proj"]),
                "alice",
                vec![],
            ),
            false,
            Arc::new(QuarantineSet::default()),
            Arc::new(SecuritySyncTracker::default()),
        );
        assert_eq!(replica_b.export_for_id(&id_b).unwrap().0, shard_b1);
        assert_eq!(replica_b.export_for_id(&id_a).unwrap().0, shard_a1);
        assert_eq!(replica_b.export_for_id(&id_c).unwrap().0, shard_c1);

        let restarted = ProjectionExportsState::new(
            ProjectionMountContext::new(
                seeded(["beta-proj", "alpha-proj", "gamma-proj"]),
                "alice",
                vec![],
            ),
            false,
            Arc::new(QuarantineSet::default()),
            Arc::new(SecuritySyncTracker::default()),
        );
        assert_eq!(
            restarted.export_for_shard(shard_a1).unwrap().root(),
            ROOT_INODE
        );
        assert_eq!(
            restarted.export_for_shard(shard_b1).unwrap().root(),
            ROOT_INODE
        );
        assert_eq!(
            restarted.export_for_shard(shard_c1).unwrap().root(),
            ROOT_INODE
        );

        let dummy_export = restarted.build_export(&id_a).unwrap();
        let mut by_shard = BTreeMap::new();
        let base_b = ShardId(deterministic_base_shard(&id_b));
        by_shard.insert(base_b, (id_a.clone(), Arc::clone(&dummy_export)));
        let probed_b = allocate_deterministic_shard(&by_shard, &id_b).unwrap();
        assert_ne!(probed_b, base_b);
        assert!(probed_b.0 >= PROJ_FIRST_SHARD && probed_b.0 <= PROJ_MAX_SHARD);
    }

    struct FaultyProjectionPort {
        inner: Arc<MemProjection>,
        fail_list: std::sync::atomic::AtomicBool,
        hide_from_list: Mutex<BTreeSet<ProjectionId>>,
    }

    impl FaultyProjectionPort {
        fn new(inner: Arc<MemProjection>) -> Self {
            Self {
                inner,
                fail_list: std::sync::atomic::AtomicBool::new(false),
                hide_from_list: Mutex::new(BTreeSet::new()),
            }
        }
    }

    impl ProjectionPort for FaultyProjectionPort {
        fn create_projection(
            &self,
            req: &contracts::unified_view::CreateProjectionReq,
        ) -> model::Result<contracts::unified_view::ProjectionRef> {
            self.inner.create_projection(req)
        }

        fn get_projection(
            &self,
            projection_id: &ProjectionId,
        ) -> model::Result<contracts::unified_view::ProjectionRef> {
            self.inner.get_projection(projection_id)
        }

        fn list_projections(&self) -> model::Result<Vec<contracts::unified_view::ProjectionRef>> {
            if self.fail_list.load(std::sync::atomic::Ordering::Acquire) {
                return Err(model::Error::Io(std::io::Error::other(
                    "projection inventory unavailable",
                )));
            }
            let hidden = self.hide_from_list.lock();
            Ok(self
                .inner
                .list_projections()?
                .into_iter()
                .filter(|p| !hidden.contains(&p.projection_id))
                .collect())
        }

        fn delete_projection(
            &self,
            req: &contracts::unified_view::DeleteProjectionReq,
        ) -> model::Result<()> {
            self.inner.delete_projection(req)
        }

        fn getattr(
            &self,
            projection_id: &ProjectionId,
            inode: u64,
            principal: &str,
            roles: &[String],
        ) -> model::Result<contracts::unified_view::ProjectedInode> {
            self.inner.getattr(projection_id, inode, principal, roles)
        }

        fn lookup(
            &self,
            projection_id: &ProjectionId,
            parent_inode: u64,
            name: &str,
            principal: &str,
            roles: &[String],
        ) -> model::Result<contracts::unified_view::ProjectedInode> {
            self.inner
                .lookup(projection_id, parent_inode, name, principal, roles)
        }

        fn readdir(
            &self,
            projection_id: &ProjectionId,
            dir_inode: u64,
            principal: &str,
            roles: &[String],
        ) -> model::Result<Vec<contracts::unified_view::ProjectedInode>> {
            self.inner
                .readdir(projection_id, dir_inode, principal, roles)
        }

        fn readdir_page(
            &self,
            projection_id: &ProjectionId,
            dir_inode: u64,
            after: Option<&str>,
            limit: usize,
            principal: &str,
            roles: &[String],
        ) -> model::Result<contracts::unified_view::ProjectedDirPage> {
            self.inner
                .readdir_page(projection_id, dir_inode, after, limit, principal, roles)
        }

        fn read_range(
            &self,
            projection_id: &ProjectionId,
            inode: u64,
            offset: u64,
            length: u64,
            actor: contracts::unified_view::ProjectionActor<'_>,
            output: &mut dyn std::io::Write,
        ) -> model::Result<u64> {
            self.inner
                .read_range(projection_id, inode, offset, length, actor, output)
        }

        fn write_overlay(
            &self,
            projection_id: &ProjectionId,
            inode: u64,
            offset: u64,
            data: &[u8],
            actor: contracts::unified_view::ProjectionActor<'_>,
        ) -> model::Result<u64> {
            self.inner
                .write_overlay(projection_id, inode, offset, data, actor)
        }

        fn create_overlay_file(
            &self,
            projection_id: &ProjectionId,
            parent_inode: u64,
            name: &str,
            mode: u32,
            principal: &str,
            roles: &[String],
        ) -> model::Result<contracts::unified_view::ProjectedInode> {
            self.inner.create_overlay_file(
                projection_id,
                parent_inode,
                name,
                mode,
                principal,
                roles,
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
        ) -> model::Result<contracts::unified_view::ProjectedInode> {
            self.inner
                .mkdir_overlay(projection_id, parent_inode, name, mode, principal, roles)
        }

        fn unlink_overlay(
            &self,
            projection_id: &ProjectionId,
            parent_inode: u64,
            name: &str,
            principal: &str,
            roles: &[String],
        ) -> model::Result<()> {
            self.inner
                .unlink_overlay(projection_id, parent_inode, name, principal, roles)
        }

        fn rename_overlay(
            &self,
            projection_id: &ProjectionId,
            source_parent_inode: u64,
            source_name: &str,
            target_parent_inode: u64,
            target_name: &str,
            actor: contracts::unified_view::ProjectionActor<'_>,
        ) -> model::Result<()> {
            self.inner.rename_overlay(
                projection_id,
                source_parent_inode,
                source_name,
                target_parent_inode,
                target_name,
                actor,
            )
        }
    }

    struct EmptyDir;
    impl contracts::containers::Directory for EmptyDir {
        fn containers(
            &self,
            _kind: contracts::containers::Kind,
        ) -> model::Result<Vec<contracts::containers::Container>> {
            Ok(Vec::new())
        }
        fn create(
            &self,
            _req: contracts::containers::Create,
        ) -> model::Result<contracts::containers::Container> {
            Err(model::Error::Unauthorized)
        }
        fn delete(
            &self,
            _kind: contracts::containers::Kind,
            _name: &str,
            _epoch: u64,
        ) -> model::Result<()> {
            Err(model::Error::Unauthorized)
        }
        fn enter(&self, _dataset: model::DatasetId) -> model::Result<Box<dyn Send + Sync>> {
            Ok(Box::new(()))
        }
    }

    fn unified_exports_for(port: Arc<dyn ProjectionPort>) -> super::super::UnifiedExports {
        let base = nfs::remote::RemoteMountRouter::into_routed(
            [7u8; 16],
            Arc::new(EmptyDir),
            None,
            Arc::new(|_| Err(model::Error::NotFound)),
        )
        .unwrap();
        super::super::UnifiedExports::new_with_quarantine(
            base,
            Some(ProjectionMountContext::new(port, "alice", vec![])),
            false,
            Arc::new(QuarantineSet::default()),
            Arc::new(SecuritySyncTracker::default()),
        )
        .unwrap()
    }

    #[test]
    fn missing_projection_lookups_leave_slot_cardinality_unchanged() {
        let port = Arc::new(MemProjection::new());
        let state = ProjectionExportsState::new(
            ProjectionMountContext::new(
                Arc::clone(&port) as Arc<dyn ProjectionPort>,
                "alice",
                vec![],
            ),
            false,
            Arc::new(QuarantineSet::default()),
            Arc::new(SecuritySyncTracker::default()),
        );

        // Missing lookup on an empty catalog allocates zero slots.
        let missing_empty = ProjectionId::parse("missing-empty").unwrap();
        assert_eq!(
            state.export_for_id(&missing_empty).err(),
            Some(NfsError(NOENT))
        );
        assert_eq!(state.slots.load().by_id.len(), 0);
        assert_eq!(state.slots.load().by_shard.len(), 0);

        let live = port.seed_cow("live-a", "alice", Some(b"ok")).unwrap();
        let (live_shard, _) = state.export_for_id(&live).unwrap();
        assert_eq!(state.slots.load().by_id.len(), 1);
        assert_eq!(state.slots.load().by_shard.len(), 1);

        // Repeated and concurrent missing lookups must not allocate or pollute either map.
        let barrier = Barrier::new(8);
        std::thread::scope(|s| {
            for t in 0..8 {
                let state = &state;
                let barrier = &barrier;
                s.spawn(move || {
                    barrier.wait();
                    for i in 0..16 {
                        let id = ProjectionId::parse(format!("ghost-{t}-{i}")).unwrap();
                        assert_eq!(state.export_for_id(&id).err(), Some(NfsError(NOENT)));
                    }
                });
            }
        });
        let table = state.slots.load();
        assert_eq!(table.by_id.len(), 1);
        assert_eq!(table.by_shard.len(), 1);
        assert_eq!(
            state.export_for_shard(live_shard).unwrap().root(),
            ROOT_INODE
        );
    }

    #[test]
    fn deletion_reconciliation_recreation_and_failed_refresh_preserve_handle_semantics() {
        use contracts::unified_view::DeleteProjectionReq;
        use nfs::wire::IO;
        use std::sync::atomic::Ordering;

        let mem = Arc::new(MemProjection::new());
        let faulty = Arc::new(FaultyProjectionPort::new(Arc::clone(&mem)));
        let fs = unified_exports_for(Arc::clone(&faulty) as Arc<dyn ProjectionPort>);
        let proj_dir = fs.lookup(fs.root(), "proj").unwrap();

        let alpha = mem.seed_cow("alpha", "alice", Some(b"v1")).unwrap();
        let beta = mem.seed_cow("beta", "alice", Some(b"beta-v1")).unwrap();

        let fh_alpha = fs.lookup(proj_dir, "alpha").unwrap();
        let fh_beta = fs.lookup(proj_dir, "beta").unwrap();
        let file_alpha = fs.lookup(fh_alpha, "doc.txt").unwrap();
        let mut buf = [0u8; 16];
        let n = fs.read(file_alpha, 0, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"v1");

        // Deleting alpha must reject stale handles before any directory refresh and evict both maps.
        mem.delete_projection(&DeleteProjectionReq {
            projection_id: alpha.clone(),
        })
        .unwrap();
        assert_eq!(fs.getattr(fh_alpha).err(), Some(NfsError(STALE)));
        assert_eq!(fs.getattr(file_alpha).err(), Some(NfsError(STALE)));
        assert_eq!(fs.lookup(proj_dir, "alpha").err(), Some(NfsError(NOENT)));
        // Live sibling handle stays stable and readable.
        assert_eq!(fs.getattr(fh_beta).unwrap().inode, fh_beta);

        // Inventory reconciliation must evict deleted projections even when inventory becomes empty.
        let gamma = mem.seed_cow("gamma", "alice", Some(b"g1")).unwrap();
        let fh_gamma = fs.lookup(proj_dir, "gamma").unwrap();
        mem.delete_projection(&DeleteProjectionReq {
            projection_id: gamma.clone(),
        })
        .unwrap();
        mem.delete_projection(&DeleteProjectionReq {
            projection_id: beta.clone(),
        })
        .unwrap();
        let page = fs.readdir(proj_dir, 0, 16).unwrap();
        assert!(page.entries.is_empty() && page.eof);
        assert_eq!(fs.getattr(fh_gamma).err(), Some(NfsError(STALE)));
        assert_eq!(fs.getattr(fh_beta).err(), Some(NfsError(STALE)));

        // Recreating alpha serves fresh data and converges cleanly under concurrent cold mounts.
        mem.seed_cow("alpha", "alice", Some(b"v2-fresh")).unwrap();
        let barrier = Barrier::new(8);
        let handles: Vec<u64> = std::thread::scope(|s| {
            let hs: Vec<_> = (0..8)
                .map(|_| {
                    let fs = &fs;
                    let barrier = &barrier;
                    s.spawn(move || {
                        barrier.wait();
                        fs.lookup(proj_dir, "alpha").unwrap()
                    })
                })
                .collect();
            hs.into_iter().map(|h| h.join().unwrap()).collect()
        });
        assert!(handles.iter().all(|&h| h == handles[0]));
        assert_eq!(handles[0], fh_alpha);
        let file_alpha_v2 = fs.lookup(handles[0], "doc.txt").unwrap();
        let n = fs.read(file_alpha_v2, 0, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"v2-fresh");

        // A failed listing is an explicit error, never an empty inventory, and preserves live slots.
        faulty.fail_list.store(true, Ordering::Release);
        assert_eq!(fs.readdir(proj_dir, 0, 16).err(), Some(NfsError(IO)));
        assert_eq!(fs.getattr(proj_dir).err(), Some(NfsError(IO)));
        assert_eq!(
            fs.lookup(proj_dir, "never-created").err(),
            Some(NfsError(IO))
        );
        assert_eq!(fs.getattr(handles[0]).unwrap().inode, handles[0]);
        let n = fs.read(file_alpha_v2, 0, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"v2-fresh");

        // Once listing recovers, inventory and missing lookups work normally again.
        faulty.fail_list.store(false, Ordering::Release);
        let page = fs.readdir(proj_dir, 0, 16).unwrap();
        assert_eq!(page.entries.len(), 1);
        assert_eq!(page.entries[0].name, "alpha");
        assert_eq!(
            fs.lookup(proj_dir, "never-created").err(),
            Some(NfsError(NOENT))
        );

        // Concurrent lookup of a valid projection not yet reflected in list_projections still
        // validates via get_projection and converges to a single deterministic shard.
        let hidden = mem.seed_cow("just-created", "alice", Some(b"ok")).unwrap();
        faulty.hide_from_list.lock().insert(hidden.clone());
        let b_race = Barrier::new(8);
        let raced: Vec<u64> = std::thread::scope(|s| {
            let hs: Vec<_> = (0..8)
                .map(|_| {
                    let fs = &fs;
                    let b_race = &b_race;
                    s.spawn(move || {
                        b_race.wait();
                        fs.lookup(proj_dir, "just-created").unwrap()
                    })
                })
                .collect();
            hs.into_iter().map(|h| h.join().unwrap()).collect()
        });
        assert!(raced.iter().all(|&h| h == raced[0]));
    }
}
