//! Pool-owned container catalog (`Directory` + `UploadActivity`) and admitted object/files routing.

mod active;
mod branch;
mod branch_router;
mod branch_rpc;
pub(crate) mod bucket;
mod directory;
mod epoch;
#[cfg(test)]
mod epoch_tests;
mod kv_store;
mod retire;
mod routing;
pub mod stack_branch;
pub mod stack_deploy;

pub use active::AdmissionLease;
pub use branch::BranchObjectRouter;
pub use branch_router::MicroStoreBranchRouter;
pub use branch_rpc::AgentBranchRpc;
pub use contracts::files::LOCAL_INODE_MAX;
pub use kv_store::TableUploadActivity;
pub use routing::{AdmittedObjects, UserObjectRouter};
pub use stack_branch::{StackBranchDeps, StackBranchService};

use crate::{config::AgentConfig, runtime::microstore_routing::MicroStoreObjectRouter};
use active::{
    ActiveSet, ContainerRecord, ControlRecord, FileEntry, Gate, MAX_ACTIVE, capacity_error,
    container_key, decode, encode,
};
use arc_swap::ArcSwap;
use contracts::{
    ObjectService,
    containers::{Container, Kind, UploadActivity},
    files::{FilesError, FilesMetaPort, FilesPort},
};
use kv_store::{CatalogKv, KvCondition, KvMutation};
use model::{CachePadded, DatasetId, Error, Result};
use parking_lot::{Mutex, RwLock};
use std::{
    collections::BTreeMap,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
};

const FILES_SHARDS: usize = 16;

fn files_shard_index(dataset: u64) -> usize {
    let mixed = dataset.wrapping_mul(0x9e37_79b9_7f4a_7c15);
    ((mixed ^ (mixed >> 32)) as usize) & (FILES_SHARDS - 1)
}

fn load_or_init_control(
    records: &CatalogKv,
    config: &AgentConfig,
    is_follower: bool,
) -> Result<ControlRecord> {
    let mut control: ControlRecord = if let Some(raw) = records.load(kv_store::CONTROL_KEY)? {
        decode(&raw)?
    } else {
        let initial = ControlRecord {
            root_dataset: config.nfs_root.as_ref().map(|n| n.dataset),
            next: 1 << 63,
            slot: 1,
            epoch: 0,
        };
        if !is_follower {
            records.init_control(&initial)?;
        }
        initial
    };
    if let Some(nfs) = &config.nfs_root {
        if control.root_dataset.is_some_and(|id| id != nfs.dataset) {
            return Err(Error::InvalidArgument(
                "NFS root dataset cannot change after catalog initialization".into(),
            ));
        }
        if control.root_dataset.is_none() {
            control.root_dataset = Some(nfs.dataset);
            if !is_follower {
                control = records.commit(|c| {
                    c.root_dataset = Some(nfs.dataset);
                    Ok(Vec::new())
                })?;
            }
        }
    }
    Ok(control)
}

fn load_active_index_primary(records: &CatalogKv, key: &str) -> Result<String> {
    let bytes = records
        .load(key)?
        .ok_or_else(|| Error::Corruption("missing container index".into()))?;
    if bytes.len() > 4096 {
        return Err(Error::Corruption("oversized container index".into()));
    }
    std::str::from_utf8(&bytes)
        .map_err(|_| Error::Corruption("invalid container index".into()))
        .map(str::to_owned)
}

/// Pool-owned container directory, share filesystem cache, and admission gate coordinator.
pub struct Catalog {
    pub(in crate::catalog) pool: Arc<pool::approval::Owner>,
    pub(in crate::catalog) microstore_router: Arc<pool::MicroStoreRouter>,
    pub(in crate::catalog) records: CatalogKv,
    pub(in crate::catalog) objects: Arc<dyn ObjectService>,
    pub(in crate::catalog) uploads: Arc<dyn UploadActivity>,
    pub(in crate::catalog) active: ArcSwap<ActiveSet>,
    pub(in crate::catalog) active_write: Mutex<()>,
    pub(in crate::catalog) files: [CachePadded<RwLock<BTreeMap<u64, FileEntry>>>; FILES_SHARDS],
    pub(in crate::catalog) files_count: AtomicUsize,
    pub(in crate::catalog) mutation: Mutex<()>,
    pub(in crate::catalog) gates: [Gate; 64],
    pub(in crate::catalog) epoch: AtomicU64,
    /// `true` while `active` was last built in Follower mode (which skips `creating` records),
    /// so a promoted replica rebuilds once as Primary and resolves them (#893).
    pub(in crate::catalog) loaded_as_follower: AtomicBool,
    pub(in crate::catalog) root_nfs_dataset: Option<u64>,
    pub(in crate::catalog) buckets_enabled: bool,
    pub(in crate::catalog) shares_enabled: bool,
}

impl Catalog {
    pub fn open(
        pool: Arc<pool::approval::Owner>,
        microstore_router: Arc<pool::MicroStoreRouter>,
        config: &AgentConfig,
        root_nfs_files: Option<Arc<pool::Files>>,
        uploads: Arc<dyn UploadActivity>,
    ) -> Result<Arc<Self>> {
        let records = CatalogKv::new(
            Arc::clone(pool.runtime()) as Arc<dyn pool::ReadSnapshotPort>,
            Arc::clone(pool.runtime()) as Arc<dyn contracts::storage::KvDurabilityPort>,
        );
        let is_follower = pool.runtime().is_follower();
        let control = load_or_init_control(&records, config, is_follower)?;
        let objects: Arc<dyn ObjectService> =
            Arc::new(MicroStoreObjectRouter::new(Arc::clone(&microstore_router)));
        let this = Arc::new(Self {
            pool,
            microstore_router,
            records,
            objects,
            uploads,
            active: ArcSwap::from_pointee(ActiveSet::default()),
            active_write: Mutex::new(()),
            files: std::array::from_fn(|_| CachePadded::new(RwLock::new(BTreeMap::new()))),
            files_count: AtomicUsize::new(0),
            mutation: Mutex::new(()),
            gates: std::array::from_fn(|_| Gate::default()),
            epoch: AtomicU64::new(control.epoch),
            loaded_as_follower: AtomicBool::new(is_follower),
            root_nfs_dataset: config.nfs_root.as_ref().map(|n| n.dataset),
            buckets_enabled: config.datasets.buckets_enabled,
            shares_enabled: config.datasets.shares_enabled,
        });
        this.register_root_nfs_files(root_nfs_files)?;
        this.seed_configured_containers(config)?;
        this.reload_active_containers(is_follower)?;
        if !is_follower {
            this.resume_pending_branch_deletions_on_startup()?;
        }
        Ok(this)
    }

    fn resume_pending_branch_deletions_on_startup(&self) -> Result<()> {
        let mut failed_shards = Vec::new();
        for (idx, shard) in self.microstore_router.shards().iter().enumerate() {
            if !shard.runtime().is_follower()
                && (shard.branch_store().resume_pending_deletions().is_err()
                    || shard
                        .branch_store()
                        .backfill_history_index_if_needed()
                        .is_err())
            {
                failed_shards.push(idx);
            }
        }
        let mut first_err: Option<Error> = None;
        for idx in failed_shards {
            let shard = &self.microstore_router.shards()[idx];
            if let Err(err) = shard
                .branch_store()
                .resume_pending_deletions()
                .and_then(|_| shard.branch_store().backfill_history_index_if_needed())
                && first_err.is_none()
            {
                first_err = Some(err);
            }
        }
        match first_err {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }

    fn register_root_nfs_files(&self, root_nfs_files: Option<Arc<pool::Files>>) -> Result<()> {
        if let Some(f) = root_nfs_files {
            f.set_inode_limit(LOCAL_INODE_MAX)?;
            let dataset_id = f.dataset_id().0;
            if self
                .files_shard(dataset_id)
                .write()
                .insert(dataset_id, FileEntry::new(f)?)
                .is_none()
            {
                self.files_count.fetch_add(1, Ordering::Relaxed);
            }
        }
        Ok(())
    }

    fn seed_configured_containers(&self, config: &AgentConfig) -> Result<()> {
        if let Some(nfs) = &config.nfs_root {
            let name = format!("dataset-{}", nfs.dataset);
            self.seed(Container {
                kind: Kind::Share,
                name: name.clone(),
                id: name,
                dataset: nfs.dataset,
                revision: 1,
                slot: 0,
                read_only: nfs.read_only,
                creation_token: None,
            })?;
        }
        Ok(())
    }

    pub(in crate::catalog) fn recover_container_entry(
        &self,
        target: &mut ActiveSet,
        key: &str,
        phase: &str,
        is_follower: bool,
    ) -> Result<()> {
        let primary = load_active_index_primary(&self.records, key)?;
        if key != format!("active/{primary}") {
            return Err(Error::Corruption(
                "container active index key disagrees with record".into(),
            ));
        }
        let mut record: ContainerRecord = decode(
            &self
                .records
                .load(&primary)?
                .ok_or_else(|| Error::Corruption("missing container record".into()))?,
        )?;
        if primary != container_key(record.container.kind, &record.container.name) {
            return Err(Error::Corruption("container key and name disagree".into()));
        }
        if record.phase != phase {
            if record.phase != "active" && record.phase != "creating" {
                return Err(Error::Corruption("invalid active container phase".into()));
            }
            return Ok(());
        }
        target.validate_insert(&record.container)?;
        if record.phase == "creating" {
            if is_follower {
                return Ok(());
            }
            if let Err(error) = self
                .microstore_router
                .pin_dataset_healthy(DatasetId(record.container.dataset))
                .and_then(|_| self.initialize(&record))
            {
                if capacity_error(&error) || matches!(error, Error::Conflict(_)) {
                    model::log::warn(
                        "gamja-agent",
                        "container creation awaiting capacity",
                        &[model::log::Field::display("error", &error)],
                    );
                    return Ok(());
                }
                return Err(error);
            }
            record.phase = "active".into();
            let bytes = encode(&record)?;
            self.records
                .commit(|_| Ok(vec![kv_store::put_kv(primary.clone(), bytes)]))?;
        }
        if record.container.kind == Kind::Share {
            self.filesystem(&record.container)?;
        }
        let route = self.cached_route(&record.container)?;
        if target.len() >= MAX_ACTIVE * 2 {
            return Err(Error::ResourceExhausted(
                "active container limit exceeded".into(),
            ));
        }
        target.insert(record.container, route)?;
        Ok(())
    }

    fn seed(&self, c: Container) -> Result<()> {
        let k = container_key(c.kind, &c.name);
        if self.records.load(&k)?.is_none() {
            let record = [
                KvMutation {
                    key: k.clone(),
                    condition: KvCondition::Missing,
                    value: Some(encode(&ContainerRecord {
                        container: c,
                        phase: "active".into(),
                        uid: 0,
                        gid: 0,
                        mode: 0o755,
                    })?),
                },
                kv_store::put_kv(format!("active/{k}"), k.into_bytes()),
            ];
            self.records.commit(|_| Ok(record.into()))?;
        }
        Ok(())
    }

    pub(in crate::catalog) fn files_shard(
        &self,
        dataset: u64,
    ) -> &RwLock<BTreeMap<u64, FileEntry>> {
        &self.files[files_shard_index(dataset)]
    }

    pub(in crate::catalog) fn cached_files(&self, dataset: u64) -> Option<Arc<pool::Files>> {
        self.files_shard(dataset)
            .read()
            .get(&dataset)
            .map(|entry| entry.files.clone())
    }

    pub(in crate::catalog) fn remove_file_entry(&self, dataset: u64) {
        if self.files_shard(dataset).write().remove(&dataset).is_some() {
            self.files_count.fetch_sub(1, Ordering::AcqRel);
        }
    }

    pub(in crate::catalog) fn update_active<R>(
        &self,
        f: impl FnOnce(&mut ActiveSet) -> Result<R>,
    ) -> Result<R> {
        let _guard = self.active_write.lock();
        let mut next = (**self.active.load()).clone();
        let out = f(&mut next)?;
        self.active.store(Arc::new(next));
        Ok(out)
    }

    pub(in crate::catalog) fn initialize(&self, r: &ContainerRecord) -> Result<()> {
        if r.container.kind == Kind::Share {
            if r.container.slot != 0
                && let Some(dataset) = self.root_nfs_dataset
            {
                let root_files = self.cached_files(dataset).ok_or(Error::NotFound)?;
                match root_files.lookup(root_files.root(), &r.container.name) {
                    Err(FilesError::NotFound) => {}
                    Ok(_) => {
                        return Err(Error::Conflict(
                            "share name conflicts with a root NFS export entry".into(),
                        ));
                    }
                    Err(e) => return Err(e.into()),
                }
            }
            let f = self.filesystem(&r.container)?;
            f.setattr(
                f.root(),
                &contracts::files::FileSetAttributes {
                    mode: Some(r.mode),
                    uid: Some(r.uid),
                    gid: Some(r.gid),
                    ..Default::default()
                },
            )?;
        }
        Ok(())
    }

    pub fn filesystem(&self, c: &Container) -> Result<Arc<pool::Files>> {
        self.filesystem_by_dataset(DatasetId(c.dataset), true)
    }

    pub fn filesystem_by_dataset(
        &self,
        dataset: DatasetId,
        create: bool,
    ) -> Result<Arc<pool::Files>> {
        if let Some(files) = self.cached_files(dataset.0) {
            return Ok(files);
        }
        let mut cache = self.files_shard(dataset.0).write();
        if let Some(entry) = cache.get(&dataset.0) {
            return Ok(entry.files.clone());
        }
        self.files_count
            .try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n < MAX_ACTIVE).then_some(n + 1)
            })
            .map_err(|_| Error::ResourceExhausted("active filesystem limit reached".into()))?;
        let opened = (|| -> Result<Arc<pool::Files>> {
            let f = if self.root_nfs_dataset == Some(dataset.0) {
                self.pool.filesystem(dataset, create)?
            } else {
                let shard = if create {
                    self.microstore_router.pin_dataset_healthy(dataset)?
                } else {
                    self.microstore_router.shard_for_dataset_healthy(dataset)?
                };
                shard.filesystem(dataset, create)?
            };
            f.set_inode_limit(LOCAL_INODE_MAX)?;
            f.suspend_reclamation();
            cache.insert(dataset.0, FileEntry::new(f.clone())?);
            Ok(f)
        })();
        if opened.is_err() {
            self.files_count.fetch_sub(1, Ordering::AcqRel);
        }
        opened
    }

    /// Resolve a `DatasetId` into a `FilesPort` for `/v1/files*` RPCs.
    pub fn is_active_share(&self, dataset: DatasetId) -> bool {
        self.active
            .load()
            .datasets
            .get(&dataset.0)
            .is_some_and(|d| d.share.is_some())
    }

    pub fn files_port(&self, dataset: DatasetId) -> Result<Arc<dyn FilesPort>> {
        let active_share = self
            .active
            .load()
            .datasets
            .get(&dataset.0)
            .is_some_and(|d| d.share.is_some());
        if !active_share && self.root_nfs_dataset != Some(dataset.0) {
            self.refresh_from_store_if_stale()?;
            let refreshed_share = self
                .active
                .load()
                .datasets
                .get(&dataset.0)
                .is_some_and(|d| d.share.is_some());
            if !refreshed_share {
                return Err(Error::NotFound);
            }
        }
        let fs = self.filesystem_by_dataset(dataset, false)?;
        Ok(fs)
    }

    pub(super) fn cached_route(&self, c: &Container) -> Result<Option<Arc<dyn ObjectService>>> {
        if c.kind != Kind::Share || c.slot == 0 {
            return Ok(None);
        }
        self.files_shard(c.dataset)
            .read()
            .get(&c.dataset)
            .map(|entry| Some(entry.objects.clone()))
            .ok_or_else(|| Error::Corruption("active share filesystem route missing".into()))
    }

    pub(super) fn enter_route(
        &self,
        dataset: DatasetId,
    ) -> Result<(AdmissionLease, Option<Arc<dyn ObjectService>>)> {
        self.refresh_replica()?;
        let lease = self.gates[dataset.0 as usize % 64].enter()?;
        if let Some(entry) = self.active.load().datasets.get(&dataset.0) {
            return Ok((lease, entry.route.clone()));
        }
        self.refresh_from_store_if_stale()?;
        let active = self.active.load();
        let entry = active.datasets.get(&dataset.0).ok_or(Error::NotFound)?;
        Ok((lease, entry.route.clone()))
    }

    pub fn root_nfs_dataset(&self) -> Option<u64> {
        self.root_nfs_dataset
    }

    pub fn reserved(&self, name: &str) -> bool {
        self.active.load().reserved(name)
    }

    pub fn suspend_reclamation(&self) {
        for shard in &self.files {
            for entry in shard.read().values() {
                entry.files.suspend_reclamation();
            }
        }
    }

    pub fn epoch(&self) -> u64 {
        self.epoch.load(Ordering::Acquire)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::containers::{Create, Directory};

    #[test]
    fn capacity_error_classifies_typed_file_and_filesystem_exhaustion() {
        assert!(capacity_error(&Error::from(FilesError::NoSpace)));
        assert!(capacity_error(&Error::from(FilesError::resource("inodes"))));
        assert!(capacity_error(&Error::from(
            filesystem::model::Error::Resource
        )));
        assert!(capacity_error(&Error::from(
            filesystem::model::Error::Storage(Error::Io(std::io::Error::new(
                std::io::ErrorKind::StorageFull,
                "full"
            )))
        )));
        assert!(!capacity_error(&Error::from(
            filesystem::model::Error::Conflict
        )));
        assert!(!capacity_error(&Error::from(FilesError::Stale)));
    }

    #[test]
    fn catalog_files_rwlock_allows_concurrent_shared_reads_and_delete_cleanup() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let image = dir.path().join("catalog-rwlock.img");
        drop(pool::Pool::create_image(
            &image,
            16 << 20,
            volume::Limits::default(),
        )?);
        let owner = Arc::new(pool::approval::Owner::open_for_serving(
            &[image],
            volume::Limits::default(),
        )?);
        struct NoUploads;
        impl UploadActivity for NoUploads {
            fn has_pending(&self, _: DatasetId) -> Result<bool> {
                Ok(false)
            }
        }
        let uploads: Arc<dyn UploadActivity> = Arc::new(NoUploads);
        let router = Arc::new(pool::MicroStoreRouter::for_primary_owner(
            owner.clone(),
            contracts::branch::BranchFrameFormatSource::new_gjbr02(),
        )?);
        let catalog = Catalog::open(
            owner,
            router,
            &toml::from_str("devices = []").unwrap(),
            None,
            uploads,
        )?;
        let share = catalog.create(Create {
            kind: Kind::Share,
            name: "docs".into(),
            read_only: false,
            uid: None,
            gid: None,
            mode: None,
            creation_token: None,
        })?;
        let ds = DatasetId(share.dataset);

        let held = catalog.files_shard(share.dataset).read();
        assert!(held.contains_key(&share.dataset));
        assert_eq!(
            catalog.files_port(ds)?.export_info()?.root,
            catalog.filesystem_by_dataset(ds, false)?.root()
        );
        drop(held);

        catalog.delete(Kind::Share, "docs", share.revision)?;
        assert!(
            !catalog
                .files_shard(share.dataset)
                .read()
                .contains_key(&share.dataset)
        );
        assert!(matches!(catalog.files_port(ds), Err(Error::NotFound)));
        Ok(())
    }
}
