//! Pool-owned container catalog (`Directory` + `UploadActivity`) and admitted object/files routing.

mod active;
mod branch;
mod branch_router;
mod branch_rpc;
pub(crate) mod bucket;
mod directory;
mod epoch;
mod kv_store;
mod phase;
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
pub use routing::AdmittedObjects;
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
    files::{FilesError, FilesNamespaceReadPort, FilesNamespaceWritePort, FilesPort},
};
use kv_store::{CatalogKv, KvCondition, KvMutation};
use model::{CachePadded, DatasetId, Error, Result};
use parking_lot::{Mutex, RwLock};
use phase::{ContainerPhase, RecoveryPass};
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

fn load_or_init_control(records: &CatalogKv, is_follower: bool) -> Result<ControlRecord> {
    let control: ControlRecord = if let Some(raw) = records.load(kv_store::CONTROL_KEY)? {
        decode(&raw)?
    } else {
        let initial = ControlRecord {
            root_dataset: None,
            next: 1 << 63,
            slot: 1,
            epoch: 0,
        };
        if !is_follower {
            records.init_control(&initial)?;
        }
        initial
    };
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
    home: [u8; 16],
    root: Option<crate::config::NfsRootConfig>,
    verified_root: std::sync::OnceLock<String>,
    pub(crate) claim_tables: std::sync::OnceLock<contracts::table::PlatformTableClient>,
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
    pub(in crate::catalog) buckets_enabled: bool,
    pub(in crate::catalog) shares_enabled: bool,
}

impl Catalog {
    pub fn open(
        pool: Arc<pool::approval::Owner>,
        microstore_router: Arc<pool::MicroStoreRouter>,
        config: &AgentConfig,
        claim_tables: Option<contracts::table::PlatformTableClient>,
        uploads: Arc<dyn UploadActivity>,
    ) -> Result<Arc<Self>> {
        let records = CatalogKv::new(
            Arc::clone(pool.runtime()) as Arc<dyn pool::ReadSnapshotPort>,
            Arc::clone(pool.runtime()) as Arc<dyn contracts::storage::KvDurabilityPort>,
        );
        let is_follower = pool.runtime().is_follower();
        let control = load_or_init_control(&records, is_follower)?;
        let objects: Arc<dyn ObjectService> =
            Arc::new(MicroStoreObjectRouter::new(Arc::clone(&microstore_router)));
        let this = Arc::new(Self {
            home: config
                .replication
                .as_ref()
                .map_or_else(|| pool.id(), |r| r.group_id.0),
            claim_tables: Default::default(),
            root: config.nfs_root.clone(),
            verified_root: Default::default(),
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
            buckets_enabled: config.datasets.buckets_enabled,
            shares_enabled: config.datasets.shares_enabled,
        });
        if let Some(tables) = claim_tables {
            this.claim_tables
                .set(tables)
                .map_err(|_| Error::conflict("duplicate claim tables"))?;
        }
        this.reload_active_containers(is_follower)?;
        if !is_follower {
            this.resume_pending_branch_deletions_on_startup()?;
        }
        Ok(this)
    }

    pub(crate) fn resume_primary(&self) -> Result<()> {
        load_or_init_control(&self.records, false)?;
        for cache in &self.files {
            let files: Vec<_> = cache
                .read()
                .values()
                .map(|entry| entry.files.clone())
                .collect();
            for filesystem in files {
                filesystem.reconcile()?;
            }
        }
        self.reload_active_containers(false)?;
        self.resume_pending_branch_deletions_on_startup()
    }

    fn resume_pending_branch_deletions_on_startup(&self) -> Result<()> {
        for shard in self.microstore_router.shards().iter() {
            shard.runtime().require_writable()?;
            shard.branch_store().resume_pending_deletions()?;
        }
        Ok(())
    }

    pub(crate) fn admit_root(&self, requested: DatasetId) -> Result<()> {
        let Some(cfg) = self.root.as_ref().filter(|cfg| cfg.dataset == requested.0) else {
            return Ok(());
        };
        if self
            .active
            .load()
            .datasets
            .get(&requested.0)
            .and_then(|entry| entry.share.as_ref())
            .is_some_and(|share| share.slot == 0 && self.verified_root.get().is_some())
        {
            return Ok(());
        }
        if self.is_follower() {
            return Err(Error::Unauthorized);
        }

        use contracts::{
            containers::Create,
            ownership::{Claims, OwnerState},
        };
        let authority = Claims::open(self.claim_tables.get().ok_or(Error::Unauthorized)?)?;
        let incarnation = authority.incarnation(&cfg.tenant)?;
        let control: ControlRecord = decode(
            &self
                .records
                .load(kv_store::CONTROL_KEY)?
                .ok_or(Error::Unauthorized)?,
        )?;
        if control.root_dataset.is_some_and(|id| id != cfg.dataset) {
            return Err(Error::Unauthorized);
        }
        let dataset = DatasetId(cfg.dataset);
        let name = format!("dataset-{}", cfg.dataset);
        let key = container_key(Kind::Share, &name);
        let shard = self.microstore_router.shard_for_dataset_healthy(dataset)?;
        let exists = shard.pool().contains_filesystem(dataset)?;
        let existing = self.records.load(&key)?;
        let claim = if let Some(raw) = &existing {
            let record: ContainerRecord = decode(raw)?;
            let c = &record.container;
            if c.slot != 0
                || c.dataset != cfg.dataset
                || c.read_only != cfg.read_only
                || c.kind != Kind::Share
                || c.name != name
            {
                return Err(Error::Unauthorized);
            }
            let claim = self.bound_owner(record.owner.as_deref().ok_or(Error::Unauthorized)?, c)?;
            if claim.root_dataset != Some(cfg.dataset)
                || claim.tenant != cfg.tenant
                || claim.incarnation != incarnation
            {
                return Err(Error::Unauthorized);
            }
            authority.verify_claim(&claim)?;
            if record.phase == ContainerPhase::Active {
                if !exists {
                    return Err(Error::corruption("missing root filesystem"));
                }
                let files = self.filesystem_by_dataset(requested, false)?;
                if cfg.root_mode.is_some() || cfg.root_uid.is_some() || cfg.root_gid.is_some() {
                    files.setattr(
                        files.root(),
                        &contracts::files::FileSetAttributes {
                            mode: cfg.root_mode,
                            uid: cfg.root_uid,
                            gid: cfg.root_gid,
                            ..Default::default()
                        },
                    )?;
                }
            } else if record.phase != ContainerPhase::Creating || !cfg.create {
                return Err(Error::Unauthorized);
            }
            claim
        } else {
            if !cfg.create || exists || self.is_follower() {
                return Err(Error::Unauthorized);
            }
            let request = Create {
                kind: Kind::Share,
                name: name.clone(),
                read_only: cfg.read_only,
                mode: cfg.root_mode,
                uid: cfg.root_uid,
                gid: cfg.root_gid,
                creation_token: None,
            };
            let claim = authority.reserve_root(
                &cfg.tenant,
                incarnation,
                request,
                self.home,
                cfg.dataset,
            )?;
            let record = ContainerRecord {
                owner: Some(claim.token()),
                container: Container {
                    kind: Kind::Share,
                    id: name.clone(),
                    name,
                    dataset: cfg.dataset,
                    revision: 1,
                    slot: 0,
                    read_only: cfg.read_only,
                    creation_token: None,
                },
                phase: ContainerPhase::Creating,
                uid: cfg.root_uid.unwrap_or(0),
                gid: cfg.root_gid.unwrap_or(0),
                mode: cfg.root_mode.unwrap_or(0o755),
            };
            let _mutation = self.mutation.lock();
            self.records.commit(|control| {
                if control.root_dataset.is_some() {
                    return Err(Error::conflict("root already bound"));
                }
                control.root_dataset = Some(cfg.dataset);
                Ok(vec![
                    Self::insert_owner(&claim, OwnerState::Bound(cfg.dataset))?,
                    KvMutation {
                        key: key.clone(),
                        condition: KvCondition::Missing,
                        value: Some(encode(&record)?),
                    },
                    kv_store::put_kv(format!("active/{key}"), key.into_bytes()),
                ])
            })?;
            claim
        };
        let _mutation = self.mutation.lock();
        if self.verified_root.get_or_init(|| claim.token()) != &claim.token() {
            return Err(Error::Unauthorized);
        }
        self.reload_active_containers(self.is_follower())?;
        self.cached_files(cfg.dataset)
            .ok_or(Error::NotFound)
            .map(drop)
    }

    pub(in crate::catalog) fn recover_container_entry(
        &self,
        target: &mut ActiveSet,
        key: &str,
        pass: RecoveryPass,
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
        if record.phase.recovery_pass()? != pass {
            return Ok(());
        }
        if record.container.kind == Kind::Share && record.container.slot == 0 {
            let Some(token) = self.verified_root.get() else {
                return Ok(());
            };
            if self.root_nfs_dataset() != Some(record.container.dataset)
                || record.owner.as_ref() != Some(token)
            {
                return Err(Error::Unauthorized);
            }
        }
        let claim = self.bound_owner(
            record.owner.as_deref().ok_or(Error::Unauthorized)?,
            &record.container,
        )?;
        target.validate_insert(&record.container)?;
        if pass == RecoveryPass::Creating {
            if is_follower
                || (record.container.kind == Kind::Share
                    && record.container.slot != 0
                    && self
                        .root
                        .as_ref()
                        .is_some_and(|root| self.cached_files(root.dataset).is_none()))
            {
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
            record.phase = record.phase.activate()?;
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
        target.insert(record.container, claim, route)?;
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
                && let Some(dataset) = self.root_nfs_dataset()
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
            let shard = if create {
                self.microstore_router.pin_dataset_healthy(dataset)?
            } else {
                self.microstore_router.shard_for_dataset_healthy(dataset)?
            };
            let f = shard.filesystem(dataset, create)?;
            f.set_inode_limit(LOCAL_INODE_MAX)?;
            f.suspend_reclamation();
            if !shard.runtime().is_follower() {
                f.reconcile()?;
            }
            cache.insert(dataset.0, FileEntry::new(f.clone())?);
            Ok(f)
        })();
        if opened.is_err() {
            self.files_count.fetch_sub(1, Ordering::AcqRel);
        }
        opened
    }

    /// Resolve a `DatasetId` into a `FilesPort` for `/v1/files*` RPCs.
    pub fn files_port(&self, dataset: DatasetId) -> Result<Arc<dyn FilesPort>> {
        self.admit_root(dataset)?;
        let active_share = || {
            self.active
                .load()
                .datasets
                .get(&dataset.0)
                .is_some_and(|entry| entry.share.is_some())
        };
        if !active_share() {
            self.refresh_from_store_if_stale()?;
            if !active_share() {
                return Err(Error::NotFound);
            }
        }
        let fs = self.filesystem_by_dataset(dataset, false)?;
        Ok(fs)
    }

    pub(super) fn cached_route(&self, c: &Container) -> Result<Option<Arc<dyn ObjectService>>> {
        if c.kind != Kind::Share {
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
        self.admit_root(dataset)?;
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
        self.root.as_ref().map(|root| root.dataset)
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

impl pool::quota_ilm::Ownership for Catalog {
    fn cached_owner(
        &self,
        dataset: DatasetId,
    ) -> Option<Arc<contracts::ownership::ContainerClaim>> {
        self.active
            .load()
            .datasets
            .get(&dataset.0)
            .and_then(|entry| entry.claim.clone())
    }

    fn contribution_owner(
        &self,
        dataset: DatasetId,
    ) -> Result<Arc<contracts::ownership::ContainerClaim>> {
        self.refresh_from_store_if_stale()?;
        if let Some(claim) = self
            .active
            .load()
            .datasets
            .get(&dataset.0)
            .and_then(|entry| entry.claim.clone())
        {
            return Ok(claim);
        }
        // A restarted NFS root contributes even while it is closed to service.
        // Recover only the immutable catalog binding. Opening requires fresh authorization.
        let Some(raw) = self.records.load(&container_key(
            Kind::Share,
            &format!("dataset-{}", dataset.0),
        ))?
        else {
            return Err(Error::Unauthorized);
        };
        let row: ContainerRecord = decode(&raw)?;
        if row.container.slot != 0
            || row.container.dataset != dataset.0
            || row.phase != ContainerPhase::Active
        {
            return Err(Error::Unauthorized);
        }
        self.bound_owner(
            row.owner.as_deref().ok_or(Error::Unauthorized)?,
            &row.container,
        )
        .map(Arc::new)
    }

    fn acquire(&self, dataset: DatasetId) -> Result<pool::quota_ilm::Lifetime> {
        let lease = self.gates[dataset.0 as usize % 64].enter()?;
        let claim = self
            .active
            .load()
            .datasets
            .get(&dataset.0)
            .and_then(|entry| entry.claim.clone())
            .ok_or(Error::Unauthorized)?;
        if claim.home != Some(self.home) {
            return Err(Error::Unauthorized);
        }
        Ok(pool::quota_ilm::Lifetime {
            claim,
            lease: Box::new(lease),
        })
    }
}
