use super::{
    Catalog,
    active::{
        ContainerRecord, ControlRecord, MAX_ACTIVE, RetirePhase, RetiredRecord, container_key,
        decode, encode, validate_create,
    },
    kv_store::{KvCondition, KvMutation, put_kv},
};
use contracts::{
    containers::{BucketLifecycle, Container, Create, Directory, Kind, RetireKind},
    files::{FilesError, FilesMetaPort},
};
use model::{DatasetId, Error, Result};

impl Catalog {
    pub(super) fn check_empty(&self, c: &Container) -> Result<()> {
        let kind = c.kind;
        if self.uploads.has_pending(DatasetId(c.dataset))? {
            return Err(Error::Conflict("container has unfinished uploads".into()));
        }
        if kind == Kind::Share {
            if self
                .active
                .load()
                .datasets
                .get(&c.dataset)
                .is_some_and(|d| d.buckets > 0)
            {
                return Err(Error::Conflict(
                    "filesystem is also bound to a bucket".into(),
                ));
            }
            let f = self.filesystem(c)?;
            if f.has_active_references()? || !f.readdir(f.root(), 0, 1)?.entries.is_empty() {
                return Err(Error::Conflict(
                    "share is not empty or has open files".into(),
                ));
            }
        } else {
            let dataset = DatasetId(c.dataset);
            if !self
                .objects
                .list_objects(dataset, "", None, 1)?
                .objects
                .is_empty()
            {
                return Err(Error::Conflict("bucket is not empty".into()));
            }
            if self.root_nfs_dataset == Some(c.dataset) {
                let f = self.cached_files(c.dataset).ok_or(Error::NotFound)?;
                if !f.readdir(f.root(), 0, 1)?.entries.is_empty() {
                    return Err(Error::Conflict("bucket is not empty".into()));
                }
            }
        }
        Ok(())
    }

    pub(super) fn retirement_changes(&self, c: &Container) -> Result<Vec<KvMutation>> {
        let kind = c.kind;
        let k = container_key(kind, &c.name);
        let bytes = self.records.load(&k)?.ok_or(Error::NotFound)?;
        let mut r: ContainerRecord = decode(&bytes)?;
        if r.container.dataset != c.dataset || r.container.revision != c.revision {
            return Err(Error::Conflict("retirement incarnation changed".into()));
        }
        r.phase = "deleting".into();
        let retire_kind = match kind {
            Kind::Bucket => RetireKind::Bucket,
            Kind::Share => RetireKind::Share,
        };
        let mut changes = vec![
            put_kv(k.clone(), encode(&r)?),
            KvMutation {
                key: format!("active/{k}"),
                condition: KvCondition::Any,
                value: None,
            },
        ];
        if kind != Kind::Share || c.slot != 0 {
            changes.push(put_kv(
                retire_kind.record_key(c.dataset),
                encode(&RetiredRecord {
                    kind: retire_kind,
                    dataset: c.dataset,
                    container_key: Some(k.clone()),
                    phase: RetirePhase::FenceHistory,
                    history_fenced: false,
                    owner_shard: None,
                    history_shard: None,
                })?,
            ));
        }
        if kind == Kind::Bucket {
            changes.push(super::bucket::remove_binding(&c.name));
        }
        Ok(changes)
    }

    pub(super) fn ensure_active_capacity_and_unique(&self, r: &Create) -> Result<()> {
        let cap = if r.kind == Kind::Share {
            MAX_ACTIVE - 2
        } else {
            MAX_ACTIVE
        };
        let active = self.active.load();
        let reserved = if r.kind == Kind::Bucket {
            self.pending_bucket_count()?
        } else {
            0
        };
        if active.count(r.kind) + reserved >= cap {
            return Err(Error::ResourceExhausted(
                "active container limit reached".into(),
            ));
        }
        if active.get(r.kind, &r.name).is_some() {
            return Err(Error::Conflict("container already exists".into()));
        }
        Ok(())
    }

    fn close_root_nfs_gate(&self, kind: Kind) -> Result<Option<super::active::ClosedGate>> {
        if kind == Kind::Share {
            self.root_nfs_dataset
                .map(|d| self.gates[d as usize % 64].close())
                .transpose()
        } else {
            Ok(None)
        }
    }

    fn resume_pending_create(
        &self,
        k: &str,
        r: &Create,
        mut pending: ContainerRecord,
    ) -> Result<Container> {
        if pending.container.read_only != r.read_only
            || pending.uid != r.uid.unwrap_or(0)
            || pending.gid != r.gid.unwrap_or(0)
            || pending.mode != r.mode.unwrap_or(0o755)
            || (r.kind != Kind::Bucket && pending.container.creation_token != r.creation_token)
        {
            return Err(Error::Conflict(
                "pending creation has different settings".into(),
            ));
        }
        let mut token_commit = None;
        if r.kind == Kind::Bucket && pending.container.creation_token != r.creation_token {
            pending.container.creation_token = r.creation_token.clone();
            let bytes = encode(&pending)?;
            token_commit = Some(self.records.commit(|_| Ok(vec![put_kv(k.into(), bytes)]))?);
        }
        let _root_gate = self.close_root_nfs_gate(r.kind)?;
        self.active.load().validate_insert(&pending.container)?;
        self.microstore_router
            .pin_dataset_healthy(DatasetId(pending.container.dataset))?;
        self.initialize(&pending)?;
        pending.phase = "active".into();
        let bytes = encode(&pending)?;
        let committed = self.records.commit(|_| Ok(vec![put_kv(k.into(), bytes)]))?;
        let route = self.cached_route(&pending.container)?;
        self.update_active(|active| active.insert(pending.container.clone(), route))?;
        if let Some(token) = &token_commit {
            self.observe_commit(token);
        }
        self.observe_commit(&committed);
        Ok(pending.container)
    }

    fn ensure_no_root_nfs_conflict(&self, kind: Kind, name: &str) -> Result<()> {
        if kind != Kind::Share {
            return Ok(());
        }
        if let Some(d) = self.root_nfs_dataset {
            let f = self.cached_files(d).ok_or(Error::NotFound)?;
            match f.lookup(f.root(), name) {
                Err(FilesError::NotFound) => {}
                Ok(_) => {
                    return Err(Error::Conflict(
                        "share name conflicts with a root NFS export entry".into(),
                    ));
                }
                Err(e) => return Err(e.into()),
            }
        }
        Ok(())
    }

    pub(super) fn allocate_dataset_id(&self, control: &mut ControlRecord) -> Result<u64> {
        loop {
            let d = control.next;
            control.next = d
                .checked_add(1)
                .filter(|n| *n < u64::MAX)
                .ok_or_else(|| Error::ResourceExhausted("dataset identifiers exhausted".into()))?;
            if self.active.load().datasets.contains_key(&d) {
                continue;
            }
            if !self
                .objects
                .list_objects(DatasetId(d), "", None, 1)?
                .objects
                .is_empty()
            {
                continue;
            }
            let shard = self
                .microstore_router
                .shard_for_dataset_healthy(DatasetId(d))?;
            match shard.filesystem(DatasetId(d), false) {
                Ok(_) => continue,
                Err(Error::NotFound) => return Ok(d),
                Err(e) => return Err(e),
            }
        }
    }

    fn allocate_export_slot(kind: Kind, control: &mut ControlRecord) -> Result<u32> {
        if kind != Kind::Share {
            return Ok(0);
        }
        let s = control.slot;
        if s > 0xff_ffff {
            return Err(Error::ResourceExhausted(
                "export identifiers exhausted".into(),
            ));
        }
        control.slot += 1;
        Ok(s)
    }
}

impl Directory for Catalog {
    fn bucket_lifecycle(&self, name: &str) -> Result<BucketLifecycle> {
        contracts::validation::validate_bucket_name(name)?;
        let _guard = self.mutation.lock();
        if self.is_follower() {
            return Err(Error::Conflict("bucket lifecycle requires primary".into()));
        }
        // Read the watermark before the name. A stale local epoch can
        // conservatively delay reclamation, never certify a future owner.
        let retired_through = self.epoch.load(std::sync::atomic::Ordering::Acquire);
        let Some(raw) = self.records.load(&container_key(Kind::Bucket, name))? else {
            return Ok(BucketLifecycle::Absent { retired_through });
        };
        let record: ContainerRecord = decode(&raw)?;
        if record.container.name != name || record.container.kind != Kind::Bucket {
            return Err(Error::corruption("invalid bucket lifecycle identity"));
        }
        match record.phase.as_str() {
            "active" => Ok(BucketLifecycle::Active(record.container)),
            super::bucket::STAGED => Ok(BucketLifecycle::Reserved(record.container)),
            "deleting" => Ok(BucketLifecycle::Absent {
                retired_through: record.container.revision,
            }),
            // A pending create can still publish this revision.
            "creating" => Ok(BucketLifecycle::Absent {
                retired_through: record.container.revision.saturating_sub(1),
            }),
            _ => Err(Error::corruption("invalid bucket lifecycle phase")),
        }
    }

    fn containers(&self, kind: Kind) -> Result<Vec<Container>> {
        self.refresh_from_store_if_stale()?;
        Ok(self.active.load().list(kind))
    }

    fn bucket(&self, name: &str) -> Result<DatasetId> {
        Ok(self.bucket_instance(name)?.dataset)
    }
    fn bucket_instance(&self, name: &str) -> Result<contracts::containers::BucketInstance> {
        self.refresh_replica()?;
        if let Some(c) = self.active.load().get(Kind::Bucket, name) {
            return Ok(c.bucket_instance());
        }
        self.refresh_from_store_if_stale()?;
        self.active
            .load()
            .get(Kind::Bucket, name)
            .map(|c| c.bucket_instance())
            .ok_or(Error::NotFound)
    }

    fn enter(&self, dataset: DatasetId) -> Result<Box<dyn Send + Sync>> {
        self.refresh_replica()?;
        let lease = self.gates[dataset.0 as usize % 64].enter()?;
        if !self.active.load().datasets.contains_key(&dataset.0)
            && self.root_nfs_dataset != Some(dataset.0)
        {
            self.refresh_from_store_if_stale()?;
            if !self.active.load().datasets.contains_key(&dataset.0) {
                return Err(Error::NotFound);
            }
        }
        Ok(Box::new(lease))
    }

    fn create(&self, r: Create) -> Result<Container> {
        validate_create(&r)?;
        if (r.kind == Kind::Bucket && !self.buckets_enabled)
            || (r.kind == Kind::Share && !self.shares_enabled)
        {
            return Err(Error::InvalidArgument(
                "container kind is not enabled".into(),
            ));
        }
        let _mutation = self.mutation.lock();
        self.refresh_from_store_locked()?;
        self.ensure_active_capacity_and_unique(&r)?;

        let k = container_key(r.kind, &r.name);
        if let Some(bytes) = self.records.load(&k)? {
            let pending: ContainerRecord = decode(&bytes)?;
            if pending.phase == "creating" {
                return self.resume_pending_create(&k, &r, pending);
            }
            if pending.phase != "deleting" {
                return Err(Error::Conflict("container name is reserved".into()));
            }
            return Err(Error::Conflict(
                "container is currently retiring; retry after cleanup completes".into(),
            ));
        }

        let _root_gate = self.close_root_nfs_gate(r.kind)?;
        self.ensure_no_root_nfs_conflict(r.kind, &r.name)?;

        let mut record: Option<ContainerRecord> = None;
        let created = self.records.commit(|control| {
            let dataset = self.allocate_dataset_id(control)?;
            let slot = Self::allocate_export_slot(r.kind, control)?;
            let revision = control
                .epoch
                .checked_add(2)
                .ok_or_else(|| Error::ResourceExhausted("catalog revisions exhausted".into()))?;
            let c = Container {
                kind: r.kind,
                name: r.name.clone(),
                id: r.name.clone(),
                dataset,
                revision,
                slot,
                read_only: r.read_only,
                creation_token: r.creation_token.clone(),
            };
            self.active.load().validate_insert(&c)?;
            let pending = ContainerRecord {
                container: c,
                phase: "creating".into(),
                uid: r.uid.unwrap_or(0),
                gid: r.gid.unwrap_or(0),
                mode: r.mode.unwrap_or(0o755),
            };
            let changes = vec![
                put_kv(k.clone(), encode(&pending)?),
                put_kv(format!("active/{k}"), k.clone().into_bytes()),
            ];
            record = Some(pending);
            Ok(changes)
        })?;
        let mut record = record.ok_or_else(|| Error::Corruption("catalog create lost".into()))?;
        let c = record.container.clone();
        self.microstore_router
            .pin_dataset_healthy(DatasetId(record.container.dataset))?;
        self.initialize(&record)?;
        record.phase = "active".into();
        let bytes = encode(&record)?;
        let activated = self
            .records
            .commit(|_| Ok(vec![put_kv(k.clone(), bytes)]))?;
        let route = self.cached_route(&c)?;
        self.update_active(|active| active.insert(c.clone(), route))?;
        // Observed only once `active` holds the container: a failed initialization leaves the
        // cache stale so the next Primary refresh resolves the `creating` record.
        self.observe_commit(&created);
        self.observe_commit(&activated);
        Ok(c)
    }

    fn delete(&self, kind: Kind, name: &str, revision: u64) -> Result<()> {
        let _mutation = self.mutation.lock();
        self.refresh_from_store_locked()?;
        let c = self
            .active
            .load()
            .get(kind, name)
            .cloned()
            .ok_or(Error::NotFound)?;
        if c.revision != revision {
            return Err(Error::Conflict("container changed before deletion".into()));
        }
        let _closed = self.gates[c.dataset as usize % 64].close()?;
        self.check_empty(&c)?;
        let changes = self.retirement_changes(&c)?;
        let committed = self.records.commit(|_| Ok(changes))?;
        let share_still_bound = self.update_active(|active| {
            active.remove(kind, name);
            Ok(active
                .datasets
                .get(&c.dataset)
                .is_some_and(|d| d.share.is_some()))
        })?;
        self.observe_commit(&committed);
        if kind == Kind::Share && c.slot != 0 && !share_still_bound {
            self.remove_file_entry(c.dataset);
        }
        if let Ok(owner) = self.owning_owner(DatasetId(c.dataset)) {
            owner.pool().evict_dataset_caches(DatasetId(c.dataset));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::containers::UploadActivity;
    use std::sync::Arc;
    use std::sync::atomic::Ordering;

    #[test]
    fn interrupted_bucket_creating_record_resumes_on_same_token_and_replacement_token() -> Result<()>
    {
        let dir = tempfile::tempdir()?;
        let image = dir.path().join("disk0.img");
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

        // Seed two durable `phase = "creating"` bucket records directly in the catalog store,
        // matching the exact state after create's first commit and before `creating -> active`.
        let mut seeded = None;
        for (name, token) in [
            ("retry-same", "retry-same:1:1"),
            ("retry-takeover", "retry-takeover:1:1"),
        ] {
            let k = container_key(Kind::Bucket, name);
            seeded = Some(catalog.records.commit(|control| {
                let dataset = catalog.allocate_dataset_id(control)?;
                let record = ContainerRecord {
                    container: Container {
                        kind: Kind::Bucket,
                        name: name.into(),
                        id: name.into(),
                        dataset,
                        revision: control.epoch + 2,
                        slot: 0,
                        read_only: false,
                        creation_token: Some(token.into()),
                    },
                    phase: "creating".into(),
                    uid: 0,
                    gid: 0,
                    mode: 0o755,
                };
                Ok(vec![
                    put_kv(k.clone(), encode(&record)?),
                    put_kv(format!("active/{k}"), k.clone().into_bytes()),
                ])
            })?);
        }
        // Align in-memory epoch so `create()` enters `resume_pending_create` directly.
        let seeded = seeded.ok_or(Error::NotFound)?;
        catalog.epoch.store(seeded.epoch, Ordering::Release);

        // 1. Same-owner retry presents the preserved original token -> resumes and activates.
        let resumed = catalog.create(Create {
            kind: Kind::Bucket,
            name: "retry-same".into(),
            read_only: false,
            uid: None,
            gid: None,
            mode: None,
            creation_token: Some("retry-same:1:1".into()),
        })?;
        assert_eq!(resumed.creation_token.as_deref(), Some("retry-same:1:1"));
        assert!(catalog.containers(Kind::Bucket)?.iter().any(
            |c| c.name == "retry-same" && c.creation_token.as_deref() == Some("retry-same:1:1")
        ));

        // 2. Different-owner takeover after lease expiry presents a replacement token -> adopts
        //    the replacement token on the uninitialized `creating` record and activates.
        let taken_over = catalog.create(Create {
            kind: Kind::Bucket,
            name: "retry-takeover".into(),
            read_only: false,
            uid: None,
            gid: None,
            mode: None,
            creation_token: Some("retry-takeover:2:2".into()),
        })?;
        assert_eq!(
            taken_over.creation_token.as_deref(),
            Some("retry-takeover:2:2")
        );
        assert!(
            catalog
                .containers(Kind::Bucket)?
                .iter()
                .any(|c| c.name == "retry-takeover"
                    && c.creation_token.as_deref() == Some("retry-takeover:2:2"))
        );
        Ok(())
    }
}
