use super::{
    Catalog, ContainerPhase,
    active::{
        ContainerRecord, ControlRecord, MAX_ACTIVE, RetirePhase, RetiredRecord, container_key,
        decode, encode, validate_create,
    },
    kv_store::{KvCondition, KvMutation, put_kv},
};
use contracts::{
    containers::{BucketLifecycle, Container, Create, Directory, Kind, RetireKind},
    files::{FilesError, FilesNamespaceReadPort},
    ownership::{ClaimCatalog, Claims, ContainerClaim, OwnerRecord, OwnerState, Settlement},
};
use model::{DatasetId, Error, Result};
use std::sync::Arc;

#[cfg(test)]
thread_local! {
    pub(super) static INTERRUPT_AFTER_INSERT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

impl Catalog {
    pub(super) fn check_empty(&self, c: &Container) -> Result<()> {
        let kind = c.kind;
        if self.uploads.has_pending(DatasetId(c.dataset))? {
            return Err(Error::Conflict("container has unfinished uploads".into()));
        }
        if kind == Kind::Share {
            if c.slot == 0 {
                return Err(Error::conflict("configured root cannot be deleted"));
            }
            if self
                .active
                .load()
                .datasets
                .get(&c.dataset)
                .is_some_and(|d| !d.buckets.is_empty())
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
            if self.root_nfs_dataset() == Some(c.dataset) {
                let f = self.cached_files(c.dataset).ok_or(Error::NotFound)?;
                if !f.readdir(f.root(), 0, 1)?.entries.is_empty() {
                    return Err(Error::Conflict("bucket is not empty".into()));
                }
            }
        }
        Ok(())
    }

    pub(super) fn retirement_changes(
        &self,
        r: &ContainerRecord,
        k: String,
    ) -> Result<Vec<KvMutation>> {
        let c = &r.container;
        let kind = c.kind;
        let token = r.owner.as_deref().ok_or(Error::Unauthorized)?;
        let mut owner = self.owner_record(token)?;
        if !matches!(owner.state, OwnerState::Bound(id) | OwnerState::DeletePrepared(id) if id == c.dataset)
        {
            return Err(Error::conflict("deletion decision changed"));
        }
        owner.state = OwnerState::Deleted(c.dataset);
        let retire_kind = match kind {
            Kind::Bucket => RetireKind::Bucket,
            Kind::Share => RetireKind::Share,
        };
        let mut changes = vec![
            put_kv(owner_key(token), encode(&owner)?),
            put_kv(format!("deleted/{k}"), encode(&c.revision)?),
            KvMutation {
                key: k.clone(),
                condition: KvCondition::Any,
                value: None,
            },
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
                    phase: RetirePhase::FenceHistory,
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
            self.root_nfs_dataset()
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
        created: Option<ControlRecord>,
    ) -> Result<Container> {
        if !pending.matches_identity(r.kind, &r.name) {
            return Err(Error::corruption("invalid pending container identity"));
        }
        let next = pending.phase.activate()?;
        if pending.container.read_only != r.read_only
            || pending.uid != r.uid.unwrap_or(0)
            || pending.gid != r.gid.unwrap_or(0)
            || pending.mode != r.mode.unwrap_or(0o755)
            || pending.container.creation_token != r.creation_token
        {
            return Err(Error::Conflict(
                "pending creation has different settings".into(),
            ));
        }

        self.active.load().validate_insert(&pending.container)?;
        self.microstore_router
            .pin_dataset_healthy(DatasetId(pending.container.dataset))?;
        self.initialize(&pending)?;
        pending.phase = next;
        let bytes = encode(&pending)?;
        let committed = self.records.commit(|_| Ok(vec![put_kv(k.into(), bytes)]))?;
        let route = self.cached_route(&pending.container)?;
        let claim = self.bound_owner(
            pending.owner.as_deref().ok_or(Error::Unauthorized)?,
            &pending.container,
        )?;
        self.update_active(|active| active.insert(pending.container.clone(), claim, route))?;
        if let Some(commit) = &created {
            self.observe_commit(commit);
        }
        self.observe_commit(&committed);
        Ok(pending.container)
    }

    fn ensure_no_root_nfs_conflict(&self, kind: Kind, name: &str) -> Result<()> {
        if kind != Kind::Share {
            return Ok(());
        }
        if let Some(d) = self.root_nfs_dataset() {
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
            if self.root_nfs_dataset() == Some(d)
                || control.root_dataset == Some(d)
                || self.active.load().datasets.contains_key(&d)
            {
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

impl Catalog {
    /// Resolve the already-admitted source bucket without acquiring a catalog or Store writer.
    pub(crate) fn active_bucket_name(&self, dataset: DatasetId) -> Option<Arc<str>> {
        self.active
            .load()
            .datasets
            .get(&dataset.0)?
            .buckets
            .last()
            .cloned()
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
        if record.phase == ContainerPhase::Reserved
            && record.matches_identity(Kind::Bucket, name)
            && let Some(token) = &record.owner
            && self.owner_record(token)?.state
                == OwnerState::DeletePrepared(record.container.dataset)
        {
            drop(_guard);
            self.finish_delete(&record)?;
            let _guard = self.mutation.lock();
            let retired_through = self.epoch.load(std::sync::atomic::Ordering::Acquire);
            return match self.records.load(&container_key(Kind::Bucket, name))? {
                Some(raw) => decode::<ContainerRecord>(&raw)?.bucket_lifecycle(name),
                None => Ok(BucketLifecycle::Absent { retired_through }),
            };
        }
        record.bucket_lifecycle(name)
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
            return c.bucket_instance();
        }
        self.refresh_from_store_if_stale()?;
        self.active
            .load()
            .get(Kind::Bucket, name)
            .ok_or(Error::NotFound)?
            .bucket_instance()
    }

    fn enter(&self, dataset: DatasetId) -> Result<Box<dyn Send + Sync>> {
        self.enter_route(dataset)
            .map(|(lease, _)| Box::new(lease) as Box<dyn Send + Sync>)
    }

    fn create(&self, r: Create) -> Result<Container> {
        validate_create(&r)?;
        if r.creation_token.is_none() || self.is_follower() {
            return Err(Error::Unauthorized);
        }
        let claims = Claims::open(self.claim_tables.get().ok_or(Error::Unauthorized)?)?;
        let claim = if r.kind == Kind::Bucket
            && r.creation_token.as_deref().is_some_and(|t| t.contains(':'))
        {
            claims.bind_bucket(&r, self.home)?
        } else {
            claims.bind(&r, self.home)?
        };
        match self.create_claimed(&claims, &claim) {
            Ok(container) => Ok(container),
            Err(error) => {
                // Missing-owner CAS, never the original error, proves abort.
                if self.cancel_claimed(&claims, &claim).is_ok() {
                    claims.release(&claim, self)?;
                }
                Err(error)
            }
        }
    }

    fn delete(&self, kind: Kind, name: &str, revision: u64) -> Result<()> {
        let key = container_key(kind, name);
        let record = {
            let _mutation = self.mutation.lock();
            self.refresh_from_store_locked()?;
            let Some(raw) = self.records.load(&key)? else {
                return match self.records.load(&format!("deleted/{key}"))? {
                    Some(raw) if decode::<u64>(&raw)? == revision => Ok(()),
                    _ => Err(Error::NotFound),
                };
            };
            let mut record: ContainerRecord = decode(&raw)?;
            let c = &record.container;
            if !record.matches_identity(kind, name) || c.revision != revision {
                return Err(Error::conflict("container changed before deletion"));
            }
            if record.phase == ContainerPhase::Active {
                let _closed = self.gates[c.dataset as usize % 64].close()?;
                self.check_empty(c)?;
                let token = record.owner.as_deref().ok_or(Error::Unauthorized)?;
                let claim = self.bound_owner(token, c)?;
                record.phase = ContainerPhase::Reserved;
                let owner = OwnerRecord {
                    claim,
                    state: OwnerState::DeletePrepared(c.dataset),
                };
                let prepared = self.records.commit(|_| {
                    Ok(vec![
                        put_kv(key.clone(), encode(&record)?),
                        put_kv(owner_key(token), encode(&owner)?),
                        KvMutation {
                            key: format!("active/{key}"),
                            condition: KvCondition::Any,
                            value: None,
                        },
                    ])
                });
                self.update_active(|active| {
                    active.remove(kind, name);
                    Ok(())
                })?;
                self.observe_commit(&prepared?);
            } else if record.phase != ContainerPhase::Reserved {
                return Err(Error::conflict("container is not active"));
            }
            record
        };
        self.finish_delete(&record)
    }
}

impl Catalog {
    fn finish_delete(&self, record: &ContainerRecord) -> Result<()> {
        let c = &record.container;
        let token = record.owner.as_deref().ok_or(Error::Unauthorized)?;
        let owner = self.owner_record(token)?;
        if owner.state == OwnerState::Deleted(c.dataset) {
            return Ok(());
        }
        if owner.state != OwnerState::DeletePrepared(c.dataset) {
            return Err(Error::conflict("container has another decision"));
        }
        let claims = Claims::open(self.claim_tables.get().ok_or(Error::Unauthorized)?)?;
        claims.decide_delete(&owner.claim, c, self)?;
        let _mutation = self.mutation.lock();
        if self.owner_record(token)?.state == OwnerState::Deleted(c.dataset) {
            return Ok(());
        }
        let key = container_key(c.kind, &c.name);
        let committed = self.records.commit(|_| {
            if self.records.load(&key)? != Some(encode(record)?) {
                return Err(Error::conflict("delete target changed"));
            }
            self.retirement_changes(record, key)
        })?;
        self.observe_commit(&committed);
        if c.kind == Kind::Share {
            self.remove_file_entry(c.dataset);
        }
        if let Ok(owner) = self.owning_owner(DatasetId(c.dataset)) {
            owner.pool().evict_dataset_caches(DatasetId(c.dataset));
        }
        Ok(())
    }

    fn create_record(&self, claim: &ContainerClaim) -> Result<Container> {
        let r = claim.request.clone();
        validate_create(&r)?;
        if r.kind == Kind::Share
            && let Some(root) = self.root_nfs_dataset()
        {
            self.admit_root(DatasetId(root))?;
        }
        if (r.kind == Kind::Bucket && !self.buckets_enabled)
            || (r.kind == Kind::Share && !self.shares_enabled)
        {
            return Err(Error::InvalidArgument(
                "container kind is not enabled".into(),
            ));
        }
        let k = container_key(r.kind, &r.name);
        if let Some(raw) = self.records.load(&k)? {
            let prior: ContainerRecord = decode(&raw)?;
            if prior.phase == ContainerPhase::Reserved {
                self.finish_delete(&prior)?;
            }
        }
        let _mutation = self.mutation.lock();
        self.refresh_from_store_locked()?;
        let token = claim.token();
        let _root_gate = self.close_root_nfs_gate(r.kind)?;
        if let Some(bytes) = self.records.load(&k)? {
            let pending: ContainerRecord = decode(&bytes)?;
            if pending.owner.as_ref() != Some(&token) {
                return Err(Error::conflict("container creation decision changed"));
            }
            if self.bound_owner(&token, &pending.container)? != *claim {
                return Err(Error::Unauthorized);
            }
            if pending.phase == ContainerPhase::Active {
                return Ok(pending.container);
            }
            self.ensure_active_capacity_and_unique(&r)?;
            return self.resume_pending_create(&k, &r, pending, None);
        }
        self.ensure_active_capacity_and_unique(&r)?;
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
                owner: Some(token.clone()),
                container: c,
                phase: ContainerPhase::Creating,
                uid: r.uid.unwrap_or(0),
                gid: r.gid.unwrap_or(0),
                mode: r.mode.unwrap_or(0o755),
            };
            let mut changes = vec![
                KvMutation {
                    key: k.clone(),
                    condition: KvCondition::Missing,
                    value: Some(encode(&pending)?),
                },
                put_kv(format!("active/{k}"), k.clone().into_bytes()),
            ];
            changes.push(Self::insert_owner(claim, OwnerState::Bound(dataset))?);
            record = Some(pending);
            Ok(changes)
        })?;
        #[cfg(test)]
        if INTERRUPT_AFTER_INSERT.replace(false) {
            return Err(Error::outcome_unknown("interrupted container insertion"));
        }
        let pending = record.ok_or_else(|| Error::corruption("catalog create lost"))?;
        self.resume_pending_create(&k, &r, pending, Some(created))
    }
}

pub(super) fn owner_key(token: &str) -> String {
    format!("owner/{token}")
}

impl Catalog {
    fn check_home(&self, claim: &ContainerClaim) -> Result<()> {
        claim.validate()?;
        if self.is_follower() || claim.home != Some(self.home) {
            return Err(Error::Unauthorized);
        }
        Ok(())
    }
    pub(super) fn insert_owner(claim: &ContainerClaim, state: OwnerState) -> Result<KvMutation> {
        Ok(KvMutation {
            key: owner_key(&claim.token()),
            condition: KvCondition::Missing,
            value: Some(encode(&OwnerRecord {
                claim: claim.clone(),
                state,
            })?),
        })
    }
    pub(super) fn owner_record(&self, token: &str) -> Result<OwnerRecord> {
        let raw = self
            .records
            .load(&owner_key(token))?
            .ok_or_else(|| Error::corruption("missing container owner"))?;
        let owner: OwnerRecord = decode(&raw)?;
        owner.claim.validate()?;
        if owner.claim.token() != token || owner.claim.home != Some(self.home) {
            return Err(Error::corruption("container decision mismatch"));
        }
        Ok(owner)
    }
    pub(super) fn bound_owner(&self, token: &str, c: &Container) -> Result<ContainerClaim> {
        let owner = self.owner_record(token)?;
        let r = &owner.claim.request;
        if owner.claim.root_dataset != (c.kind == Kind::Share && c.slot == 0).then_some(c.dataset)
            || owner.state != OwnerState::Bound(c.dataset)
            || r.read_only != c.read_only
            || r.kind != c.kind
            || r.name != c.name
            || r.creation_token != c.creation_token
        {
            return Err(Error::corruption("container owner binding mismatch"));
        }
        Ok(owner.claim)
    }
}
impl Settlement for Catalog {
    fn settled(&self, claim: &ContainerClaim) -> Result<bool> {
        self.check_home(claim)?;
        let owner = self.owner_record(&claim.token())?;
        Ok(owner.claim == *claim && owner.state == OwnerState::Cancelled)
    }

    fn deleting(&self, claim: &ContainerClaim) -> Result<bool> {
        self.check_home(claim)?;
        let owner = self.owner_record(&claim.token())?;
        Ok(owner.claim == *claim
            && matches!(
                owner.state,
                OwnerState::DeletePrepared(_) | OwnerState::Deleted(_)
            ))
    }
}
impl ClaimCatalog for Catalog {
    fn create_claimed(&self, authority: &Claims<'_>, claim: &ContainerClaim) -> Result<Container> {
        self.check_home(claim)?;
        if claim.root_dataset.is_some() {
            return Err(Error::Unauthorized);
        }
        authority.verify_claim(claim)?;
        self.create_record(claim)
    }
    fn cancel_claimed(&self, authority: &Claims<'_>, claim: &ContainerClaim) -> Result<()> {
        self.check_home(claim)?;
        if claim.root_dataset.is_some() {
            return Err(Error::Unauthorized);
        }
        authority.verify_claim(claim)?;
        let _mutation = self.mutation.lock();
        if self.records.load(&owner_key(&claim.token()))?.is_some() {
            if self.settled(claim)? {
                return Ok(());
            }
            return Err(Error::conflict("container publication already started"));
        }
        let committed = self
            .records
            .commit(|_| Ok(vec![Self::insert_owner(claim, OwnerState::Cancelled)?]))?;
        self.observe_commit(&committed);
        Ok(())
    }
    fn verified_owner(&self, c: &Container) -> Result<ContainerClaim> {
        let raw = self
            .records
            .load(&container_key(c.kind, &c.name))?
            .ok_or(Error::NotFound)?;
        let record: ContainerRecord = decode(&raw)?;
        if record.phase != ContainerPhase::Active
            || record.container.dataset != c.dataset
            || record.container.revision != c.revision
            || !record.matches_identity(c.kind, &c.name)
        {
            return Err(Error::conflict("container incarnation changed"));
        }
        let token = record
            .owner
            .ok_or_else(|| Error::corruption("container has no verified owner"))?;
        self.bound_owner(&token, &record.container)
    }
}
