//! Stack bucket participant. A reserved primary key is deliberately absent
//! from active/ (including the ordinary creating-record repair pass).
use super::{
    Catalog, ContainerPhase, ContainerRecord, ControlRecord,
    active::{MAX_ACTIVE, validate_create},
    container_key, decode, encode,
    kv_store::{CONTROL_KEY, KvCondition, KvMutation, put_kv},
    phase::{Publication, Reservation},
    stack_deploy::Publications,
};
use crate::runtime::microstore_routing::MicroStoreTableRouter;
use contracts::{
    containers::{
        Container, Create, Kind,
        ownership::{BucketOwnership, OwnerSource},
    },
    table::{
        TransactWriteAction as Action,
        decision::{DecisionId, Outcome},
        platform_specs::auth_resource_policies_spec,
    },
};
use model::{ChunkId, DatasetId, Error, Result};
use stack::{
    engine::{Lease, PhysicalId, ResourceKind, StateError},
    publication::{
        Descriptor, Intent, Mutation, PendingPage, Preparation, PublicationParticipant, Scope,
    },
};
use std::sync::Arc;

mod index;
mod notification;
mod policy;
pub(crate) use policy::owner_source;
const PENDING: &str = "bucket-publication/";

fn reservation(intent: &Intent) -> Result<Reservation> {
    match (&intent.address.kind, &intent.mutation) {
        (ResourceKind::BucketPolicy | ResourceKind::Trigger | ResourceKind::AutoIndex, _) => {
            Ok(Reservation::Policy)
        }
        (ResourceKind::Bucket, Mutation::Create) => Ok(Reservation::Create),
        (ResourceKind::Bucket, Mutation::Delete(_)) => Ok(Reservation::Delete),
        _ => Err(changed()),
    }
}

fn pending_key(name: &str) -> String {
    format!("{PENDING}{name}")
}
fn binding_key(name: &str) -> String {
    format!("bucket-binding/{name}")
}
fn remove(key: String) -> KvMutation {
    KvMutation {
        key,
        condition: KvCondition::Any,
        value: None,
    }
}
pub(super) fn remove_binding(name: &str) -> KvMutation {
    remove(binding_key(name))
}

fn binding(d: &Descriptor) -> Result<Vec<u8>> {
    encode_binding(&d.intent, &d.region, d.incarnation.as_str())
}

fn encode_binding(intent: &Intent, region: &str, id: &str) -> Result<Vec<u8>> {
    encode(&(&intent.target.account, region, id))
}

fn changed() -> Error {
    Error::Conflict("bucket publication preimage changed".into())
}

fn request(name: &str) -> Create {
    Create {
        kind: Kind::Bucket,
        name: name.into(),
        read_only: false,
        uid: None,
        gid: None,
        mode: None,
        creation_token: None,
    }
}

struct Plan {
    descriptor: Descriptor,
    record: ContainerRecord,
    epoch: u64,
    actions: Vec<Action>,
    claim: Option<contracts::ownership::ContainerClaim>,
}

struct BucketServices {
    tables: Arc<MicroStoreTableRouter>,
    image: Option<table::auto_rag::IndexImage>,
}

pub(crate) struct Buckets<'a> {
    catalog: &'a Catalog,
    plan: Option<Plan>,
    services: Option<BucketServices>,
}

impl Catalog {
    pub(crate) fn is_follower(&self) -> bool {
        self.pool.runtime().is_follower()
    }
    pub(super) fn pending_bucket_count(&self) -> Result<usize> {
        Ok(self.records.list(PENDING, None, MAX_ACTIVE)?.0.len())
    }

    // Optimistic planning only. The prepare batch compares the epoch and
    // advances the allocator together with the name and work index.
    // None means only that the exact delete candidate is non-empty.
    pub(super) fn candidate(&self, intent: &Intent) -> Result<Option<(u64, Container)>> {
        let _guard = self.mutation.lock();
        self.refresh_from_store_locked()?;
        let mut control: ControlRecord =
            decode(&self.records.load(CONTROL_KEY)?.ok_or(Error::NotFound)?)?;
        let name = intent.name.as_str();
        let r = request(name);
        validate_create(&r)?;
        if !self.buckets_enabled || intent.address.kind != ResourceKind::Bucket {
            return Err(Error::InvalidArgument("invalid bucket publication".into()));
        }
        let c = match &intent.mutation {
            Mutation::Create => {
                self.ensure_active_capacity_and_unique(&r)?;
                if self
                    .records
                    .load(&container_key(Kind::Bucket, name))?
                    .is_some()
                {
                    return Err(changed());
                }
                Container {
                    kind: Kind::Bucket,
                    name: name.into(),
                    id: name.into(),
                    dataset: self.allocate_dataset_id(&mut control)?,
                    revision: control.epoch.checked_add(2).ok_or_else(changed)?,
                    slot: 0,
                    read_only: false,
                    creation_token: None,
                }
            }
            Mutation::Delete(id) => {
                let active = self.active.load();
                let c = active.get(Kind::Bucket, name).ok_or(Error::NotFound)?;
                if id.as_str() != c.bucket_instance_id() {
                    return Err(changed());
                }
                match self.check_empty(c) {
                    Err(Error::Conflict(_)) => return Ok(None),
                    result => result?,
                }
                c.as_ref().clone()
            }
            Mutation::Update(_) => return Err(Error::FeatureNotActive),
        };
        Ok(Some((control.epoch, c)))
    }

    pub(crate) fn publish_bucket(
        &self,
        tables: Arc<MicroStoreTableRouter>,
        scope: &Scope<'_>,
        lease: &Lease,
        intent: &Intent,
        ownership: &dyn BucketOwnership,
    ) -> std::result::Result<PhysicalId, StateError> {
        let svc = Publications::new(tables.clone());
        if intent.address.kind != ResourceKind::Bucket
            || matches!(intent.mutation, Mutation::Update(_))
        {
            return Err(StateError::Storage("invalid bucket operation".into()));
        }
        if let Some(id) = svc.replay(scope, lease, intent)?.map(|r| r.incarnation) {
            let owner = Buckets::recovery(self);
            if let Some(p) = owner
                .load(intent.name.as_str())
                .map_err(super::stack_deploy::storage)?
                && p.descriptor.intent == *intent
                && p.descriptor.region == scope.region
            {
                let outcome = svc.projection(&p)?;
                owner
                    .finalize(&p, outcome)
                    .map_err(super::stack_deploy::storage)?;
            }
            return Ok(id);
        }
        let owner = Buckets::plan(self, tables, scope, intent, ownership)
            .map_err(super::stack_deploy::storage)?;
        let d = owner.descriptor().map_err(super::stack_deploy::storage)?;
        svc.publish(scope, lease, d, &owner)
    }
}

impl<'a> Buckets<'a> {
    pub(crate) fn with_services(mut self, tables: Arc<MicroStoreTableRouter>) -> Self {
        self.services = Some(BucketServices {
            tables,
            image: None,
        });
        self
    }

    pub(crate) fn recovery(catalog: &'a Catalog) -> Self {
        Self {
            catalog,
            services: None,
            plan: None,
        }
    }

    pub(crate) fn plan(
        catalog: &'a Catalog,
        tables: Arc<MicroStoreTableRouter>,
        scope: &Scope<'_>,
        intent: &Intent,
        ownership: &dyn BucketOwnership,
    ) -> Result<Self> {
        intent.validate(scope)?;
        let (epoch, mut c) = catalog
            .candidate(intent)?
            .ok_or_else(|| Error::conflict("bucket is not empty"))?;
        let router = tables.clone();
        let source = OwnerSource {
            schema: tables.clone(),
            read: Arc::new(move |req| {
                router
                    .engine_for_table(req.table_id)?
                    .engine()
                    .get_settled_item(req)
            }),
        };
        let account = &intent.target.account;
        let mut actions = match intent.mutation {
            Mutation::Create => {
                let (token, action) = ownership.activate(source, &c, account)?;
                let mut r = request(&c.name);
                r.creation_token = Some(token);
                validate_create(&r)?;
                c.creation_token = r.creation_token;
                vec![action]
            }
            Mutation::Delete(_) => ownership.remove(source, &c, account)?,
            Mutation::Update(_) => return Err(Error::FeatureNotActive),
        };
        let action = actions.first().ok_or_else(changed)?;
        let schema = tables.get_table_schema(action.table_id())?;
        if !auth_resource_policies_spec().matches_existing(&schema)
            || actions.iter().any(|a| a.table_id() != schema.id)
            || !matches!(
                (&intent.mutation, action),
                (
                    Mutation::Create,
                    Action::Put {
                        condition: Some(_),
                        ..
                    }
                ) | (
                    Mutation::Delete(_),
                    Action::Delete {
                        condition: Some(_),
                        ..
                    }
                )
            )
        {
            return Err(Error::Unauthorized);
        }
        let claim = if matches!(intent.mutation, Mutation::Create) {
            let claims = contracts::ownership::Claims::open(
                catalog.claim_tables.get().ok_or(Error::Unauthorized)?,
            )?;
            let mut req = request(&c.name);
            req.creation_token = c.creation_token.clone();
            let Some(Action::Put { item, .. }) = actions.first_mut() else {
                return Err(Error::Unauthorized);
            };
            let Some(contracts::table::AttributeValue::B(raw)) = item.get("val") else {
                return Err(Error::Unauthorized);
            };
            let mut owner: contracts::containers::ownership::BucketOwnerRecord =
                serde_json::from_slice(raw).map_err(|_| Error::Unauthorized)?;
            if owner.owner_namespace != *account
                || owner.creation_token != c.creation_token
                || owner.active_instance(&c.name)? != c.bucket_instance()?
            {
                return Err(Error::Unauthorized);
            }
            let (claim, writes) =
                claims.plan(account, owner.tenant_incarnation, req, Some(catalog.home))?;
            if owner.claim.is_some() || owner.generation != claim.generation.get() {
                return Err(Error::Unauthorized);
            }
            owner.claim = Some(claim.decision);
            contracts::containers::ownership::set_record_value(
                item,
                serde_json::to_vec(&owner).map_err(Error::backend)?,
            );
            actions.extend(writes);
            Some(claim)
        } else {
            let claim = contracts::ownership::ClaimCatalog::verified_owner(catalog, &c)?;
            if claim.tenant != *account {
                return Err(Error::Unauthorized);
            }
            actions.extend(
                contracts::ownership::Claims::open(
                    catalog.claim_tables.get().ok_or(Error::Unauthorized)?,
                )?
                .plan_delete(&claim)?,
            );
            None
        };
        let descriptor = Descriptor {
            intent: intent.clone(),
            region: scope.region.into(),
            incarnation: PhysicalId(c.bucket_instance_id()),
            owner_digest: ChunkId::from_bytes(&encode(&(epoch, &c, &actions))?).0,
        };
        if matches!(intent.mutation, Mutation::Delete(_))
            && catalog.records.load(&binding_key(&c.name))? != Some(binding(&descriptor)?)
        {
            return Err(Error::Unauthorized);
        }
        let record = ContainerRecord {
            owner: claim.as_ref().map(|c| c.token()),
            container: c,
            phase: ContainerPhase::Reserved,
            uid: 0,
            gid: 0,
            mode: 0o755,
        };
        Ok(Self {
            catalog,
            services: None,
            plan: Some(Plan {
                claim,
                descriptor,
                record,
                epoch,
                actions,
            }),
        })
    }

    pub(crate) fn descriptor(&self) -> Result<&Descriptor> {
        self.plan
            .as_ref()
            .map(|p| &p.descriptor)
            .ok_or_else(changed)
    }

    fn load(&self, name: &str) -> Result<Option<Preparation>> {
        self.catalog
            .records
            .load(&pending_key(name))?
            .as_deref()
            .map(decode)
            .transpose()
    }
}

impl PublicationParticipant for Buckets<'_> {
    fn actions(&self, d: &Descriptor) -> Result<Vec<Action>> {
        let plan = self
            .plan
            .as_ref()
            .filter(|p| p.descriptor == *d)
            .ok_or_else(changed)?;
        Ok(plan.actions.clone())
    }

    fn prepare(&self, p: &Preparation) -> Result<()> {
        if p.descriptor.intent.address.kind == ResourceKind::AutoIndex {
            return self
                .services
                .as_ref()
                .ok_or_else(changed)?
                .runtime()?
                // Staging hides an existing subscription. Both commit and abort
                // must invalidate matchers built while it was hidden.
                .with_index_owner(true, |w| self.reserve(p, Some(w)));
        }
        self.reserve(p, None)
    }

    fn finalize(&self, p: &Preparation, outcome: Outcome) -> Result<()> {
        if p.descriptor.intent.address.kind == ResourceKind::AutoIndex {
            return self
                .services
                .as_ref()
                .ok_or_else(changed)?
                .runtime()?
                .with_index_owner(true, |w| self.settle(p, outcome, Some(w)));
        }
        self.settle(p, outcome, None)?;
        if p.descriptor.intent.address.kind == ResourceKind::Trigger && outcome == Outcome::Commit {
            self.services
                .as_ref()
                .ok_or_else(changed)?
                .tables
                .refresh_notifications();
        }
        Ok(())
    }

    fn pending(&self, after: Option<&[u8]>, limit: usize) -> Result<PendingPage> {
        let after = after
            .map(std::str::from_utf8)
            .transpose()
            .map_err(|_| changed())?;
        let (keys, next) = self.catalog.records.list(PENDING, after, limit)?;
        let mut entries = Vec::new();
        for key in keys {
            if let Some(raw) = self.catalog.records.load(&key)? {
                let p: Preparation = decode(&raw)?;
                if key != pending_key(p.descriptor.intent.name.as_str()) {
                    return Err(changed());
                }
                entries.push(p);
            }
        }
        Ok(PendingPage {
            entries,
            next: next.map(String::into_bytes),
        })
    }

    fn released(&self, d: &Descriptor, id: DecisionId) -> Result<bool> {
        Ok(!self
            .load(d.intent.name.as_str())?
            .is_some_and(|p| p.decision == id))
    }
}

impl Buckets<'_> {
    fn reserve(
        &self,
        p: &Preparation,
        worker: Option<&table::auto_rag::AutoRagWorker>,
    ) -> Result<()> {
        let plan = self
            .plan
            .as_ref()
            .filter(|v| v.descriptor == p.descriptor)
            .ok_or_else(changed)?;
        let cat = self.catalog;
        let _guard = cat.mutation.lock();
        cat.refresh_from_store_locked()?;
        let c = &plan.record.container;
        let key = container_key(Kind::Bucket, &c.name);
        let ds = DatasetId(c.dataset);
        let operation = reservation(&p.descriptor.intent)?;
        let creating = operation == Reservation::Create;
        let mut changes = vec![KvMutation {
            key: pending_key(&c.name),
            condition: KvCondition::Missing,
            value: Some(encode(p)?),
        }];
        let _closed = if creating {
            let claim = plan.claim.as_ref().ok_or(Error::Unauthorized)?;
            changes.push(Catalog::insert_owner(
                claim,
                contracts::ownership::OwnerState::Bound(c.dataset),
            )?);
            changes.push(put_kv(key.clone(), encode(&plan.record)?));
            cat.ensure_active_capacity_and_unique(&request(&c.name))?;
            cat.active.load().validate_insert(c)?;
            if cat.records.load(&key)?.is_some()
                || operation.reserve(None) != Some(plan.record.phase)
            {
                return Err(changed());
            }
            None
        } else {
            let closed = cat.gates[c.dataset as usize % 64].close()?;
            let current: ContainerRecord = decode(&cat.records.load(&key)?.ok_or_else(changed)?)?;
            if operation.reserve(Some(current.phase)) != Some(plan.record.phase)
                || encode(&current.container)? != encode(c)?
            {
                return Err(changed());
            }
            if worker.is_some() && cat.records.load(&binding_key(&c.name))?.is_none() {
                self.services
                    .as_ref()
                    .ok_or_else(changed)?
                    .verify_adoption(&p.descriptor, c)?;
            }
            if operation != Reservation::Policy {
                cat.check_empty(c)?;
            }
            let mut current = current;
            current.phase = plan.record.phase;
            changes.push(put_kv(key.clone(), encode(&current)?));
            changes.push(remove(format!("active/{key}")));
            Some(closed)
        };
        let result = cat.records.commit(|control| {
            if control.epoch != plan.epoch
                || (creating && cat.allocate_dataset_id(control)? != c.dataset)
            {
                return Err(changed());
            }
            Ok(changes)
        });
        if !creating {
            // Even an ambiguous commit must not reopen admission from a
            // cached positive hit. A failed rebuild keeps the name fenced.
            cat.update_active(|a| {
                a.remove(Kind::Bucket, &c.name);
                Ok(())
            })?;
            if result.is_err() {
                cat.reload_active_containers(cat.pool.runtime().is_follower())?;
            }
        }
        cat.observe_commit(&result?);
        if let Some(worker) = worker {
            self.services
                .as_ref()
                .ok_or_else(changed)?
                .stage(worker, p)?;
        }
        if creating {
            // Bucket initialization has no writes. Validate placement here,
            // and install its node-local pin only for a committed image.
            cat.microstore_router.shard_for_dataset_healthy(ds)?;
            cat.initialize(&plan.record)?;
        }
        Ok(())
    }

    fn settle(
        &self,
        p: &Preparation,
        outcome: Outcome,
        worker: Option<&table::auto_rag::AutoRagWorker>,
    ) -> Result<()> {
        let cat = self.catalog;
        let _guard = cat.mutation.lock();
        cat.refresh_from_store_locked()?;
        let d = &p.descriptor;
        let name = d.intent.name.as_str();
        if self.load(name)?.as_ref() != Some(p) {
            return Ok(());
        }
        let key = container_key(Kind::Bucket, name);
        let mut record: ContainerRecord = decode(&cat.records.load(&key)?.ok_or_else(changed)?)?;
        let c = &record.container;
        let publication = reservation(&d.intent)?
            .finish(record.phase, outcome)
            .ok_or_else(changed)?;
        if !record.matches_identity(Kind::Bucket, name)
            || c.bucket_instance_id() != d.incarnation.as_str()
        {
            return Err(changed());
        }
        let claim = cat.bound_owner(record.owner.as_deref().ok_or(Error::Unauthorized)?, c)?;
        let mut changes = vec![remove(pending_key(name))];
        if worker.is_some() && outcome == Outcome::Commit {
            let key = binding_key(name);
            let expected = binding(d)?;
            match cat.records.load(&key)? {
                None => changes.push(KvMutation {
                    key,
                    condition: KvCondition::Missing,
                    value: Some(expected),
                }),
                Some(raw) if raw != expected => return Err(changed()),
                Some(_) => {}
            }
        }
        if let Some(worker) = worker {
            self.services
                .as_ref()
                .ok_or_else(changed)?
                .settle(worker, p, outcome)?;
        }
        let ds = DatasetId(c.dataset);
        let activate = match publication {
            Publication::Discard => {
                // The guarded claim writes aborted with the publication.
                let token = record.owner.as_ref().ok_or(Error::Unauthorized)?;
                changes.push(remove(super::directory::owner_key(token)));
                changes.push(remove(key));
                false
            }
            Publication::Retire => {
                changes.extend(cat.retirement_changes(&record, key)?);
                false
            }
            Publication::Bind | Publication::Restore => {
                if publication == Publication::Bind {
                    cat.microstore_router.pin_dataset_healthy(ds)?;
                    changes.push(put_kv(binding_key(name), binding(d)?));
                }
                cat.active.load().validate_insert(c)?;
                record.phase = ContainerPhase::Active;
                changes.extend([
                    put_kv(key.clone(), encode(&record)?),
                    put_kv(format!("active/{key}"), key.into_bytes()),
                ]);
                true
            }
        };
        let committed = cat.records.commit(|_| Ok(changes))?;
        if activate {
            cat.update_active(|a| a.insert(record.container, claim, None))?;
        } else if let Ok(owner) = cat.owning_owner(ds) {
            owner.pool().evict_dataset_caches(ds);
        }
        cat.observe_commit(&committed);
        Ok(())
    }
}
