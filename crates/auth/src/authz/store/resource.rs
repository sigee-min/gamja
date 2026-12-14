//! Policy and owner preimages participate in the same transaction as the epoch.
use super::{
    AuthzStore, bucket_owner_s3_key, condition_for, encode_json,
    publication::{Drain, pending},
    resource_s3_key,
};
use crate::{
    authz::types::{
        ActorAuthority, BucketOwnerRecord, BucketOwnerState, PolicyInput, ResourcePolicyRecord,
        UpsertResourcePolicyInput,
    },
    cas::CasStep,
    table_store::AuthRecordMutation,
};
use contracts::{
    authz::{PolicyKind, validate_namespace},
    containers::{
        BucketInstance,
        ownership::{PolicyClose, PolicyPlan},
    },
    validation::validate_bucket_name,
};
use model::{Error, Result, time::now_secs};
use std::ops::ControlFlow;

#[derive(Clone, Copy)]
pub enum PolicyCondition {
    Create,
    Revision(u64),
}

fn changed() -> Error {
    Error::Conflict("bucket policy preimage changed".into())
}

impl BucketOwnerRecord {
    /// Control-plane callers that already check ownership must evaluate
    /// against the same active record, never an independently resolved name.
    pub fn active_instance(&self, name: &str) -> Result<BucketInstance> {
        if self.state != BucketOwnerState::Active {
            return Err(Error::Unauthorized);
        }
        self.bound_instance(name)
    }

    /// A stale catalog miss must never reclaim an owner whose parent
    /// was published after that observation.
    pub fn deleting_through(&self, name: &str, retired_through: u64) -> Result<bool> {
        Ok(self.state == BucketOwnerState::Deleting
            && self.bound_instance(name)?.revision <= retired_through)
    }

    fn bound_instance(&self, name: &str) -> Result<BucketInstance> {
        let id = self.bucket_id.as_deref().ok_or(Error::Unauthorized)?;
        let (ds, rev) = id.split_once(':').ok_or(Error::Unauthorized)?;
        let instance = BucketInstance {
            owner_generation: self.generation,
            dataset: model::DatasetId(ds.parse().map_err(|_| Error::Unauthorized)?),
            revision: rev.parse().map_err(|_| Error::Unauthorized)?,
        };
        if self
            .creation_token
            .as_deref()
            .and_then(|token| contracts::containers::bucket_owner_generation(name, token))
            != Some(self.generation)
            || self.bucket != name
            || instance.revision == 0
            || instance.id() != id
            || self.generation == 0
        {
            return Err(Error::Unauthorized);
        }
        Ok(instance)
    }
}

fn verify_binding(
    bucket: &str,
    row: &ResourcePolicyRecord,
    instance: Option<BucketInstance>,
) -> Result<()> {
    let admitted = instance.ok_or(Error::Unauthorized)?;
    if row.bucket != bucket
        || row.revision == 0
        || admitted.revision == 0
        || admitted.owner_generation == 0
        || admitted.owner_generation != row.owner_generation
        || admitted.id() != row.bucket_id
    {
        return Err(Error::Unauthorized);
    }
    Ok(())
}

struct PreparedPolicy {
    fence: AuthRecordMutation,
    previous: Option<Vec<u8>>,
    document: Option<(String, String)>,
    bucket: String,
    instance: BucketInstance,
}

impl PreparedPolicy {
    fn changes(
        &self,
        store: &AuthzStore,
    ) -> Result<(
        Vec<AuthRecordMutation>,
        Option<ResourcePolicyRecord>,
        u64,
        u64,
    )> {
        let (revision, combined, epoch_mut) = store.bump_resource_epoch_mutation()?;
        let guard = condition_for(self.previous.as_ref());
        let key = resource_s3_key(&self.bucket);
        let mut result = None;
        let mutation = if let Some((ns, json)) = &self.document {
            let record = ResourcePolicyRecord {
                bucket: self.bucket.clone(),
                bucket_id: self.instance.id(),
                owner_generation: self.instance.owner_generation,
                revision,
                authoring_namespace: ns.clone(),
                policy_json: json.clone(),
                updated_at: now_secs(),
            };
            let data = encode_json(&record)?;
            result = Some(record);
            AuthRecordMutation::put(key, guard, data).with_epoch(combined)
        } else {
            AuthRecordMutation::delete(key, guard)
        };
        Ok((
            vec![self.fence.clone(), mutation, epoch_mut],
            result,
            combined,
            revision,
        ))
    }
}

impl AuthzStore {
    /// Include the absence check too. Stack deletion collapses the private
    /// Deleting image into a single conditional transaction.
    pub(super) fn retire_policy(
        &self,
        owner: &BucketOwnerRecord,
        changes: &mut Vec<AuthRecordMutation>,
    ) -> Result<()> {
        let key = resource_s3_key(&owner.bucket);
        let row = self.load_json_with_raw::<ResourcePolicyRecord>(&self.resources, &key)?;
        if let Some((r, _)) = &row {
            if r.bucket != owner.bucket
                || Some(&r.bucket_id) != owner.bucket_id.as_ref()
                || r.owner_generation != owner.generation
                || r.revision == 0
            {
                return Err(Error::Unauthorized);
            }
            changes.push(self.bump_resource_epoch_mutation()?.2);
        }
        changes.push(AuthRecordMutation::delete(
            key,
            condition_for(row.as_ref().map(|(_, raw)| raw)),
        ));
        Ok(())
    }

    pub fn get_resource_policy(&self, bucket: &str) -> Result<Option<ResourcePolicyRecord>> {
        validate_bucket_name(bucket)?;
        // Management callers have no admission. Fetch both bindings in
        // one batch. Data-plane callers use resource_policy_for directly.
        let key = resource_s3_key(bucket);
        let owner_key = bucket_owner_s3_key(bucket);
        let rows = self
            .resources
            .load_batch(&[key.clone(), owner_key.clone()])?;
        let Some(raw) = rows.get(&key) else {
            return Ok(None);
        };
        let owner: BucketOwnerRecord =
            super::decode_json(rows.get(&owner_key).ok_or(Error::Unauthorized)?)?;
        let record = super::decode_json(raw)?;
        verify_binding(bucket, &record, Some(owner.active_instance(bucket)?))?;
        Ok(Some(record))
    }

    /// Control-plane policy simulation has no S3 request lease. Pin the
    /// simulated resource to the active ownership record before evaluation.
    pub(crate) fn simulation_instance(&self, resource: &str) -> Result<Option<BucketInstance>> {
        let Some(name) = crate::authz::types::extract_s3_bucket_from_resource(resource) else {
            return Ok(None);
        };
        let Some(owner) = self.get_bucket_owner(&name)? else {
            return Ok(None);
        };
        let instance = owner.active_instance(&name)?;
        Ok(Some(instance))
    }

    /// A missing row proves absence. An unverifiable row must never silently
    /// remove a deny from the effective policy.
    pub fn resource_policy_for(
        &self,
        bucket: &str,
        instance: Option<BucketInstance>,
    ) -> Result<Option<ResourcePolicyRecord>> {
        validate_bucket_name(bucket)?;
        let Some((row, _)) = self.load_json_with_raw::<ResourcePolicyRecord>(
            &self.resources,
            &resource_s3_key(bucket),
        )?
        else {
            return Ok(None);
        };
        verify_binding(bucket, &row, instance)?;
        Ok(Some(row))
    }

    /// One fenced read of the admitted instance. Never combine a partial
    /// response with another read, even if only the owner was deferred.
    pub(in crate::authz) fn publication_snapshot(
        &self,
        bucket: &str,
        instance: Option<BucketInstance>,
    ) -> Result<(
        Option<ResourcePolicyRecord>,
        contracts::s3_events::S3EventOwner,
    )> {
        use contracts::s3_events::S3EventOwner;
        validate_bucket_name(bucket)?;
        let key = resource_s3_key(bucket);
        let owner_key = bucket_owner_s3_key(bucket);
        let rows = self.resources.load_snapshot_pair(&key, &owner_key)?;
        let policy = rows
            .get(&key)
            .map(|raw| super::decode_json(raw))
            .transpose()?;
        if let Some(row) = &policy {
            verify_binding(bucket, row, instance)?;
        }
        let Some(raw) = rows.get(&owner_key) else {
            return Ok((policy, S3EventOwner::Unverified));
        };
        let owner: BucketOwnerRecord = super::decode_json(raw)?;
        if owner.state != BucketOwnerState::Active || instance.is_none() {
            return Ok((policy, S3EventOwner::Unverified));
        }
        let active = owner.active_instance(bucket)?;
        if Some(active) != instance {
            return Err(Error::Unauthorized);
        }
        validate_namespace(&owner.owner_namespace)?;
        Ok((
            policy,
            S3EventOwner::Verified {
                namespace: owner.owner_namespace,
                bucket_generation: format!("{}:{}", active.id(), active.owner_generation),
            },
        ))
    }

    pub fn put_resource_policy(
        &self,
        actor: &ActorAuthority,
        input: UpsertResourcePolicyInput,
    ) -> Result<(ResourcePolicyRecord, u64)> {
        self.put_resource_policy_with_policy(
            actor,
            input.bucket,
            input.authoring_namespace,
            PolicyInput::Raw(input.policy_json),
        )
    }

    pub(crate) fn put_resource_policy_with_policy(
        &self,
        actor: &ActorAuthority,
        bucket: String,
        namespace: String,
        policy: PolicyInput,
    ) -> Result<(ResourcePolicyRecord, u64)> {
        let (record, epoch) =
            self.mutate_policy(actor, &bucket, None, None, Some((namespace, policy)))?;
        Ok((record.ok_or_else(changed)?, epoch))
    }

    pub fn delete_resource_policy(&self, actor: &ActorAuthority, bucket: &str) -> Result<u64> {
        self.mutate_policy(actor, bucket, None, None, None)
            .map(|(_, e)| e)
    }

    pub fn write_bucket_policy(
        &self,
        actor: &ActorAuthority,
        bucket: &str,
        instance: BucketInstance,
        condition: Option<PolicyCondition>,
        document: Option<String>,
    ) -> Result<u64> {
        self.mutate_policy(
            actor,
            bucket,
            Some(instance),
            condition,
            document.map(|doc| (actor.caller_namespace.clone(), PolicyInput::Raw(doc))),
        )
        .map(|(_, e)| e)
    }

    /// Stack planning returns only proposed actions. It never submits a
    /// transaction or advances a local epoch on the strength of a plan.
    pub fn plan_bucket_policy(
        &self,
        actor: &ActorAuthority,
        bucket: &str,
        instance: BucketInstance,
        condition: PolicyCondition,
        document: Option<String>,
    ) -> Result<PolicyPlan> {
        let step = self.prepare_policy(
            actor,
            bucket,
            Some(instance),
            Some(condition),
            document.map(|doc| (actor.caller_namespace.clone(), PolicyInput::Raw(doc))),
        )?;
        let table = self.resources.resolve_ro()?.ok_or(Error::NotFound)?;
        match step {
            ControlFlow::Break(Drain::Waiting) => Ok(PolicyPlan::Draining),
            ControlFlow::Break(Drain::Close(change)) => {
                let crate::table_store::RecordCondition::Revision(previous) = change.condition
                else {
                    return Err(changed());
                };
                Ok(PolicyPlan::Close(Box::new(PolicyClose::new(
                    bucket,
                    instance,
                    previous,
                    self.resources.record_action(table, &change),
                )?)))
            }
            ControlFlow::Continue(prepared) => {
                let (changes, ..) = prepared.changes(self)?;
                Ok(PolicyPlan::Publish(
                    changes
                        .iter()
                        .map(|change| self.resources.record_action(table, change))
                        .collect(),
                ))
            }
        }
    }

    fn mutate_policy(
        &self,
        actor: &ActorAuthority,
        bucket: &str,
        instance: Option<BucketInstance>,
        condition: Option<PolicyCondition>,
        document: Option<(String, PolicyInput)>,
    ) -> Result<(Option<ResourcePolicyRecord>, u64)> {
        let prepared = match self.prepare_policy(actor, bucket, instance, condition, document)? {
            ControlFlow::Continue(plan) => plan,
            ControlFlow::Break(Drain::Waiting) => return Err(pending()),
            ControlFlow::Break(Drain::Close(change)) => match self.resources.apply(&[change]) {
                Ok(()) | Err(Error::Conflict(_)) => return Err(pending()),
                Err(err) => return Err(err),
            },
        };
        let mut result = None;
        let epoch = self.commit_resource_cas_epoch("bucket policy CAS contention", || {
            let (changes, record, combined, revision) = prepared.changes(self)?;
            result = record;
            Ok(CasStep::Apply {
                changes,
                output: (combined, revision),
            })
        })?;
        Ok((result, epoch))
    }

    fn prepare_policy(
        &self,
        actor: &ActorAuthority,
        bucket: &str,
        instance: Option<BucketInstance>,
        condition: Option<PolicyCondition>,
        document: Option<(String, PolicyInput)>,
    ) -> Result<ControlFlow<Drain, PreparedPolicy>> {
        validate_bucket_name(bucket)?;
        let document = document
            .map(|(ns, policy)| {
                validate_namespace(&ns)?;
                if !actor.can_mutate_namespace(&ns) {
                    return Err(Error::Unauthorized);
                }
                Ok((ns, policy.into_validated_json(PolicyKind::Resource)?))
            })
            .transpose()?;
        let owner_key = bucket_owner_s3_key(bucket);
        let (owner, owner_raw) = self
            .load_json_with_raw::<BucketOwnerRecord>(&self.resources, &owner_key)?
            .ok_or(Error::Unauthorized)?;
        let active = owner.active_instance(bucket)?;
        let id = active.id();
        if instance.is_some_and(|i| i != active)
            || !actor.can_mutate_namespace(&owner.owner_namespace)
        {
            return Err(Error::Unauthorized);
        }
        let key = resource_s3_key(bucket);
        let previous = self.load_json_with_raw::<ResourcePolicyRecord>(&self.resources, &key)?;
        if let Some((r, _)) = &previous
            && (r.bucket != bucket
                || r.bucket_id != id
                || r.owner_generation != owner.generation
                || r.revision == 0
                || !actor.can_mutate_namespace(&r.authoring_namespace))
        {
            return Err(Error::Unauthorized);
        }
        match condition {
            Some(PolicyCondition::Create) if previous.is_some() || document.is_none() => {
                return Err(changed());
            }
            Some(PolicyCondition::Revision(rev))
                if !previous.as_ref().is_some_and(|(r, _)| r.revision == rev) =>
            {
                return Err(changed());
            }
            _ => {}
        }
        if document.is_none() && previous.is_none() {
            return Err(Error::NotFound);
        }
        let owner_after = match self.close_publication(
            owner,
            &owner_raw,
            active,
            previous.as_ref().map_or(0, |(p, _)| p.revision),
        )? {
            ControlFlow::Break(drain) => return Ok(ControlFlow::Break(drain)),
            ControlFlow::Continue(owner) => owner,
        };
        Ok(ControlFlow::Continue(PreparedPolicy {
            fence: AuthRecordMutation::put(
                owner_key,
                condition_for(Some(&owner_raw)),
                encode_json(&owner_after)?,
            ),
            previous: previous.map(|(_, raw)| raw),
            document,
            bucket: bucket.into(),
            instance: active,
        }))
    }
}
