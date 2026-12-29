//! Identity-checked, leased two-phase persistent S3 bucket ownership lifecycle in `AuthzStore`.

use super::{AuthzStore, bucket_owner_s3_key, decode_json, delete_rev, put_json};
use crate::{
    authz::types::{BucketOwnerRecord, BucketOwnerState},
    cas::{CasStep, DEFAULT_CAS_RETRIES, cas_mutate},
};
use contracts::{containers::bucket_creation_token, validation::validate_bucket_name};
use model::{
    Error, Result,
    time::{now_ms, now_secs},
};

/// Default lease duration (ms) protecting an in-flight creation from
/// being superseded by a concurrent request.
pub const DEFAULT_BUCKET_OWNER_LEASE_MS: u64 = 30_000;

enum OwnerStep<Out> {
    Done(Out),
    Put(Box<BucketOwnerRecord>, Out),
    Delete(Out),
}

impl AuthzStore {
    fn mutate_bucket_owner<Out>(
        &self,
        bucket: &str,
        contention: &'static str,
        mut step: impl FnMut(Option<BucketOwnerRecord>) -> Result<OwnerStep<Out>>,
    ) -> Result<Out> {
        validate_bucket_name(bucket)?;
        let key = bucket_owner_s3_key(bucket);
        cas_mutate(&self.resources, DEFAULT_CAS_RETRIES, contention, || {
            let (existing, raw) =
                match self.load_json_with_raw::<BucketOwnerRecord>(&self.resources, &key)? {
                    Some((rec, raw)) => (Some(rec), Some(raw)),
                    None => (None, None),
                };
            match step(existing)? {
                OwnerStep::Done(output) => Ok(CasStep::Done(output)),
                OwnerStep::Put(record, output) => Ok(CasStep::Apply {
                    changes: vec![put_json(key.clone(), raw.as_deref(), &record)?],
                    output,
                }),
                OwnerStep::Delete(output) => Ok(CasStep::Apply {
                    changes: vec![delete_rev(
                        key.clone(),
                        raw.as_deref().ok_or(Error::NotFound)?,
                    )],
                    output,
                }),
            }
        })
    }

    /// Phase 1 of `CreateBucket`: reserve ownership with a monotonic `generation`, shared
    /// `creation_token`, and lease BEFORE publishing the bucket in the catalog.
    pub fn reserve_bucket_owner(
        &self,
        bucket: &str,
        owner_namespace: &str,
        live_bucket_id: Option<&str>,
    ) -> Result<BucketOwnerRecord> {
        self.reserve_bucket_owner_at(
            bucket,
            owner_namespace,
            live_bucket_id,
            now_ms(),
            DEFAULT_BUCKET_OWNER_LEASE_MS,
        )
    }

    /// Time-parameterized [`Self::reserve_bucket_owner`] for deterministic lease tests.
    pub fn reserve_bucket_owner_at(
        &self,
        bucket: &str,
        owner_namespace: &str,
        live_bucket_id: Option<&str>,
        current_ms: u64,
        lease_ms: u64,
    ) -> Result<BucketOwnerRecord> {
        let claims = contracts::ownership::Claims::open(&self.tables)?;
        let tenant_incarnation = claims.incarnation(owner_namespace)?;
        let generation = claims.bucket_generation(bucket)?;
        self.mutate_bucket_owner(
            bucket,
            "authz bucket owner reserve CAS contention",
            |existing| {
                let attempt_id = match existing {
                    Some(rec) => {
                        if let Some(live_id) = live_bucket_id
                            && rec.state == BucketOwnerState::Active
                            && rec.bucket_id.as_deref() == Some(live_id)
                        {
                            return Err(Error::Conflict("bucket already exists".into()));
                        }
                        if rec.state == BucketOwnerState::Creating
                            && (rec.claim.is_some()
                                || rec.lease_expires_at_ms.is_some_and(|exp| current_ms < exp))
                        {
                            return Err(Error::Conflict(
                                "bucket creation is already in progress".into(),
                            ));
                        }
                        if rec.state == BucketOwnerState::Active {
                            return Err(Error::conflict("bucket already has a live owner"));
                        }
                        rec.attempt_id
                            .unwrap_or_default()
                            .checked_add(1)
                            .ok_or_else(|| Error::conflict("bucket attempt exhausted"))?
                    }
                    None => 1,
                };
                let mut nonce = [0; 16];
                getrandom::fill(&mut nonce).map_err(Error::backend)?;
                let creation_token = bucket_creation_token(bucket, generation, attempt_id, nonce);
                let record = BucketOwnerRecord {
                    tenant_incarnation,
                    claim: None,
                    publication: None,
                    bucket: bucket.to_owned(),
                    owner_namespace: owner_namespace.to_owned(),
                    bucket_id: None,
                    creation_token: Some(creation_token),
                    generation,
                    state: BucketOwnerState::Creating,
                    attempt_id: Some(attempt_id),
                    lease_expires_at_ms: Some(current_ms.saturating_add(lease_ms)),
                    created_at: now_secs(),
                };
                Ok(OwnerStep::Put(Box::new(record.clone()), record))
            },
        )
    }

    /// Phase 2 of `CreateBucket`: bind a reserved `Creating` ownership record to the published
    /// catalog `bucket_id` and transition it to `Active`.
    pub fn activate_bucket_owner(
        &self,
        bucket: &str,
        generation: u64,
        bucket_id: &str,
        creation_token: &str,
    ) -> Result<BucketOwnerRecord> {
        if bucket_id.is_empty() || creation_token.is_empty() {
            return Err(Error::InvalidArgument(
                "bucket_id and creation_token must not be empty".into(),
            ));
        }
        self.mutate_bucket_owner(
            bucket,
            "authz bucket owner activate CAS contention",
            |existing| {
                let mut rec = existing.ok_or_else(|| {
                    Error::Conflict("bucket ownership reservation missing during activation".into())
                })?;
                if rec.state == BucketOwnerState::Active
                    && rec.generation == generation
                    && rec.bucket_id.as_deref() == Some(bucket_id)
                    && rec.creation_token.as_deref() == Some(creation_token)
                {
                    return Ok(OwnerStep::Done(rec));
                }
                if rec.generation != generation
                    || rec.state != BucketOwnerState::Creating
                    || rec.creation_token.as_deref() != Some(creation_token)
                {
                    return Err(Error::Conflict(
                        "bucket ownership reservation superseded during activation".into(),
                    ));
                }
                rec.bucket_id = Some(bucket_id.to_owned());
                rec.state = BucketOwnerState::Active;
                rec.attempt_id = None;
                rec.lease_expires_at_ms = None;
                Ok(OwnerStep::Put(Box::new(rec.clone()), rec))
            },
        )
    }

    /// Recover a create that crashed AFTER catalog publication (`dir.create`) and BEFORE
    /// `activate_bucket_owner`: heals `Creating` -> `Active` ONLY IF `live_creation_token` matches.
    pub fn reconcile_published_bucket_owner(
        &self,
        bucket: &str,
        live_bucket_id: &str,
        live_creation_token: Option<&str>,
    ) -> Result<Option<BucketOwnerRecord>> {
        validate_bucket_name(bucket)?;
        if live_bucket_id.is_empty() {
            return Err(Error::InvalidArgument("bucket_id must not be empty".into()));
        }
        let Some(live_token) = live_creation_token else {
            return Ok(None);
        };
        self.mutate_bucket_owner(
            bucket,
            "authz bucket owner reconcile CAS contention",
            |existing| {
                let Some(mut rec) = existing else {
                    return Ok(OwnerStep::Done(None));
                };
                if rec.state != BucketOwnerState::Creating
                    || rec.bucket_id.is_some()
                    || rec.creation_token.as_deref() != Some(live_token)
                {
                    return Ok(OwnerStep::Done(None));
                }
                rec.bucket_id = Some(live_bucket_id.to_owned());
                rec.state = BucketOwnerState::Active;
                rec.attempt_id = None;
                rec.lease_expires_at_ms = None;
                Ok(OwnerStep::Put(Box::new(rec.clone()), Some(rec)))
            },
        )
    }

    /// Release the in-flight lease on a `Creating` reservation while preserving its
    /// `(generation, creation_token, owner_namespace)`, fenced by `attempt_id`.
    pub fn release_bucket_owner_create_lease(
        &self,
        bucket: &str,
        generation: u64,
        attempt_id: u64,
        creation_token: &str,
    ) -> Result<()> {
        self.mutate_bucket_owner(
            bucket,
            "authz bucket owner release-lease CAS contention",
            |existing| {
                let Some(mut rec) = existing else {
                    return Ok(OwnerStep::Done(()));
                };
                if rec.generation != generation
                    || rec.state != BucketOwnerState::Creating
                    || rec.claim.is_some()
                    || rec.attempt_id != Some(attempt_id)
                    || rec.creation_token.as_deref() != Some(creation_token)
                {
                    return Ok(OwnerStep::Done(()));
                }
                rec.lease_expires_at_ms = Some(0);
                Ok(OwnerStep::Put(Box::new(rec), ()))
            },
        )
    }

    /// Roll back an uncommitted `Creating` reservation ONLY if `(generation, attempt_id,
    /// creation_token)` still matches. No-op if superseded.
    pub fn abort_bucket_owner_create(
        &self,
        bucket: &str,
        generation: u64,
        attempt_id: u64,
        creation_token: &str,
    ) -> Result<()> {
        self.mutate_bucket_owner(
            bucket,
            "authz bucket owner abort CAS contention",
            |existing| {
                let Some(rec) = existing else {
                    return Ok(OwnerStep::Done(()));
                };
                if rec.generation != generation
                    || rec.state != BucketOwnerState::Creating
                    || rec.claim.is_some()
                    || rec.attempt_id != Some(attempt_id)
                    || rec.creation_token.as_deref() != Some(creation_token)
                {
                    return Ok(OwnerStep::Done(()));
                }
                Ok(OwnerStep::Delete(()))
            },
        )
    }

    /// Convenience helper for recording an active bucket ownership entry for a known `bucket_id`.
    pub fn record_bucket_owner(
        &self,
        bucket: &str,
        owner_namespace: &str,
        bucket_id: &str,
    ) -> Result<BucketOwnerRecord> {
        let reserved = self.reserve_bucket_owner(bucket, owner_namespace, None)?;
        let token = reserved
            .creation_token
            .as_deref()
            .ok_or_else(|| Error::Corruption("missing creation token".into()))?;
        self.activate_bucket_owner(bucket, reserved.generation, bucket_id, token)
    }

    /// Load active persistent S3 bucket ownership. Fails closed (`None`) when no record exists or
    /// when the bucket is in `Creating` or `Deleting` state.
    pub fn get_bucket_owner(&self, bucket: &str) -> Result<Option<BucketOwnerRecord>> {
        validate_bucket_name(bucket)?;
        self.resources.active_bucket_owner(bucket)
    }

    /// Load the raw `BucketOwnerRecord` regardless of lifecycle state (for recovery diagnostics
    /// and tests).
    pub fn get_bucket_owner_record(&self, bucket: &str) -> Result<Option<BucketOwnerRecord>> {
        validate_bucket_name(bucket)?;
        self.resources
            .load(&bucket_owner_s3_key(bucket))?
            .map(|raw| decode_json::<BucketOwnerRecord>(&raw))
            .transpose()
    }
}
