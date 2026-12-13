//! Admission and retirement share the owner CAS, including the conditional
//! owner put in a prepared stack publication. No independent revision counter.
//! The admission linearization point is registration, before the policy read.
//! An evaluation retains a grant through evaluation and any lazy context load.
//! A disconnected session is never removed by another gateway.
use super::{AuthzStore, bucket_owner_s3_key, condition_for, decode_json, encode_json};
use crate::{
    authz::types::{BucketOwnerRecord, ResourcePolicyRecord},
    cas::{CasStep, DEFAULT_CAS_RETRIES, cas_mutate},
    table_store::AuthRecordMutation,
};
use contracts::{containers::BucketInstance, s3_events::S3EventOwner};
use model::{Error, Result};
use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

type Id = [u8; 16];

// Keep worst-case encoded holder sets within the auth record limit.
// Capacity pressure cannot evict an unacknowledged registration.
const MAX_HOLDERS: usize = 512;
const MAX_LOCAL_INSTANCES: usize = 4096;

fn nonce() -> Result<Id> {
    let mut id = [0; 16];
    getrandom::fill(&mut id).map_err(Error::backend)?;
    Ok(id)
}

pub(super) use contracts::containers::ownership::publication_pending as pending;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
struct Holder {
    session: Id,
    admission: Id,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Barrier {
    // Prevent preimage reuse after publication or a voluntary holder release.
    incarnation: Id,
    // Zero denotes an outgoing absence. Only the policy row assigns revisions.
    closing: Option<u64>,
    holders: BTreeSet<Holder>,
}

impl Barrier {
    fn open() -> Result<Self> {
        Ok(Self {
            incarnation: nonce()?,
            closing: None,
            holders: BTreeSet::new(),
        })
    }
}

pub(crate) struct Grant {
    holder: Holder,
    instance: BucketInstance,
    revision: u64,
}

impl Grant {
    pub(crate) fn identity(&self) -> (Id, u64) {
        (self.holder.admission, self.revision)
    }
}

#[derive(Default)]
struct Slot {
    grant: Option<Arc<Grant>>,
    // Retain the acknowledgement obligation across an ambiguous registration
    // or release. The slot lock serializes these with local fills.
    registered: Option<Holder>,
    draining: bool,
    used: bool,
}

impl Slot {
    fn fence(&mut self) -> bool {
        self.draining = true;
        if self
            .grant
            .as_ref()
            .is_some_and(|g| Arc::strong_count(g) > 1)
        {
            return false;
        }
        self.grant = None;
        true
    }
}

pub(super) struct Registry {
    session: Id,
    slots: RwLock<BTreeMap<String, Arc<Mutex<Slot>>>>,
}

impl Registry {
    pub(super) fn new() -> Result<Self> {
        Ok(Self {
            session: nonce()?,
            slots: Default::default(),
        })
    }

    fn slot(&self, key: &str) -> Result<Arc<Mutex<Slot>>> {
        if let Some(slot) = self.slots.read().get(key) {
            return Ok(slot.clone());
        }
        let mut slots = self.slots.write();
        if slots.len() >= MAX_LOCAL_INSTANCES && !slots.contains_key(key) {
            return Err(pending());
        }
        Ok(slots.entry(key.to_owned()).or_default().clone())
    }
}

pub(crate) struct Admission {
    pub(crate) grant: Arc<Grant>,
    // Only a new registration carries its initial read. Hits never read.
    pub(crate) initial: Option<(Option<ResourcePolicyRecord>, S3EventOwner)>,
}

fn update_owner(owner: &BucketOwnerRecord, raw: &Vec<u8>) -> Result<AuthRecordMutation> {
    Ok(AuthRecordMutation::put(
        bucket_owner_s3_key(&owner.bucket),
        condition_for(Some(raw)),
        encode_json(owner)?,
    ))
}

pub(super) enum Drain {
    Close(AuthRecordMutation),
    Waiting,
}

impl AuthzStore {
    pub(crate) fn admit_policy(
        &self,
        bucket: &str,
        instance: BucketInstance,
    ) -> Result<Option<Admission>> {
        let key = bucket_owner_s3_key(bucket);
        let slot = self.publication.slot(&key)?;
        let mut slot = slot.lock();
        slot.used = true;
        if !slot.draining
            && let Some(grant) = &slot.grant
            && grant.instance == instance
        {
            return Ok(Some(Admission {
                grant: grant.clone(),
                initial: None,
            }));
        }

        // Finish any ambiguous or locally invalidated admission before a
        // different registration can replace its acknowledgement obligation.
        if slot.draining
            && let Some(old) = slot.registered
        {
            self.reconcile_holder(&key, &mut slot, old)?;
            if slot.registered.is_some() {
                return Err(pending());
            }
            slot.used = true;
        }
        let holder = Holder {
            session: self.publication.session,
            admission: nonce()?,
        };
        let registered = cas_mutate(
            &self.resources,
            DEFAULT_CAS_RETRIES,
            "bucket policy admission contention",
            || {
                let Some((mut owner, raw)) =
                    self.load_json_with_raw::<BucketOwnerRecord>(&self.resources, &key)?
                else {
                    return Ok(CasStep::Done(false));
                };
                if owner.active_instance(bucket).ok() != Some(instance) {
                    // No owner proof: preserve ordinary absence but never cache it.
                    return Ok(CasStep::Done(false));
                }
                if owner.publication.is_none() {
                    owner.publication = Some(Barrier::open()?);
                }
                let barrier = owner.publication.as_mut().ok_or_else(pending)?;
                if barrier.closing.is_some() {
                    return Err(pending());
                }
                if barrier.holders.iter().any(|h| h.session == holder.session) {
                    return Err(pending());
                }
                if barrier.holders.len() >= MAX_HOLDERS {
                    return Err(pending());
                }
                barrier.holders.insert(holder);
                slot.registered = Some(holder);
                slot.draining = true;
                Ok(CasStep::Apply {
                    changes: vec![update_owner(&owner, &raw)?],
                    output: true,
                })
            },
        )?;
        if !registered {
            return Ok(None);
        }
        let initial = self.publication_snapshot(bucket, Some(instance))?;
        let grant = Arc::new(Grant {
            holder,
            instance,
            revision: initial.0.as_ref().map_or(0, |row| row.revision),
        });
        slot.draining = false;
        slot.grant = Some(grant.clone());
        Ok(Some(Admission {
            grant,
            initial: Some(initial),
        }))
    }

    // A cold effective-set fill on an existing grant must also be admitted.
    pub(crate) fn validate_fill(&self, bucket: &str, grant: &Grant) -> Result<()> {
        let key = bucket_owner_s3_key(bucket);
        let (owner, _) = self
            .load_json_with_raw::<BucketOwnerRecord>(&self.resources, &key)?
            .ok_or(Error::Unauthorized)?;
        if owner.active_instance(bucket)? != grant.instance {
            return Err(Error::Unauthorized);
        }
        let barrier = owner.publication.ok_or_else(pending)?;
        if barrier.closing.is_some() || !barrier.holders.contains(&grant.holder) {
            return Err(pending());
        }
        Ok(())
    }

    // With no outstanding remote readers the exact owner CAS both closes
    // admission and publishes. Otherwise return the guarded close for the
    // caller to persist before reporting a pending drain. Any authorized retry can finish the drain.
    pub(super) fn close_publication(
        &self,
        mut owner: BucketOwnerRecord,
        raw: &Vec<u8>,
        instance: BucketInstance,
        revision: u64,
    ) -> Result<std::ops::ControlFlow<Drain, BucketOwnerRecord>> {
        if owner.active_instance(&owner.bucket)? != instance {
            return Err(Error::Unauthorized);
        }
        if let Some(barrier) = owner.publication.as_mut() {
            if barrier.closing.is_some_and(|r| r != revision) {
                return Err(Error::Conflict("bucket policy preimage changed".into()));
            }
            let key = bucket_owner_s3_key(&owner.bucket);
            let local = self.publication.slots.read().get(&key).cloned();
            if let Some(slot) = local
                && let Some(mut slot) = slot.try_lock()
                && let Some(holder) = slot.registered
                && barrier.holders.contains(&holder)
                && slot.fence()
            {
                barrier.holders.remove(&holder);
            }
            if !barrier.holders.is_empty() {
                barrier.closing = Some(revision);
                let change = update_owner(&owner, raw)?;
                return Ok(std::ops::ControlFlow::Break(
                    if change.value.as_ref() == Some(raw) {
                        Drain::Waiting
                    } else {
                        Drain::Close(change)
                    },
                ));
            }
        }
        owner.publication = Some(Barrier::open()?);
        Ok(std::ops::ControlFlow::Continue(owner))
    }

    pub(crate) fn sync_publications(&self) -> Result<()> {
        // Never hold the registry lock across a table operation. Retire idle
        // registrations voluntarily; silence from a peer is never a release.
        let entries: Vec<_> = self
            .publication
            .slots
            .read()
            .iter()
            .map(|(key, slot)| (key.clone(), slot.clone()))
            .collect();
        let keys: Vec<_> = entries.iter().map(|(key, _)| key.clone()).collect();
        let rows = self.resources.load_batch(&keys)?;
        for (key, slot) in entries {
            let Some(mut local) = slot.try_lock() else {
                continue;
            };
            if let Some(holder) = local.registered {
                let Some(raw) = rows.get(&key) else {
                    // A batch may predate this registration. Confirm absence
                    // under the slot lock before forgetting an obligation.
                    self.reconcile_holder(&key, &mut local, holder)?;
                    continue;
                };
                let owner: BucketOwnerRecord = decode_json(raw)?;
                let used = std::mem::take(&mut local.used);
                if !local.draining
                    && used
                    && owner
                        .publication
                        .as_ref()
                        .is_some_and(|b| b.closing.is_none() && b.holders.contains(&holder))
                {
                    continue;
                }
                self.reconcile_holder(&key, &mut local, holder)?;
            }
        }
        self.publication
            .slots
            .write()
            .retain(|_, slot| Arc::strong_count(slot) > 1 || slot.lock().registered.is_some());
        Ok(())
    }

    fn reconcile_holder(&self, key: &str, slot: &mut Slot, holder: Holder) -> Result<()> {
        if !slot.fence() {
            return Ok(());
        }
        cas_mutate(
            &self.resources,
            DEFAULT_CAS_RETRIES,
            "policy acknowledgement contention",
            || {
                let Some((mut owner, raw)) =
                    self.load_json_with_raw::<BucketOwnerRecord>(&self.resources, key)?
                else {
                    return Ok(CasStep::Done(()));
                };
                if let Some(barrier) = &mut owner.publication
                    && barrier.holders.remove(&holder)
                {
                    // An idle release can restore the original open holder set.
                    // Fence delayed registration CASes against that old image.
                    barrier.incarnation = nonce()?;
                    return Ok(CasStep::Apply {
                        changes: vec![update_owner(&owner, &raw)?],
                        output: (),
                    });
                }
                Ok(CasStep::Done(()))
            },
        )?;
        *slot = Slot::default();
        Ok(())
    }
}

#[cfg(test)]
mod tests;
