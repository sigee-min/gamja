//! Durable, invisible bucket participant image. Only its exact parent
//! decision can release the policy, generation and job together.
use super::*;
pub use contracts::auto_rag::bucket::IndexImage;
use contracts::auto_rag::{AutoRagStats, bucket_auto_index_policy_id};
pub(in crate::auto_rag) fn stage_key(id: &str) -> Vec<u8> {
    [policy_reservations(id).as_slice(), b"stack"].concat()
}

pub(in crate::auto_rag) fn guard_bucket_stage(tx: &mut TableWriteTx, id: &str) -> Result<()> {
    let key = stage_key(id);
    if tx.contains_key(&key)? {
        return Err(Error::conflict("Auto-Index publication pending"));
    }
    tx.guard_key(&key, None)
}

impl AutoRagWorker {
    /// A staged bucket update hides its old policy from ordinary listings.
    /// Both sides of the decision must keep their provider until release.
    pub fn staged_provider_in_use(&self, account: &str, provider_id: &str) -> Result<bool> {
        let snap = self.engine.store().snapshot()?;
        let prefix = policy_reservations_prefix();
        let mut used = false;
        crate::engine::store_io::scan_snapshot_prefix(&snap, &prefix, None, true, |key, raw| {
            let Some(id) = key[prefix.len()..].strip_suffix(b"/stack") else {
                return Ok(true);
            };
            if id.contains(&b'/') {
                return Ok(true);
            }
            let image = IndexImage::decode(
                raw.get(32..)
                    .ok_or_else(|| Error::corruption("invalid bucket stage"))?,
            )?;
            used = image.observed.iter().chain(&image.next).any(|policy| {
                policy.provider_id.as_deref() == Some(provider_id)
                    && policy
                        .source_owner
                        .as_ref()
                        .is_some_and(|s| s.account_id == account)
            });
            Ok(!used)
        })?;
        Ok(used)
    }

    pub fn owns_index(&self, id: &str, owner: &[u8; 32]) -> Result<bool> {
        let snap = self.engine.store().snapshot()?;
        Ok(snap
            .get_with(&disabled_reservation_key(id), |value| {
                Ok(value.starts_with(owner))
            })?
            .unwrap_or(false))
    }

    pub fn matches_index(&self, id: &str, image: &IndexImage) -> Result<bool> {
        let snap = self.engine.store().snapshot()?;
        Ok(snap
            .get_with(&disabled_reservation_key(id), |value| {
                Ok(value == image.stamp(true))
            })?
            .unwrap_or(false))
    }

    pub fn stage_index(&self, bucket: &str, attempt: &[u8; 32], image: &IndexImage) -> Result<()> {
        let id = bucket_auto_index_policy_id(bucket)?;
        for policy in image.observed.iter().chain(&image.next) {
            if policy.source_bucket != bucket || policy.policy_id != id || policy.binding.is_none()
            {
                return Err(Error::Unauthorized);
            }
            policy.validate()?;
            encode_policy_inline(policy)?;
        }
        if let Some(job) = &image.job {
            encode_job_inline(job)?;
        }
        let mut bytes = attempt.to_vec();
        bytes.extend(image.encode()?);
        let _lock = WORKER_RMW_LOCKS[policy_rmw_shard(&id)].lock();
        self.engine.commit_auto_rag_tx(|tx| {
            require_idle(tx, &id)?;
            super::super::worker::guard_policy(tx, &id, image.observed.as_ref())?;
            let job = job_key(bucket);
            let creation = bucket_creation_key(bucket);
            if tx
                .get(&job)?
                .as_deref()
                .map(decode_bucket_job)
                .transpose()?
                != image.prior_job
                || tx.contains_key(&creation)?
            {
                return Err(Error::conflict("Auto-Index generation changed"));
            }
            tx.guard_key(&job, None)?;
            tx.guard_key(&creation, None)?;
            let key = disabled_reservation_key(&id);
            if tx.get(&key)? != image.observed.as_ref().map(|_| image.stamp(true)) {
                return Err(Error::Unauthorized);
            }
            tx.guard_key(&key, None)?;
            tx.put_auto_rag_kv(&stage_key(&id), bytes)
        })
    }

    pub fn staged_index(&self, bucket: &str, attempt: &[u8; 32]) -> Result<Option<IndexImage>> {
        let key = stage_key(&bucket_auto_index_policy_id(bucket)?);
        self.engine.store().snapshot()?.get_with(&key, |raw| {
            let body = raw
                .strip_prefix(attempt)
                .ok_or_else(|| Error::conflict("Auto-Index attempt changed"))?;
            IndexImage::decode(body)
        })
    }

    pub fn release_index(
        &self,
        bucket: &str,
        attempt: &[u8; 32],
        deleted: Option<&AutoRagPolicy>,
    ) -> Result<()> {
        let id = bucket_auto_index_policy_id(bucket)?;
        if deleted.is_some() {
            return self.delete_guarded(&id, deleted, Some((bucket, attempt)));
        }
        self.engine.commit_auto_rag_tx(|tx| {
            guard_attempt(tx, &id, attempt)?;
            tx.delete_auto_rag_kv(&stage_key(&id))
        })
    }

    pub fn project_index(
        &self,
        bucket: &str,
        attempt: &[u8; 32],
        image: &IndexImage,
    ) -> Result<()> {
        let id = bucket_auto_index_policy_id(bucket)?;
        let _lock = WORKER_RMW_LOCKS[policy_rmw_shard(&id)].lock();
        self.engine.commit_auto_rag_tx(|tx| {
            guard_attempt(tx, &id, attempt)?;
            let next = image.next.as_ref().ok_or(Error::NotFound)?;
            tx.put_auto_rag_kv(&policy_key(&id), encode_policy_inline(next)?)?;
            tx.put_auto_rag_kv(&disabled_reservation_key(&id), image.stamp(false))?;
            if let Some(job) = &image.job {
                tx.put_auto_rag_kv(&job_key(bucket), encode_job_inline(job)?)?;
            }
            let stats = stats_key(&id);
            if !tx.contains_key(&stats)? {
                tx.put_auto_rag_kv(
                    &stats,
                    encode_stats_inline(&AutoRagStats {
                        policy_id: id.clone(),
                        ..Default::default()
                    })?,
                )?;
            }
            Ok(())
        })
    }
}

pub(in crate::auto_rag) fn guard_attempt(
    tx: &mut TableWriteTx,
    id: &str,
    attempt: &[u8; 32],
) -> Result<()> {
    let key = stage_key(id);
    if !tx.get(&key)?.is_some_and(|v| v.starts_with(attempt)) {
        return Err(Error::conflict("Auto-Index publication changed"));
    }
    tx.guard_key(&key, None)
}
