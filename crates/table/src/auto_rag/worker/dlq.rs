use super::{AutoRagWorker, WORKER_RMW_LOCKS, policy_rmw_shard};
use crate::auto_rag::store::{
    dlq_key, encode_policy_inline, encode_stats_inline, encode_tagged_dlq, load_stats_snap,
    read_tagged_dlq_snap, stats_key, validate_dlq_entry_key,
};
use contracts::auto_rag::{AutoRagPolicy, codec::AutoRagDlqRecord};
use model::{Error, Result};

/// The canonical policy bytes include the policy ID and revision timestamps.
/// Hash the entire revision so even same-tick edits have distinct namespaces.
pub(super) fn entry_id(policy: &AutoRagPolicy, event_id: &str) -> Result<String> {
    let revision = blake3::hash(&encode_policy_inline(policy)?);
    let digest = blake3::keyed_hash(revision.as_bytes(), event_id.as_bytes());
    Ok(model::hex::encode(digest.as_bytes()))
}

impl AutoRagWorker {
    /// First delivery wins while pending. A retry can replace only the exact
    /// record it read, never resurrecting a concurrently recovered entry.
    pub(super) fn commit_dlq_failure(
        &self,
        policy: &contracts::auto_rag::AutoRagPolicy,
        record: &AutoRagDlqRecord,
        retry_of: Option<&[u8]>,
    ) -> Result<()> {
        let policy_id = &record.entry.policy_id;
        let key = dlq_key(policy_id, &record.entry.entry_id);
        let _guard = WORKER_RMW_LOCKS[policy_rmw_shard(policy_id)].lock();
        self.engine.commit_auto_rag_tx(|tx| {
            crate::auto_rag::publication::guard_bucket_stage(tx, policy_id)?;
            if let Some(expected) = retry_of {
                let busy = crate::auto_rag::publication::source::reservation(
                    &crate::auto_rag::publication::object_id(
                        &record.event.bucket,
                        &record.event.object_key,
                    ),
                );
                if tx.contains_key(&busy)? {
                    return Err(Error::conflict("Auto-RAG source publication pending"));
                }
                tx.guard_key(&busy, None)?;
                if !tx.value_equals(&key, expected)? {
                    return Err(Error::Conflict("Auto-RAG DLQ changed during retry".into()));
                }
            } else if let Some(raw) = tx.get(&key)? {
                let stored = read_tagged_dlq_snap(self.engine.slab_port().as_ref(), &raw)?;
                validate_dlq_entry_key(&key, &stored.entry)?;
                if stored.event != record.event {
                    return Err(Error::Conflict(
                        "Auto-RAG DLQ event identity collision".into(),
                    ));
                }
                return Ok(());
            }
            super::guard_policy(tx, policy_id, Some(policy))?;
            let snap = tx
                .snapshot_ref()
                .ok_or_else(|| Error::backend_message("auto-rag snapshot unavailable"))?;
            let mut stats = load_stats_snap(snap, policy_id)?;
            if retry_of.is_none() {
                stats.failed_events = stats.failed_events.saturating_add(1);
                stats.dlq_count = stats
                    .dlq_count
                    .checked_add(1)
                    .ok_or_else(|| Error::corruption("Auto-RAG DLQ count overflow"))?;
            }
            stats.last_error = Some(record.entry.error.clone());
            let stored = encode_tagged_dlq(record)?.store_tx(tx, retry_of)?;
            tx.put_auto_rag_kv(&key, stored)?;
            tx.put_auto_rag_kv(&stats_key(policy_id), encode_stats_inline(&stats)?)
        })
    }
}

#[cfg(test)]
mod tests;
