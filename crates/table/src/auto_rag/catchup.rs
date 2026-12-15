//! Durable, coalesced work for a hidden generation. The agent serializes
//! dispatch, catch-up and binding under the same process lock.
use super::AutoRagWorker;
use crate::engine::store_io::scan_snapshot_prefix;
use contracts::auto_rag::{
    AUTO_RAG_DIRTY_PREFIX, AutoRagObjectEvent, AutoRagPolicy, PendingGeneration,
};
use model::{Error, Result};

pub(super) fn dirty_policy_prefix(policy_id: &str) -> Vec<u8> {
    [AUTO_RAG_DIRTY_PREFIX, policy_id.as_bytes(), b"/"].concat()
}

pub(super) fn dirty_generation_prefix(policy_id: &str, generation: u64) -> Vec<u8> {
    let mut key = dirty_policy_prefix(policy_id);
    key.extend_from_slice(&generation.to_be_bytes());
    key
}

pub(super) fn dirty_key(policy_id: &str, generation: u64, object_key: &str) -> Vec<u8> {
    let mut key = dirty_generation_prefix(policy_id, generation);
    key.extend_from_slice(object_key.as_bytes());
    key
}

impl AutoRagWorker {
    /// Record before serving dispatch so a crash cannot lose an acknowledged change.
    pub fn mark_generation_dirty(
        &self,
        policy_id: &str,
        generation: u64,
        object_key: &str,
    ) -> Result<()> {
        let key = dirty_key(policy_id, generation, object_key);
        self.engine.commit_auto_rag_tx(|tx| {
            super::publication::guard_bucket_stage(tx, policy_id)?;
            tx.put_auto_rag_kv(&key, Vec::new())
        })
    }

    /// Successfully repaired keys leave this prefix, so each pass starts at the front.
    pub fn dirty_generation_keys(
        &self,
        policy_id: &str,
        generation: u64,
        limit: usize,
    ) -> Result<Vec<String>> {
        let prefix = dirty_generation_prefix(policy_id, generation);
        let snap = self.engine.store().snapshot()?;
        let mut keys = Vec::new();
        scan_snapshot_prefix(&snap, &prefix, None, true, |key, _| {
            if keys.len() >= limit {
                return Ok(false);
            }
            let object_key = std::str::from_utf8(&key[prefix.len()..])
                .map_err(|_| Error::corruption("invalid auto-rag catch-up key"))?;
            keys.push(object_key.to_owned());
            Ok(true)
        })?;
        Ok(keys)
    }

    /// Repair the hidden copy without changing policy counters or the serving DLQ.
    pub fn repair_pending_object(
        &self,
        policy: &AutoRagPolicy,
        pending: &PendingGeneration,
        object: &AutoRagObjectEvent,
    ) -> Result<()> {
        object.validate()?;

        let outcome = self.execute_policy_event_for_generation(
            policy,
            object,
            Some(pending.table_id),
            pending.generation,
            super::publication::Completion::Repair,
        )?;
        if !self.finish_publication(&outcome.intent)? {
            return Err(Error::conflict("Auto-RAG source changed during repair"));
        }
        Ok(())
    }
}
