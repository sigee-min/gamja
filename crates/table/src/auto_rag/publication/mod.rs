//! Per-object publication. The metadata owner reserves the physical target
//! before staging. A target revision CAS decides publication versus cancellation.
//! Recovery can therefore finish either decision without replaying the embedder.
mod bucket;
pub(crate) mod intent;
pub(crate) mod pins;
pub(super) mod source;
mod target;
use super::{
    AutoRagTableTarget, AutoRagWorker, PolicyRevisionSuperseded, object_partition_key,
    store::*,
    worker::{WORKER_RMW_LOCKS, policy_rmw_shard},
};
use crate::engine::{
    TableEngine,
    codec::{TaggedPayload, decode_tagged_or_slab, release_slab_blob_tx},
    write_tx::TableWriteTx,
};
pub use bucket::IndexImage;
pub(super) use bucket::{guard_attempt, guard_bucket_stage, stage_key};
use contracts::{
    auto_rag::{
        AUTO_RAG_PUBLICATION_PREFIX, AutoRagDocMeta, AutoRagPolicy, DocChunkIndexRecord,
        codec::{decode_bucket_job, decode_chunk_index},
    },
    slab::release_intent::new_release_intent_op_id,
    table::{BatchWriteOp, TableId, TableSchema, codec::encode_item_into_with_limit},
};
pub(super) use intent::Completion;
use intent::Intent;
use model::{Error, Result};
use parking_lot::Mutex;
use std::{borrow::Borrow, collections::BTreeSet, sync::Arc};
pub use target::{TargetChange, TargetRevision};

// Process-local admission only. Durable guards still arbitrate ownership
// across engines and terms. Entries live exactly as long as their callers.
pub(crate) type ActivePublications = Arc<Mutex<BTreeSet<[u8; 32]>>>;

pub(super) struct ActiveIntent {
    intent: Intent,
    active: ActivePublications,
}

impl ActiveIntent {
    fn claim(owner: &TableEngine, intent: Intent) -> Option<Self> {
        let active = owner.active_publications.clone();
        if !active.lock().insert(intent.next.0) {
            return None;
        }
        Some(Self { intent, active })
    }
}

impl std::ops::Deref for ActiveIntent {
    type Target = Intent;
    fn deref(&self) -> &Intent {
        &self.intent
    }
}

impl Drop for ActiveIntent {
    fn drop(&mut self) {
        self.active.lock().remove(&self.intent.next.0);
    }
}

fn cleanup_prefix() -> Vec<u8> {
    [AUTO_RAG_PUBLICATION_PREFIX, b"cleanup/"].concat()
}
fn pending_prefix() -> Vec<u8> {
    [AUTO_RAG_PUBLICATION_PREFIX, b"pending/"].concat()
}
fn pending_table_prefix(table: TableId) -> Vec<u8> {
    [pending_prefix().as_slice(), &table.0.to_be_bytes()].concat()
}

fn digest(raw: &[u8]) -> [u8; 32] {
    *blake3::hash(raw).as_bytes()
}
pub(super) fn object_id(bucket: &str, key: &str) -> [u8; 32] {
    digest(object_partition_key(bucket, key).as_bytes())
}

#[derive(Clone, Copy)]
pub(super) enum Admission {
    Standalone,
    Worker(u64),
}

pub(super) struct Publication<'a> {
    pub owner: &'a TableEngine,
    pub target: &'a dyn AutoRagTableTarget,
    pub schema: &'a TableSchema,
    pub policy: &'a AutoRagPolicy,
    pub bucket: &'a str,
    pub key: &'a str,
    pub admission: Admission,
    pub completion: Completion,
}

pub(super) struct Observation {
    generation: u64,
    binding: Option<target::Binding>,
    pub(super) source: Option<(source::Stamp, Arc<dyn source::SourceAuthority>)>,
    expected: TargetRevision,
    prior: [u8; 32],
    policy: Option<Vec<u8>>,
    job: Option<Vec<u8>>,
}

pub(super) struct Plan<R> {
    pub ops: Vec<BatchWriteOp>,
    pub record: Option<R>,
    pub indexed: u64,
    pub skipped: u64,
    pub timestamp: u64,
}

impl Publication<'_> {
    fn local_binding(&self, snap: &volume::Snapshot) -> Result<target::Binding> {
        if self.schema.name != self.policy.target_table {
            return Err(PolicyRevisionSuperseded.into_error());
        }
        let meta = snap.get_with(
            &crate::engine::global_table_generation_key(self.schema.id)?,
            contracts::table::TableGeneration::decode,
        )?;
        if let Some(ref g) = meta {
            if g.provider_fingerprint != self.policy.provider_fingerprint() {
                return Err(PolicyRevisionSuperseded.into_error());
            }
            if g.activated_at_ms.is_none() {
                if g.n == 0 {
                    return Err(PolicyRevisionSuperseded.into_error());
                }
                return Ok(target::Binding::Hidden(g.clone()));
            }
        }
        let name = contracts::table::TableName::parse(&self.policy.target_table)?;
        if self.target.get_table_schema_by_name(&name)?.id != self.schema.id {
            return Err(PolicyRevisionSuperseded.into_error());
        }
        Ok(target::Binding::Serving(meta))
    }

    pub fn observe(&self) -> Result<Observation> {
        let expected = self
            .target
            .target_revision(self.schema.id, &object_id(self.bucket, self.key))?;
        self.owner.bridge.read_fence(TableId(0), None)?;
        let snap = self.owner.store().snapshot()?;
        let policy = snap
            .get(&policy_key(&self.policy.policy_id))?
            .map(|v| v.to_vec());
        let job = snap.get(&job_key(self.bucket))?.map(|v| v.to_vec());
        let current = load_policy_snap(&snap, &self.policy.policy_id)?;
        let matching_job = job
            .as_deref()
            .map(decode_bucket_job)
            .transpose()?
            .filter(|j| j.policy_id == self.policy.policy_id);
        let (generation, binding) = match self.admission {
            Admission::Worker(n) => {
                if current.is_none() {
                    return Err(PolicyRevisionSuperseded.into_error());
                }
                // Local workers without a routing job can verify the requested
                // generation directly against the same catalog as the indexer.
                let local = matching_job.is_none()
                    && self
                        .target
                        .publication_owner()
                        .is_ok_and(|target| Arc::ptr_eq(target.store(), self.owner.store()));
                let binding = local.then(|| self.local_binding(&snap)).transpose()?;
                if binding.as_ref().is_some_and(|b| b.generation() != n) {
                    return Err(PolicyRevisionSuperseded.into_error());
                }
                (n, binding)
            }
            Admission::Standalone => {
                let bound = self.local_binding(&snap)?;
                (bound.generation(), Some(bound))
            }
        };
        if let Some(job) = matching_job {
            let serving =
                job.active_table_id == self.schema.id && job.active_generation == generation;
            let pending = job
                .pending_generation
                .as_ref()
                .is_some_and(|p| p.table_id == self.schema.id && p.generation == generation);
            if !(serving || pending)
                || current
                    .as_ref()
                    .is_none_or(|p| p.updated_at_ms != self.policy.updated_at_ms)
            {
                return Err(PolicyRevisionSuperseded.into_error());
            }
        } else if let Some(mut current) = current
            && current != *self.policy
        {
            // Standalone hidden generations have no bucket job. Only the
            // generation's bound provider may differ from the serving policy.
            if !matches!(binding, Some(target::Binding::Hidden(_))) {
                return Err(PolicyRevisionSuperseded.into_error());
            }
            // The fingerprint covers the provider ID and dimensions. Keep
            // endpoint, credentials and all other policy fields byte-for-byte.
            current.provider_id.clone_from(&self.policy.provider_id);
            current.provider_dims = self.policy.provider_dims;
            if current != *self.policy {
                return Err(PolicyRevisionSuperseded.into_error());
            }
        }
        let idx = idx_key_for_generation(&self.policy.policy_id, generation, self.bucket, self.key);
        let prior = digest(snap.get(&idx)?.as_deref().unwrap_or_default());
        Ok(Observation {
            source: None,
            generation,
            binding,
            expected,
            prior,
            policy,
            job,
        })
    }

    pub fn publish<R: Borrow<DocChunkIndexRecord>>(
        self,
        seen: Observation,
        plan: Plan<R>,
    ) -> Result<ActiveIntent> {
        // Encoded first: an invalid record fails before any row, claim or slab extent.
        let candidate = plan
            .record
            .map(|record| encode_tagged_index(record.borrow()))
            .transpose()?;
        let mut hash = blake3::Hasher::new();
        let mut bytes = Vec::new();
        for op in &plan.ops {
            bytes.clear();
            match op {
                BatchWriteOp::Put(item) => {
                    hash.update(&[1]);
                    encode_item_into_with_limit(item, self.schema.max_item_bytes(), &mut bytes)?;
                }
                BatchWriteOp::Delete(key) => {
                    hash.update(&[0]);
                    bytes = crate::keys::row_key(self.schema.id, key)?;
                }
            }
            hash.update(&(bytes.len() as u64).to_be_bytes());
            hash.update(&bytes);
        }
        let intent = Intent {
            policy: self.policy.policy_id.clone(),
            bucket: self.bucket.into(),
            key: self.key.into(),
            generation: seen.generation,
            source: seen.source.as_ref().map(|(stamp, _)| stamp.clone()),
            completion: self.completion,
            table: self.schema.id,
            expected: seen.expected,
            next: TargetRevision(digest(&new_release_intent_op_id()?)),
            prior: seen.prior,
            policy_revision: digest(&encode_policy_inline(self.policy)?),
            plan: *hash.finalize().as_bytes(),
            index: candidate.as_ref().map(TaggedPayload::body_digest),
            indexed: plan.indexed,
            skipped: plan.skipped,
            timestamp: plan.timestamp,
        };
        let intent = ActiveIntent::claim(self.owner, intent)
            .ok_or_else(|| Error::conflict("duplicate publication operation"))?;
        let key = intent.intent_key();
        // The same physical object can be reached through several policies.
        // The reservation is shared, while lifecycle lookups use a policy prefix.
        let encoded = intent.encode()?;

        let guard = WORKER_RMW_LOCKS[policy_rmw_shard(&intent.policy)].lock();
        self.owner.commit_auto_rag_tx(|tx| {
            guard_bucket_stage(tx, &intent.policy)?;
            for (k, value) in [
                (policy_key(&intent.policy), seen.policy),
                (job_key(&intent.bucket), seen.job),
            ] {
                if tx.get(&k)? != value {
                    return Err(PolicyRevisionSuperseded.into_error());
                }
                tx.guard_key(&k, None)?;
            }
            if tx.contains_key(&key)? {
                return Err(Error::conflict("Auto-RAG publication pending"));
            }
            tx.guard_key(&key, None)?;
            intent.check_prior(tx)?;
            intent.reserve_source(tx)?;
            if let Completion::Replay { entry_id, expected } = &intent.completion {
                let dlq = dlq_key(&intent.policy, entry_id);
                if tx.get(&dlq)?.is_none_or(|raw| digest(&raw) != *expected) {
                    return Err(Error::conflict("Auto-RAG replay superseded"));
                }
                tx.guard_key(&dlq, None)?;
            }
            tx.put_auto_rag_kv(&intent.policy_reservation(), intent.next.0.to_vec())?;
            tx.put_auto_rag_kv(&key, encoded.clone())
        })?;
        drop(guard);
        let result = (|| {
            if let Some(payload) = candidate {
                self.owner.commit_auto_rag_tx(|tx| {
                    intent.guard(tx, &encoded)?;
                    tx.journal_publication(pins::Journal::new(
                        self.owner,
                        TableId(0),
                        intent.next,
                        &key,
                    ))?;
                    let stored = payload.store_tx(tx, None)?;
                    tx.put_auto_rag_kv(&intent.candidate(), stored)
                })?;
            }
            if let Some((stamp, authority)) = &seen.source {
                stamp.verify(authority.as_ref(), self.bucket, self.key)?;
            }
            self.target.publish_object(TargetChange {
                table: intent.table,
                object: intent.object(),
                expected: intent.expected,
                next: intent.next,
                ops: plan.ops,
                schema: Some(self.schema),
                binding: seen.binding,
            })
        })();
        if let Err(err) = result
            && !intent.resolve(self.owner, self.target)?
        {
            return Err(err);
        }
        self.target.settle_publication(intent.table, intent.next)?;
        self.owner.settle_object_pins(TableId(0), intent.next)?;
        Ok(intent)
    }
}

fn policy_reservations_prefix() -> Vec<u8> {
    [AUTO_RAG_PUBLICATION_PREFIX, b"policy/"].concat()
}

fn policy_reservations(id: &str) -> Vec<u8> {
    [policy_reservations_prefix().as_slice(), id.as_bytes(), b"/"].concat()
}

pub(super) fn require_idle(tx: &mut TableWriteTx, id: &str) -> Result<()> {
    if contracts::auto_rag::is_bucket_auto_index_policy_id(id) {
        guard_bucket_stage(tx, id)?;
    }
    if !tx
        .snapshot_ref()
        .ok_or(Error::NotFound)?
        .scan_prefix(&policy_reservations(id), None, 1)?
        .entries
        .is_empty()
    {
        return Err(Error::conflict("Auto-RAG publication pending"));
    }
    Ok(())
}

impl Intent {
    fn policy_reservation(&self) -> Vec<u8> {
        [policy_reservations(&self.policy).as_slice(), &self.next.0].concat()
    }

    fn check_prior(&self, tx: &mut TableWriteTx) -> Result<()> {
        let idx = self.index_key();
        if digest(tx.get(&idx)?.as_deref().unwrap_or_default()) != self.prior {
            return Err(Error::conflict("Auto-RAG prior manifest changed"));
        }
        tx.guard_key(&idx, None)
    }

    fn guard(&self, tx: &mut TableWriteTx, encoded: &[u8]) -> Result<()> {
        let key = self.intent_key();
        if !tx.value_equals(&key, encoded)? {
            return Err(Error::conflict("Auto-RAG publication superseded"));
        }
        tx.guard_key(&key, None)
    }

    // A read of the old revision alone does not rule out a delayed commit.
    // Race it with a guarded empty transition before reclaiming any candidate.
    fn resolve(&self, owner: &TableEngine, target: &dyn AutoRagTableTarget) -> Result<bool> {
        let object = self.object();
        let mut revision = target.target_revision(self.table, &object)?;
        if revision == self.expected {
            let cancel = TargetRevision(digest(&new_release_intent_op_id()?));
            match target.publish_object(TargetChange {
                table: self.table,
                object,
                expected: self.expected,
                next: cancel,
                ops: Vec::new(),
                schema: None,
                binding: None,
            }) {
                Ok(()) => revision = cancel,
                // A dropped physical table cannot accept a delayed write.
                // Only the catalog can distinguish this from a missing dependency.
                Err(Error::NotFound) => match target.get_table_schema_by_id(self.table) {
                    Err(Error::NotFound) => {}
                    Ok(_) => return Err(Error::NotFound),
                    Err(err) => return Err(err),
                },
                Err(err) => return Err(err),
            }
        }
        target.settle_publication(self.table, self.next)?;

        if revision == self.next {
            owner.settle_object_pins(TableId(0), self.next)?;
            return Ok(true);
        }
        owner.commit_auto_rag_tx(|tx| {
            self.guard(tx, &self.encode()?)?;
            let candidate = self.candidate();
            tx.guard_key(&candidate, None)?;
            if let Some(raw) = tx.get(&candidate)? {
                release_slab_blob_tx(tx, Some(&raw))?;
                tx.delete_auto_rag_kv(&candidate)?;
            }
            self.complete(tx)
        })?;
        self.drain(owner)?;
        Ok(false)
    }

    fn complete(&self, tx: &mut TableWriteTx) -> Result<()> {
        // Fence all pending candidate reservations before classifying pins.
        // Transfer the cleanup obligation atomically with the metadata decision.
        pins::retire(tx, TableId(0), self.next)?;
        self.release_source(tx)?;
        tx.delete_auto_rag_kv(&self.policy_reservation())?;
        tx.delete_auto_rag_kv(&self.intent_key())?;
        tx.put_auto_rag_kv(&self.cleanup_key(), self.encode()?)
    }

    fn cleanup_key(&self) -> Vec<u8> {
        [cleanup_prefix().as_slice(), &self.next.0].concat()
    }

    fn drain(&self, owner: &TableEngine) -> Result<()> {
        owner.settle_object_pins(TableId(0), self.next)?;
        let key = self.cleanup_key();
        owner.commit_auto_rag_tx(|tx| {
            if !tx.contains_key(&key)? {
                return Ok(());
            }
            if !tx.value_equals(&key, &self.encode()?)? {
                return Err(Error::corruption("publication cleanup mismatch"));
            }
            tx.guard_key(&key, None)?;
            tx.delete_auto_rag_kv(&key)
        })
    }

    pub(super) fn finish(&self, owner: &TableEngine) -> Result<()> {
        self.finish_checked(owner, true)
    }

    fn finish_checked(&self, owner: &TableEngine, converged: bool) -> Result<()> {
        let _guard = WORKER_RMW_LOCKS[policy_rmw_shard(&self.policy)].lock();
        let result = owner.commit_auto_rag_tx(|tx| {
            self.guard(tx, &self.encode()?)?;
            self.check_prior(tx)?;
            self.apply_source(tx)?;
            let idx = self.index_key();
            let doc = doc_key(&self.policy, self.generation, &self.key);
            release_slab_blob_tx(tx, tx.get(&idx)?.as_deref())?;
            let skey = stats_key(&self.policy);
            tx.guard_key(&skey, None)?;
            let mut stats =
                load_stats_snap(tx.snapshot_ref().ok_or(Error::NotFound)?, &self.policy)?;
            if let Some(expected) = self.index {
                let key = self.candidate();
                let raw = tx
                    .get(&key)?
                    .ok_or_else(|| Error::corruption("missing Auto-RAG candidate"))?;
                let body = decode_tagged_or_slab(owner.slab_port().as_ref(), &raw)?;
                let record = decode_chunk_index(&body)?;
                if digest(&body) != expected {
                    return Err(Error::corruption("Auto-RAG candidate mismatch"));
                }
                tx.guard_key(&key, None)?;
                tx.put_auto_rag_kv(&idx, raw)?;
                tx.delete_auto_rag_kv(&key)?;
                tx.put_auto_rag_kv(
                    &doc,
                    encode_doc_meta_inline(&AutoRagDocMeta {
                        etag: record.source_etag,
                        indexed_at_ms: self.timestamp,
                    })?,
                )?;
                stats.indexed_objects = stats.indexed_objects.saturating_add(1);
                stats.indexed_chunks = stats.indexed_chunks.saturating_add(self.indexed);
                stats.skipped_unchanged_chunks =
                    stats.skipped_unchanged_chunks.saturating_add(self.skipped);
            } else {
                tx.delete_auto_rag_kv(&idx)?;
                tx.delete_auto_rag_kv(&doc)?;
                stats.deleted_objects = stats.deleted_objects.saturating_add(1);
            }
            stats.last_sync_ms = stats.last_sync_ms.max(self.timestamp);
            if converged && let Completion::Replay { entry_id, expected } = &self.completion {
                super::worker_gen::clear_replayed_entry(
                    tx,
                    &mut stats,
                    &dlq_key(&self.policy, entry_id),
                    expected,
                )?;
            }
            if self.completion != Completion::Repair {
                tx.put_auto_rag_kv(&skey, encode_stats_inline(&stats)?)?;
            } else if converged {
                tx.delete_auto_rag_kv(&super::catchup::dirty_key(
                    &self.policy,
                    self.generation,
                    &self.key,
                ))?;
            }

            self.complete(tx)
        });
        if let Err(err) = result {
            // Only the matching cleanup record proves a lost commit response.
            owner.bridge.read_fence(TableId(0), None)?;
            if owner
                .store()
                .snapshot()?
                .get(&self.cleanup_key())?
                .as_deref()
                != Some(self.encode()?.as_slice())
            {
                return Err(err);
            }
        }
        self.drain(owner)
    }
}

impl AutoRagWorker {
    /// A bounded recovery pass can leave reservations behind, including ones held
    /// by another policy publishing to the same physical table.
    pub fn has_pending_publications(&self, table: TableId) -> Result<bool> {
        self.engine.bridge.read_fence(TableId(0), None)?;
        Ok(!self
            .engine
            .store()
            .snapshot()?
            .scan_prefix(&pending_table_prefix(table), None, 1)?
            .entries
            .is_empty())
    }

    pub fn recover_publications(&self, limit: usize) -> Result<usize> {
        self.engine.bridge.read_fence(TableId(0), None)?;
        let cleanup = self.engine.store().snapshot()?.scan_prefix(
            &cleanup_prefix(),
            None,
            limit.clamp(1, 16),
        )?;
        let mut recovered = 0;
        for (key, value) in &cleanup.entries {
            let intent = Intent::decode(value)?;
            if key.as_slice() != intent.cleanup_key() {
                return Err(Error::corruption("invalid Auto-RAG cleanup key"));
            }
            if let Some(intent) = ActiveIntent::claim(&self.engine, intent) {
                intent.drain(&self.engine)?;
                recovered += 1;
            }
        }
        let page = self.engine.store().snapshot()?.scan_prefix(
            &pending_prefix(),
            None,
            limit.clamp(1, 16),
        )?;
        for (key, bytes) in &page.entries {
            let intent = Intent::decode(bytes)?;
            if key.as_slice() != intent.intent_key() {
                return Err(Error::corruption("Auto-RAG intent identity mismatch"));
            }
            let Some(intent) = ActiveIntent::claim(&self.engine, intent) else {
                continue;
            };
            if intent.resolve(&self.engine, self.table_target.as_ref())? {
                self.finish_publication(&intent)?;
            }
            recovered += 1;
        }
        Ok(recovered)
    }
}
