#![forbid(unsafe_code)]
//! Generation-aware Auto-RAG indexing, bounded manifest cleanup, key-ordered document
//! ETag scanning for reconciliation, and durable bucket auto-index job state persistence.

use super::{
    catchup::{dirty_generation_prefix, dirty_policy_prefix},
    indexer::{AutoRagIndexer, PolicyRevisionSuperseded},
    publication::Completion,
    store::{
        bucket_creation_key, decode_doc_meta_inline, disabled_reservation_key, dlq_policy_prefix,
        doc_generation_prefix, doc_key, doc_policy_prefix, encode_job_inline, encode_stats_inline,
        idx_generation_prefix, idx_policy_prefix, is_idx_key_for_generation, job_key,
        load_idx_snap_for_generation, load_job_snap, load_stats_snap, policy_key, stats_key,
    },
    worker::{
        AutoRagProcessOutcome, AutoRagWorker, ExecutedOutcome, NormalErrorAction, WORKER_RMW_LOCKS,
        policy_rmw_shard,
    },
};
use crate::engine::{codec::release_slab_blob_tx, store_io::scan_snapshot_prefix};
use contracts::{
    auto_rag::{
        AUTO_RAG_JOB_PREFIX, AutoRagEventKind, AutoRagObjectEvent, AutoRagPolicy,
        BucketAutoIndexCreationIntent, BucketAutoIndexJobRecord, DocChunkIndexRecord,
        codec::{decode_bucket_creation_intent, decode_bucket_job, encode_bucket_creation_intent},
    },
    table::{TableId, TableName},
};
use model::{Error, Result, io, time::now_ms};

pub struct StagedBackfillChunk {
    committed: Vec<ExecutedOutcome>,
    pub failed: u64,
}

impl AutoRagWorker {
    /// Persist a new disabled bucket policy and reserve its unused table name atomically.
    pub fn put_disabled_bucket_reservation(&self, policy: &AutoRagPolicy) -> Result<()> {
        if policy.enabled
            || policy.policy_id
                != contracts::auto_rag::bucket_auto_index_policy_id(&policy.source_bucket)?
        {
            return Err(Error::InvalidArgument(
                "invalid disabled bucket reservation".into(),
            ));
        }
        self.write_policy(policy, None, true, None)
    }

    /// Check whether this policy was created by disabling auto-index on an unused name.
    pub fn has_disabled_bucket_reservation(&self, policy_id: &str) -> Result<bool> {
        Ok(self
            .engine
            .store()
            .snapshot()?
            .get_with(&disabled_reservation_key(policy_id), |_| Ok(()))?
            .is_some())
    }

    /// Look up the persisted [`DocChunkIndexRecord`] for `(policy_id, generation, bucket, object_key)`.
    pub fn get_index_record_for_generation(
        &self,
        policy_id: &str,
        generation: u64,
        bucket: &str,
        object_key: &str,
    ) -> Result<Option<DocChunkIndexRecord>> {
        let snap = self.engine.store().snapshot()?;
        load_idx_snap_for_generation(
            &snap,
            self.engine.slab_port().as_ref(),
            policy_id,
            generation,
            bucket,
            object_key,
        )
    }

    /// Process an [`AutoRagObjectEvent`] targeting an explicit `(target_table_id, generation)`
    /// without serializing across the embedder call so bounded multi-worker backfill can
    /// overlap embedding I/O while keeping per-policy KV metadata commits serialized.
    pub fn process_event_for_generation(
        &self,
        policy: &AutoRagPolicy,
        event: &AutoRagObjectEvent,
        target_table_id: Option<TableId>,
        generation: u64,
        record_dlq_on_error: bool,
    ) -> Result<AutoRagProcessOutcome> {
        event.validate()?;
        let on_error = if record_dlq_on_error {
            NormalErrorAction::RecordDlqBestEffort
        } else {
            NormalErrorAction::ReturnOutcome
        };
        io::with_class(io::Class::Background, || {
            self.complete_policy_event_for_generation(
                policy,
                event,
                target_table_id,
                generation,
                on_error,
            )
        })
    }

    pub(super) fn complete_policy_event_for_generation(
        &self,
        policy: &AutoRagPolicy,
        event: &AutoRagObjectEvent,
        target_table_id: Option<TableId>,
        generation: u64,
        on_error: NormalErrorAction,
    ) -> Result<AutoRagProcessOutcome> {
        match self.execute_policy_event_for_generation(
            policy,
            event,
            target_table_id,
            generation,
            Completion::Normal,
        ) {
            Ok(success) => {
                if !self.finish_publication(&success.intent)? {
                    return Err(Error::conflict(
                        "Auto-RAG source changed during publication",
                    ));
                }
                Ok(AutoRagProcessOutcome::succeeded(
                    policy.policy_id.clone(),
                    &success,
                ))
            }
            Err(err) if PolicyRevisionSuperseded::is_err(&err) => Err(err),
            Err(err) => match on_error {
                NormalErrorAction::RecordDlqLocked => {
                    self.record_policy_error_locked(policy, event, &err)
                }
                NormalErrorAction::RecordDlqBestEffort => {
                    let _guard = self.worker_lock.lock();
                    self.record_policy_error_locked(policy, event, &err)
                        .or(Err(err))
                }
                NormalErrorAction::ReturnOutcome => Ok(AutoRagProcessOutcome::failed(
                    policy.policy_id.clone(),
                    None,
                    err.to_string(),
                )),
            },
        }
    }

    /// Resolve the target schema once per page for the same derivation check as indexing.
    pub fn backfill_can_skip<'a>(
        &self,
        policy: &'a AutoRagPolicy,
        target_table_id: TableId,
    ) -> Result<impl Fn(&DocChunkIndexRecord, Option<&str>, &str, &str, u64) -> bool + 'a> {
        let schema = self.table_target.get_table_schema_by_id(target_table_id)?;
        let cdc = self.fastcdc;
        Ok(
            move |record: &DocChunkIndexRecord,
                  content_type: Option<&str>,
                  key: &str,
                  etag: &str,
                  size: u64| {
                let format = super::chunker::ContentFormat::detect(content_type, key);
                let derivation = contracts::auto_rag::DerivationFingerprint::new(
                    policy,
                    &schema,
                    format as u8,
                    Some(cdc),
                );
                record.permits_reuse(&policy.policy_id, &policy.source_bucket, key, derivation)
                    && size <= policy.max_object_bytes
                    && record.source_etag.as_deref() == Some(etag)
            },
        )
    }

    /// Look up persisted [`DocChunkIndexRecord`]s for a batch of keys using a single snapshot.
    pub fn get_index_records_for_generation(
        &self,
        policy_id: &str,
        generation: u64,
        bucket: &str,
        object_keys: &[&str],
    ) -> Result<Vec<Option<DocChunkIndexRecord>>> {
        let snap = self.engine.store().snapshot()?;
        let slab = self.engine.slab_port();
        let mut out = Vec::with_capacity(object_keys.len());
        for &key in object_keys {
            out.push(load_idx_snap_for_generation(
                &snap,
                slab.as_ref(),
                policy_id,
                generation,
                bucket,
                key,
            )?);
        }
        Ok(out)
    }

    pub fn stage_backfill_chunk_for_generation(
        &self,
        policy: &AutoRagPolicy,
        items: Vec<(AutoRagObjectEvent, Option<DocChunkIndexRecord>)>,
        target_table_id: TableId,
        generation: u64,
        record_dlq_on_error: bool,
    ) -> Result<StagedBackfillChunk> {
        io::with_class(io::Class::Background, || {
            let mut result = StagedBackfillChunk {
                committed: Vec::with_capacity(items.len()),
                failed: 0,
            };
            for (event, _) in items {
                event.validate()?;
                match self.execute_policy_event_for_generation(
                    policy,
                    &event,
                    Some(target_table_id),
                    generation,
                    Completion::Normal,
                ) {
                    Ok(success) => result.committed.push(success),
                    Err(err) if PolicyRevisionSuperseded::is_err(&err) => return Err(err),
                    Err(err) => {
                        if record_dlq_on_error {
                            self.record_policy_failure(policy, &event, &err)?;
                        }
                        result.failed += 1;
                    }
                }
            }
            Ok(result)
        })
    }

    pub fn commit_backfill_meta_for_generation(
        &self,
        policy: &AutoRagPolicy,
        chunks: Vec<StagedBackfillChunk>,
        generation: u64,
    ) -> Result<u64> {
        let mut committed = 0;
        for result in chunks.into_iter().flat_map(|c| c.committed) {
            if result.intent.policy != policy.policy_id || result.intent.generation != generation {
                return Err(Error::conflict("Auto-RAG backfill generation changed"));
            }
            if !self.finish_publication(&result.intent)? {
                return Err(Error::conflict("Auto-RAG source changed during backfill"));
            }
            committed += 1;
        }
        Ok(committed)
    }

    pub(super) fn execute_policy_event_for_generation(
        &self,
        policy: &AutoRagPolicy,
        event: &AutoRagObjectEvent,
        target_table_id: Option<TableId>,
        generation: u64,
        completion: Completion,
    ) -> Result<ExecutedOutcome> {
        use super::{
            IndexObjectRequest,
            publication::{Admission, Plan, Publication},
        };
        let schema = match target_table_id {
            Some(tid) => self.table_target.get_table_schema_by_id(tid)?,
            None => self
                .table_target
                .get_table_schema_by_name(&TableName::parse(&policy.target_table)?)?,
        };
        let publication = Publication {
            owner: &self.engine,
            target: self.table_target.as_ref(),
            schema: &schema,
            policy,
            bucket: &event.bucket,
            key: &event.object_key,
            admission: Admission::Worker(generation),
            completion,
        };
        let mut seen = publication.observe()?;
        let current = self.hydrate(event, policy.max_object_bytes, &mut seen)?;
        let event = current.as_ref().unwrap_or(event);
        let prev = self.get_index_record_for_generation(
            &policy.policy_id,
            generation,
            &event.bucket,
            &event.object_key,
        )?;
        let indexer = AutoRagIndexer::new(
            self.table_target.as_ref(),
            self.embedder.as_deref(),
            self.fastcdc,
        )
        .with_embed_batch_size(self.embed_batch_size);
        let timestamp = event.timestamp_ms.max(now_ms());
        let plan = match event.kind {
            AutoRagEventKind::Put => {
                if event.payload.is_none() && event.source_chunks.is_none() {
                    return Err(Error::InvalidArgument(
                        "Auto-RAG Put event requires payload or source_chunks".into(),
                    ));
                }
                let (ops, outcome) = indexer.plan_object_write_ops(
                    IndexObjectRequest {
                        policy,
                        bucket: &event.bucket,
                        object_key: &event.object_key,
                        etag: event.etag.as_deref(),
                        content_type: event.content_type.as_deref(),
                        payload: event.payload.as_deref().unwrap_or_default(),
                        exact_source_chunks: event.source_chunks.as_deref(),
                        prev_record: prev.as_ref(),
                        now_ms: timestamp,
                    },
                    &schema,
                )?;
                Plan {
                    ops,
                    record: Some(outcome.record),
                    indexed: outcome.indexed_chunks,
                    skipped: outcome.skipped_unchanged_chunks,
                    timestamp,
                }
            }
            AutoRagEventKind::Delete => Plan {
                ops: indexer.plan_delete(
                    &schema,
                    policy,
                    &event.bucket,
                    &event.object_key,
                    prev.as_ref(),
                )?,
                record: None,
                indexed: 0,
                skipped: 0,
                timestamp,
            },
        };
        let deleted_chunks = if plan.record.is_none() {
            plan.ops.len() as u64
        } else {
            0
        };
        Ok(ExecutedOutcome {
            indexed_chunks: plan.indexed,
            skipped_unchanged_chunks: plan.skipped,
            deleted_chunks,
            intent: publication.publish(seen, plan)?,
        })
    }

    /// Delete all `\x82rag_idx/` manifests (releasing any spilled slab extents) and `\x82rag_doc/`
    /// entries belonging specifically to `(policy_id, generation)` in bounded KV batches.
    pub fn delete_generation_manifests(&self, policy_id: &str, generation: u64) -> Result<usize> {
        let _guard = self.worker_lock.lock();
        let _rmw_guard = WORKER_RMW_LOCKS[policy_rmw_shard(policy_id)].lock();
        self.engine
            .commit_auto_rag_tx(|tx| super::publication::require_idle(tx, policy_id))?;
        let batch_cap = (self.engine.store().limits().write_limit().operations / 2).max(16);
        let idx_prefix = idx_generation_prefix(policy_id, generation);
        let doc_prefix = doc_generation_prefix(policy_id, generation);
        let dirty_prefix = dirty_generation_prefix(policy_id, generation);
        let mut total_deleted = 0usize;

        loop {
            let mut batch: Vec<(Vec<u8>, Option<Vec<u8>>)> = Vec::new();
            let snap = self.engine.store().snapshot()?;
            scan_snapshot_prefix(&snap, &idx_prefix, None, true, |k, v| {
                if batch.len() >= batch_cap {
                    return Ok(false);
                }
                if is_idx_key_for_generation(policy_id, generation, k) {
                    batch.push((k.to_vec(), Some(v.to_vec())));
                }
                Ok(true)
            })?;
            for prefix in [&doc_prefix, &dirty_prefix] {
                if batch.len() >= batch_cap {
                    break;
                }
                scan_snapshot_prefix(&snap, prefix, None, true, |k, _v| {
                    if batch.len() >= batch_cap {
                        return Ok(false);
                    }
                    batch.push((k.to_vec(), None));
                    Ok(true)
                })?;
            }
            drop(snap);
            if batch.is_empty() {
                break;
            }
            let count = batch.len();
            self.engine.commit_auto_rag_tx(|tx| {
                for (k, raw_opt) in &batch {
                    release_slab_blob_tx(tx, raw_opt.as_deref())?;
                    tx.delete_auto_rag_kv(k)?;
                }
                Ok(())
            })?;
            total_deleted = total_deleted.saturating_add(count);
        }
        Ok(total_deleted)
    }

    /// Bounded key-ordered page scan of indexed `(object_key, etag)` entries for `(policy_id, generation)`.
    pub fn list_indexed_docs_page(
        &self,
        policy_id: &str,
        generation: u64,
        after_key: Option<&str>,
        limit: usize,
    ) -> Result<Vec<(String, Option<String>)>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let snap = self.engine.store().snapshot()?;
        let prefix = doc_generation_prefix(policy_id, generation);
        let start_after = after_key.map(|k| doc_key(policy_id, generation, k));
        let mut out = Vec::with_capacity(limit.min(256));
        scan_snapshot_prefix(&snap, &prefix, start_after.as_deref(), true, |k, v| {
            if out.len() >= limit {
                return Ok(false);
            }
            let Some(rest) = k.strip_prefix(prefix.as_slice()) else {
                return Ok(true);
            };
            let object_key = std::str::from_utf8(rest)
                .map_err(|_| Error::corruption("corrupt auto_rag doc key UTF-8"))?
                .to_owned();
            let meta = decode_doc_meta_inline(v)?;
            out.push((object_key, meta.etag));
            Ok(true)
        })?;
        Ok(out)
    }

    /// Read the durable identity of a table whose initial bucket checkpoint is pending.
    pub fn get_bucket_creation_intent(
        &self,
        bucket: &str,
    ) -> Result<Option<BucketAutoIndexCreationIntent>> {
        self.engine
            .store()
            .snapshot()?
            .get_with(&bucket_creation_key(bucket), decode_bucket_creation_intent)
    }

    /// Persist the creation intent before attempting catalog DDL.
    pub fn put_bucket_creation_intent(
        &self,
        bucket: &str,
        intent: &BucketAutoIndexCreationIntent,
    ) -> Result<()> {
        let key = bucket_creation_key(bucket);
        let encoded = encode_bucket_creation_intent(intent)?;
        self.engine.commit_auto_rag_tx(|tx| {
            super::publication::guard_bucket_stage(
                tx,
                &contracts::auto_rag::bucket_auto_index_policy_id(bucket)?,
            )?;
            if let Some(prior) = tx.get(&key)? {
                if prior == encoded {
                    return Ok(());
                }
                return Err(Error::conflict(
                    "bucket table creation intent already exists",
                ));
            }
            tx.put_auto_rag_kv(&key, encoded)
        })
    }

    /// Clear an abandoned intent once any table matching it has been dropped.
    pub fn delete_bucket_creation_intent(&self, bucket: &str) -> Result<()> {
        self.engine
            .commit_auto_rag_tx(|tx| tx.delete_auto_rag_kv(&bucket_creation_key(bucket)))
    }

    /// Load durable bucket auto-index job state for `bucket`.
    pub fn get_bucket_job(&self, bucket: &str) -> Result<Option<BucketAutoIndexJobRecord>> {
        let snap = self.engine.store().snapshot()?;
        load_job_snap(&snap, bucket)
    }

    /// Persist durable bucket auto-index job state for `job.bucket`.
    pub fn put_bucket_job(&self, job: &BucketAutoIndexJobRecord) -> Result<()> {
        let key = job_key(&job.bucket);
        let encoded = encode_job_inline(job)?;
        let _rmw_guard = WORKER_RMW_LOCKS[policy_rmw_shard(&job.policy_id)].lock();
        self.engine.commit_auto_rag_tx(|tx| {
            super::publication::guard_bucket_stage(tx, &job.policy_id)?;
            tx.put_auto_rag_kv(&key, encoded)
        })
    }

    /// Compare and replace a job at the replicated metadata owner.
    pub fn compare_and_put_bucket_job(
        &self,
        expected: &BucketAutoIndexJobRecord,
        next: &BucketAutoIndexJobRecord,
    ) -> Result<()> {
        let key = job_key(&expected.bucket);
        let encoded = encode_job_inline(next)?;
        let _rmw_guard = WORKER_RMW_LOCKS[policy_rmw_shard(&expected.policy_id)].lock();
        self.engine.commit_auto_rag_tx(|tx| {
            super::publication::guard_bucket_stage(tx, &expected.policy_id)?;
            let current = tx.get(&key)?.ok_or(Error::NotFound)?;
            if decode_bucket_job(&current)? != *expected {
                return Err(Error::conflict("bucket auto-index generation changed"));
            }
            tx.put_auto_rag_kv(&key, encoded)
        })
    }

    /// List visible bucket auto-index job records.
    pub fn list_bucket_jobs(&self) -> Result<Vec<BucketAutoIndexJobRecord>> {
        let snap = self.engine.store().snapshot()?;
        super::store::scan_visible(&snap, AUTO_RAG_JOB_PREFIX, decode_bucket_job, |row| {
            &row.policy_id
        })
    }

    /// Delete durable bucket auto-index job state for `bucket`.
    pub fn delete_bucket_job(&self, bucket: &str) -> Result<()> {
        let key = job_key(bucket);
        self.engine.commit_auto_rag_tx(|tx| {
            super::publication::guard_bucket_stage(
                tx,
                &contracts::auto_rag::bucket_auto_index_policy_id(bucket)?,
            )?;
            if tx.contains_key(&key)? {
                tx.delete_auto_rag_kv(&key)?;
            }
            Ok(())
        })
    }

    /// Delete a policy and its `\x82rag_stats/`, `\x82rag_idx/`, `\x82rag_doc/`, and `\x82rag_dlq/`
    /// metadata in bounded batches so large corpora release all KV keys and slab extents cleanly.
    pub fn delete_policy(&self, policy_id: &str) -> Result<()> {
        let observed = self.get_policy(policy_id)?;
        self.delete_observed(policy_id, observed.as_ref())
    }

    pub fn delete_observed(&self, policy_id: &str, observed: Option<&AutoRagPolicy>) -> Result<()> {
        self.delete_guarded(policy_id, observed, None)
    }

    pub(super) fn delete_guarded(
        &self,
        policy_id: &str,
        observed: Option<&AutoRagPolicy>,
        stage: Option<(&str, &[u8; 32])>,
    ) -> Result<()> {
        let _guard = self.worker_lock.lock();
        let _rmw_guard = WORKER_RMW_LOCKS[policy_rmw_shard(policy_id)].lock();
        let guard = |tx: &mut crate::engine::write_tx::TableWriteTx| {
            if let Some((_, attempt)) = stage {
                super::publication::guard_attempt(tx, policy_id, attempt)?;
            } else {
                super::publication::require_idle(tx, policy_id)?;
            }
            super::worker::guard_policy(tx, policy_id, observed)
        };
        let batch_cap = (self.engine.store().limits().write_limit().operations / 2).max(16);
        let prefixes = [
            (idx_policy_prefix(policy_id), true),
            (doc_policy_prefix(policy_id), false),
            (dirty_policy_prefix(policy_id), false),
            (dlq_policy_prefix(policy_id), true),
        ];
        // Keep the tail in the same approval as the policy, owner and stats.
        // Only spill full cleanup batches when a large manifest exceeds the
        // existing transaction bound. Every batch compares the original policy.
        let mut batch = Vec::new();
        for (prefix, has_slab) in prefixes {
            loop {
                let snap = self.engine.store().snapshot()?;
                let mut more = false;
                scan_snapshot_prefix(&snap, &prefix, None, true, |k, v| {
                    if batch.len() >= batch_cap {
                        more = true;
                        return Ok(false);
                    }
                    batch.push((k.to_vec(), has_slab.then(|| v.to_vec())));
                    Ok(true)
                })?;
                drop(snap);
                if !more {
                    break;
                }
                self.engine.commit_auto_rag_tx(|tx| {
                    guard(tx)?;
                    let count = batch
                        .iter()
                        .filter(|(k, _)| k.starts_with(contracts::auto_rag::AUTO_RAG_DLQ_PREFIX))
                        .count();
                    if count > 0 {
                        let snap = tx.snapshot_ref().ok_or_else(|| {
                            Error::backend_message("auto-rag snapshot unavailable")
                        })?;
                        let mut stats = load_stats_snap(snap, policy_id)?;
                        remove_dlq_entries(&mut stats, count as u64);
                        tx.put_auto_rag_kv(&stats_key(policy_id), encode_stats_inline(&stats)?)?;
                    }
                    delete_policy_batch(tx, &batch)
                })?;
                batch.clear();
            }
        }
        self.engine.commit_auto_rag_tx(|tx| {
            guard(tx)?;
            delete_policy_batch(tx, &batch)?;
            if let Some((bucket, _)) = stage {
                tx.delete_auto_rag_kv(&super::publication::stage_key(policy_id))?;
                if tx.contains_key(&job_key(bucket))? {
                    tx.delete_auto_rag_kv(&job_key(bucket))?;
                }
            }
            tx.delete_auto_rag_kv(&policy_key(policy_id))?;
            tx.delete_auto_rag_kv(&stats_key(policy_id))?;
            let reservation_key = disabled_reservation_key(policy_id);
            if tx.contains_key(&reservation_key)? {
                tx.delete_auto_rag_kv(&reservation_key)?;
            }
            Ok(())
        })?;
        Ok(())
    }

    // A delete may predate table creation. Only a co-located catalog can
    // prove absence in the same ordered commit as the DLQ acknowledgement.
    pub(super) fn clear_absent_delete(
        &self,
        policy: &AutoRagPolicy,
        event: &AutoRagObjectEvent,
        key: &[u8],
        raw: &[u8],
    ) -> Result<()> {
        let id = &policy.policy_id;
        let _guard = WORKER_RMW_LOCKS[policy_rmw_shard(id)].lock();
        self.engine.commit_auto_rag_tx(|tx| {
            for absent in [
                crate::engine::global_table_name_key(&policy.target_table)?,
                super::store::idx_key_for_generation(id, 0, &event.bucket, &event.object_key),
                doc_key(id, 0, &event.object_key),
                job_key(&event.bucket),
            ] {
                if tx.contains_key(&absent)? {
                    return Err(Error::conflict(
                        "cannot prove Auto-RAG delete target absent",
                    ));
                }
                tx.guard_key(&absent, None)?;
            }
            super::publication::require_idle(tx, id)?;
            let snap = tx.snapshot_ref().ok_or(Error::NotFound)?;
            if super::store::load_policy_snap(snap, id)?.as_ref() != Some(policy) {
                return Err(PolicyRevisionSuperseded.into_error());
            }
            let mut stats = load_stats_snap(snap, id)?;
            tx.guard_key(&policy_key(id), None)?;
            let skey = stats_key(id);
            tx.guard_key(&skey, None)?;
            clear_replayed_entry(tx, &mut stats, key, blake3::hash(raw).as_bytes())?;
            stats.deleted_objects = stats.deleted_objects.saturating_add(1);
            stats.last_sync_ms = stats.last_sync_ms.max(event.timestamp_ms).max(now_ms());
            tx.put_auto_rag_kv(&skey, encode_stats_inline(&stats)?)
        })
    }
}

pub(super) fn clear_replayed_entry(
    tx: &mut crate::engine::write_tx::TableWriteTx,
    stats: &mut contracts::auto_rag::AutoRagStats,
    key: &[u8],
    expected: &[u8; 32],
) -> Result<()> {
    let raw = tx
        .get(key)?
        .ok_or_else(|| Error::conflict("Auto-RAG DLQ entry missing"))?;
    if blake3::hash(&raw).as_bytes() != expected {
        return Err(Error::conflict("Auto-RAG DLQ changed during recovery"));
    }
    tx.guard_key(key, None)?;
    release_slab_blob_tx(tx, Some(&raw))?;
    tx.delete_auto_rag_kv(key)?;
    remove_dlq_entries(stats, 1);
    Ok(())
}

fn remove_dlq_entries(stats: &mut contracts::auto_rag::AutoRagStats, count: u64) {
    stats.dlq_count = stats.dlq_count.saturating_sub(count);
    if stats.dlq_count == 0 {
        stats.last_error = None;
    }
}

fn delete_policy_batch(
    tx: &mut crate::engine::write_tx::TableWriteTx,
    batch: &[(Vec<u8>, Option<Vec<u8>>)],
) -> Result<()> {
    for (key, raw) in batch {
        release_slab_blob_tx(tx, raw.as_deref())?;
        tx.delete_auto_rag_kv(key)?;
    }
    Ok(())
}
