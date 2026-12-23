#![forbid(unsafe_code)]
//! Generation-aware Auto-RAG indexing, bounded manifest cleanup, key-ordered document
//! ETag scanning for reconciliation, and durable bucket auto-index job state persistence.

mod cleanup;

use super::{
    indexer::{AutoRagIndexer, PolicyRevisionSuperseded},
    publication::{self, Completion},
    store,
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
        bucket_auto_index_policy_id,
        codec::{decode_bucket_creation_intent, decode_bucket_job, encode_bucket_creation_intent},
    },
    table::{TableId, TableName},
};
use model::{Error, Result, io, time::now_ms};
use std::borrow::Cow;

pub struct StagedBackfillChunk {
    committed: Vec<ExecutedOutcome>,
    pub failed: u64,
}

impl AutoRagWorker {
    /// Persist a new disabled bucket policy and reserve its unused table name atomically.
    pub fn put_disabled_bucket_reservation(&self, policy: &AutoRagPolicy) -> Result<()> {
        if policy.enabled || policy.policy_id != bucket_auto_index_policy_id(&policy.source_bucket)?
        {
            return Err(Error::InvalidArgument(
                "invalid disabled bucket reservation".into(),
            ));
        }
        self.write_policy(policy, None, true, None)
    }

    /// Check whether this policy was created by disabling auto-index on an unused name.
    pub fn has_disabled_bucket_reservation(&self, policy_id: &str) -> Result<bool> {
        store::has_disabled_reservation_snap(&self.engine.store().snapshot()?, policy_id)
    }

    /// Look up the persisted [`DocChunkIndexRecord`] for `(policy_id, generation, bucket, object_key)`.
    pub fn get_index_record_for_generation(
        &self,
        policy_id: &str,
        generation: u64,
        bucket: &str,
        object_key: &str,
    ) -> Result<Option<DocChunkIndexRecord>> {
        store::load_idx_snap_for_generation(
            &self.engine.store().snapshot()?,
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

    /// Resolve the target schema once per page and cache derivations per observed format.
    pub fn backfill_can_skip<'a>(
        &self,
        policy: &'a AutoRagPolicy,
        target_table_id: TableId,
    ) -> Result<impl FnMut(&DocChunkIndexRecord, Option<&str>, &str, &str, u64) -> bool + 'a> {
        use super::chunker::ContentFormat as F;
        let schema = self.table_target.get_table_schema_by_id(target_table_id)?;
        let cdc = self.fastcdc;
        let mut derivations = [None; 4];
        Ok(
            move |record: &DocChunkIndexRecord,
                  content_type: Option<&str>,
                  key: &str,
                  etag: &str,
                  size: u64| {
                if size > policy.max_object_bytes || record.source_etag.as_deref() != Some(etag) {
                    return false;
                }
                let format = F::detect(content_type, key);
                let slot = match format {
                    F::Markdown => &mut derivations[0],
                    F::Json => &mut derivations[1],
                    F::Code => &mut derivations[2],
                    F::PlainText => &mut derivations[3],
                };
                let derivation = *slot.get_or_insert_with(|| {
                    contracts::auto_rag::DerivationFingerprint::new(
                        policy,
                        &schema,
                        format as u8,
                        Some(cdc),
                    )
                });
                record.permits_reuse(&policy.policy_id, &policy.source_bucket, key, derivation)
            },
        )
    }

    /// Visit persisted [`DocChunkIndexRecord`]s for `items` in order using one snapshot
    /// and a single reused generation-prefixed key buffer.
    pub fn visit_index_records_for_generation<T>(
        &self,
        policy_id: &str,
        generation: u64,
        bucket: &str,
        items: impl IntoIterator<Item = T>,
        mut key_of: impl FnMut(&T) -> &str,
        mut visit: impl FnMut(T, Option<DocChunkIndexRecord>) -> Result<()>,
    ) -> Result<()> {
        let mut iter = items.into_iter();
        let Some(first) = iter.next() else {
            return Ok(());
        };
        let snap = self.engine.store().snapshot()?;
        let slab = self.engine.slab_port();
        let mut key_buf = store::idx_generation_prefix(policy_id, generation);
        let prefix_len = key_buf.len();
        key_buf.reserve(blake3::OUT_LEN * 2);
        for item in std::iter::once(first).chain(iter) {
            let record = store::load_idx_snap_with_key(
                &snap,
                slab.as_ref(),
                &mut key_buf,
                prefix_len,
                bucket,
                key_of(&item),
            )?;
            visit(item, record)?;
        }
        Ok(())
    }

    /// Look up persisted [`DocChunkIndexRecord`]s for a batch of keys using a single snapshot.
    pub fn get_index_records_for_generation(
        &self,
        policy_id: &str,
        generation: u64,
        bucket: &str,
        object_keys: &[&str],
    ) -> Result<Vec<Option<DocChunkIndexRecord>>> {
        let mut out = Vec::with_capacity(object_keys.len());
        self.visit_index_records_for_generation(
            policy_id,
            generation,
            bucket,
            object_keys.iter().copied(),
            |key| *key,
            |_, record| {
                out.push(record);
                Ok(())
            },
        )?;
        Ok(out)
    }

    pub fn stage_backfill_chunk_for_generation(
        &self,
        policy: &AutoRagPolicy,
        items: Vec<AutoRagObjectEvent>,
        target_table_id: TableId,
        generation: u64,
        record_dlq_on_error: bool,
    ) -> Result<StagedBackfillChunk> {
        io::with_class(io::Class::Background, || {
            let mut result = StagedBackfillChunk {
                committed: Vec::with_capacity(items.len()),
                failed: 0,
            };
            for event in items {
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
                        prev_record: None,
                        now_ms: timestamp,
                    },
                    prev.map(Cow::Owned),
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

    /// Delete all `\x82rag_idx/` manifests (releasing any spilled slab extents), `\x82rag_doc/`
    /// and dirty entries belonging specifically to `(expected.policy_id, generation)` to EOF,
    /// rechecking publication idleness and retiring generation identity on every commit.
    pub fn delete_generation_manifests(
        &self,
        expected: &BucketAutoIndexJobRecord,
        generation: u64,
        table_id: TableId,
    ) -> Result<usize> {
        self.clean_generation_manifests(
            expected,
            generation,
            table_id,
            cleanup::CleanupBudget::UNBOUNDED,
            None,
        )
        .map(|p| p.deleted_rows)
    }

    /// Execute one bounded retiring-generation cleanup step under `CleanupBudget::BACKGROUND`.
    /// Returns `(complete, deleted_rows)`. `cursor` is an opaque volatile scan hint.
    pub fn step_generation_manifest_cleanup(
        &self,
        expected: &BucketAutoIndexJobRecord,
        generation: u64,
        table_id: TableId,
        cursor: &mut Option<Vec<u8>>,
    ) -> Result<(bool, usize)> {
        let initial = cursor.as_deref().and_then(cleanup::CleanupCursor::decode);
        let progress = self.clean_generation_manifests(
            expected,
            generation,
            table_id,
            cleanup::CleanupBudget::BACKGROUND,
            initial,
        )?;
        *cursor = progress
            .next_cursor
            .as_ref()
            .map(cleanup::CleanupCursor::encode);
        Ok((progress.complete, progress.deleted_rows))
    }

    fn clean_generation_manifests(
        &self,
        expected: &BucketAutoIndexJobRecord,
        generation: u64,
        table_id: TableId,
        budget: cleanup::CleanupBudget,
        cursor: Option<cleanup::CleanupCursor>,
    ) -> Result<cleanup::CleanupProgress> {
        let job_key = store::job_key(&expected.bucket);
        let policy_id = expected.policy_id.as_str();
        cleanup::delete_bounded(
            &self.engine,
            policy_id,
            Some(generation),
            budget,
            cursor,
            |tx| {
                publication::require_idle(tx, policy_id)?;
                let raw = tx
                    .get(&job_key)?
                    .ok_or_else(|| Error::conflict("bucket auto-index job missing"))?;
                let current = decode_bucket_job(&raw)?;
                if !current.owned
                    || current.policy_id != expected.policy_id
                    || current.bucket != expected.bucket
                    || current.target_table != expected.target_table
                    || current.active_generation == generation
                    || current.active_table_id == table_id
                    || current
                        .pending_generation
                        .as_ref()
                        .is_some_and(|p| p.generation == generation || p.table_id == table_id)
                    || !current.retiring_generations.iter().any(|r| {
                        r.owned
                            && r.generation == generation
                            && r.table_id == table_id
                            && r.state == contracts::auto_rag::GenerationRetirement::Retiring
                    })
                {
                    return Err(Error::conflict(
                        "retiring auto-index generation identity changed",
                    ));
                }
                tx.guard_key(&job_key, None)
            },
            |_| Ok(()),
            Some(policy_rmw_shard(policy_id)),
        )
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
        let prefix = store::doc_generation_prefix(policy_id, generation);
        let start_after = after_key.map(|k| store::doc_key(policy_id, generation, k));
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
            let meta = store::decode_doc_meta_inline(v)?;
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
        self.engine.store().snapshot()?.get_with(
            &store::bucket_creation_key(bucket),
            decode_bucket_creation_intent,
        )
    }

    /// Persist the creation intent before attempting catalog DDL.
    pub fn put_bucket_creation_intent(
        &self,
        bucket: &str,
        intent: &BucketAutoIndexCreationIntent,
    ) -> Result<()> {
        let key = store::bucket_creation_key(bucket);
        let encoded = encode_bucket_creation_intent(intent)?;
        self.engine.commit_auto_rag_tx(|tx| {
            publication::guard_bucket_stage(tx, &bucket_auto_index_policy_id(bucket)?)?;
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
            .commit_auto_rag_tx(|tx| tx.delete_auto_rag_kv(&store::bucket_creation_key(bucket)))
    }

    /// Load durable bucket auto-index job state for `bucket`.
    pub fn get_bucket_job(&self, bucket: &str) -> Result<Option<BucketAutoIndexJobRecord>> {
        store::load_job_snap(&self.engine.store().snapshot()?, bucket)
    }

    /// Persist durable bucket auto-index job state for `job.bucket`.
    pub fn put_bucket_job(&self, job: &BucketAutoIndexJobRecord) -> Result<()> {
        let key = store::job_key(&job.bucket);
        let encoded = store::encode_job_inline(job)?;
        let _rmw_guard = WORKER_RMW_LOCKS[policy_rmw_shard(&job.policy_id)].lock();
        self.engine.commit_auto_rag_tx(|tx| {
            publication::guard_bucket_stage(tx, &job.policy_id)?;
            tx.put_auto_rag_kv(&key, encoded)
        })
    }

    /// Compare and replace a job at the replicated metadata owner.
    pub fn compare_and_put_bucket_job(
        &self,
        expected: &BucketAutoIndexJobRecord,
        next: &BucketAutoIndexJobRecord,
    ) -> Result<()> {
        let key = store::job_key(&expected.bucket);
        let encoded = store::encode_job_inline(next)?;
        let _rmw_guard = WORKER_RMW_LOCKS[policy_rmw_shard(&expected.policy_id)].lock();
        self.engine.commit_auto_rag_tx(|tx| {
            publication::guard_bucket_stage(tx, &expected.policy_id)?;
            let current = tx.get(&key)?.ok_or(Error::NotFound)?;
            if decode_bucket_job(&current)? != *expected {
                return Err(Error::conflict("bucket auto-index generation changed"));
            }
            tx.put_auto_rag_kv(&key, encoded)
        })
    }

    /// List visible bucket auto-index job records.
    pub fn list_bucket_jobs(&self) -> Result<Vec<BucketAutoIndexJobRecord>> {
        store::scan_visible(
            &self.engine.store().snapshot()?,
            AUTO_RAG_JOB_PREFIX,
            decode_bucket_job,
            |row| &row.policy_id,
        )
    }

    /// List one bounded physical-key page of visible bucket auto-index jobs.
    pub fn list_bucket_jobs_page(
        &self,
        after_key: Option<&[u8]>,
        limit: usize,
    ) -> Result<super::worker::VisiblePage<BucketAutoIndexJobRecord>> {
        let snap = self.engine.store().snapshot()?;
        store::scan_visible_page(
            &snap,
            AUTO_RAG_JOB_PREFIX,
            after_key,
            limit,
            decode_bucket_job,
            |row| &row.policy_id,
        )
    }

    /// Delete durable bucket auto-index job state for `bucket`.
    pub fn delete_bucket_job(&self, bucket: &str) -> Result<()> {
        let key = store::job_key(bucket);
        self.engine.commit_auto_rag_tx(|tx| {
            publication::guard_bucket_stage(tx, &bucket_auto_index_policy_id(bucket)?)?;
            cleanup::delete_if_present(tx, &key)
        })
    }

    /// Delete a policy and its `\x82rag_stats/`, `\x82rag_idx/`, `\x82rag_doc/`, and `\x82rag_dlq/`
    /// metadata in bounded batches so large corpora release all KV keys and slab extents cleanly.
    pub fn delete_policy(&self, policy_id: &str) -> Result<()> {
        self.delete_observed(policy_id, self.get_policy(policy_id)?.as_ref())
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
        // Keep the tail in the same approval as the policy, owner and stats.
        // Only spill full cleanup batches when a large manifest exceeds the
        // existing transaction bound. Every batch compares the original policy.
        cleanup::delete_bounded(
            &self.engine,
            policy_id,
            None,
            cleanup::CleanupBudget::UNBOUNDED,
            None,
            |tx| {
                if let Some((_, attempt)) = stage {
                    publication::guard_attempt(tx, policy_id, attempt)?;
                } else {
                    publication::require_idle(tx, policy_id)?;
                }
                super::worker::guard_policy(tx, policy_id, observed)
            },
            |tx| {
                if let Some((bucket, _)) = stage {
                    tx.delete_auto_rag_kv(&publication::stage_key(policy_id))?;
                    cleanup::delete_if_present(tx, &store::job_key(bucket))?;
                }
                tx.delete_auto_rag_kv(&store::policy_key(policy_id))?;
                tx.delete_auto_rag_kv(&store::stats_key(policy_id))?;
                cleanup::delete_if_present(tx, &store::disabled_reservation_key(policy_id))
            },
            None,
        )
        .map(|_| ())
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
                store::idx_key_for_generation(id, 0, &event.bucket, &event.object_key),
                store::doc_key(id, 0, &event.object_key),
                store::job_key(&event.bucket),
            ] {
                if tx.contains_key(&absent)? {
                    return Err(Error::conflict(
                        "cannot prove Auto-RAG delete target absent",
                    ));
                }
                tx.guard_key(&absent, None)?;
            }
            publication::require_idle(tx, id)?;
            let snap = tx.snapshot_ref().ok_or(Error::NotFound)?;
            if store::load_policy_snap(snap, id)?.as_ref() != Some(policy) {
                return Err(PolicyRevisionSuperseded.into_error());
            }
            let mut stats = store::load_stats_snap(snap, id)?;
            tx.guard_key(&store::policy_key(id), None)?;
            let skey = store::stats_key(id);
            tx.guard_key(&skey, None)?;
            clear_replayed_entry(tx, &mut stats, key, blake3::hash(raw).as_bytes())?;
            stats.deleted_objects = stats.deleted_objects.saturating_add(1);
            stats.last_sync_ms = stats.last_sync_ms.max(event.timestamp_ms).max(now_ms());
            tx.put_auto_rag_kv(&skey, store::encode_stats_inline(&stats)?)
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
    cleanup::remove_dlq_entries(stats, 1);
    Ok(())
}
