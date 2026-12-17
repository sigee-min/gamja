#![forbid(unsafe_code)]
//! Async P2 Auto-RAG outbox consumer, persistent `\x82rag_dlq/` failure queue,
//! DLQ replay, and atomic `DeleteObject` cleanup.

use crate::engine::store_io::scan_snapshot_prefix;
use crate::{
    auto_rag::{
        indexer::{
            AutoRagTableTarget, DEFAULT_EMBED_BATCH_SIZE, Embedder, PolicyRevisionSuperseded,
        },
        publication::Completion,
        store::{
            bucket_creation_key, disabled_reservation_key, dlq_identity, dlq_key, dlq_prefix,
            encode_job_inline, encode_policy_inline, encode_stats_inline, encode_tagged_dlq,
            job_key, list_dlq_page, list_policy_dlq_page, load_idx_snap, load_policy_snap,
            load_stats_snap, next_dlq_policy, policy_key, read_tagged_dlq_snap, stats_key,
            validate_dlq_entry_key,
        },
    },
    engine::TableEngine,
};
use contracts::auto_rag::{
    AUTO_RAG_POLICY_PREFIX, AutoRagDlqEntry, AutoRagDlqPage, AutoRagObjectEvent, AutoRagPolicy,
    AutoRagPolicyDlqPage, AutoRagStats, AutoRagStatusReply, BucketAutoIndexJobRecord,
    DLQ_PAGE_SIZE, DocChunkIndexRecord,
    codec::{AutoRagDlqRecord, DlqSource, bound_dlq_error, decode_policy},
    is_bucket_auto_index_policy_id,
};
#[cfg(test)]
use contracts::events::CloudEvent;
use model::{
    CachePadded, Error, Result,
    cdc::FastCdcParams,
    hash::{FxIntHasher, splitmix64},
    io,
    time::now_ms,
};
use parking_lot::Mutex;
use std::{hash::Hasher, sync::Arc};

const WORKER_RMW_LOCK_SHARDS: usize = 64;
pub(super) static WORKER_RMW_LOCKS: [CachePadded<Mutex<()>>; WORKER_RMW_LOCK_SHARDS] =
    [const { CachePadded::new(Mutex::new(())) }; WORKER_RMW_LOCK_SHARDS];

pub(super) fn policy_rmw_shard(policy_id: &str) -> usize {
    let mut hasher = FxIntHasher::default();
    hasher.write(policy_id.as_bytes());
    (splitmix64(hasher.finish()) as usize) & (WORKER_RMW_LOCK_SHARDS - 1)
}

/// Outcome of processing a single object event against one matching [`AutoRagPolicy`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AutoRagProcessOutcome {
    pub policy_id: String,
    pub succeeded: bool,
    pub indexed_chunks: u64,
    pub skipped_unchanged_chunks: u64,
    pub deleted_chunks: u64,
    /// Present when the failed event was durably recorded for replay.
    pub dlq_entry_id: Option<String>,
    /// Processing error, or the encoding error if a failed event cannot be recorded.
    pub error: Option<String>,
}

impl AutoRagProcessOutcome {
    pub(super) fn succeeded(policy_id: String, executed: &ExecutedOutcome) -> Self {
        Self {
            policy_id,
            succeeded: true,
            indexed_chunks: executed.indexed_chunks,
            skipped_unchanged_chunks: executed.skipped_unchanged_chunks,
            deleted_chunks: executed.deleted_chunks,
            dlq_entry_id: None,
            error: None,
        }
    }

    pub(super) fn failed(policy_id: String, dlq_entry_id: Option<String>, error: String) -> Self {
        Self {
            policy_id,
            succeeded: false,
            indexed_chunks: 0,
            skipped_unchanged_chunks: 0,
            deleted_chunks: 0,
            dlq_entry_id,
            error: Some(error),
        }
    }
}

pub(super) enum NormalErrorAction {
    /// Caller already holds `worker_lock`; propagate DLQ commit errors.
    RecordDlqLocked,
    /// Acquire `worker_lock` to record DLQ; fall back to the original error if DLQ commit fails.
    RecordDlqBestEffort,
    /// Return a failed outcome without recording a DLQ entry.
    ReturnOutcome,
}

/// Summary returned by [`AutoRagWorker::replay_dlq`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReplayDlqReport {
    pub attempted: usize,
    pub recovered: usize,
    pub still_failing: usize,
}

/// Pure async/offline P2 consumer driving Auto-RAG indexing, atomic deletes, and DLQ replay.
#[derive(Clone)]
pub struct AutoRagWorker {
    pub(super) source: Option<Arc<dyn super::SourceAuthority>>,
    pub(super) dataset: Option<model::DatasetId>,
    pub(super) engine: TableEngine,
    pub(super) table_target: Arc<dyn AutoRagTableTarget>,
    pub(super) embedder: Option<Arc<dyn Embedder>>,
    pub(super) fastcdc: FastCdcParams,
    pub(super) embed_batch_size: usize,
    pub(super) worker_lock: Arc<Mutex<()>>,
}

impl AutoRagWorker {
    /// Create a worker wired with a custom [`Embedder`] (Mode 1 or Mode 2).
    pub fn new(engine: TableEngine, embedder: Arc<dyn Embedder>) -> Self {
        Self {
            embedder: Some(embedder),
            ..Self::zero_egress(engine)
        }
    }
    pub fn zero_egress(engine: TableEngine) -> Self {
        let table_target: Arc<dyn AutoRagTableTarget> = Arc::new(engine.clone());
        Self {
            source: None,
            dataset: None,
            engine,
            table_target,
            embedder: None,
            fastcdc: FastCdcParams::default(),
            embed_batch_size: DEFAULT_EMBED_BATCH_SIZE,
            worker_lock: Arc::new(Mutex::new(())),
        }
    }

    /// Route target table schema lookups and chunk writes through `target` (e.g. a multi-shard
    /// `MicroStoreTableRouter`) while storing policy/stats/idx/DLQ state on this worker's shard.
    pub fn with_table_target(mut self, target: Arc<dyn AutoRagTableTarget>) -> Self {
        self.table_target = target;
        self
    }

    /// Override FastCDC source chunk boundaries (useful for tests and tuned corpora).
    pub fn with_fastcdc_params(mut self, params: FastCdcParams) -> Self {
        self.fastcdc = params;
        self
    }

    /// Override bounded dense embedding batch size.
    pub fn with_embed_batch_size(mut self, batch_size: usize) -> Self {
        self.embed_batch_size = batch_size.max(1);
        self
    }

    /// Persist or update a validated [`AutoRagPolicy`] under `\x82rag_policy/`.
    pub fn upsert_policy(&self, policy: &AutoRagPolicy) -> Result<()> {
        self.write_policy(policy, None, false, None)
    }

    /// Compare the policy observed by the agent inside the publication transaction.
    pub fn replace_policy(
        &self,
        policy: &AutoRagPolicy,
        observed: Option<&AutoRagPolicy>,
    ) -> Result<()> {
        self.write_policy(policy, None, false, observed)
    }

    /// Checkpoint bucket policy and generation routing in the same metadata transaction.
    pub fn put_bucket_policy_and_job(
        &self,
        policy: &AutoRagPolicy,
        job: &BucketAutoIndexJobRecord,
        observed: Option<&AutoRagPolicy>,
    ) -> Result<()> {
        if job.policy_id != policy.policy_id
            || job.bucket != policy.source_bucket
            || job.target_table != policy.target_table
        {
            return Err(Error::InvalidArgument(
                "bucket job does not match policy".into(),
            ));
        }
        self.write_policy(policy, Some(job), false, observed)
    }

    pub(super) fn write_policy(
        &self,
        policy: &AutoRagPolicy,
        job: Option<&BucketAutoIndexJobRecord>,
        reserve_target: bool,
        observed: Option<&AutoRagPolicy>,
    ) -> Result<()> {
        let encoded_job = job
            .map(|job| {
                Ok::<_, Error>((
                    job_key(&job.bucket),
                    encode_job_inline(job)?,
                    bucket_creation_key(&job.bucket),
                ))
            })
            .transpose()?;
        policy.validate()?;
        let _guard = self.worker_lock.lock();
        let _rmw_guard = WORKER_RMW_LOCKS[policy_rmw_shard(&policy.policy_id)].lock();
        let pkey = policy_key(&policy.policy_id);
        let skey = stats_key(&policy.policy_id);
        let encoded_policy = encode_policy_inline(policy)?;
        let encoded_stats = encode_stats_inline(&AutoRagStats {
            policy_id: policy.policy_id.clone(),
            ..AutoRagStats::default()
        })?;
        self.engine.commit_auto_rag_tx(|tx| {
            super::publication::require_idle(tx, &policy.policy_id)?;
            guard_policy(tx, &policy.policy_id, observed)?;
            tx.put_auto_rag_kv(&pkey, encoded_policy)?;
            if reserve_target {
                tx.put_auto_rag_kv(&disabled_reservation_key(&policy.policy_id), Vec::new())?;
            }
            if let Some((key, encoded, creation_key)) = encoded_job {
                tx.put_auto_rag_kv(&key, encoded)?;
                if tx.contains_key(&creation_key)? {
                    tx.delete_auto_rag_kv(&creation_key)?;
                }
                let reservation_key = disabled_reservation_key(&policy.policy_id);
                // Empty marks an ordinary disabled reservation. A stack stamp
                // continues to fence the original table incarnation after edits.
                if tx.get(&reservation_key)?.is_some_and(|v| v.is_empty()) {
                    tx.delete_auto_rag_kv(&reservation_key)?;
                }
            }
            if !tx.contains_key(&skey)? {
                tx.put_auto_rag_kv(&skey, encoded_stats)?;
            }
            Ok(())
        })?;
        Ok(())
    }

    /// Load a single policy by `policy_id`.
    pub fn get_policy(&self, policy_id: &str) -> Result<Option<AutoRagPolicy>> {
        let snap = self.engine.store().snapshot()?;
        load_policy_snap(&snap, policy_id)
    }

    /// Only source-bound, enabled policies may register for events.
    pub fn subscribed_policies(&self) -> Result<Vec<AutoRagPolicy>> {
        let snap = self.engine.store().snapshot()?;
        let mut policies = Vec::new();
        scan_snapshot_prefix(&snap, AUTO_RAG_POLICY_PREFIX, None, true, |key, raw| {
            let policy = decode_policy(raw)?;
            if key != policy_key(&policy.policy_id) {
                return Err(Error::corruption("Auto-RAG identity mismatch"));
            }
            if policy.enabled
                && policy.source_owner.is_some()
                && !super::store::staged(&snap, &policy.policy_id)?
            {
                policies.push(policy);
            }
            Ok(true)
        })?;
        Ok(policies)
    }

    /// List visible Auto-RAG policies.
    pub fn list_policies(&self) -> Result<Vec<AutoRagPolicy>> {
        let snap = self.engine.store().snapshot()?;
        super::store::scan_visible(&snap, AUTO_RAG_POLICY_PREFIX, decode_policy, |row| {
            &row.policy_id
        })
    }

    /// Return current [`AutoRagStats`] for `policy_id`.
    pub fn stats(&self, policy_id: &str) -> Result<AutoRagStats> {
        let snap = self.engine.store().snapshot()?;
        load_stats_snap(&snap, policy_id)
    }

    /// List one page of pending DLQ summaries in key order.
    pub fn list_dlq(
        &self,
        policy_id: Option<&str>,
        limit: usize,
        after: Option<&str>,
    ) -> Result<AutoRagDlqPage> {
        let snap = self.engine.store().snapshot()?;
        list_dlq_page(
            &snap,
            self.engine.slab_port().as_ref(),
            policy_id,
            limit,
            after,
        )
    }

    /// Read policy resources and a DLQ page from the same storage snapshot.
    pub fn list_policy_dlq(
        &self,
        policy_id: &str,
        limit: usize,
        after: Option<&str>,
    ) -> Result<AutoRagPolicyDlqPage> {
        list_policy_dlq_page(
            &self.engine.store().snapshot()?,
            self.engine.slab_port().as_ref(),
            policy_id,
            limit,
            after,
        )
    }

    /// Find the next policy with pending DLQ entries in key order.
    pub fn next_dlq_policy(&self, after_policy: Option<&str>) -> Result<Option<String>> {
        next_dlq_policy(&self.engine.store().snapshot()?, after_policy)
    }

    /// Fetch policy, cumulative stats, and the first page of pending DLQ entries.
    pub fn status(&self, policy_id: &str) -> Result<AutoRagStatusReply> {
        let snap = self.engine.store().snapshot()?;
        let policy = load_policy_snap(&snap, policy_id)?.ok_or(Error::NotFound)?;
        let stats = load_stats_snap(&snap, policy_id)?;
        let page = list_dlq_page(
            &snap,
            self.engine.slab_port().as_ref(),
            Some(policy_id),
            DLQ_PAGE_SIZE,
            None,
        )?;
        Ok(AutoRagStatusReply {
            policy,
            stats,
            dlq_entries: page.entries,
            dlq_next_cursor: page.next_cursor,
        })
    }

    /// Look up the persisted [`DocChunkIndexRecord`] for `(policy_id, bucket, object_key)`.
    pub fn get_index_record(
        &self,
        policy_id: &str,
        bucket: &str,
        object_key: &str,
    ) -> Result<Option<DocChunkIndexRecord>> {
        let snap = self.engine.store().snapshot()?;
        load_idx_snap(
            &snap,
            self.engine.slab_port().as_ref(),
            policy_id,
            bucket,
            object_key,
        )
    }

    /// Process a canonical [`CloudEvent`] asynchronously under `io::Class::Background` (`P2`)
    /// for every matching policy using this worker's configured embedder (single-embedder tests).
    #[cfg(test)]
    pub fn process_cloud_event(
        &self,
        event: &CloudEvent,
        payload: Option<&[u8]>,
    ) -> Result<Vec<AutoRagProcessOutcome>> {
        let obj_evt = AutoRagObjectEvent::from_cloud_event(event, payload.map(<[u8]>::to_vec))?;
        obj_evt.validate()?;
        let policies = self.list_policies()?;
        let mut outcomes = Vec::new();
        for policy in &policies {
            if let Some(outcome) = self.process_event_for_policy(policy, &obj_evt)? {
                outcomes.push(outcome);
            }
        }
        Ok(outcomes)
    }

    /// Process an [`AutoRagObjectEvent`] for a single [`AutoRagPolicy`] under
    /// `io::Class::Background` (`P2`).
    ///
    /// Returns `Ok(None)` when `policy` does not match `event.bucket`/`event.object_key`,
    /// guaranteeing one event is never re-expanded to unrelated policies.
    pub fn process_event_for_policy(
        &self,
        policy: &AutoRagPolicy,
        event: &AutoRagObjectEvent,
    ) -> Result<Option<AutoRagProcessOutcome>> {
        event.validate()?;
        if !policy.matches_object(&event.bucket, &event.object_key) {
            return Ok(None);
        }
        io::with_class(io::Class::Background, || {
            let _guard = self.worker_lock.lock();
            self.complete_policy_event_for_generation(
                policy,
                event,
                None,
                0,
                NormalErrorAction::RecordDlqLocked,
            )
            .map(Some)
        })
    }

    /// Record a pre-execution failure for a matching [`AutoRagPolicy`] into `\x82rag_dlq/`
    /// and update its failure counters without invoking the indexer or embedder.
    pub fn record_policy_failure(
        &self,
        policy: &AutoRagPolicy,
        event: &AutoRagObjectEvent,
        err: &Error,
    ) -> Result<AutoRagProcessOutcome> {
        event.validate()?;
        io::with_class(io::Class::Background, || {
            let _guard = self.worker_lock.lock();
            self.record_policy_error_locked(policy, event, err)
        })
    }

    /// Replay pending `\x82rag_dlq/` entries (bounded by `limit`) and clear recovered items.
    pub fn replay_dlq(&self, policy_id: Option<&str>, limit: usize) -> Result<ReplayDlqReport> {
        self.replay_dlq_filtered(policy_id, None, limit)
    }

    /// Replay pending `\x82rag_dlq/` entries for `policy_id` optionally restricted to `entry_id`.
    pub fn replay_dlq_filtered(
        &self,
        policy_id: Option<&str>,
        entry_id: Option<&str>,
        limit: usize,
    ) -> Result<ReplayDlqReport> {
        self.replay_checked(policy_id, entry_id, limit, None)
    }

    pub fn replay_checked(
        &self,
        policy_id: Option<&str>,
        entry_id: Option<&str>,
        limit: usize,
        expected: Option<&contracts::auto_rag::PolicyBinding>,
    ) -> Result<ReplayDlqReport> {
        if limit == 0 {
            return Err(Error::InvalidArgument(
                "replay_dlq limit must be >= 1".into(),
            ));
        }
        io::with_class(io::Class::Background, || {
            let _guard = self.worker_lock.lock();
            let mut report = ReplayDlqReport::default();
            if let (Some(policy), Some(entry)) = (policy_id, entry_id) {
                let key = dlq_key(policy, entry);
                let raw = self
                    .engine
                    .store()
                    .snapshot()?
                    .get(&key)?
                    .ok_or(Error::NotFound)?;
                self.replay_record(&key, &raw, &mut report, expected)?;
                return Ok(report);
            }
            let prefix = dlq_prefix(policy_id);
            let mut after = None;
            while report.attempted < limit {
                let count = if entry_id.is_some() {
                    DLQ_PAGE_SIZE
                } else {
                    DLQ_PAGE_SIZE.min(limit - report.attempted)
                };
                let page = self.engine.store().snapshot()?.scan_prefix(
                    &prefix,
                    after.as_deref(),
                    count,
                )?;
                for (key, raw) in &page.entries {
                    if entry_id.is_none() || entry_id == Some(dlq_identity(key)?.1) {
                        self.replay_record(key, raw, &mut report, expected)?;
                        if report.attempted == limit {
                            break;
                        }
                    }
                }
                after = page.next_cursor.clone();
                if after.is_none() {
                    break;
                }
            }
            if entry_id.is_some() && report.attempted == 0 {
                return Err(Error::NotFound);
            }
            Ok(report)
        })
    }

    fn replay_record(
        &self,
        key: &[u8],
        raw: &[u8],
        report: &mut ReplayDlqReport,
        expected: Option<&contracts::auto_rag::PolicyBinding>,
    ) -> Result<()> {
        let (policy_id, entry_id) = dlq_identity(key)?;
        report.attempted += 1;
        let Some(policy) = self.get_policy(policy_id)? else {
            report.still_failing += 1;
            return Ok(());
        };
        if let Some(binding) = expected {
            binding.check(&policy)?;
        }
        let mut rec = read_tagged_dlq_snap(self.engine.slab_port().as_ref(), raw)?;
        validate_dlq_entry_key(key, &rec.entry)?;
        let bucket = is_bucket_auto_index_policy_id(policy_id);
        let dataset = match rec.source {
            DlqSource::Catalog { dataset, revision }
                if self.has_source()
                    && dataset.0 != 0
                    && self.source_revision(&rec.event)? >= revision =>
            {
                Some(dataset)
            }
            DlqSource::Offline if !self.has_source() && !bucket => None,
            _ => {
                report.still_failing += 1;
                return Ok(());
            }
        };
        if !policy.matches_object(&rec.event.bucket, &rec.event.object_key)
            || (bucket && dlq_entry_id(&policy, &rec.event.event_id)? != entry_id)
        {
            report.still_failing += 1;
            return Ok(());
        }
        let (target, generation) = if bucket {
            let Some(job) = self.get_bucket_job(&policy.source_bucket)?.filter(|j| {
                j.policy_id == policy_id
                    && j.active_provider_fingerprint == policy.provider_fingerprint()
            }) else {
                report.still_failing += 1;
                return Ok(());
            };
            (Some(job.active_table_id), job.active_generation)
        } else {
            (None, 0)
        };
        let worker = self.clone().with_dataset(dataset);
        for pass in 0..2 {
            let completion = Completion::Replay {
                entry_id: entry_id.to_owned(),
                expected: *blake3::hash(raw).as_bytes(),
            };
            // Reobserve once if the source moved on either side of the CAS.
            // Propagate finish errors without rewriting the reserved DLQ row.
            match worker.execute_policy_event_for_generation(
                &policy, &rec.event, target, generation, completion,
            ) {
                Ok(success) => {
                    if worker.finish_publication(&success.intent)? {
                        report.recovered += 1;
                    } else if pass == 0 {
                        continue;
                    } else {
                        report.still_failing += 1;
                    }
                }
                Err(Error::Conflict(ref reason))
                    if pass == 0 && reason == super::publication::source::SOURCE_CHANGED =>
                {
                    continue;
                }
                Err(Error::NotFound)
                    if !self.has_source()
                        && rec.event.kind == contracts::auto_rag::AutoRagEventKind::Delete
                        && self.table_target.publication_owner().is_ok_and(|target| {
                            Arc::ptr_eq(target.store(), self.engine.store())
                        }) =>
                {
                    self.clear_absent_delete(&policy, &rec.event, key, raw)?;
                    report.recovered += 1;
                }
                Err(err) if PolicyRevisionSuperseded::is_err(&err) => return Err(err),
                Err(err) => {
                    rec.entry.retry_count = rec.entry.retry_count.saturating_add(1);
                    rec.entry.error = bound_dlq_error(&err.to_string());
                    rec.entry.failed_at_ms = now_ms();
                    self.commit_dlq_failure(&policy, &rec, Some(raw))?;
                    report.still_failing += 1;
                }
            }
            break;
        }
        Ok(())
    }

    pub(super) fn record_policy_error_locked(
        &self,
        policy: &AutoRagPolicy,
        event: &AutoRagObjectEvent,
        err: &Error,
    ) -> Result<AutoRagProcessOutcome> {
        let entry_id = dlq_entry_id(policy, &event.event_id)?;
        let mut dlq_rec = AutoRagDlqRecord::bounded(
            AutoRagDlqEntry {
                entry_id: entry_id.clone(),
                policy_id: policy.policy_id.clone(),
                event_type: event.kind.as_str().to_owned(),
                bucket: event.bucket.clone(),
                object_key: event.object_key.clone(),
                error: err.to_string(),
                retry_count: 0,
                failed_at_ms: now_ms(),
            },
            event.clone(),
        )?;
        if self.source.is_some() {
            if let Some(dataset) = self.dataset {
                dlq_rec.source = DlqSource::Catalog {
                    dataset,
                    revision: self.source_revision(event)?,
                };
            }
            dlq_rec.event.payload = None;
            dlq_rec.event.source_chunks = None;
        } else {
            dlq_rec.source = DlqSource::Offline;
        }
        self.commit_dlq_failure(policy, &dlq_rec, None)?;
        Ok(AutoRagProcessOutcome::failed(
            policy.policy_id.clone(),
            Some(entry_id),
            dlq_rec.entry.error,
        ))
    }

    /// First delivery wins while pending. A retry can replace only the exact
    /// record it read, never resurrecting a concurrently recovered entry.
    fn commit_dlq_failure(
        &self,
        policy: &AutoRagPolicy,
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
            guard_policy(tx, policy_id, Some(policy))?;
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

/// The canonical policy bytes include the policy ID and revision timestamps.
/// Hash the entire revision so even same-tick edits have distinct namespaces.
fn dlq_entry_id(policy: &AutoRagPolicy, event_id: &str) -> Result<String> {
    let revision = blake3::hash(&encode_policy_inline(policy)?);
    let digest = blake3::keyed_hash(revision.as_bytes(), event_id.as_bytes());
    Ok(model::hex::encode(digest.as_bytes()))
}

pub(super) struct ExecutedOutcome {
    pub(super) intent: super::publication::ActiveIntent,
    pub(super) indexed_chunks: u64,
    pub(super) skipped_unchanged_chunks: u64,
    pub(super) deleted_chunks: u64,
}

pub(super) fn guard_policy(
    tx: &mut crate::engine::write_tx::TableWriteTx,
    id: &str,
    observed: Option<&AutoRagPolicy>,
) -> Result<()> {
    let key = policy_key(id);
    let current = tx.get(&key)?.as_deref().map(decode_policy).transpose()?;
    if current.as_ref() != observed {
        return Err(PolicyRevisionSuperseded.into_error());
    }
    tx.guard_key(&key, None)
}

#[cfg(test)]
mod dlq_tests {
    use super::*;
    use crate::test_support::{K4TableCluster, slab_live_extent_count};
    use contracts::auto_rag::{
        AUTO_RAG_DLQ_PREFIX, AutoRagEventKind, CreateAutoRagPolicyReq, DLQ_PAGE_SIZE,
    };
    use std::sync::Barrier;

    fn admit(
        worker: &AutoRagWorker,
        policy: &AutoRagPolicy,
        event: &AutoRagObjectEvent,
    ) -> Result<String> {
        Ok(worker
            .record_policy_failure(policy, event, &Error::backend_message("offline"))?
            .dlq_entry_id
            .expect("failed delivery"))
    }

    fn check(worker: &AutoRagWorker, policy_id: &str, pending: u64, failures: u64) -> Result<()> {
        let page = worker.list_dlq(Some(policy_id), DLQ_PAGE_SIZE, None)?;
        let stats = worker.stats(policy_id)?;
        assert_eq!(page.entries.len() as u64, pending);
        assert_eq!((stats.dlq_count, stats.failed_events), (pending, failures));
        Ok(())
    }

    #[test]
    fn pending_identity_survives_concurrent_delivery_restart_and_promotion() -> Result<()> {
        let mut cluster = K4TableCluster::new("dlq-identity")?;
        assert!(cluster.shard_count() >= 4);
        let mut policy = CreateAutoRagPolicyReq {
            policy_id: "lichen-census".into(),
            source_bucket: "herbarium".into(),
            prefix_filter: String::new(),
            target_table: "specimen_archive".into(),
            vector_index_name: None,
            sparse_index_name: None,
            chunk_tokens: 64,
            chunk_overlap: 8,
            sparse_bm25: true,
            provider_id: None,
            max_object_bytes: 4 << 20,
            enabled: true,
        }
        .into_policy(17)?;
        policy.binding = Some(contracts::auto_rag::PolicyBinding::new(
            contracts::auto_rag::PolicyOwner::Operator,
        )?);
        let pid = &policy.policy_id;
        let event = AutoRagObjectEvent {
            event_id: "rural-survey-78".into(),
            kind: AutoRagEventKind::Delete,
            bucket: policy.source_bucket.clone(),
            object_key: "transect/zeta.md".into(),
            etag: None,
            content_type: None,
            timestamp_ms: 19,
            payload: Some(vec![37; 256 * 1024]),
            source_chunks: None,
        };
        let mut ids = Vec::new();
        for engine in &cluster.primary_engines {
            let first = AutoRagWorker::zero_egress(engine.clone());
            let second = AutoRagWorker::zero_egress(engine.clone());
            first.upsert_policy(&policy)?;
            let barrier = Barrier::new(2);
            let deliver = |worker: &AutoRagWorker| {
                barrier.wait();
                admit(worker, &policy, &event)
            };
            let id = std::thread::scope(|scope| -> Result<_> {
                let other = scope.spawn(|| deliver(&second));
                let id = deliver(&first)?;
                assert_eq!(other.join().unwrap()?, id);
                Ok(id)
            })?;
            ids.push(id);
            check(&first, pid, 1, 1)?;
        }

        assert!(slab_live_extent_count(&cluster.slab) > 0);
        cluster.promote();
        for (engine, id) in cluster.primary_engines.iter().zip(ids) {
            let worker = AutoRagWorker::zero_egress(engine.clone());
            check(&worker, pid, 1, 1)?;
            assert_eq!(admit(&worker, &policy, &event)?, id);
            let mut collision = event.clone();
            collision.object_key.push_str(".other");
            assert!(matches!(
                admit(&worker, &policy, &collision),
                Err(Error::Conflict(_))
            ));
            check(&worker, pid, 1, 1)?;

            let mut other = event.clone();
            other.event_id = "rural-survey-79".into();
            other.kind = AutoRagEventKind::Put;
            other.payload = None;
            let other_id = admit(&worker, &policy, &other)?;
            assert_ne!(other_id, id);
            let mut revised = policy.clone();
            revised.chunk_tokens += 1;
            revised.binding = Some(policy.binding.as_ref().unwrap().next_revision()?);
            worker.replace_policy(&revised, Some(&policy))?;
            assert_ne!(admit(&worker, &revised, &event)?, id);
            check(&worker, pid, 3, 3)?;

            let retry_key = dlq_key(pid, &other_id);
            let stale = engine.store().snapshot()?.get(&retry_key)?.unwrap();
            let retry = worker.replay_dlq_filtered(Some(pid), Some(&other_id), 1)?;
            assert_eq!(retry.still_failing, 1);
            assert!(matches!(
                worker.replay_record(&retry_key, &stale, &mut ReplayDlqReport::default(), None),
                Err(Error::Conflict(_))
            ));
            assert_eq!(admit(&worker, &policy, &other)?, other_id);
            let page = worker.list_dlq(Some(pid), DLQ_PAGE_SIZE, None)?;
            assert_eq!(
                page.entries
                    .iter()
                    .find(|e| e.entry_id == other_id)
                    .unwrap()
                    .retry_count,
                1
            );
            check(&worker, pid, 3, 3)?;

            let key = dlq_key(pid, &id);
            let raw = engine.store().snapshot()?.get(&key)?.unwrap();
            assert_eq!(
                worker
                    .replay_dlq_filtered(Some(pid), Some(&id), 1)?
                    .recovered,
                1
            );
            assert!(matches!(
                worker.replay_record(&key, &raw, &mut ReplayDlqReport::default(), None),
                Err(Error::Conflict(_))
            ));
            check(&worker, pid, 2, 3)?;
        }
        cluster.restart();
        for engine in &cluster.follower_engines {
            check(&AutoRagWorker::zero_egress(engine.clone()), pid, 2, 3)?;
        }
        for engine in &cluster.primary_engines {
            let worker = AutoRagWorker::zero_egress(engine.clone());
            check(&worker, pid, 2, 3)?;
            worker.delete_policy(pid)?;
        }
        for store in cluster
            .primary_stores
            .iter()
            .chain(&cluster.follower_stores)
        {
            assert!(
                store
                    .snapshot()?
                    .scan_prefix(AUTO_RAG_DLQ_PREFIX, None, 1)?
                    .entries
                    .is_empty()
            );
        }
        assert_eq!(slab_live_extent_count(&cluster.slab), 0);
        assert_eq!(cluster.slab.cas_index().live_bytes(), 0);
        Ok(())
    }
}
