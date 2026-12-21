#![forbid(unsafe_code)]
//! Resumable key-ordered bucket reconciliation (`ReconcileBucketAutoIndex`).
//!
//! Compares key-ordered bucket listings `(key, etag)` against key-ordered indexed document
//! metadata `\x82rag_doc/<policy_id>/g<gen>/<key>` in bounded pages: enqueues/indexes missing
//! or stale documents and deletes orphaned documents whose S3 objects were removed.
//!
//! Both synchronous explicit repair and periodic background turns share
//! `advance_reconcile_slice`.

use super::{
    backfill::BucketBinding,
    reader::{AutoRagListedObject, AutoRagObjectReader, PolicyObjectCursor, policy_ranges},
    runtime::AutoRagRuntime,
};
use contracts::{
    auto_rag::{
        AutoRagEventKind, AutoRagObjectEvent, AutoRagPolicy, BucketAutoIndexJobRecord,
        PolicyBinding, ReconcileBucketAutoIndexResp, bucket_auto_index_policy_id,
    },
    table::TableId,
    validation::validate_bucket_name,
};
use model::{DatasetId, Error, Result, io, time::now_ms};
use std::{
    cmp::Ordering,
    collections::{BTreeMap, VecDeque},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering as AtomicOrdering},
    },
};
use table::auto_rag::AutoRagWorker;

const RECONCILE_PAGE_SIZE: usize = contracts::MAX_OBJECT_BATCH;
const DEFAULT_REPAIR_PAGES_PER_TURN: usize = 2;
const DEFAULT_REPAIR_KEYS_PER_TURN: usize = 32;
const MAX_RECONCILE_STATES: usize = 16;

enum ReconcileDisposition {
    NoWork,
    Failed,
    IndexedDoc,
    DeletedOrphan,
}

enum ReconcileTurn {
    Paused,
    Completed(ReconcileBucketAutoIndexResp),
}

struct RepairBudget {
    pages_left: usize,
    keys_left: usize,
}

impl RepairBudget {
    fn background(page_limit: usize) -> Self {
        Self {
            pages_left: DEFAULT_REPAIR_PAGES_PER_TURN,
            keys_left: page_limit.clamp(1, DEFAULT_REPAIR_KEYS_PER_TURN),
        }
    }

    fn unbounded() -> Self {
        Self {
            pages_left: usize::MAX,
            keys_left: usize::MAX,
        }
    }
}

/// Bounded in-memory scheduler state for resumable background reconciliation.
#[derive(Default)]
pub(super) struct RepairScheduler {
    pub(super) last_bucket: Option<String>,
    pub(super) reconciles: BTreeMap<String, ReconcileState>,
}

pub(super) struct ReconcileState {
    policy_id: String,
    policy_epoch: u64,
    policy_binding: Option<PolicyBinding>,
    target_table: String,
    table_id: TableId,
    generation: u64,
    provider_fingerprint: String,
    source_dataset: Option<DatasetId>,
    reader_ptr: usize,
    started_last_reconciled_ms: Option<u64>,
    started_backfill_done: bool,
    source_range: usize,
    source_after: Option<String>,
    source_eof: bool,
    source_buf: VecDeque<AutoRagListedObject>,
    idx_cursor: Option<String>,
    idx_eof: bool,
    idx_buf: VecDeque<(String, Option<String>)>,
    enqueued_missing_or_stale: u64,
    deleted_orphans: u64,
}

struct ReconcileContext<'a> {
    policy: &'a AutoRagPolicy,
    worker: &'a AutoRagWorker,
    reader: &'a dyn AutoRagObjectReader,
    ranges: &'a [&'a str],
    page_limit: usize,
}

struct CountingReader<'a> {
    inner: &'a dyn AutoRagObjectReader,
    raw_items: AtomicUsize,
}

impl AutoRagObjectReader for CountingReader<'_> {
    fn read_object(
        &self,
        bucket: &str,
        object_key: &str,
        dataset_hint: Option<DatasetId>,
        max_bytes: u64,
    ) -> Result<Option<Vec<u8>>> {
        self.inner
            .read_object(bucket, object_key, dataset_hint, max_bytes)
    }

    fn list_objects(
        &self,
        bucket: &str,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<(Vec<AutoRagListedObject>, Option<String>)> {
        let (objs, next) = self.inner.list_objects(bucket, prefix, after, limit)?;
        self.raw_items
            .fetch_add(objs.len(), AtomicOrdering::Relaxed);
        Ok((objs, next))
    }
}

impl ReconcileState {
    fn new(
        policy: &AutoRagPolicy,
        job: &BucketAutoIndexJobRecord,
        policy_epoch: u64,
        source_dataset: Option<DatasetId>,
        reader_ptr: usize,
        ranges_empty: bool,
    ) -> Self {
        Self {
            policy_id: policy.policy_id.clone(),
            policy_epoch,
            policy_binding: policy.binding.clone(),
            target_table: job.target_table.clone(),
            table_id: job.active_table_id,
            generation: job.active_generation,
            provider_fingerprint: job.active_provider_fingerprint.clone(),
            source_dataset,
            reader_ptr,
            started_last_reconciled_ms: job.last_reconciled_ms,
            started_backfill_done: job.backfill_done,
            source_range: 0,
            source_after: None,
            source_eof: ranges_empty,
            source_buf: VecDeque::new(),
            idx_cursor: None,
            idx_eof: false,
            idx_buf: VecDeque::new(),
            enqueued_missing_or_stale: 0,
            deleted_orphans: 0,
        }
    }

    fn matches_authority(
        &self,
        policy: &AutoRagPolicy,
        job: &BucketAutoIndexJobRecord,
        policy_epoch: u64,
        source_dataset: Option<DatasetId>,
        reader_ptr: usize,
    ) -> bool {
        self.policy_epoch == policy_epoch
            && self.policy_binding == policy.binding
            && self.source_dataset == source_dataset
            && self.reader_ptr == reader_ptr
            && self.matches_job(job)
    }

    fn matches_job(&self, job: &BucketAutoIndexJobRecord) -> bool {
        self.policy_id == job.policy_id
            && self.target_table == job.target_table
            && self.table_id == job.active_table_id
            && self.generation == job.active_generation
            && self.provider_fingerprint == job.active_provider_fingerprint
            && job.pending_generation.is_none()
            && self.started_backfill_done == job.backfill_done
            && self.started_last_reconciled_ms == job.last_reconciled_ms
    }
}

fn current_source_dataset(
    reader_arc: &Arc<Arc<dyn AutoRagObjectReader>>,
    bucket: &str,
) -> Result<Option<DatasetId>> {
    match Arc::clone(reader_arc.as_ref()).authority() {
        Some(source) => source.dataset(bucket).map(Some),
        None => Ok(None),
    }
}

impl AutoRagRuntime {
    pub(super) fn drop_reconcile_state(&self, bucket: &str) {
        self.repair_scheduler.lock().reconciles.remove(bucket);
    }

    pub(super) fn invalidate_reconcile_key(&self, bucket: &str, policy_id: &str, key: &str) {
        let mut sched = self.repair_scheduler.lock();
        if let Some(state) = sched.reconciles.get_mut(bucket)
            && state.policy_id == policy_id
        {
            state.source_buf.retain(|obj| obj.key != key);
            state.idx_buf.retain(|(k, _)| k != key);
        }
    }

    /// On-demand reconciliation comparing bucket objects `(key, etag)` against indexed documents.
    pub fn reconcile_bucket_auto_index(
        &self,
        bucket: &str,
    ) -> Result<ReconcileBucketAutoIndexResp> {
        validate_bucket_name(bucket)?;
        let _guard = self.process_lock.lock();
        io::with_class(io::Class::Background, || {
            let policy_id = bucket_auto_index_policy_id(bucket)?;
            let (policy, mut job, expected_epoch) = {
                let epoch = self.policy_gate.read();
                let policy = self.get_policy(&policy_id)?.ok_or(Error::NotFound)?;
                self.check_binding(&policy)?;
                if policy.source_bucket != bucket {
                    return Err(Error::NotFound);
                }
                if !policy.enabled {
                    return Err(Error::conflict(
                        "cannot reconcile a disabled bucket auto-index",
                    ));
                }
                let worker = self.zero_egress_worker();
                if self.enrolled
                    && let Some(intent) = worker.get_bucket_creation_intent(bucket)?
                {
                    self.finish_initial_create(&policy, &intent)?;
                }
                let job = worker
                    .get_bucket_job(bucket)?
                    .ok_or_else(|| super::bucket_toggle::unowned_table(&policy.target_table))?;
                (policy, job, *epoch)
            };
            if let BucketBinding::Broken(err) = self.recover_bucket_binding(&policy, &mut job)? {
                return Err(err);
            }
            if job.active_provider_fingerprint != policy.provider_fingerprint() {
                return Err(Error::conflict(
                    "cannot reconcile while the embedding provider is changing",
                ));
            }
            let reader_arc = self.reader.load_full().ok_or_else(|| {
                Error::backend_message("auto-rag object reader not attached for reconciliation")
            })?;
            // Explicit repair runs a fresh pass and supersedes any partial background state.
            self.drop_reconcile_state(bucket);
            let source_dataset = current_source_dataset(&reader_arc, bucket)?;
            let reader_ptr = Arc::as_ptr(&reader_arc) as usize;
            let worker = self.worker_for_policy(&policy, expected_epoch)?;
            let ranges = policy_ranges(&policy);
            let mut state = ReconcileState::new(
                &policy,
                &job,
                expected_epoch,
                source_dataset,
                reader_ptr,
                ranges.is_empty(),
            );
            let ctx = ReconcileContext {
                policy: &policy,
                worker: &worker,
                reader: reader_arc.as_ref().as_ref(),
                ranges: &ranges,
                page_limit: RECONCILE_PAGE_SIZE,
            };
            let mut budget = RepairBudget::unbounded();
            loop {
                match self.advance_reconcile_slice(&mut state, &ctx, &mut budget)? {
                    ReconcileTurn::Completed(resp) => return Ok(resp),
                    ReconcileTurn::Paused => {}
                }
            }
        })
    }

    /// Advance one bounded, resumable background reconciliation turn for `job`.
    /// Returns `Ok(0)` when skipped (e.g. state-table cap reached or provider changing)
    /// and `Ok(work.max(1))` when work was done or the pass remains in progress.
    pub(super) fn step_reconcile_slice_locked(
        &self,
        policy: &AutoRagPolicy,
        job: &mut BucketAutoIndexJobRecord,
        expected_epoch: u64,
        reader_arc: &Arc<Arc<dyn AutoRagObjectReader>>,
        page_limit: usize,
    ) -> Result<usize> {
        let bucket = &job.bucket;
        if job.active_provider_fingerprint != policy.provider_fingerprint()
            || job.pending_generation.is_some()
        {
            self.drop_reconcile_state(bucket);
            return Ok(0);
        }
        let source_dataset = match current_source_dataset(reader_arc, bucket) {
            Ok(ds) => ds,
            Err(err) => {
                self.drop_reconcile_state(bucket);
                return Err(err);
            }
        };
        let reader_ptr = Arc::as_ptr(reader_arc) as usize;
        let ranges = policy_ranges(policy);

        let mut state = {
            let mut sched = self.repair_scheduler.lock();
            match sched.reconciles.remove(bucket) {
                Some(existing)
                    if existing.matches_authority(
                        policy,
                        job,
                        expected_epoch,
                        source_dataset,
                        reader_ptr,
                    ) =>
                {
                    existing
                }
                None if sched.reconciles.len() >= MAX_RECONCILE_STATES => return Ok(0),
                _ => ReconcileState::new(
                    policy,
                    job,
                    expected_epoch,
                    source_dataset,
                    reader_ptr,
                    ranges.is_empty(),
                ),
            }
        };

        let worker = self.worker_for_policy(policy, expected_epoch)?;
        let slice_page_limit = page_limit.clamp(1, DEFAULT_REPAIR_KEYS_PER_TURN);
        let ctx = ReconcileContext {
            policy,
            worker: &worker,
            reader: reader_arc.as_ref().as_ref(),
            ranges: &ranges,
            page_limit: slice_page_limit,
        };
        let prev_work = state
            .enqueued_missing_or_stale
            .saturating_add(state.deleted_orphans);
        let mut budget = RepairBudget::background(slice_page_limit);
        let turn = self.advance_reconcile_slice(&mut state, &ctx, &mut budget)?;
        let done = state
            .enqueued_missing_or_stale
            .saturating_add(state.deleted_orphans)
            .saturating_sub(prev_work) as usize;
        if matches!(turn, ReconcileTurn::Paused) {
            self.repair_scheduler
                .lock()
                .reconciles
                .insert(bucket.clone(), state);
        }
        Ok(done.max(1))
    }

    fn advance_reconcile_slice(
        &self,
        state: &mut ReconcileState,
        ctx: &ReconcileContext<'_>,
        budget: &mut RepairBudget,
    ) -> Result<ReconcileTurn> {
        loop {
            if state.source_buf.is_empty() && !state.source_eof {
                if budget.pages_left == 0 || budget.keys_left == 0 {
                    return Ok(ReconcileTurn::Paused);
                }
                budget.pages_left -= 1;
                let filtered = fetch_source_range_page(state, ctx)?;
                budget.keys_left = budget.keys_left.saturating_sub(filtered);
            }

            if state.idx_buf.is_empty() && !state.idx_eof {
                if budget.pages_left == 0 || budget.keys_left == 0 {
                    return Ok(ReconcileTurn::Paused);
                }
                budget.pages_left -= 1;
                let page = ctx.worker.list_indexed_docs_page(
                    &state.policy_id,
                    state.generation,
                    state.idx_cursor.as_deref(),
                    ctx.page_limit,
                )?;
                if page.len() < ctx.page_limit {
                    state.idx_eof = true;
                }
                if let Some((last_key, _)) = page.last() {
                    state.idx_cursor = Some(last_key.clone());
                }
                state.idx_buf.extend(page);
            }

            // Never compare or delete on incomplete evidence from either stream.
            if (state.source_buf.is_empty() && !state.source_eof)
                || (state.idx_buf.is_empty() && !state.idx_eof)
            {
                if budget.pages_left == 0 || budget.keys_left == 0 {
                    return Ok(ReconcileTurn::Paused);
                }
                continue;
            }

            let ord = match (state.source_buf.front(), state.idx_buf.front()) {
                (None, None) => {
                    let resp = self.finish_reconcile_job(state, ctx.policy)?;
                    return Ok(ReconcileTurn::Completed(resp));
                }
                (Some(_), None) => Ordering::Less,
                (None, Some(_)) => Ordering::Greater,
                (Some(b_obj), Some((i_key, _))) => b_obj.key.as_str().cmp(i_key.as_str()),
            };

            if budget.keys_left == 0 {
                return Ok(ReconcileTurn::Paused);
            }
            budget.keys_left -= 1;

            let disposition = match ord {
                Ordering::Less => {
                    let Some(obj) = state.source_buf.pop_front() else {
                        continue;
                    };
                    reconcile_put_object(
                        ctx.policy,
                        ctx.worker,
                        ctx.reader,
                        &obj,
                        state.table_id,
                        state.generation,
                    )?
                }
                Ordering::Greater => {
                    let Some((orphan_key, _)) = state.idx_buf.pop_front() else {
                        continue;
                    };
                    reconcile_delete_orphan(
                        ctx.policy,
                        ctx.worker,
                        ctx.reader,
                        &orphan_key,
                        state.table_id,
                        state.generation,
                    )?
                }
                Ordering::Equal => {
                    let (Some(obj), Some((_, i_etag))) =
                        (state.source_buf.pop_front(), state.idx_buf.pop_front())
                    else {
                        continue;
                    };
                    if ctx.worker.has_source() || i_etag.as_deref() != Some(obj.etag.as_str()) {
                        reconcile_put_object(
                            ctx.policy,
                            ctx.worker,
                            ctx.reader,
                            &obj,
                            state.table_id,
                            state.generation,
                        )?
                    } else {
                        ReconcileDisposition::NoWork
                    }
                }
            };
            match disposition {
                ReconcileDisposition::IndexedDoc => {
                    state.enqueued_missing_or_stale =
                        state.enqueued_missing_or_stale.saturating_add(1);
                }
                ReconcileDisposition::DeletedOrphan => {
                    state.deleted_orphans = state.deleted_orphans.saturating_add(1);
                }
                ReconcileDisposition::NoWork | ReconcileDisposition::Failed => {}
            }
        }
    }

    fn finish_reconcile_job(
        &self,
        state: &ReconcileState,
        policy: &AutoRagPolicy,
    ) -> Result<ReconcileBucketAutoIndexResp> {
        let worker = self.zero_egress_worker();
        let current_policy = self.get_policy(&state.policy_id)?.ok_or(Error::NotFound)?;
        let mut current_job = worker
            .get_bucket_job(&policy.source_bucket)?
            .ok_or_else(|| {
                Error::conflict("bucket auto-index job disappeared during reconciliation")
            })?;
        if !matches!(
            self.recover_bucket_binding(&current_policy, &mut current_job)?,
            BucketBinding::Active
        ) {
            return Err(Error::conflict(
                "bucket auto-index binding changed during reconciliation",
            ));
        }
        // Hold policy_gate.read() across epoch recheck and job commit so concurrent
        // policy mutations cannot interleave with publishing last_reconciled_ms.
        let epoch_guard = self.policy_gate.read();
        if *epoch_guard != state.policy_epoch {
            return Err(Error::conflict(
                "auto-rag policy changed during reconciliation",
            ));
        }
        let current_policy = self.get_policy(&state.policy_id)?.ok_or(Error::NotFound)?;
        if current_policy.binding != state.policy_binding
            || !current_policy.enabled
            || current_policy.source_bucket != policy.source_bucket
        {
            return Err(Error::conflict(
                "auto-rag policy changed during reconciliation",
            ));
        }
        let mut current_job = worker
            .get_bucket_job(&policy.source_bucket)?
            .ok_or_else(|| {
                Error::conflict("bucket auto-index job disappeared during reconciliation")
            })?;
        if !state.matches_job(&current_job) {
            return Err(Error::conflict(
                "bucket auto-index job changed during reconciliation",
            ));
        }
        let reconciled_at_ms = now_ms();
        current_job.last_reconciled_ms = Some(reconciled_at_ms);
        current_job.updated_at_ms = reconciled_at_ms;
        worker.put_bucket_job(&current_job)?;
        drop(epoch_guard);
        Ok(ReconcileBucketAutoIndexResp {
            bucket: policy.source_bucket.clone(),
            policy_id: state.policy_id.clone(),
            generation: state.generation,
            enqueued_missing_or_stale: state.enqueued_missing_or_stale,
            deleted_orphans: state.deleted_orphans,
            reconciled_at_ms,
        })
    }
}

/// Fetch at most one prefix-range page through `PolicyObjectCursor`, returning the
/// count of raw objects filtered out by suffix or size limit.
fn fetch_source_range_page(
    state: &mut ReconcileState,
    ctx: &ReconcileContext<'_>,
) -> Result<usize> {
    let Some(&range) = ctx.ranges.get(state.source_range) else {
        state.source_eof = true;
        return Ok(0);
    };
    let mut single = ctx.policy.clone();
    single.prefix_filter = range.to_owned();
    single.include_prefixes.clear();
    let counter = CountingReader {
        inner: ctx.reader,
        raw_items: AtomicUsize::new(0),
    };
    let mut cursor = PolicyObjectCursor::new(&single, state.source_after.as_deref());
    let page = cursor.next_page(&counter, ctx.page_limit)?;
    let raw_items = counter.raw_items.load(AtomicOrdering::Relaxed);
    let mut eligible = 0usize;
    for obj in page.objects {
        if obj.size <= ctx.policy.max_object_bytes {
            state.source_buf.push_back(obj);
            eligible += 1;
        }
    }
    if page.has_more {
        state.source_after = page.cursor_after_key.or(state.source_after.take());
    } else {
        state.source_range += 1;
        state.source_after = None;
        if state.source_range >= ctx.ranges.len() {
            state.source_eof = true;
        }
    }
    Ok(raw_items.saturating_sub(eligible))
}

fn reconcile_put_object(
    policy: &AutoRagPolicy,
    worker: &AutoRagWorker,
    reader: &dyn AutoRagObjectReader,
    obj: &AutoRagListedObject,
    table_id: TableId,
    generation: u64,
) -> Result<ReconcileDisposition> {
    let mut evt = AutoRagObjectEvent {
        event_id: super::runtime::synthetic_event_id()?,
        kind: AutoRagEventKind::Put,
        bucket: policy.source_bucket.clone(),
        object_key: obj.key.clone(),
        etag: Some(obj.etag.clone()),
        content_type: obj.content_type.clone(),
        timestamp_ms: now_ms(),
        payload: None,
        source_chunks: None,
    };
    if !worker.has_source() {
        match reader.read_object(&evt.bucket, &evt.object_key, None, policy.max_object_bytes) {
            Ok(Some(bytes)) => evt.payload = Some(bytes),
            Ok(None) | Err(Error::NotFound) => return Ok(ReconcileDisposition::NoWork),
            Err(err) => {
                worker.record_policy_failure(policy, &evt, &err)?;
                return Ok(ReconcileDisposition::Failed);
            }
        }
    }
    process_and_classify(policy, worker, &evt, table_id, generation)
}

fn reconcile_delete_orphan(
    policy: &AutoRagPolicy,
    worker: &AutoRagWorker,
    reader: &dyn AutoRagObjectReader,
    object_key: &str,
    table_id: TableId,
    generation: u64,
) -> Result<ReconcileDisposition> {
    let evt = AutoRagObjectEvent {
        event_id: super::runtime::synthetic_event_id()?,
        kind: AutoRagEventKind::Delete,
        bucket: policy.source_bucket.clone(),
        object_key: object_key.to_owned(),
        etag: None,
        content_type: None,
        timestamp_ms: now_ms(),
        payload: None,
        source_chunks: None,
    };
    // For offline readers without SourceAuthority, verify an in-scope candidate is
    // still absent or oversized so a live PUT arriving between slices is never deleted.
    if !worker.has_source() && policy.matches_object(&evt.bucket, &evt.object_key) {
        match reader.read_object(&evt.bucket, &evt.object_key, None, policy.max_object_bytes) {
            Ok(Some(_)) => return Ok(ReconcileDisposition::NoWork),
            Ok(None) | Err(Error::NotFound) => {}
            Err(err) => {
                worker.record_policy_failure(policy, &evt, &err)?;
                return Ok(ReconcileDisposition::Failed);
            }
        }
    }
    process_and_classify(policy, worker, &evt, table_id, generation)
}

fn process_and_classify(
    policy: &AutoRagPolicy,
    worker: &AutoRagWorker,
    evt: &AutoRagObjectEvent,
    table_id: TableId,
    generation: u64,
) -> Result<ReconcileDisposition> {
    let prev = worker.get_index_record_for_generation(
        &policy.policy_id,
        generation,
        &evt.bucket,
        &evt.object_key,
    )?;
    let outcome =
        worker.process_event_for_generation(policy, evt, Some(table_id), generation, true)?;
    if !outcome.succeeded {
        return Ok(ReconcileDisposition::Failed);
    }
    if outcome.deleted_chunks > 0 {
        return Ok(ReconcileDisposition::DeletedOrphan);
    }
    if outcome.indexed_chunks > 0 {
        return Ok(ReconcileDisposition::IndexedDoc);
    }
    let after = worker.get_index_record_for_generation(
        &policy.policy_id,
        generation,
        &evt.bucket,
        &evt.object_key,
    )?;
    Ok(match (prev.as_ref(), after.as_ref()) {
        (Some(_), None) => ReconcileDisposition::DeletedOrphan,
        (None, Some(_)) => ReconcileDisposition::IndexedDoc,
        (Some(a), Some(b))
            if a.derivation != b.derivation
                || a.committed != b.committed
                || a.source_etag != b.source_etag
                || a.source_chunk_hashes != b.source_chunk_hashes
                || a.chunk_item_keys != b.chunk_item_keys =>
        {
            ReconcileDisposition::IndexedDoc
        }
        _ => ReconcileDisposition::NoWork,
    })
}
