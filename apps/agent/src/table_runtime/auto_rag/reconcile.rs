#![forbid(unsafe_code)]
//! Resumable key-ordered bucket reconciliation (`ReconcileBucketAutoIndex`).
//!
//! Compares key-ordered bucket listings `(key, etag)` against key-ordered indexed document
//! metadata `\x82rag_doc/<policy_id>/g<gen>/<key>` in bounded pages: enqueues/indexes missing
//! or stale documents and deletes orphaned documents whose S3 objects were removed.
//!
//! Both synchronous explicit repair and periodic background turns share
//! `run_reconcile` and `advance_reconcile_slice`.

use super::{
    backfill::BucketBinding,
    reader::{
        AutoRagListedObject, AutoRagObjectReader, PolicyObjectCursor, policy_ranges,
        within_object_limit,
    },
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
    sync::Arc,
};
use table::auto_rag::AutoRagWorker;

const RECONCILE_PAGE_SIZE: usize = contracts::MAX_OBJECT_BATCH;
const DEFAULT_REPAIR_PAGES_PER_TURN: usize = 2;
const DEFAULT_REPAIR_KEYS_PER_TURN: usize = 32;
const MAX_RECONCILE_STATES: usize = 16;
pub(super) const DEFAULT_DISCOVERY_BUDGET: usize = 16;

/// Upper bound in turns to revisit any visible key in a discovery lane under `budget`,
/// independent of work remaining in a sibling lane.
#[cfg(test)]
pub(super) const fn revisit_bound_turns(visible_keys: usize, budget: usize) -> usize {
    // Reserve 1 probe for prune, half for the sibling lane, and 2 units (raw+probe) per key.
    let min_keys = budget.saturating_sub(1) / 4;
    let step = if min_keys == 0 { 1 } else { min_keys };
    2 * (visible_keys.div_ceil(step) + 1)
}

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

pub(super) struct RepairBudget {
    pages_left: usize,
    keys_left: usize,
    pub(super) raw_scanned: usize,
    pub(super) probes: usize,
}

impl RepairBudget {
    fn background(page_limit: usize) -> Self {
        Self {
            pages_left: DEFAULT_REPAIR_PAGES_PER_TURN,
            keys_left: page_limit.clamp(1, DEFAULT_REPAIR_KEYS_PER_TURN),
            raw_scanned: 0,
            probes: 0,
        }
    }

    fn unbounded() -> Self {
        Self {
            pages_left: usize::MAX,
            keys_left: usize::MAX,
            raw_scanned: 0,
            probes: 0,
        }
    }

    pub(super) fn discovery() -> Self {
        Self {
            pages_left: usize::MAX,
            keys_left: DEFAULT_DISCOVERY_BUDGET,
            raw_scanned: 0,
            probes: 0,
        }
    }

    pub(super) fn keys_left(&self) -> usize {
        self.keys_left
    }

    pub(super) fn charge_raw(&mut self, count: usize) {
        self.raw_scanned = self.raw_scanned.saturating_add(count);
        self.keys_left = self.keys_left.saturating_sub(count);
    }

    pub(super) fn take_probe(&mut self) -> bool {
        if self.keys_left == 0 {
            return false;
        }
        self.keys_left -= 1;
        self.probes = self.probes.saturating_add(1);
        true
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum DiscoveryLaneKind {
    #[default]
    Creations,
    Jobs,
}

impl DiscoveryLaneKind {
    pub(super) fn flip(self) -> Self {
        match self {
            Self::Creations => Self::Jobs,
            Self::Jobs => Self::Creations,
        }
    }
}

#[derive(Default)]
pub(super) struct DiscoveryLane {
    cursor: Option<Vec<u8>>,
    cycle_anchor: Option<Vec<u8>>,
    sweep_active: bool,
    wrapped: bool,
    idle_done: bool,
}

impl DiscoveryLane {
    pub(super) fn is_idle_done(&self) -> bool {
        self.idle_done
    }

    pub(super) fn reset_idle(&mut self) {
        self.cycle_anchor = None;
        self.sweep_active = false;
        self.wrapped = false;
        self.idle_done = false;
    }

    fn begin_sweep(&mut self) {
        if !self.sweep_active && !self.idle_done {
            self.cycle_anchor = self.cursor.clone();
            self.wrapped = false;
            self.sweep_active = true;
        }
    }

    fn mark_progress_at(&mut self, key: Vec<u8>) {
        self.cursor = Some(key);
        self.reset_idle();
    }

    fn finish_item(&mut self, key: Vec<u8>) -> bool {
        let done = self.sweep_active
            && self.wrapped
            && self
                .cycle_anchor
                .as_deref()
                .is_some_and(|anchor| key.as_slice() >= anchor);
        self.cursor = Some(key);
        if done {
            self.reset_idle();
            self.idle_done = true;
        }
        done
    }

    fn finish_eof(&mut self) -> bool {
        self.cursor = None;
        if !self.sweep_active || self.wrapped || self.cycle_anchor.is_none() {
            self.reset_idle();
            self.idle_done = true;
            true
        } else {
            self.wrapped = true;
            false
        }
    }

    fn finish_page(&mut self, next_after: Option<Vec<u8>>) -> bool {
        match next_after {
            Some(key) => self.finish_item(key),
            None => self.finish_eof(),
        }
    }
}

/// Bounded in-memory scheduler state for resumable background discovery and reconciliation.
#[derive(Default)]
pub(super) struct RepairScheduler {
    pub(super) lanes: [DiscoveryLane; 2],
    pub(super) next_lane: DiscoveryLaneKind,
    pub(super) last_pruned_bucket: Option<String>,
    pub(super) reconciles: BTreeMap<String, ReconcileState>,
    pub(super) stats: super::runtime::DiscoveryStats,
}

impl RepairScheduler {
    pub(super) fn lane(&self, kind: DiscoveryLaneKind) -> &DiscoveryLane {
        &self.lanes[kind as usize]
    }

    pub(super) fn lane_mut(&mut self, kind: DiscoveryLaneKind) -> &mut DiscoveryLane {
        &mut self.lanes[kind as usize]
    }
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

impl ReconcileState {
    fn new(
        policy: &AutoRagPolicy,
        job: &BucketAutoIndexJobRecord,
        policy_epoch: u64,
        source_dataset: Option<DatasetId>,
        reader_ptr: usize,
        source_eof: bool,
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
            source_eof,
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

    fn work_total(&self) -> u64 {
        self.enqueued_missing_or_stale
            .saturating_add(self.deleted_orphans)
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

    pub(super) fn step_discovery_lane<T>(
        &self,
        lane: DiscoveryLaneKind,
        budget: &mut RepairBudget,
        share: usize,
        list_page: impl Fn(Option<&[u8]>, usize) -> Result<table::auto_rag::worker::VisiblePage<T>>,
        probe_needed: impl Fn(&T) -> bool,
        mut handle: impl FnMut(T) -> Result<usize>,
    ) -> Result<usize> {
        let allowance = share.min(budget.keys_left());
        if allowance < 2 {
            return Ok(0);
        }
        let mut did_wrap_empty = false;
        let page = loop {
            let after = {
                let mut sched = self.repair_scheduler.lock();
                let state = sched.lane_mut(lane);
                if state.is_idle_done() {
                    return Ok(0);
                }
                state.begin_sweep();
                state.cursor.clone()
            };
            let ask = (allowance.min(budget.keys_left()) / 2).max(1);
            let page = list_page(after.as_deref(), ask)?;
            budget.charge_raw(page.raw_scanned);
            if page.raw_scanned == 0
                && page.next_after.is_none()
                && after.is_some()
                && !did_wrap_empty
            {
                if self.repair_scheduler.lock().lane_mut(lane).finish_eof() {
                    return Ok(0);
                }
                did_wrap_empty = true;
                continue;
            }
            break page;
        };
        for (phys_key, entry) in page.entries {
            if !probe_needed(&entry) {
                if self
                    .repair_scheduler
                    .lock()
                    .lane_mut(lane)
                    .finish_item(phys_key)
                {
                    return Ok(0);
                }
                continue;
            }
            if !budget.take_probe() {
                return Ok(0);
            }
            match handle(entry) {
                Ok(0) => {
                    if self
                        .repair_scheduler
                        .lock()
                        .lane_mut(lane)
                        .finish_item(phys_key)
                    {
                        return Ok(0);
                    }
                }
                Ok(work) => {
                    self.repair_scheduler
                        .lock()
                        .lane_mut(lane)
                        .mark_progress_at(phys_key);
                    return Ok(work);
                }
                Err(err) => {
                    self.repair_scheduler
                        .lock()
                        .lane_mut(lane)
                        .mark_progress_at(phys_key);
                    return Err(err);
                }
            }
        }
        self.repair_scheduler
            .lock()
            .lane_mut(lane)
            .finish_page(page.next_after);
        Ok(0)
    }

    /// Reclaim at most one deleted, staged or rebound retained reconcile state per turn
    /// using a single point lookup charged to `budget`.
    pub(super) fn prune_one_reconcile_state(&self, budget: &mut RepairBudget) -> Result<()> {
        let bucket = {
            let sched = self.repair_scheduler.lock();
            let next = match sched.last_pruned_bucket.as_deref() {
                Some(prev) => sched
                    .reconciles
                    .range::<str, _>((std::ops::Bound::Excluded(prev), std::ops::Bound::Unbounded))
                    .next()
                    .or_else(|| sched.reconciles.iter().next()),
                None => sched.reconciles.iter().next(),
            };
            next.map(|(b, _)| b.clone())
        };
        let Some(bucket) = bucket else {
            return Ok(());
        };
        if !budget.take_probe() {
            return Ok(());
        }
        self.repair_scheduler.lock().last_pruned_bucket = Some(bucket.clone());
        let keep = match self.zero_egress_worker().get_bucket_job(&bucket) {
            Ok(Some(job)) => {
                let sched = self.repair_scheduler.lock();
                sched
                    .reconciles
                    .get(&bucket)
                    .is_some_and(|state| state.matches_job(&job))
            }
            Ok(None) | Err(Error::Conflict(_)) | Err(Error::NotFound) => false,
            Err(err) => return Err(err),
        };
        if !keep {
            self.drop_reconcile_state(&bucket);
        }
        Ok(())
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
            let (resp, _) = self.run_reconcile(&policy, &job, expected_epoch, &reader_arc, None)?;
            resp.ok_or_else(|| Error::conflict("reconciliation ended before completion"))
        })
    }

    /// Advance one bounded, resumable background reconciliation turn for `job`.
    /// Returns `Ok(0)` when skipped and `Ok(work.max(1))` while active or completed.
    pub(super) fn step_reconcile_slice_locked(
        &self,
        policy: &AutoRagPolicy,
        job: &mut BucketAutoIndexJobRecord,
        expected_epoch: u64,
        reader_arc: &Arc<Arc<dyn AutoRagObjectReader>>,
        page_limit: usize,
    ) -> Result<usize> {
        if job.active_provider_fingerprint != policy.provider_fingerprint()
            || job.pending_generation.is_some()
        {
            self.drop_reconcile_state(&job.bucket);
            return Ok(0);
        }
        Ok(self
            .run_reconcile(policy, job, expected_epoch, reader_arc, Some(page_limit))?
            .1)
    }

    fn run_reconcile(
        &self,
        policy: &AutoRagPolicy,
        job: &BucketAutoIndexJobRecord,
        expected_epoch: u64,
        reader_arc: &Arc<Arc<dyn AutoRagObjectReader>>,
        background: Option<usize>,
    ) -> Result<(Option<ReconcileBucketAutoIndexResp>, usize)> {
        let bucket = &job.bucket;
        let source_dataset = current_source_dataset(reader_arc, bucket).inspect_err(|_| {
            self.drop_reconcile_state(bucket);
        })?;
        let reader_ptr = Arc::as_ptr(reader_arc) as usize;
        let ranges = policy_ranges(policy);
        let fresh = || {
            ReconcileState::new(
                policy,
                job,
                expected_epoch,
                source_dataset,
                reader_ptr,
                ranges.is_empty(),
            )
        };
        let mut state = if background.is_some() {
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
                None if sched.reconciles.len() >= MAX_RECONCILE_STATES => return Ok((None, 0)),
                _ => fresh(),
            }
        } else {
            fresh()
        };

        let worker = self.worker_for_policy(policy, expected_epoch)?;
        let ctx = ReconcileContext {
            policy,
            worker: &worker,
            reader: reader_arc.as_ref().as_ref(),
            ranges: &ranges,
            page_limit: background.map_or(RECONCILE_PAGE_SIZE, |n| {
                n.clamp(1, DEFAULT_REPAIR_KEYS_PER_TURN)
            }),
        };
        let prev = state.work_total();
        let mut budget = background.map_or_else(RepairBudget::unbounded, RepairBudget::background);
        loop {
            match self.advance_reconcile_slice(&mut state, &ctx, &mut budget)? {
                ReconcileTurn::Completed(resp) => {
                    return Ok((Some(resp), (state.work_total() - prev).max(1) as usize));
                }
                ReconcileTurn::Paused if background.is_none() => {}
                ReconcileTurn::Paused => {
                    let done = (state.work_total() - prev).max(1) as usize;
                    let mut sched = self.repair_scheduler.lock();
                    sched.reconciles.insert(bucket.clone(), state);
                    sched.stats.peak_reconcile_states = sched
                        .stats
                        .peak_reconcile_states
                        .max(sched.reconciles.len());
                    return Ok((None, done));
                }
            }
        }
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
                state.idx_eof = page.len() < ctx.page_limit;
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
                    return self
                        .finish_reconcile_job(state, ctx.policy)
                        .map(ReconcileTurn::Completed);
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
                    reconcile_entry(ctx, state, obj.key.clone(), Some(obj))?
                }
                Ordering::Greater => {
                    let Some((key, _)) = state.idx_buf.pop_front() else {
                        continue;
                    };
                    reconcile_entry(ctx, state, key, None)?
                }
                Ordering::Equal => {
                    let (Some(obj), Some((_, i_etag))) =
                        (state.source_buf.pop_front(), state.idx_buf.pop_front())
                    else {
                        continue;
                    };
                    if ctx.worker.has_source() || i_etag.as_deref() != Some(obj.etag.as_str()) {
                        reconcile_entry(ctx, state, obj.key.clone(), Some(obj))?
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
        let load = || -> Result<(AutoRagPolicy, BucketAutoIndexJobRecord)> {
            let p = self.get_policy(&state.policy_id)?.ok_or(Error::NotFound)?;
            let j = worker
                .get_bucket_job(&policy.source_bucket)?
                .ok_or_else(|| {
                    Error::conflict("bucket auto-index job disappeared during reconciliation")
                })?;
            Ok((p, j))
        };
        let (p0, mut j0) = load()?;
        if !matches!(
            self.recover_bucket_binding(&p0, &mut j0)?,
            BucketBinding::Active
        ) {
            return Err(Error::conflict(
                "bucket auto-index binding changed during reconciliation",
            ));
        }
        // Hold policy_gate.read() across epoch recheck and job commit so concurrent
        // policy mutations cannot interleave with publishing last_reconciled_ms.
        let epoch_guard = self.policy_gate.read();
        let (current_policy, mut current_job) = load()?;
        if *epoch_guard != state.policy_epoch
            || current_policy.binding != state.policy_binding
            || !current_policy.enabled
            || current_policy.source_bucket != policy.source_bucket
            || !state.matches_job(&current_job)
        {
            return Err(Error::conflict(
                "auto-rag reconcile state changed during reconciliation",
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
    let page = PolicyObjectCursor::new(&single, state.source_after.as_deref())
        .next_page(ctx.reader, ctx.page_limit)?;
    let mut eligible = 0usize;
    for obj in page.objects {
        if within_object_limit(obj.size, ctx.policy.max_object_bytes) {
            state.source_buf.push_back(obj);
            eligible += 1;
        }
    }
    if page.has_more {
        state.source_after = page.cursor_after_key.or(state.source_after.take());
    } else {
        state.source_range += 1;
        state.source_after = None;
        state.source_eof = state.source_range >= ctx.ranges.len();
    }
    Ok(page.raw_count.saturating_sub(eligible))
}

fn reconcile_entry(
    ctx: &ReconcileContext<'_>,
    state: &ReconcileState,
    object_key: String,
    obj: Option<AutoRagListedObject>,
) -> Result<ReconcileDisposition> {
    let is_put = obj.is_some();
    let mut evt = AutoRagObjectEvent {
        event_id: super::runtime::synthetic_event_id()?,
        kind: if is_put {
            AutoRagEventKind::Put
        } else {
            AutoRagEventKind::Delete
        },
        bucket: ctx.policy.source_bucket.clone(),
        object_key,
        etag: obj.as_ref().map(|o| o.etag.clone()),
        content_type: obj.and_then(|o| o.content_type),
        timestamp_ms: now_ms(),
        payload: None,
        source_chunks: None,
    };
    // For offline readers without SourceAuthority, verify delete candidates are still
    // absent or oversized so a live PUT arriving between slices is never deleted.
    if !ctx.worker.has_source()
        && (is_put || ctx.policy.matches_object(&evt.bucket, &evt.object_key))
    {
        match ctx.reader.read_object(
            &evt.bucket,
            &evt.object_key,
            None,
            ctx.policy.max_object_bytes,
        ) {
            Ok(Some(bytes)) if is_put => evt.payload = Some(bytes),
            Ok(Some(_)) => return Ok(ReconcileDisposition::NoWork),
            Ok(None) | Err(Error::NotFound) if is_put => return Ok(ReconcileDisposition::NoWork),
            Ok(None) | Err(Error::NotFound) => {}
            Err(err) => {
                ctx.worker.record_policy_failure(ctx.policy, &evt, &err)?;
                return Ok(ReconcileDisposition::Failed);
            }
        }
    }
    process_and_classify(
        ctx.policy,
        ctx.worker,
        &evt,
        state.table_id,
        state.generation,
    )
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
