#![forbid(unsafe_code)]
//! Resumable key-ordered bucket backfill, generation `n -> n+1` reindex with atomic catalog swap,
//! bounded concurrency (default 4 per bucket), drain-gated retirement, and periodic 6h reconcile.

use super::{
    reader::{
        AutoRagListedObject, AutoRagObjectReader, PolicyObjectCursor, list_exact_object,
        within_object_limit,
    },
    runtime::AutoRagRuntime,
};
use contracts::{
    MAX_OBJECT_BATCH,
    auto_rag::{
        AutoRagEventKind, AutoRagObjectEvent, AutoRagPolicy, BucketAutoIndexJobRecord,
        DEFAULT_GENERATION_DRAIN_MS, DocChunkIndexRecord, GenerationRetirement,
        MAX_AUTO_RAG_OBJECT_BYTES, PendingGeneration, RetiringGeneration,
    },
    table::{MAX_BATCH_WRITE_ITEMS, TableId, TableName},
};
use model::{Error, Result, exec::global_fanout_pool, io, time::now_ms};
use std::sync::Arc;
use table::auto_rag::{AutoRagWorker, PolicyRevisionSuperseded, StagedBackfillChunk};

/// Default listing page size per backfill checkpoint step.
pub const DEFAULT_BACKFILL_PAGE_LIMIT: usize = 64;

pub(super) enum BucketBinding {
    Active,
    Recovered,
    Broken(Error),
}

pub(super) enum RepairStep {
    Idle,
    Continuation,
    Worked(usize),
}

impl RepairStep {
    pub(super) fn into_count(self) -> usize {
        match self {
            Self::Idle => 0,
            Self::Continuation => 1,
            Self::Worked(work) => work.max(1),
        }
    }
}

fn same_job_identity(a: &BucketAutoIndexJobRecord, b: &BucketAutoIndexJobRecord) -> bool {
    a.policy_id == b.policy_id
        && a.bucket == b.bucket
        && a.target_table == b.target_table
        && a.active_table_id == b.active_table_id
        && a.active_generation == b.active_generation
        && a.active_provider_fingerprint == b.active_provider_fingerprint
        && a.owned == b.owned
        && a.pending_generation
            .as_ref()
            .map(|p| (p.table_id, p.generation))
            == b.pending_generation
                .as_ref()
                .map(|p| (p.table_id, p.generation))
}

impl AutoRagRuntime {
    /// Execute one bounded backfill / generation-reindex / retirement-drain / periodic-reconcile
    /// step across persisted bucket auto-index jobs under `io::Class::Background`.
    pub fn step_bucket_jobs(&self, page_limit: usize) -> Result<usize> {
        let _guard = self.process_lock.lock();
        self.step_bucket_jobs_locked(page_limit)
            .map(RepairStep::into_count)
    }

    pub(super) fn step_bucket_jobs_locked(&self, page_limit: usize) -> Result<RepairStep> {
        use super::reconcile::{
            DEFAULT_DISCOVERY_BUDGET, DiscoveryBudget, DiscoveryLaneKind, LaneOutcome,
        };
        io::with_class(io::Class::Background, || {
            let mut budget = DiscoveryBudget::new(DEFAULT_DISCOVERY_BUDGET);
            let mut first_error = self.prune_one_reconcile_state(&mut budget).err();
            let first_lane = {
                let mut sched = self.repair_scheduler.lock();
                let lane = sched.next_lane;
                sched.next_lane = lane.flip();
                lane
            };
            let order = if self.enrolled {
                [first_lane, first_lane.flip()]
            } else {
                [DiscoveryLaneKind::Jobs, DiscoveryLaneKind::Jobs]
            };
            let mut work_done = 0usize;
            for (idx, lane) in order.into_iter().enumerate() {
                if !self.enrolled && idx == 1 {
                    break;
                }
                let share = if self.enrolled && idx == 0 {
                    let other_idle = {
                        let sched = self.repair_scheduler.lock();
                        match lane.flip() {
                            DiscoveryLaneKind::Creations => sched.creations.is_idle_done(),
                            DiscoveryLaneKind::Jobs => sched.jobs.is_idle_done(),
                        }
                    };
                    if other_idle {
                        budget.remaining()
                    } else {
                        (budget.remaining() / 2).max(1)
                    }
                } else {
                    budget.remaining()
                };
                let outcome = match lane {
                    DiscoveryLaneKind::Creations => {
                        self.step_creations_slice(&mut budget, share, &mut first_error)
                    }
                    DiscoveryLaneKind::Jobs => {
                        self.step_jobs_slice(page_limit, &mut budget, share, &mut first_error)
                    }
                };
                if let LaneOutcome::Worked(work) = outcome {
                    work_done = work_done.saturating_add(work);
                    break;
                }
            }
            let all_idle = {
                let mut sched = self.repair_scheduler.lock();
                sched
                    .counters
                    .record_turn(budget.raw_scanned, budget.probes);
                let idle =
                    sched.jobs.is_idle_done() && (!self.enrolled || sched.creations.is_idle_done());
                if idle && work_done == 0 && first_error.is_none() {
                    sched.jobs.reset_idle();
                    sched.creations.reset_idle();
                }
                idle
            };
            if let Some(err) = first_error {
                return Err(err);
            }
            if work_done > 0 {
                Ok(RepairStep::Worked(work_done))
            } else if all_idle {
                Ok(RepairStep::Idle)
            } else {
                Ok(RepairStep::Continuation)
            }
        })
    }

    fn step_jobs_slice(
        &self,
        page_limit: usize,
        budget: &mut super::reconcile::DiscoveryBudget,
        share: usize,
        first_error: &mut Option<Error>,
    ) -> super::reconcile::LaneOutcome {
        use super::reconcile::LaneOutcome;
        let allowance = share.min(budget.remaining());
        if allowance < 2 {
            return LaneOutcome::Continue;
        }
        let worker = self.zero_egress_worker();
        let mut did_wrap_empty = false;
        let page = loop {
            let after = {
                let mut sched = self.repair_scheduler.lock();
                if sched.jobs.is_idle_done() {
                    return LaneOutcome::Idle;
                }
                sched.jobs.begin_sweep();
                sched.jobs.cursor().map(<[u8]>::to_vec)
            };
            let ask = (allowance.min(budget.remaining()) / 2).max(1);
            let page = match worker.list_bucket_jobs_page(after.as_deref(), ask) {
                Ok(page) => page,
                Err(err) => {
                    first_error.get_or_insert(err);
                    return LaneOutcome::Error;
                }
            };
            // Charge raw records before staged filtering, point probes and no-op work.
            budget.charge_raw(page.raw_scanned);
            if page.raw_scanned == 0
                && page.next_after.is_none()
                && after.is_some()
                && !did_wrap_empty
            {
                let mut sched = self.repair_scheduler.lock();
                if sched.jobs.finish_eof() {
                    return LaneOutcome::Idle;
                }
                did_wrap_empty = true;
                continue;
            }
            break page;
        };

        let mut stopped_early = false;
        for (phys_key, job) in page.entries {
            if !budget.take_probe() {
                stopped_early = true;
                break;
            }
            let current_job = match worker.get_bucket_job(&job.bucket) {
                Ok(Some(current)) => current,
                Ok(None) => {
                    self.drop_reconcile_state(&job.bucket);
                    if self.repair_scheduler.lock().jobs.finish_item(phys_key) {
                        return LaneOutcome::Idle;
                    }
                    continue;
                }
                Err(err) => {
                    self.drop_reconcile_state(&job.bucket);
                    first_error.get_or_insert(err);
                    self.repair_scheduler.lock().jobs.mark_progress_at(phys_key);
                    return LaneOutcome::Error;
                }
            };
            if !same_job_identity(&job, &current_job) {
                self.drop_reconcile_state(&job.bucket);
                if self.repair_scheduler.lock().jobs.finish_item(phys_key) {
                    return LaneOutcome::Idle;
                }
                continue;
            }
            match self.advance_single_job(current_job, page_limit) {
                Ok(0) => {
                    if self.repair_scheduler.lock().jobs.finish_item(phys_key) {
                        return LaneOutcome::Idle;
                    }
                }
                Ok(work) => {
                    self.repair_scheduler.lock().jobs.mark_progress_at(phys_key);
                    return LaneOutcome::Worked(work);
                }
                Err(err) => {
                    first_error.get_or_insert(err);
                    self.repair_scheduler.lock().jobs.mark_progress_at(phys_key);
                    return LaneOutcome::Error;
                }
            }
        }
        if stopped_early {
            return LaneOutcome::Continue;
        }
        if self
            .repair_scheduler
            .lock()
            .jobs
            .finish_page(page.next_after)
        {
            LaneOutcome::Idle
        } else {
            LaneOutcome::Continue
        }
    }

    fn advance_single_job(
        &self,
        mut job: BucketAutoIndexJobRecord,
        page_limit: usize,
    ) -> Result<usize> {
        let mut work = 0usize;
        let now = now_ms();

        let expected_epoch = *self.policy_gate.read();
        let Some(policy) = self.get_policy(&job.policy_id)? else {
            self.drop_reconcile_state(&job.bucket);
            if self.enrolled && job.owned {
                self.finish_deletion(&job)?;
                return Ok(1);
            }
            return Ok(work);
        };
        self.check_binding(&policy)?;
        match self.recover_bucket_binding(&policy, &mut job)? {
            BucketBinding::Active => {}
            BucketBinding::Recovered => {
                self.drop_reconcile_state(&job.bucket);
                return Ok(1);
            }
            BucketBinding::Broken(_) => {
                self.drop_reconcile_state(&job.bucket);
                return Ok(0);
            }
        }

        work += self.drain_retired_generations(&mut job, now)?;

        if !policy.enabled {
            self.drop_reconcile_state(&job.bucket);
            return Ok(work);
        }

        let Some(reader_arc) = self.reader.load_full() else {
            self.drop_reconcile_state(&job.bucket);
            return Ok(work);
        };
        let reader = Arc::clone(reader_arc.as_ref());

        // An interrupted page may have published targets without committing their
        // manifests and statistics. Leave the cursor untouched until the owner
        // resolves those intents, even on the last (possibly empty) page.
        let gate_table = job
            .pending_generation
            .as_ref()
            .map(|p| p.table_id)
            .unwrap_or(job.active_table_id);
        if self
            .zero_egress_worker()
            .has_pending_publications(gate_table)?
        {
            self.drop_reconcile_state(&job.bucket);
            return Ok(work);
        }

        // 2. Prioritize pending generation `n+1` reindex (writing to hidden table while `n` serves queries).
        if let Some(mut pending) = job.pending_generation.clone() {
            let page_sz = page_limit.clamp(1, MAX_OBJECT_BATCH);
            let mut cursor = PolicyObjectCursor::new(&policy, pending.cursor_after_key.as_deref());
            let page = cursor.next_page(reader.as_ref(), page_sz)?;
            let worker = match self.worker_for_policy(&policy, expected_epoch) {
                Ok(worker) => Arc::new(worker),
                Err(Error::NotFound) if policy.provider_id.is_some() => {
                    pending.failed = 1;
                    job.pending_generation = Some(pending);
                    job.updated_at_ms = now_ms();
                    self.zero_egress_worker().put_bucket_job(&job)?;
                    return Ok(work);
                }
                Err(err) => return Err(err),
            };
            let (ok_count, fail_count) = self.index_backfill_page(
                &policy,
                &worker,
                &reader,
                page.objects,
                (pending.table_id, pending.generation),
            )?;
            if fail_count > 0 {
                // Keep this page's checkpoint until all eligible objects are indexed.
                // Matching ETags skip writes already committed by a partial attempt.
                if pending.failed != fail_count {
                    pending.failed = fail_count;
                    job.pending_generation = Some(pending);
                    job.updated_at_ms = now_ms();
                    self.zero_egress_worker().put_bucket_job(&job)?;
                }
                return Ok(work);
            }
            pending.failed = 0;
            pending.indexed = pending.indexed.saturating_add(ok_count);
            work = work.saturating_add(ok_count as usize);
            pending.cursor_after_key = page.cursor_after_key.or(pending.cursor_after_key);
            pending.pending = u64::from(page.has_more);
            job.pending_generation = Some(pending.clone());
            job.updated_at_ms = now_ms();
            self.zero_egress_worker().put_bucket_job(&job)?;
            if page.has_more {
                return Ok(work.max(1));
            }

            // Dispatch cannot interleave between the final empty check and
            // binding. Errors leave the marker durable and the old table live.
            if !catch_up_page(&policy, &worker, reader.as_ref(), &pending, page_sz)? {
                return Ok(work.max(1));
            }

            let table_name = TableName::parse(&job.target_table)?;
            if self.enrolled && self.controller_binding(&job)?.retiring.is_some() {
                return Ok(work);
            }
            self.catalog_port().swap_table_generation(
                &table_name,
                job.active_table_id,
                pending.table_id,
                &|| self.generation_activation_time().max(job.activated_at),
            )?;
            if self.enrolled {
                if !matches!(
                    self.recover_bucket_binding(&policy, &mut job)?,
                    BucketBinding::Recovered
                ) {
                    return Err(Error::conflict("swap did not activate expected generation"));
                }
            } else {
                self.checkpoint_generation_swap(&mut job, pending)?;
            }
            return Ok(work.max(1));
        }

        // 3. Initial resumable backfill into active generation `0`.
        if !job.backfill_done {
            let mut cursor =
                PolicyObjectCursor::new(&policy, job.backfill_cursor_after_key.as_deref());
            let page = cursor.next_page(reader.as_ref(), page_limit)?;
            let worker = Arc::new(self.worker_for_policy(&policy, expected_epoch)?);
            let has_objects = !page.objects.is_empty();
            let (ok_count, fail_count) = self.index_backfill_page(
                &policy,
                &worker,
                &reader,
                page.objects,
                (job.active_table_id, job.active_generation),
            )?;
            job.backfill_indexed = job.backfill_indexed.saturating_add(ok_count);
            job.backfill_failed = job.backfill_failed.saturating_add(fail_count);
            work = work.saturating_add((ok_count + fail_count) as usize);

            job.backfill_cursor_after_key = page.cursor_after_key.or(job.backfill_cursor_after_key);
            job.backfill_pending = u64::from(page.has_more);
            job.backfill_done = !page.has_more;
            job.updated_at_ms = now_ms();
            self.zero_egress_worker().put_bucket_job(&job)?;
            return Ok(work.max(usize::from(!job.backfill_done || has_objects)));
        }

        // 4. Periodic 6h resumable reconciliation once backfill is complete.
        let interval = self.reconcile_interval_ms();
        let baseline = job.last_reconciled_ms.unwrap_or(job.updated_at_ms);
        let in_progress = self
            .repair_scheduler
            .lock()
            .reconciles
            .contains_key(&job.bucket);
        if in_progress || (interval > 0 && now.saturating_sub(baseline) >= interval) {
            let slice_work = self.step_reconcile_slice_locked(
                &policy,
                &mut job,
                expected_epoch,
                &reader_arc,
                page_limit,
            )?;
            work = work.saturating_add(slice_work);
        }

        Ok(work)
    }

    /// Recover a committed generation binding before relying on the job for writes.
    /// The caller serializes job mutations via the process lock.
    pub(super) fn recover_bucket_binding(
        &self,
        policy: &AutoRagPolicy,
        job: &mut BucketAutoIndexJobRecord,
    ) -> Result<BucketBinding> {
        if job.target_table != policy.target_table
            || job.policy_id != policy.policy_id
            || job.bucket != policy.source_bucket
        {
            return Ok(BucketBinding::Broken(Error::conflict(
                "bucket auto-index job does not match policy",
            )));
        }
        let name = TableName::parse(&job.target_table)?;
        if self.enrolled && job.owned {
            let row = self.controller_binding(job)?;
            if let Some(pending) = job.pending_generation.clone() {
                let matches = |s: &contracts::table::RagGeneration| {
                    s.table_id == pending.table_id
                        && s.generation == pending.generation
                        && s.provider_fingerprint == pending.provider_fingerprint
                };
                if matches(&row.active)
                    && row.retiring.as_ref().is_some_and(|r| {
                        r.table_id == job.active_table_id && r.generation == job.active_generation
                    })
                {
                    let at = row
                        .active
                        .activated_at_ms
                        .ok_or_else(|| Error::corruption("missing activation after swap"))?;
                    self.record_activation(job, pending, at)?;
                    return Ok(BucketBinding::Recovered);
                }
                if !row.pending.as_ref().is_some_and(matches) {
                    return Err(Error::conflict("pending generation changed"));
                }
            }
            if row.active.table_id != job.active_table_id
                || row.active.generation != job.active_generation
                || row.active.provider_fingerprint != job.active_provider_fingerprint
                || row.active.activated_at_ms != Some(job.activated_at)
            {
                return Err(Error::conflict("active generation changed"));
            }
            self.prepare_pending(policy, job)?;
            return Ok(BucketBinding::Active);
        }
        let binding = match self.catalog_port().get_table_by_name(&name) {
            Ok(binding) => binding,
            Err(Error::NotFound) => return Ok(BucketBinding::Broken(Error::NotFound)),
            Err(err) => return Err(err),
        };
        if let Some(pending) = job.pending_generation.clone() {
            if binding.id == pending.table_id {
                self.checkpoint_generation_swap(job, pending)?;
                return Ok(BucketBinding::Recovered);
            }
            // The destination commit can succeed before the router publishes its name cache.
            // Its durable stamp still wins when this process observes the old cached binding.
            if binding.id == job.active_table_id {
                use super::catalog_port::GenerationActivation;
                match self
                    .catalog_port()
                    .read_generation_activation(pending.table_id)
                {
                    GenerationActivation::Activated(_) => {
                        self.checkpoint_generation_swap(job, pending)?;
                        return Ok(BucketBinding::Recovered);
                    }
                    GenerationActivation::NotActivated => {}
                    // Keep the event queued until the committed binding can be proven.
                    GenerationActivation::Unavailable(error) => return Err(error),
                }
            }
        }
        if binding.id != job.active_table_id {
            return Ok(BucketBinding::Broken(Error::conflict(
                "bucket auto-index table binding changed",
            )));
        }
        Ok(BucketBinding::Active)
    }

    fn checkpoint_generation_swap(
        &self,
        job: &mut BucketAutoIndexJobRecord,
        pending: PendingGeneration,
    ) -> Result<()> {
        if !job.owned {
            return Err(super::bucket_toggle::unowned_table(&job.target_table));
        }
        let activated_at = self
            .catalog_port()
            .get_table_generation(pending.table_id)?
            .filter(|meta| meta.n == pending.generation)
            .and_then(|meta| meta.activated_at_ms)
            .ok_or_else(|| {
                Error::corruption(
                    "committed generation swap is missing durable activation timestamp",
                )
            })?;
        self.catalog_port().finish_generation_swap(
            &TableName::parse(&job.target_table)?,
            job.active_table_id,
            pending.table_id,
        )?;
        self.record_activation(job, pending, activated_at)
    }

    fn record_activation(
        &self,
        job: &mut BucketAutoIndexJobRecord,
        pending: PendingGeneration,
        activated_at: u64,
    ) -> Result<()> {
        let checkpoint_at = now_ms();
        let drain_until_ms = checkpoint_at.saturating_add(DEFAULT_GENERATION_DRAIN_MS);
        job.retiring_generations.push(RetiringGeneration {
            generation: job.active_generation,
            table_id: job.active_table_id,
            activated_at: Some(job.activated_at),
            owned: true,
            state: GenerationRetirement::Pending,
            swapped_at_ms: activated_at,
            drain_until_ms,
        });
        job.activated_at = activated_at;
        job.active_generation = pending.generation;
        job.active_table_id = pending.table_id;
        job.active_provider_fingerprint = pending.provider_fingerprint;
        job.backfill_indexed = pending.indexed;
        job.backfill_failed = pending.failed;
        job.backfill_pending = 0;
        job.backfill_done = true;
        job.pending_generation = None;
        job.updated_at_ms = checkpoint_at;
        self.zero_egress_worker().put_bucket_job(job)
    }

    fn index_backfill_page(
        &self,
        policy: &AutoRagPolicy,
        worker: &Arc<AutoRagWorker>,
        reader: &Arc<dyn AutoRagObjectReader>,
        matched: Vec<AutoRagListedObject>,
        target: (TableId, u64),
    ) -> Result<(u64, u64)> {
        let (target_table_id, generation) = target;
        if matched.is_empty() {
            return Ok((0, 0));
        }

        let can_skip = worker.backfill_can_skip(policy, target_table_id)?;
        let key_refs: Vec<&str> = matched.iter().map(|o| o.key.as_str()).collect();
        let existing = worker.get_index_records_for_generation(
            &policy.policy_id,
            generation,
            &policy.source_bucket,
            &key_refs,
        )?;
        let mut ok_total = 0u64;
        let mut fail_total = 0u64;
        let mut pending: Vec<(AutoRagListedObject, Option<DocChunkIndexRecord>)> =
            Vec::with_capacity(matched.len());
        for (obj, prev) in matched.into_iter().zip(existing) {
            if !worker.has_source()
                && prev.as_ref().is_some_and(|p| {
                    can_skip(
                        p,
                        obj.content_type.as_deref(),
                        &obj.key,
                        &obj.etag,
                        obj.size,
                    )
                })
            {
                ok_total = ok_total.saturating_add(1);
            } else if within_object_limit(obj.size, policy.max_object_bytes)
                || (!worker.has_source() && prev.is_some())
            {
                pending.push((obj, prev));
            }
        }
        if pending.is_empty() {
            return Ok((ok_total, fail_total));
        }

        // Use each read's enforced maximum, since objects may grow after listing.
        let (concurrency, per_batch) =
            backfill_batch_limits(policy.max_object_bytes, self.backfill_concurrency());
        let mut chunks = Vec::with_capacity(pending.len().div_ceil(per_batch));
        let mut iter = pending.into_iter();
        loop {
            let chunk: Vec<_> = iter.by_ref().take(per_batch).collect();
            if chunk.is_empty() {
                break;
            }
            chunks.push(chunk);
        }

        let mut staged_all: Vec<StagedBackfillChunk> = Vec::with_capacity(chunks.len());
        let mut chunk_iter = chunks.into_iter();
        loop {
            let wave: Vec<_> = chunk_iter.by_ref().take(concurrency).collect();
            if wave.is_empty() {
                break;
            }
            if wave.len() == 1 || concurrency == 1 {
                for sub_batch in wave {
                    let (staged, read_fail) = stage_backfill_sub_batch(
                        policy,
                        worker.as_ref(),
                        reader.as_ref(),
                        sub_batch,
                        target_table_id,
                        generation,
                    )?;
                    fail_total = fail_total
                        .saturating_add(read_fail)
                        .saturating_add(staged.failed);
                    staged_all.push(staged);
                }
            } else {
                let policy_arc = Arc::new(policy.clone());
                let worker_arc = Arc::clone(worker);
                let reader_arc = Arc::clone(reader);
                let results = global_fanout_pool().map(wave, move |sub_batch| {
                    stage_backfill_sub_batch(
                        &policy_arc,
                        worker_arc.as_ref(),
                        reader_arc.as_ref(),
                        sub_batch,
                        target_table_id,
                        generation,
                    )
                })?;
                for res in results {
                    let (staged, read_fail) = res?;
                    fail_total = fail_total
                        .saturating_add(read_fail)
                        .saturating_add(staged.failed);
                    staged_all.push(staged);
                }
            }
        }

        let meta_committed =
            worker.commit_backfill_meta_for_generation(policy, staged_all, generation)?;
        ok_total = ok_total.saturating_add(meta_committed);
        Ok((ok_total, fail_total))
    }
}

pub(super) fn backfill_batch_limits(max_object_bytes: u64, concurrency: usize) -> (usize, usize) {
    let slots = (MAX_AUTO_RAG_OBJECT_BYTES / max_object_bytes).max(1) as usize;
    let concurrency = concurrency.min(slots);
    (
        concurrency,
        (slots / concurrency).min(MAX_BATCH_WRITE_ITEMS),
    )
}

fn stage_backfill_sub_batch(
    policy: &AutoRagPolicy,
    worker: &AutoRagWorker,
    reader: &dyn AutoRagObjectReader,
    sub_batch: Vec<(AutoRagListedObject, Option<DocChunkIndexRecord>)>,
    target_table_id: TableId,
    generation: u64,
) -> Result<(StagedBackfillChunk, u64)> {
    let mut events = Vec::with_capacity(sub_batch.len());
    let mut read_fail = 0u64;
    for (obj, prev) in sub_batch {
        let mut evt = AutoRagObjectEvent {
            event_id: super::runtime::synthetic_event_id()?,
            kind: AutoRagEventKind::Put,
            bucket: policy.source_bucket.clone(),
            object_key: obj.key,
            etag: Some(obj.etag),
            content_type: obj.content_type,
            timestamp_ms: now_ms(),
            payload: None,
            source_chunks: None,
        };
        // Catalog workers fetch the authoritative snapshot after observing
        // the target. Offline readers supply the payload here.
        if !worker.has_source() {
            let read = if !within_object_limit(obj.size, policy.max_object_bytes) {
                Ok(None)
            } else {
                reader.read_object(&evt.bucket, &evt.object_key, None, policy.max_object_bytes)
            };
            match read {
                Ok(Some(bytes)) => evt.payload = Some(bytes),
                Ok(None) | Err(Error::NotFound) if prev.is_none() => continue,
                Ok(None) | Err(Error::NotFound) => evt.kind = AutoRagEventKind::Delete,
                Err(err) => {
                    if generation == 0 {
                        worker.record_policy_failure(policy, &evt, &err)?;
                    }
                    read_fail = read_fail.saturating_add(1);
                    continue;
                }
            }
        }
        if evt.kind == AutoRagEventKind::Delete {
            let outcome = worker.process_event_for_generation(
                policy,
                &evt,
                Some(target_table_id),
                generation,
                generation == 0,
            )?;
            read_fail = read_fail.saturating_add(u64::from(!outcome.succeeded));
        } else {
            events.push((evt, prev));
        }
    }
    match worker.stage_backfill_chunk_for_generation(
        policy,
        events,
        target_table_id,
        generation,
        generation == 0,
    ) {
        Ok(staged) => Ok((staged, read_fail)),
        Err(err) if PolicyRevisionSuperseded::is_err(&err) => Err(err),
        Err(err) => Err(err),
    }
}

/// Re-read current source state, coalescing multiple changes to the same key.
/// A full page needs another step to prove the work list is empty.
fn catch_up_page(
    policy: &AutoRagPolicy,
    worker: &AutoRagWorker,
    reader: &dyn AutoRagObjectReader,
    pending: &PendingGeneration,
    limit: usize,
) -> Result<bool> {
    let keys = worker.dirty_generation_keys(&policy.policy_id, pending.generation, limit)?;
    let done = keys.len() < limit;
    let bucket = &policy.source_bucket;
    for key in keys {
        // The exact key precedes every longer key sharing its prefix.
        let object = list_exact_object(reader, bucket, &key)?;
        let payload = match &object {
            _ if worker.has_source() => None,
            Some(obj) if within_object_limit(obj.size, policy.max_object_bytes) => {
                match reader.read_object(bucket, &key, None, policy.max_object_bytes) {
                    Ok(bytes) => bytes,
                    Err(Error::NotFound) => None,
                    Err(err) => return Err(err),
                }
            }
            _ => None,
        };
        let timestamp_ms = now_ms();
        let event = AutoRagObjectEvent {
            event_id: format!("catch-up-{}-{timestamp_ms}", pending.generation),
            kind: if payload.is_some() {
                AutoRagEventKind::Put
            } else {
                AutoRagEventKind::Delete
            },
            bucket: bucket.clone(),
            object_key: key,
            etag: object.as_ref().map(|obj| obj.etag.clone()),
            content_type: object.and_then(|obj| obj.content_type),
            timestamp_ms,
            payload,
            source_chunks: None,
        };
        worker.repair_pending_object(policy, pending, &event)?;
    }
    Ok(done)
}
